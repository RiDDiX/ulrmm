# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import importlib
import io
import json
from datetime import timedelta
from unittest.mock import patch

from django.core.management import CommandError, call_command
from django.db import DatabaseError, connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase, override_settings
from django.utils import timezone
from model_bakery import baker

from core.models import CoreSettings
from core.serializers import CoreSettingsSerializer
from logs.models import AuditLog
from ulrmm.test import TEST_MESH_KEY

from . import protection, resolver
from .models import (
    WINDOWS_VSS_METHOD,
    BackupPolicy,
    DeviceBackupState,
    Image,
    ImageBlock,
    ImagePart,
    ImageStatus,
    ImagingEvent,
    ImagingEventPending,
    Profile,
    StorageKey,
    StorageTarget,
)
from .policies import WEAKER
from .retention import shortens, weakens
from .service import audit, chain_report
from .storage import directory
from .tasks import (
    DEVICE_DELETED,
    _expire_uploads,
    _first_verified,
    _pending_events,
    _remove_deleted_devices,
    imaging_tick,
    prune_device,
    verify_image,
)
from .test_poll import PollBase

STEPUP = "imaging.views.stepup_denied"
POLICY_STEPUP = "imaging.policies.stepup_denied"


class PointBase(PollBase):
    def make(self, status=ImageStatus.VERIFIED, days=1, **kw):
        at = timezone.now() - timedelta(days=days)
        image = Image.objects.create(
            agent=self.agent,
            destination="images",
            network_mode="internet",
            compression="gzip",
            compression_level=6,
            status=status,
            target=kw.pop("target", Profile.objects.get(agent=self.agent).target),
            snapshot_at=at,
            verified_at=at if status == ImageStatus.VERIFIED else None,
            **kw,
        )
        Image.objects.filter(pk=image.pk).update(created_at=at, updated_at=at)
        image.refresh_from_db()
        return image

    def point_uri(self, image, op=""):
        return f"{self.uri}images/{image.pk}/{op}"

    def delete(self, image, stepup=True, **body):
        if not stepup:
            return self.client.delete(self.point_uri(image), body, format="json")
        with patch(STEPUP, return_value=None):
            return self.client.delete(self.point_uri(image), body, format="json")

    def put_policy(self, pk, config, stepup=False, **extra):
        body = {"name": extra.pop("name", "P"), "config": config, **extra}
        uri = f"/imaging/policies/{pk}/" if pk else "/imaging/policies/"
        call = self.client.put if pk else self.client.post
        if stepup:
            with patch(POLICY_STEPUP, return_value=None):
                return call(uri, body, format="json")
        return call(uri, body, format="json")

    def effective(self, **values):
        profile = Profile.objects.get(agent=self.agent)
        profile.effective = {**profile.effective, **values}
        profile.save(update_fields=["effective"])


class TestHold(PointBase):
    def test_first_verification_locks_once(self):
        self.effective(hold_days=3)
        image = self.make(ImageStatus.VERIFYING, native={"method": WINDOWS_VSS_METHOD})
        with patch("imaging.tasks.verify_point", return_value=(True, None)):
            verify_image(str(image.pk))
        image.refresh_from_db()
        self.assertEqual(image.status, ImageStatus.VERIFIED)
        self.assertEqual(image.locked_until, image.verified_at + timedelta(days=3))
        locked = image.locked_until
        # a shorter hold later and a recheck never move the lock
        self.effective(hold_days=0)
        with patch("imaging.tasks.verify_point", return_value=(True, None)):
            verify_image(str(image.pk), recheck=True)
        image.refresh_from_db()
        self.assertEqual(image.locked_until, locked)
        # no hold: no lock
        self.effective(hold_days=0)
        other = self.make(ImageStatus.VERIFYING, native={"method": WINDOWS_VSS_METHOD})
        with patch("imaging.tasks.verify_point", return_value=(True, None)):
            verify_image(str(other.pk))
        other.refresh_from_db()
        self.assertIsNone(other.locked_until)

    def test_locked_point_cannot_be_deleted_or_discarded(self):
        image = self.make(locked_until=timezone.now() + timedelta(days=1))
        r = self.delete(image)
        self.assertEqual((r.status_code, r.data["reason"]), (409, "LOCKED"))
        Image.objects.filter(pk=image.pk).update(status=ImageStatus.FAILED)
        r = self.client.post(self.point_uri(image, "cancel/"))
        self.assertEqual((r.status_code, r.data["reason"]), (409, "LOCKED"))
        image.refresh_from_db()
        self.assertEqual(image.status, ImageStatus.FAILED)
        self.assertIsNone(image.delete_after)
        # once the lock ran out a failed point goes at once, as before
        Image.objects.filter(pk=image.pk).update(locked_until=timezone.now())
        self.assertEqual(self.delete(image).status_code, 204)

    def test_retention_and_cleanups_keep_a_locked_point(self):
        self.effective(keep_last=1)
        self.make(days=1)
        locked = self.make(days=9, locked_until=timezone.now() + timedelta(days=1))
        failed = self.make(
            ImageStatus.FAILED, days=20, locked_until=timezone.now() + timedelta(days=1)
        )
        prune_device(self.agent.pk, timezone.now())
        self.assertTrue(Image.objects.filter(pk=locked.pk).exists())
        self.assertTrue(Image.objects.filter(pk=failed.pk).exists())
        Image.objects.filter(pk__in=[locked.pk, failed.pk]).update(
            locked_until=timezone.now() - timedelta(seconds=1)
        )
        self.assertEqual(prune_device(self.agent.pk, timezone.now()), 2)

    def test_protected_points_stay_on_every_automatic_path(self):
        self.effective(keep_last=1, hold_days=0)
        self.make(days=1)
        failed = self.make(ImageStatus.FAILED, days=20, protected=True)
        plain_failed = self.make(ImageStatus.FAILED, days=21)
        self.assertEqual(prune_device(self.agent.pk, timezone.now()), 1)
        self.assertTrue(Image.objects.filter(pk=failed.pk).exists())
        self.assertFalse(Image.objects.filter(pk=plain_failed.pk).exists())
        # the points of a deleted device go after 30 days, a protected one never
        kept = self.make(days=50, protected=True)
        gone = self.make(days=50)
        Image.objects.filter(pk__in=[kept.pk, gone.pk]).update(
            agent=None,
            reason=DEVICE_DELETED,
            updated_at=timezone.now() - timedelta(days=31),
        )
        _remove_deleted_devices(timezone.now())
        self.assertTrue(Image.objects.filter(pk=kept.pk).exists())
        self.assertFalse(Image.objects.filter(pk=gone.pk).exists())

    def test_an_expired_protected_upload_keeps_its_parts(self):
        # claimed while empty, so the block row needs no file
        with directory():
            pass
        row = baker.make(
            ImageBlock, destination="images", namespace="n", size=1, stored_size=1
        )
        # one open point per device: the protected one first, then a plain one
        for protect in (True, False):
            image = self.make(ImageStatus.UPLOADING, days=2)
            ImagePart.objects.create(image=image, index=0, block=row)
            if protect:
                # protect/ takes a point that still uploads
                r = self.client.post(
                    self.point_uri(image, "protect/"),
                    {"protected": True},
                    format="json",
                )
                self.assertEqual(r.status_code, 200, r.data)
                Image.objects.filter(pk=image.pk).update(
                    updated_at=timezone.now() - timedelta(days=2)
                )
            _expire_uploads(timezone.now())
            image.refresh_from_db()
            self.assertEqual(
                (image.status, image.reason),
                (ImageStatus.FAILED, "Incomplete upload expired."),
            )
            self.assertEqual(image.parts.exists(), protect)


class TestTombstone(PointBase):
    def test_delete_waits_and_the_tick_removes(self):
        image = self.make()
        r = self.delete(image, stepup=False)
        self.assertEqual(r.status_code, 403)
        self.assertTrue(r.data["stepup"])
        before = timezone.now()
        with (
            patch("imaging.tasks._notice") as notice,
            self.captureOnCommitCallbacks(execute=True),
        ):
            r = self.delete(image, reason="old disk")
        self.assertEqual(r.status_code, 202, r.data)
        image.refresh_from_db()
        self.assertIsNotNone(r.data["delete_after"])
        self.assertGreaterEqual(image.delete_after, before + timedelta(hours=24))
        self.assertLess(image.delete_after, timezone.now() + timedelta(hours=24))
        self.assertEqual(
            (image.delete_requested_by, image.delete_reason), ("john", "old disk")
        )
        notice.assert_called_once()
        self.assertEqual(
            notice.call_args.args[0],
            f"backup:delete:{image.pk}:{image.delete_after.isoformat()}",
        )
        self.assertTrue(
            AuditLog.objects.filter(message__contains="deletion requested").exists()
        )
        r = self.delete(image)
        self.assertEqual((r.status_code, r.data["reason"]), (409, "PENDING"))
        # not before its time
        imaging_tick()
        self.assertTrue(Image.objects.filter(pk=image.pk).exists())
        Image.objects.filter(pk=image.pk).update(
            delete_after=timezone.now() - timedelta(seconds=1)
        )
        imaging_tick()
        self.assertFalse(Image.objects.filter(pk=image.pk).exists())
        self.assertTrue(
            AuditLog.objects.filter(
                message__contains="deleted as requested by john"
            ).exists()
        )

    def test_notice_after_the_commit_for_every_request(self):
        image = self.make()
        keys = []
        with patch("imaging.tasks._notice") as notice:
            for _ in range(2):
                with self.captureOnCommitCallbacks() as callbacks:
                    self.assertEqual(self.delete(image).status_code, 202)
                # nothing is sent inside the request's transaction
                notice.assert_not_called()
                for callback in callbacks:
                    callback()
                keys.append(notice.call_args.args[0])
                notice.reset_mock()
                r = self.client.post(self.point_uri(image, "cancel-delete/"))
                self.assertEqual(r.status_code, 200)
        # delete, cancel, delete again: a second notice
        self.assertEqual(len(set(keys)), 2)
        self.assertTrue(all(k.startswith(f"backup:delete:{image.pk}:") for k in keys))

    def test_refusals_come_before_the_step_up(self):
        later = timezone.now() + timedelta(days=1)
        for fields, reason in (
            ({"protected": True}, "PROTECTED"),
            ({"locked_until": later}, "LOCKED"),
            ({"delete_after": later}, "PENDING"),
        ):
            image = self.make(**fields)
            r = self.delete(image, stepup=False)
            self.assertEqual((r.status_code, r.data.get("reason")), (409, reason))
        plain = self.make()
        self.assertEqual(
            self.delete(plain, stepup=False, reason=["x"]).status_code, 400
        )
        r = self.client.post(self.point_uri(plain, "acknowledge/"))
        self.assertEqual((r.status_code, r.data["reason"]), (409, "NOT_SUSPICIOUS"))
        # a request that would succeed asks for the code
        r = self.delete(plain, stepup=False)
        self.assertEqual(r.status_code, 403)
        self.assertTrue(r.data["stepup"])
        Image.objects.filter(pk=plain.pk).update(suspicious_at=timezone.now())
        r = self.client.post(self.point_uri(plain, "acknowledge/"))
        self.assertTrue(r.data["stepup"])
        # without the manage right no refusal tells anything about the point
        self.client.force_authenticate(self.create_user_with_roles(["can_view_images"]))
        image = Image.objects.get(protected=True)
        r = self.delete(image, stepup=False)
        self.assertEqual(r.status_code, 403)
        self.assertNotIn("reason", r.data)
        r = self.client.post(self.point_uri(plain, "acknowledge/"))
        self.assertEqual(r.status_code, 403)
        self.assertNotIn("stepup", r.data)

    def test_reason_is_bounded(self):
        image = self.make()
        self.assertEqual(self.delete(image, reason="x" * 256).status_code, 400)
        self.assertEqual(self.delete(image, reason=["x"]).status_code, 400)
        image.refresh_from_db()
        self.assertIsNone(image.delete_after)

    def test_cancel_by_any_manager(self):
        image = self.make()
        self.assertEqual(self.delete(image).status_code, 202)
        manager = self.create_user_with_roles(["can_manage_images"])
        self.client.force_authenticate(manager)
        r = self.client.post(self.point_uri(image, "cancel-delete/"))
        self.assertEqual(r.status_code, 200, r.data)
        self.assertIsNone(r.data["delete_after"])
        image.refresh_from_db()
        self.assertEqual(
            (image.delete_after, image.delete_requested_by, image.delete_reason),
            (None, "", ""),
        )
        self.assertTrue(
            AuditLog.objects.filter(
                username=manager.username, message__contains="deletion cancelled"
            ).exists()
        )
        r = self.client.post(self.point_uri(image, "cancel-delete/"))
        self.assertEqual((r.status_code, r.data["reason"]), (409, "NOT_PENDING"))
        # a user without the manage right cannot
        self.client.force_authenticate(self.create_user_with_roles(["can_view_images"]))
        self.assertEqual(
            self.client.post(self.point_uri(image, "cancel-delete/")).status_code, 403
        )

    def test_protected_is_refused_and_protecting_cancels(self):
        image = self.make(protected=True)
        r = self.delete(image)
        self.assertEqual((r.status_code, r.data["reason"]), (409, "PROTECTED"))
        Image.objects.filter(pk=image.pk).update(protected=False)
        self.assertEqual(self.delete(image).status_code, 202)
        r = self.client.post(
            self.point_uri(image, "protect/"), {"protected": True}, format="json"
        )
        self.assertEqual(r.status_code, 200)
        self.assertIsNone(r.data["delete_after"])
        # a pending point that is protected later is never deleted by the tick
        Image.objects.filter(pk=image.pk).update(
            delete_after=timezone.now() - timedelta(hours=1)
        )
        imaging_tick()
        self.assertTrue(Image.objects.filter(pk=image.pk).exists())

    def test_failed_point_goes_at_once(self):
        failed = self.make(ImageStatus.FAILED)
        self.assertEqual(self.delete(failed).status_code, 204)
        self.assertFalse(Image.objects.filter(pk=failed.pk).exists())


class TestDelaySetting(PointBase):
    def test_bounds_stepup_and_use(self):
        self.assertEqual(
            self.client.get("/imaging/protection/").data, {"delete_delay_hours": 24}
        )
        r = self.client.put(
            "/imaging/protection/", {"delete_delay_hours": 2}, format="json"
        )
        self.assertEqual(r.status_code, 403)
        self.assertTrue(r.data["stepup"])
        with patch(STEPUP, return_value=None):
            for bad in (0, 721, "x", None, 1.5):
                r = self.client.put(
                    "/imaging/protection/", {"delete_delay_hours": bad}, format="json"
                )
                self.assertEqual(r.status_code, 400, bad)
                self.assertIn("delete_delay_hours", r.data)
            for good in (1, 720, 2):
                r = self.client.put(
                    "/imaging/protection/", {"delete_delay_hours": good}, format="json"
                )
                self.assertEqual(r.data, {"delete_delay_hours": good})
        self.assertEqual(CoreSettings.objects.get().imaging_delete_delay_hours, 2)
        image = self.make()
        self.assertEqual(self.delete(image).status_code, 202)
        image.refresh_from_db()
        self.assertLess(image.delete_after, timezone.now() + timedelta(hours=2))
        # the generic core settings never carry it
        self.assertNotIn(
            "imaging_delete_delay_hours",
            CoreSettingsSerializer(CoreSettings.objects.get()).data,
        )
        viewer = self.create_user_with_roles(["can_view_images"])
        self.client.force_authenticate(viewer)
        self.assertEqual(self.client.get("/imaging/protection/").status_code, 403)


class TestSuspicious(PointBase):
    def setUp(self):
        super().setUp()
        # claimed before the block rows below, which have no files
        with directory():
            pass

    def history(self, *sizes):
        for days, size in enumerate(sizes, start=10):
            self.make(days=days, new_bytes=size, native={"method": WINDOWS_VSS_METHOD})

    def candidate(
        self, new_bytes, plain=1000, status=ImageStatus.FAILED, raw_size=None
    ):
        """A point with `plain` bytes in its blocks, as the server counted them."""
        image = self.make(
            status,
            days=0,
            new_bytes=new_bytes,
            raw_size=raw_size or plain,
            native={"method": WINDOWS_VSS_METHOD},
        )
        if plain:
            row = ImageBlock.objects.create(
                namespace=f"test/{image.pk}",
                destination="images",
                digest="0" * 64,
                size=plain,
                stored_size=plain,
            )
            ImagePart.objects.create(image=image, index=0, block=row)
        image.verified_at = timezone.now()
        return image

    def verified(self, new_bytes):
        image = self.candidate(new_bytes, status=ImageStatus.VERIFYING)
        with (
            patch("imaging.tasks.verify_point", return_value=(True, None)),
            self.captureOnCommitCallbacks(execute=True),
        ):
            verify_image(str(image.pk))
        image.refresh_from_db()
        self.assertEqual(image.status, ImageStatus.VERIFIED)
        return image

    def test_rule(self):
        self.history(10, 10, 10, 10)
        # four earlier points are not enough
        first = self.candidate(900)
        with self.captureOnCommitCallbacks():
            self.assertNotIn("suspicious_at", _first_verified(first))
        first.delete()
        self.history(10)
        for new_bytes, plain, marked in (
            (900, 1000, True),
            (30, 100, False),  # three times the median is not more
            (31, 100, True),
            (200, 1000, False),  # 20 % of the plain bytes is not more
            (201, 1000, True),
        ):
            image = self.candidate(new_bytes, plain)
            # the history is not written: each case compares with the five points
            with self.captureOnCommitCallbacks():
                fields = _first_verified(image)
            self.assertEqual("suspicious_at" in fields, marked, (new_bytes, plain))
            Image.objects.filter(pk=image.pk).delete()
        with (
            override_settings(
                ULRMM_IMAGING_SUSPICIOUS_FACTOR=100, ULRMM_IMAGING_SUSPICIOUS_SHARE=0.5
            ),
            self.captureOnCommitCallbacks(),
        ):
            self.assertNotIn("suspicious_at", _first_verified(self.candidate(900)))

    def test_an_inflated_raw_size_does_not_hide_the_mark(self):
        self.history(10, 10, 10, 10, 10)
        # the agent reports a huge raw size; its blocks hold 1000 plain bytes
        image = self.candidate(900, plain=1000, raw_size=10**12)
        with self.captureOnCommitCallbacks():
            self.assertIn("suspicious_at", _first_verified(image))

    def test_the_history_outlives_retention(self):
        self.effective(keep_last=2, hold_days=0)
        for _ in range(6):
            self.verified(10)
            prune_device(self.agent.pk, timezone.now())
        self.assertEqual(
            Image.objects.filter(agent=self.agent, status=ImageStatus.VERIFIED).count(),
            2,
        )
        state = DeviceBackupState.objects.get(agent=self.agent)
        self.assertEqual(list(state.new_bytes_history.values()), [[10] * 6])
        self.assertIsNotNone(self.verified(900).suspicious_at)

    def test_a_ramp_does_not_lift_the_median(self):
        self.effective(hold_days=0)
        for _ in range(5):
            self.verified(100)
        marks, size = [], 100
        for _ in range(4):
            # each step 2.9 times the one before, below the factor of 3
            size = int(size * 2.9)
            marks.append(self.verified(size).suspicious_at is not None)
        self.assertEqual(marks, [False, True, True, True])
        state = DeviceBackupState.objects.get(agent=self.agent)
        # marked points never enter the history
        self.assertEqual(
            list(state.new_bytes_history.values()), [[100, 100, 100, 100, 100, 290]]
        )

    def test_mark_alert_pause_and_acknowledge(self):
        self.effective(keep_last=1)
        self.history(10, 10, 10, 10, 10)
        image = self.candidate(900, status=ImageStatus.VERIFYING)
        with (
            patch("imaging.tasks.verify_point", return_value=(True, None)),
            self.captureOnCommitCallbacks(execute=True),
        ):
            verify_image(str(image.pk))
        image.refresh_from_db()
        self.assertIsNotNone(image.suspicious_at)
        state = DeviceBackupState.objects.get(agent=self.agent)
        self.assertIn("suspicious", state.alerts)
        # retention of the device and target removes nothing while unacknowledged
        self.assertEqual(prune_device(self.agent.pk, timezone.now()), 0)
        self.assertEqual(Image.objects.filter(agent=self.agent).count(), 6)
        uri = self.point_uri(image, "acknowledge/")
        r = self.client.post(uri)
        self.assertEqual(r.status_code, 403)
        self.assertTrue(r.data["stepup"])
        with patch(STEPUP, return_value=None):
            r = self.client.post(uri)
            self.assertEqual(r.status_code, 200, r.data)
            self.assertEqual(r.data["acknowledged_by"], "john")
            again = self.client.post(uri)
            self.assertEqual(again.data["reason"], "NOT_SUSPICIOUS")
        state.refresh_from_db()
        self.assertNotIn("suspicious", state.alerts)
        self.assertEqual(prune_device(self.agent.pk, timezone.now()), 5)


class TestRetentionSet(PointBase):
    def test_locked_pending_suspicious_and_protected_in_one_set(self):
        self.effective(keep_last=1)
        later = timezone.now() + timedelta(days=1)
        newest = self.make(days=1)
        locked = self.make(days=2, locked_until=later)
        pending = self.make(days=3, delete_after=later)
        protected = self.make(days=4, protected=True)
        plain = self.make(days=5)
        acknowledged = self.make(
            days=6, suspicious_at=timezone.now(), acknowledged_at=timezone.now()
        )
        open_mark = self.make(days=7, suspicious_at=timezone.now())
        self.assertEqual(prune_device(self.agent.pk, timezone.now()), 0)
        Image.objects.filter(pk=open_mark.pk).update(acknowledged_at=timezone.now())
        self.assertEqual(prune_device(self.agent.pk, timezone.now()), 3)
        self.assertEqual(
            set(Image.objects.values_list("pk", flat=True)),
            {newest.pk, locked.pk, pending.pk, protected.pk},
        )
        self.assertFalse(Image.objects.filter(pk=plain.pk).exists())
        self.assertFalse(Image.objects.filter(pk=acknowledged.pk).exists())
        # the preview names why each one stays
        r = self.client.post(
            "/imaging/retention/preview/",
            {"agent_id": self.agent.agent_id, "config": {"keep_last": 1}},
            format="json",
        )
        kept = {row["id"]: row["kept_by"] for row in r.data["points"]}
        self.assertIn("locked", kept[str(locked.pk)])
        self.assertIn("pending_delete", kept[str(pending.pk)])
        self.assertIn("protected", kept[str(protected.pk)])

    def test_another_target_is_not_paused(self):
        self.effective(keep_last=1)
        other = StorageTarget.objects.create(name="other")
        self.make(days=1, target=other)
        old = self.make(days=3, target=other)
        self.make(days=1)
        self.make(days=2, suspicious_at=timezone.now())
        self.assertEqual(prune_device(self.agent.pk, timezone.now()), 1)
        self.assertFalse(Image.objects.filter(pk=old.pk).exists())


class TestShortens(TestCase):
    def test_rules(self):
        zero = {"hourly": 0, "daily": 0, "weekly": 0, "monthly": 0, "yearly": 0}
        base = {"keep_last": 5, "gfs": zero, "hold_days": 7, "quota_bytes": 0}
        for change, cut in (
            ({}, False),
            ({"keep_last": 6}, False),
            ({"keep_last": 4}, True),
            ({"keep_last": 0}, False),  # no rule keeps everything
            ({"gfs": {**zero, "daily": 3}}, False),
            ({"keep_last": 0, "gfs": {**zero, "daily": 3}}, True),
            ({"hold_days": 6}, True),
            ({"hold_days": 30}, False),
            ({"quota_bytes": 10}, True),
        ):
            self.assertEqual(shortens(base, {**base, **change}), cut, change)
        everything = {**base, "keep_last": 0}
        self.assertTrue(shortens(everything, base))
        self.assertTrue(
            shortens({**base, "quota_bytes": 100}, {**base, "quota_bytes": 99})
        )
        self.assertFalse(
            shortens({**base, "quota_bytes": 100}, {**base, "quota_bytes": 0})
        )


class TestStepUpRules(PointBase):
    def test_policy_saves(self):
        glob = resolver.global_policy()
        pk = glob.pk

        def save(config, stepup=False):
            return self.put_policy(pk, config, stepup, name=glob.name, scope="global")

        r = save({"keep_last": 5, "hold_days": 7})
        self.assertEqual(r.status_code, 403)
        self.assertTrue(r.data["stepup"])
        self.assertEqual(BackupPolicy.objects.get(pk=pk).config, {})
        self.assertEqual(save({"keep_last": 5, "hold_days": 7}, True).status_code, 200)
        self.assertEqual(save({"keep_last": 6, "hold_days": 8}).status_code, 200)
        for cut in (
            {"keep_last": 6, "hold_days": 2},
            {"keep_last": 2, "hold_days": 8},
            {"keep_last": 6, "hold_days": 8, "quota_bytes": 1000},
        ):
            self.assertEqual(save(cut).status_code, 403, cut)
        # a removed key inherits: no rule keeps every point, the built-in hold is 7
        self.assertEqual(save({"hold_days": 8}).status_code, 200)
        self.assertEqual(save({"hold_days": 9, "keep_last": 3}).status_code, 403)
        self.assertEqual(
            self.client.put(
                f"/imaging/policies/{pk}/",
                {"name": glob.name, "scope": "global", "config": {"hold_days": 3651}},
                format="json",
            ).status_code,
            400,
        )
        # a new policy whose values reach the device below the global ones
        client = self.agent.site.client_id
        r = self.put_policy(None, {"keep_last": 1}, scope="client", client=client)
        self.assertEqual(r.status_code, 403)
        self.assertFalse(BackupPolicy.objects.filter(scope="client").exists())
        r = self.put_policy(None, {"keep_last": 1}, True, scope="client", client=client)
        self.assertEqual(r.status_code, 201, r.data)
        uri = f"/imaging/policies/{r.data['id']}/"
        self.assertEqual(self.client.delete(uri).status_code, 403)
        with patch(POLICY_STEPUP, return_value=None):
            self.assertEqual(self.client.delete(uri).status_code, 204)

    def test_device_settings(self):
        r = self.client.put(self.uri, {"set": {"keep_last": 3}}, format="json")
        self.assertEqual(r.status_code, 403)
        with patch(STEPUP, return_value=None):
            r = self.client.put(self.uri, {"set": {"keep_last": 3}}, format="json")
        self.assertEqual(r.status_code, 200, r.data)
        r = self.client.put(self.uri, {"set": {"keep_last": 9}}, format="json")
        self.assertEqual(r.status_code, 200)
        r = self.client.put(self.uri, {"set": {"hold_days": 1}}, format="json")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(
            Profile.objects.get(agent=self.agent).overrides, {"keep_last": 9}
        )
        # back to inherited: keep every point, the built-in hold of 7
        r = self.client.put(self.uri, {"reset": ["keep_last"]}, format="json")
        self.assertEqual(r.status_code, 200)

    def test_targets(self):
        body = {"name": "nas", "scope": "global", "quota_bytes": 100}
        r = self.client.post("/imaging/targets/", body, format="json")
        self.assertEqual(r.status_code, 403)
        self.assertTrue(r.data["stepup"])
        self.assertFalse(StorageTarget.objects.filter(name="nas").exists())
        with patch(STEPUP, return_value=None):
            r = self.client.post("/imaging/targets/", body, format="json")
        self.assertEqual(r.status_code, 201, r.data)
        uri = f"/imaging/targets/{r.data['id']}/"
        self.assertEqual(
            self.client.put(uri, {"quota_bytes": 50}, format="json").status_code, 403
        )
        self.assertEqual(
            self.client.put(
                uri, {"quota_bytes": 100, "max_runs": 3}, format="json"
            ).status_code,
            200,
        )
        with patch(STEPUP, return_value=None):
            r = self.client.put(uri, {"quota_bytes": 500}, format="json")
        self.assertEqual(r.data["quota_bytes"], 500)
        self.assertEqual(self.client.delete(uri).status_code, 403)
        with patch(STEPUP, return_value=None):
            self.assertEqual(self.client.delete(uri).status_code, 204)


class TestWeakerProtection(PointBase):
    """Only a superuser with step-up lowers what protects the next points."""

    LOCK = {
        "mode": "escrow",
        "dedup_scope": "site",
        "lock_days": 30,
        "lock_mode": "compliance",
    }

    def setUp(self):
        super().setUp()
        self.default = StorageTarget.objects.get(is_default=True)
        self.plain = StorageTarget.objects.create(name="plain")
        resolver.invalidate()
        self.john.is_superuser = True
        self.manager = self.create_user_with_roles(["can_manage_images"])

    def protect(self, row, **options):
        row.storage_key = StorageKey.objects.create(
            mode=options.get("mode", "escrow"), wrapped="", verifier=""
        )
        row.protection = {**self.LOCK, **options}
        row.save()

    def both(self, call, stepup, done):
        """Refused for a manager, asks a superuser for the code, then `done`."""
        self.client.force_authenticate(self.manager)
        with patch(stepup, return_value=None):
            r = call()
        self.assertEqual((r.status_code, r.data.get("detail")), (403, WEAKER))
        self.client.force_authenticate(self.john)
        r = call()
        self.assertEqual((r.status_code, r.data.get("stepup")), (403, True))
        with patch(stepup, return_value=None):
            r = call()
        self.assertEqual(r.status_code, done, r.data)

    def guard(self):
        profile, state = resolver.rows(self.agent)
        return protection.guard(
            profile, state.memberships, profile.target_id, resolver.table()
        )

    def device(self, target):
        return self.client.put(self.uri, {"set": {"target": target.pk}}, format="json")

    def test_order(self):
        lock = {k: self.LOCK[k] for k in ("mode", "lock_days", "lock_mode")}
        for change, weaker in (
            ({}, False),
            ({"mode": "zk"}, False),
            ({"lock_days": 31}, False),
            ({"lock_days": 29}, True),
            ({"lock_mode": "governance"}, True),
        ):
            new = {"protection": {**lock, **change}}
            self.assertEqual(weakens({"protection": lock}, new), weaker, change)
        zk = {"protection": {**lock, "mode": "zk"}}
        self.assertTrue(weakens(zk, {"protection": lock}))
        self.assertTrue(weakens({"protection": lock}, {}))
        self.assertFalse(weakens({}, {"protection": lock}))

    def test_device_target(self):
        self.protect(self.default)
        same = StorageTarget(name="same")
        self.protect(same)
        resolver.invalidate()
        self.client.force_authenticate(self.manager)
        self.assertEqual(self.device(same).status_code, 200)
        self.both(lambda: self.device(self.plain), STEPUP, 200)
        self.assertIsNone(self.guard())

    def test_a_refused_key_still_counts_as_zero_knowledge(self):
        self.protect(self.default, mode="zk")
        self.protect(resolver.global_policy())
        self.assertEqual(self.guard()["mode"], "zk")
        escrow = StorageTarget(name="escrow")
        self.protect(escrow)
        resolver.invalidate()
        self.both(lambda: self.device(escrow), STEPUP, 200)

    def test_policy_save_and_delete(self):
        self.protect(self.default)
        glob = resolver.global_policy()

        def save(config):
            return self.put_policy(glob.pk, config, name=glob.name, scope="global")

        self.client.force_authenticate(self.manager)
        self.assertEqual(save({"smart": "off"}).status_code, 200)
        self.both(lambda: save({"target": self.plain.pk}), POLICY_STEPUP, 200)
        site = BackupPolicy(name="site", scope="site", site=self.agent.site, config={})
        self.protect(site)
        resolver.invalidate()
        self.assertEqual(self.guard()["lock_days"], 30)
        self.both(
            lambda: self.client.delete(f"/imaging/policies/{site.pk}/"),
            POLICY_STEPUP,
            204,
        )

    def test_policy_assignment(self):
        policy = BackupPolicy(name="P", scope="assigned", config={})
        self.protect(policy)
        Profile.objects.filter(agent=self.agent).update(policy=policy)
        resolver.invalidate()
        # taken by another policy, then dropped from this one
        self.client.force_authenticate(self.manager)
        with patch(POLICY_STEPUP, return_value=None):
            r = self.put_policy(
                None, {}, name="Q", scope="assigned", agents=[self.agent.agent_id]
            )
        self.assertEqual((r.status_code, r.data["detail"]), (403, WEAKER))
        self.both(
            lambda: self.put_policy(policy.pk, {}, scope="assigned", agents=[]),
            POLICY_STEPUP,
            200,
        )

    def test_default_target_switch(self):
        self.protect(self.default)
        self.manager = self.create_user_with_roles(["can_edit_core_settings"])

        def switch(target):
            url = f"/imaging/targets/{target.pk}/"
            return self.client.put(url, {"is_default": True}, format="json")

        self.both(lambda: switch(self.plain), "imaging.views.stepup_denied", 200)
        now = list(StorageTarget.objects.filter(is_default=True))
        self.assertEqual(now, [self.plain])
        # away from a target without a key nothing gets weaker
        self.client.force_authenticate(self.manager)
        self.assertEqual(switch(self.default).status_code, 200)
        self.client.force_authenticate(self.john)
        rows = {r["id"]: r for r in self.client.get("/imaging/targets/").json()}
        self.assertIn("are encrypted", rows[self.default.pk]["storage_encryption"])
        self.assertIn("No appl", rows[self.plain.pk]["storage_encryption"])

    def test_membership_change_is_held(self):
        tag = baker.make("groups.Tag", name="locked")
        policy = BackupPolicy(name="T", scope="tag", tag=tag, config={})
        self.protect(policy)
        resolver.invalidate()
        self.agent.tags.add(tag)
        resolver.resolve_device(self.agent, cause="tag", author=self.john)
        self.assertEqual(self.guard()["lock_days"], 30)
        self.agent.tags.clear()
        resolver.resolve_device(self.agent, cause="tag", author=self.john)
        self.assertEqual(self.guard()["lock_days"], 30)
        hold = resolver.effective(self.agent)["hold"]
        self.assertEqual(
            [(c["field"], c["proposed"]) for c in hold["changes"]],
            [("protection", None)],
        )
        body = {"action": "confirm", "proposed_hash": hold["proposed_hash"]}
        uri = f"/imaging/holds/{hold['id']}/confirm/"
        self.both(lambda: self.client.post(uri, body, format="json"), STEPUP, 200)
        self.assertIsNone(self.guard())


class TestEventChain(TestCase):
    def setUp(self):
        self.agent = baker.make("agents.Agent", hostname="pc1", agent_id="a1")
        for n in range(5):
            with self.captureOnCommitCallbacks(execute=True):
                audit(self.agent, "john", f"event {n}")

    def verify(self):
        call_command("imaging_events_verify", stdout=io.StringIO())

    def test_rolled_back_change_leaves_no_event(self):
        with self.captureOnCommitCallbacks() as callbacks:
            audit(self.agent, "john", "never committed")
        self.assertEqual(len(callbacks), 1)
        self.assertEqual(ImagingEvent.objects.count(), 5)

    def test_intact_chain(self):
        rows = list(ImagingEvent.objects.order_by("seq"))
        self.assertEqual([r.seq for r in rows], [1, 2, 3, 4, 5])
        self.assertEqual(rows[0].prev, "0" * 64)
        self.assertTrue(all(b.prev == a.hash for a, b in zip(rows, rows[1:])))
        self.assertEqual(rows[2].actor, "john")
        self.assertIn('"message":"event 2"', rows[2].data)
        self.assertEqual(AuditLog.objects.count(), 5)
        self.verify()

    def test_changed_row(self):
        ImagingEvent.objects.filter(seq=3).update(data='{"message":"other"}')
        with self.assertRaisesMessage(CommandError, "1 row(s): 3"):
            self.verify()

    def test_removed_row(self):
        ImagingEvent.objects.filter(seq=3).delete()
        with self.assertRaisesMessage(CommandError, "1 row(s): 4"):
            self.verify()

    def test_reordered_rows(self):
        ImagingEvent.objects.filter(seq=2).update(seq=99)
        ImagingEvent.objects.filter(seq=4).update(seq=2)
        ImagingEvent.objects.filter(seq=99).update(seq=4)
        with self.assertRaises(CommandError):
            self.verify()

    def test_each_event_names_its_audit_row(self):
        rows = ImagingEvent.objects.order_by("seq")
        self.assertEqual(
            [json.loads(r.data)["audit_id"] for r in rows],
            list(
                AuditLog.objects.filter(message__startswith="event ")
                .order_by("pk")
                .values_list("pk", flat=True)
            ),
        )
        self.assertFalse(ImagingEventPending.objects.exists())

    def test_head_is_printed(self):
        out = io.StringIO()
        call_command("imaging_events_verify", stdout=out)
        head = ImagingEvent.objects.order_by("-seq").first()
        self.assertIn(f"head: seq 5, sha256 {head.hash}", out.getvalue())
        ImagingEvent.objects.filter(seq=3).update(data="{}")
        out = io.StringIO()
        with self.assertRaises(CommandError):
            call_command("imaging_events_verify", stdout=out)
        self.assertIn(f"seq 5, sha256 {head.hash}", out.getvalue())

    def test_a_failed_append_is_logged_reported_and_taken_up(self):
        with (
            patch.object(
                ImagingEvent.objects, "bulk_create", side_effect=DatabaseError("x")
            ),
            self.assertLogs("imaging.service", "ERROR"),
            self.captureOnCommitCallbacks(execute=True),
        ):
            audit(self.agent, "john", "lost append")
        self.assertEqual(ImagingEvent.objects.count(), 5)
        lost = AuditLog.objects.get(message="lost append")
        # an append may still be on its way
        self.verify()
        ImagingEventPending.objects.update(at=timezone.now() - timedelta(minutes=11))
        with self.assertRaisesMessage(
            CommandError,
            f"1 imaging audit row(s) without a chain event, audit ids: {lost.pk}",
        ):
            self.verify()
        _pending_events()
        self.assertEqual(ImagingEvent.objects.count(), 6)
        self.assertFalse(ImagingEventPending.objects.exists())
        self.verify()

    def test_an_audit_row_that_is_gone(self):
        AuditLog.objects.filter(
            pk=json.loads(ImagingEvent.objects.get(seq=3).data)["audit_id"]
        ).delete()
        with self.assertRaisesMessage(
            CommandError, "1 chain event(s) whose audit row is gone, seq: 3"
        ):
            self.verify()
        # older than the audit log keeps its rows: pruned, not gone
        with override_settings(MESH_TOKEN_KEY=TEST_MESH_KEY):
            CoreSettings.objects.create(audit_log_prune_days=30)
        self.assertEqual(chain_report()["gone"], [3])
        later = timezone.now() + timedelta(days=31)
        self.assertEqual(chain_report(later)["gone"], [])


MIGRATION = importlib.import_module(
    "imaging.migrations.0011_point_protection_scrub_events"
)


class TestMigration0011(TestCase):
    def migrate(self, target):
        executor = MigrationExecutor(connection)
        executor.migrate([target])
        return executor.loader.project_state(target).apps

    def test_existing_installation_keeps_no_hold(self):
        old = self.migrate(("imaging", "0010_block_namespace_without_codec"))
        agent = baker.make("agents.Agent", plat="windows", time_zone="UTC")
        old.get_model("imaging", "Profile").objects.create(agent_id=agent.pk)
        new = self.migrate(("imaging", "0011_point_protection_scrub_events"))
        policy = new.get_model("imaging", "BackupPolicy").objects.get(scope="global")
        self.assertEqual(policy.config, {"hold_days": 0})
        # a second run changes nothing, a set value stays
        policy.config = {"hold_days": 30}
        policy.save()
        MIGRATION.forward(new, None)
        policy.refresh_from_db()
        self.assertEqual(policy.config, {"hold_days": 30})

    def test_new_installation_gets_the_default(self):
        self.migrate(("imaging", "0010_block_namespace_without_codec"))
        new = self.migrate(("imaging", "0011_point_protection_scrub_events"))
        self.assertFalse(new.get_model("imaging", "BackupPolicy").objects.exists())
        self.assertEqual(resolver.DEFAULTS["hold_days"], 7)
