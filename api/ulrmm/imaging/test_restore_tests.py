# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import base64
from datetime import timedelta
from unittest.mock import patch

from django.test import override_settings
from django.utils import timezone
from model_bakery import baker
from rest_framework.test import APIClient

from alerts.models import Alert
from logs.models import AuditLog
from reporting.utils import InvalidDBOperationException, build_queryset, resolve_model

from . import blocks, recovery_jobs, recovery_vm, resolver, restore_tests
from .models import (
    BackupPolicy,
    DeviceBackupState,
    Image,
    ImageStatus,
    Profile,
    RecoveryJob,
    RestoreTest,
    StorageKey,
)
from .runs import CLEARED_BY_SUCCESS
from .serializers import ConfigSerializer
from .service import backup_rows
from .storage import StoreUnavailable
from .tasks import _tombstones, imaging_tick, imaging_watch, prune_device
from .test_poll import PollBase

ALERT = "restore_test_failed"


def end(result="passed", reason="started", **kw):
    return {
        "status": "boot_verified",
        "result": result,
        "reason": reason,
        "detail": "",
        "method": "native-stream-v3",
        "firmware": "uefi",
        "controller": "virtio",
        "accelerator": "tcg",
        "duration_seconds": 40,
        **kw,
    }


class RestoreTestBase(PollBase):
    def setUp(self):
        super().setUp()
        self.enterContext(override_settings(ISO_DIR=f"{self.enter_folder()}/iso"))
        self.real = recovery_vm.plan, recovery_vm.missing_tools
        self.plan = self.enterContext(
            patch.object(recovery_vm, "plan", return_value=("direct", "bios"))
        )
        self.tools = self.enterContext(
            patch.object(recovery_vm, "missing_tools", return_value=[])
        )
        self.sent = self.enterContext(
            patch.object(recovery_jobs.run_recovery, "delay", return_value=None)
        )
        self.enterContext(patch("notify.dispatch.dispatch"))
        self.now = timezone.now()
        self.switch(7)

    def enter_folder(self):
        from tempfile import TemporaryDirectory

        return self.enterContext(TemporaryDirectory())

    def switch(self, days, agent=None):
        profile, _ = backup_rows(agent or self.agent)
        Profile.objects.filter(pk=profile.pk).update(
            overrides={"restore_test_days": days}
        )
        resolver.resolve_device(agent or self.agent, cause="device")

    def point(self, agent=None, hours=1, **kw):
        agent = agent or self.agent
        at = self.now - timedelta(hours=hours)
        kw.setdefault("status", ImageStatus.VERIFIED)
        point = Image.objects.create(
            agent=agent,
            client=agent.site.client,
            target=Profile.objects.get(agent=agent).target,
            destination="images",
            network_mode="internet",
            compression="none",
            compression_level=0,
            native={"method": "native-stream-v3"},
            raw_size=1 << 20,
            size=1 << 20,
            snapshot_at=at,
            verified_at=at,
            **kw,
        )
        Image.objects.filter(pk=point.pk).update(created_at=at)
        return point

    def device(self, name, days=7):
        agent = baker.make("agents.Agent", agent_id=name, goarch="amd64")
        self.switch(days, agent)
        return agent

    def tick(self):
        with self.captureOnCommitCallbacks(execute=True):
            restore_tests.tick()

    def jobs(self):
        return list(RecoveryJob.objects.order_by("created_at"))

    def finish(self, job=None, shot=None, **kw):
        """What the worker does at the end of a scheduled job."""
        job = job or restore_tests.open_jobs().get()
        RecoveryJob.objects.filter(pk=job.pk).update(status="done")
        restore_tests.finished(job, end(**kw), shot)
        return self.rows().first()

    def manual(self, image, **kw):
        job = RecoveryJob(image=image, operation="boot", created_at=timezone.now())
        restore_tests.manual(job, end(**kw))

    def rows(self, agent=None):
        return (agent or self.agent).restore_tests.order_by("-finished_at")

    def age(self, **kw):
        row = self.rows().first()
        RestoreTest.objects.filter(pk=row.pk).update(
            finished_at=row.finished_at - timedelta(**kw)
        )

    def alerts(self):
        return DeviceBackupState.objects.get(agent=self.agent).alerts


class TestRestoreSchedule(RestoreTestBase):
    def test_off_by_default_creates_no_job(self):
        self.assertEqual(resolver.DEFAULTS["restore_test_days"], 0)
        self.switch(0)
        self.point()
        self.tick()
        self.assertEqual(self.jobs(), [])
        self.assertFalse(RestoreTest.objects.exists())

    def test_due_device_gets_one_job_for_newest_verified_point(self):
        # created last, taken first
        Image.objects.filter(pk=self.point(hours=30).pk).update(created_at=self.now)
        newest = self.point(hours=3)
        self.point(hours=2, delete_after=self.now + timedelta(hours=9))
        self.point(hours=1, status=ImageStatus.FAILED)
        self.tick()
        (job,) = self.jobs()
        self.assertEqual(
            (job.image_id, job.operation, job.actor, job.options, job.status),
            (newest.pk, "boot", "restore test", {"scheduled": True}, "queued"),
        )
        self.sent.assert_called_once_with(str(job.pk))

    def test_never_tested_device_goes_first(self):
        self.point()
        self.tick()
        self.finish()
        self.age(days=30)
        other = self.device("never")
        point = self.point(other)
        self.tick()
        self.assertEqual(self.jobs()[-1].image_id, point.pk)

    def test_not_due_until_days_passed(self):
        self.point()
        self.tick()
        self.finish()
        self.age(days=6, hours=23)
        self.point(hours=0)
        self.tick()
        self.assertEqual(len(self.jobs()), 1)
        self.age(hours=1)
        self.tick()
        self.assertEqual(len(self.jobs()), 2)

    def test_not_possible_is_retried_after_one_hour(self):
        self.point()
        self.tools.return_value = ["ovmf", "mtools"]
        self.tick()
        row = self.rows().get()
        self.assertEqual((row.result, row.reason), ("not_possible", "missing_tools"))
        self.assertIn("ovmf, mtools", row.detail)
        self.tools.return_value = []
        self.age(minutes=59)
        self.tick()
        self.assertEqual(self.jobs(), [])
        self.age(minutes=1)
        self.tick()
        self.assertEqual(len(self.jobs()), 1)

    def test_not_possible_after_long_work_waits_a_day(self):
        self.point()
        self.tick()
        self.finish(result="not_possible", reason="no_space", duration_seconds=900)
        self.age(hours=23)
        self.tick()
        self.assertEqual(len(self.jobs()), 1)
        self.age(hours=1)
        self.tick()
        self.assertEqual(len(self.jobs()), 2)

    def test_failed_device_is_tested_again_with_its_next_point(self):
        self.point(hours=5)
        self.tick()
        self.finish(result="failed", reason="no_signal")
        self.tick()
        self.assertEqual(len(self.jobs()), 1)
        repaired = self.point(hours=1)
        self.tick()
        self.assertEqual(self.jobs()[-1].image_id, repaired.pk)
        self.finish()
        self.assertEqual(self.alerts(), {})

    def test_device_with_open_capture_waits(self):
        self.point()
        self.point(hours=0, status=ImageStatus.UPLOADING)
        self.tick()
        self.assertEqual(self.jobs(), [])

    def test_second_scheduled_job_waits_for_first(self):
        self.point()
        self.point(self.device("second"))
        self.tick()
        self.tick()
        (job,) = self.jobs()
        RecoveryJob.objects.update(status="running")
        self.tick()
        self.assertEqual(len(self.jobs()), 1)
        self.finish(job)
        self.tick()
        self.assertEqual(len({j.image.agent_id for j in self.jobs()}), 2)

    def test_two_ticks_create_one_job(self):
        self.point()
        with recovery_jobs.exclusive("restore-tick") as held:
            self.assertTrue(held)
            self.tick()
        self.assertEqual(self.jobs(), [])
        self.tick()
        self.tick()
        self.assertEqual(len(self.jobs()), 1)

    def test_point_deleted_before_the_lock_creates_no_job(self):
        for change in (
            lambda p: Image.objects.filter(pk=p.pk).delete(),
            lambda p: Image.objects.filter(pk=p.pk).update(status="failed"),
            lambda p: Image.objects.filter(pk=p.pk).update(delete_after=self.now),
        ):
            point = self.point()

            def refusal(p):
                change(p)

            with patch.object(restore_tests, "_refusal", side_effect=refusal):
                self.tick()
            self.assertEqual(self.jobs(), [])
            Image.objects.filter(pk=point.pk).delete()

    def test_retention_and_manual_delete_keep_a_point_under_test(self):
        point = self.point(hours=9)
        self.tick()
        self.point(hours=1)
        Profile.objects.update(effective={"keep_last": 1}, keep_last=1)
        prune_device(self.agent.pk, self.now)
        Image.objects.filter(pk=point.pk).update(delete_after=self.now)
        _tombstones(self.now)
        self.assertTrue(Image.objects.filter(pk=point.pk).exists())
        self.finish()
        _tombstones(timezone.now())
        self.assertFalse(Image.objects.filter(pk=point.pk).exists())
        row = self.rows().get()
        self.assertEqual((row.image_id, row.result), (None, "passed"))
        self.assertEqual(row.client_id, self.agent.site.client_id)

    def test_error_of_one_device_lets_the_next_one_run(self):
        bad = self.point()
        good = self.point(self.device("good"))

        def plan(point):
            if point.pk == bad.pk:
                raise KeyError("boot_mode")
            return "direct", "bios"

        self.plan.side_effect = plan
        self.tick()
        self.assertEqual([j.image_id for j in self.jobs()], [good.pk])
        row = self.rows().get()
        self.assertEqual((row.result, row.reason), ("inconclusive", "server_error"))
        RecoveryJob.objects.all().delete()
        with patch.object(restore_tests, "_start", side_effect=[OSError, True]) as go:
            RestoreTest.objects.all().delete()
            self.tick()
        self.assertEqual(go.call_count, 2)

    def test_twenty_checks_a_tick(self):
        self.tools.return_value = ["ovmf"]
        for i in range(22):
            self.point(self.device(f"many-{i}"))
        self.tick()
        self.assertEqual(RestoreTest.objects.count(), 20)
        self.tick()
        self.assertEqual(RestoreTest.objects.count(), 22)

    def test_runs_in_the_imaging_tick_only_with_the_store(self):
        self.point()
        with patch("imaging.tasks.directory", side_effect=OSError):
            imaging_tick()
        self.assertEqual(self.jobs(), [])
        with patch("imaging.tasks.restore_test_tick", side_effect=OSError) as tick:
            imaging_tick()
        tick.assert_called_once_with()
        imaging_tick()
        self.assertEqual(len(self.jobs()), 1)


class TestRestoreResult(RestoreTestBase):
    def test_pass_clears_alert(self):
        self.point(hours=5)
        self.tick()
        row = self.finish(result="failed", reason="restarts", detail="Three times.")
        self.assertEqual(
            (row.result, row.reason, row.detail, row.firmware, row.controller),
            ("failed", "restarts", "Three times.", "uefi", "virtio"),
        )
        self.assertEqual((row.accelerator, row.duration_seconds), ("tcg", 40))
        self.assertEqual(row.finished_at - row.started_at, timedelta(seconds=40))
        alert = Alert.objects.get(pk=self.alerts()[ALERT])
        self.assertEqual((alert.severity, alert.resolved), ("error", False))
        self.age(days=8)
        self.tick()
        self.finish()
        self.assertEqual(self.alerts(), {})
        alert.refresh_from_db()
        self.assertTrue(alert.resolved)
        self.assertEqual(
            AuditLog.objects.filter(
                message__startswith="Restore test of image"
            ).count(),
            2,
        )

    def test_second_failure_adds_no_alert(self):
        self.point()
        for _ in range(2):
            self.tick()
            self.finish(result="failed", reason="no_signal")
            self.age(days=8)
        self.assertEqual(Alert.objects.count(), 1)
        self.assertEqual(self.rows().count(), 2)

    def test_inconclusive_and_not_possible_raise_no_alert_and_clear_none(self):
        self.point()
        others = (("inconclusive", "too_slow"), ("not_possible", "no_memory"))
        for expected in ([], [ALERT]):
            for result, reason in others:
                self.tick()
                self.finish(result=result, reason=reason)
                self.age(days=8)
                self.assertEqual(list(self.alerts()), expected)
            self.tick()
            self.finish(result="failed", reason="stopped")
            self.age(days=8)

    def test_new_backup_does_not_clear_it_and_setting_off_does(self):
        self.assertNotIn(ALERT, CLEARED_BY_SUCCESS)
        self.point()
        self.tick()
        self.finish(result="failed", reason="no_signal")
        imaging_watch()
        self.assertIn(ALERT, self.alerts())
        self.switch(0)
        imaging_watch()
        self.assertEqual(self.alerts(), {})

    def test_manual_pass_counts_only_for_the_same_or_a_newer_point(self):
        old, point = self.point(hours=9), self.point(hours=5)
        self.tick()
        self.finish(result="failed", reason="no_signal")
        for image, kw, open_ in (
            (old, {}, True),
            (point, {"result": "inconclusive", "reason": "too_slow"}, True),
            (point, {}, False),
        ):
            self.manual(image, **kw)
            self.assertEqual(ALERT in self.alerts(), open_)
        # the pass is on record like a scheduled one, so the views agree
        self.assertEqual(
            list(self.rows().values_list("result", "image")),
            [("passed", point.pk), ("failed", point.pk)],
        )

    def test_manual_pass_of_an_old_point_is_no_test_of_the_device(self):
        old, point = self.point(hours=24 * 300), self.point(hours=2)
        self.manual(old)
        self.assertFalse(self.rows().exists())
        self.tick()
        self.finish()
        self.manual(old)
        self.assertEqual(self.rows().count(), 1)
        self.manual(point)
        self.assertEqual(self.rows().count(), 2)
        self.assertEqual(self.rows().first().image, point)

    def test_manual_pass_counts_when_a_backup_came_during_the_start(self):
        point = self.point()
        job = RecoveryJob(image=point, operation="boot", created_at=timezone.now())
        newer = self.point(hours=0)
        Image.objects.filter(pk=newer.pk).update(created_at=timezone.now())
        restore_tests.manual(job, end())
        self.assertEqual(self.rows().get().image, point)

    def test_zero_knowledge_is_not_possible_and_makes_no_job(self):
        key = StorageKey.objects.create(mode="zk", wrapped="x", verifier="x")
        self.point(storage_key=key)
        with patch("imaging.unlock.access") as access:
            self.tick()
        access.assert_not_called()
        self.plan.assert_not_called()
        self.assertEqual(self.jobs(), [])
        row = self.rows().get()
        self.assertEqual((row.result, row.reason), ("not_possible", "locked"))
        self.assertIn("Verify boot", row.detail)

    def test_reasons_found_without_a_job(self):
        self.point()
        cases = (
            (recovery_vm.NotPossible("method", "No disk."), "not_possible", "method"),
            (StoreUnavailable(), "not_possible", "storage"),
            (blocks.CorruptBlock(), "failed", "damaged_block"),
        )
        for error, result, reason in cases:
            self.plan.side_effect = error
            self.tick()
            row = self.rows().first()
            self.assertEqual((row.result, row.reason), (result, reason))
            self.age(days=8)
        self.assertEqual(self.jobs(), [])
        self.assertIn(ALERT, self.alerts())

    def test_same_not_possible_row_is_refreshed(self):
        self.point(hours=9)
        self.plan.side_effect = recovery_vm.NotPossible("method", "No disk.")
        self.tick()
        first = self.rows().get()
        self.age(days=1)
        newer = self.point(hours=1)
        self.tick()
        row = self.rows().get()
        self.assertEqual((row.pk, row.image_id), (first.pk, newer.pk))
        self.assertGreater(row.finished_at, first.finished_at)
        self.age(days=1)
        self.plan.side_effect = recovery_vm.NotPossible("encrypted", "")
        self.tick()
        self.assertEqual(self.rows().count(), 2)

    def test_interrupted_test_runs_again_the_next_day(self):
        self.point()
        self.tick()
        self.finish(result="inconclusive", reason="interrupted")
        self.age(hours=23)
        self.tick()
        self.assertEqual(len(self.jobs()), 1)
        self.age(hours=1)
        self.tick()
        self.assertEqual(len(self.jobs()), 2)

    def test_only_five_screenshots_kept(self):
        self.point()
        for i in range(7):
            self.tick()
            self.finish(shot=b"png%d" % i)
            self.age(days=8 * (7 - i))
        kept = self.rows().exclude(screenshot=None)
        self.assertEqual(
            [bytes(r.screenshot) for r in kept], [b"png%d" % i for i in (6, 5, 4, 3, 2)]
        )
        self.assertEqual(self.rows().count(), 7)
        self.age(days=8)
        self.tick()
        big = self.finish(shot=bytes(restore_tests.SCREENSHOT_MAX + 1))
        self.assertIsNone(big.screenshot)

    def test_rows_older_than_400_days_removed(self):
        self.point()
        self.tick()
        self.finish()
        self.age(days=399)
        self.switch(0)
        self.tick()
        self.assertEqual(self.rows().count(), 1)
        self.age(days=2)
        self.tick()
        self.assertEqual(self.rows().count(), 0)

    def test_deleted_device_during_test_ends_quietly(self):
        self.point()
        self.tick()
        job = restore_tests.open_jobs().select_related("image__agent").get()
        self.agent.delete()
        for call in (restore_tests.finished, restore_tests.manual):
            args = (None,) if call is restore_tests.finished else ()
            call(job, end(), *args)
        self.assertFalse(RestoreTest.objects.exists())

    def test_guest_text_the_database_refuses(self):
        self.point()
        self.tick()
        row = self.finish(
            result="failed",
            reason="restore_error",
            detail="Unsafe name a\0b\udcff" + "x" * 300,
        )
        self.assertTrue(row.detail.startswith("Unsafe name ab?x"))
        self.assertEqual(len(row.detail), 255)


class TestRestoreWorker(RestoreTestBase):
    """The real recovery_vm.plan and recovery_jobs; only the start is replaced."""

    def setUp(self):
        super().setUp()
        self.plan.side_effect, self.tools.side_effect = self.real

    def files_point(self, **native):
        point = self.point()
        point.native = {"method": "linux-files-v1", "boot_mode": "uefi", **native}
        point.save(update_fields=["native"])
        return point

    def run_job(self, **kw):
        with patch.object(recovery_vm, "which", return_value="/bin/true"), patch.object(
            recovery_vm, "firmware_path", return_value="/ovmf"
        ), patch.object(recovery_vm, "fakeroot_library", return_value="/lib"):
            self.tick()
        (job,) = self.jobs()
        with patch.object(recovery_vm, "verify_boot", **kw):
            recovery_jobs.run_recovery.run(str(job.pk))
        job.refresh_from_db()
        return job

    def test_missing_tools_and_unsupported_points(self):
        point = self.files_point()
        with patch.object(recovery_vm, "which", return_value=None):
            self.tick()
        row = self.rows().get()
        self.assertEqual((row.result, row.reason), ("not_possible", "missing_tools"))
        self.assertIn("qemu-system-x86", row.detail)
        self.age(days=1)
        for method, reason in (
            ("windows-wbadmin-tar-v1", "method"),
            ("macos-timemachine-disk-v1", "method"),
        ):
            Image.objects.filter(pk=point.pk).update(native={"method": method})
            self.tick()
            row = self.rows().first()
            self.assertEqual((row.result, row.reason), ("not_possible", reason))
            self.assertEqual(row.method, method)
            self.age(days=1)
        self.assertEqual(self.jobs(), [])

    def test_windows_without_kvm_is_tried_again_after_an_hour(self):
        point = self.point()
        Image.objects.filter(pk=point.pk).update(
            native={"method": "windows-vss-volumes-v1"}
        )
        with patch.object(recovery_vm, "kvm", return_value=False) as kvm:
            for minutes, checks in ((0, 1), (59, 1), (1, 2)):
                self.age(minutes=minutes) if minutes else None
                self.tick()
                self.assertEqual(kvm.call_count, checks)
        row = self.rows().get()
        self.assertEqual((row.result, row.reason), ("not_possible", "no_kvm"))
        self.assertIn("/dev/kvm", row.detail)
        self.assertEqual((self.jobs(), self.alerts()), ([], {}))

    def test_job_of_the_worker_becomes_a_row(self):
        self.files_point()
        shot = base64.b64encode(b"png").decode()
        job = self.run_job(return_value=end(screenshot=shot))
        self.assertEqual(job.status, "boot_verified")
        self.assertNotIn("screenshot", job.result)
        row = self.rows().get()
        self.assertEqual((row.result, bytes(row.screenshot)), ("passed", b"png"))
        self.assertFalse(restore_tests.open_jobs().exists())

    def test_every_error_of_the_worker_becomes_a_row(self):
        for error in (KeyError("x"), blocks.CorruptBlock(), OSError()):
            with self.subTest(error=error):
                self.files_point()
                try:
                    self.run_job(side_effect=error)
                except KeyError:
                    pass
                self.assertEqual(self.rows().count(), 1)
                self.tick()
                self.assertEqual(len(self.jobs()), 1)
            RestoreTest.objects.all().delete()
            RecoveryJob.objects.all().delete()
            Image.objects.all().delete()

    def test_dead_worker(self):
        self.files_point()
        with patch.object(self.tools, "side_effect", None):
            self.tick()
        RecoveryJob.objects.update(status="running")
        recovery_jobs.purge_recovery()
        row = self.rows().get()
        self.assertEqual((row.result, row.reason), ("inconclusive", "interrupted"))
        recovery_jobs.purge_recovery()
        self.assertEqual(self.rows().count(), 1)


class TestRestoreTestAccess(RestoreTestBase):
    def setUp(self):
        super().setUp()
        self.point()
        self.tick()
        self.row = self.finish(result="failed", reason="no_signal", shot=b"\x89PNG")
        self.other = self.device("other-client")
        self.point(self.other)
        self.tick()
        job = restore_tests.open_jobs().get()
        restore_tests.finished(job, end(), b"other")
        RecoveryJob.objects.update(status="done")

    def user(self, *flags, agent=None):
        user = self.create_user_with_roles(list(flags))
        if agent:
            user.role.can_view_clients.add(agent.site.client)
        client = APIClient()
        client.force_authenticate(user)
        return client

    def shot(self, client, pk=None, agent=None):
        agent = agent or self.agent
        return client.post(
            f"/imaging/agents/{agent.agent_id}/restore-tests/{pk or self.row.pk}/screenshot/"
        )

    def test_device_answer(self):
        r = self.client.get(self.uri)
        (row,) = r.data["restore_tests"]
        self.assertEqual(
            set(row),
            {
                "id",
                "image",
                "point_at",
                "result",
                "reason",
                "detail",
                "firmware",
                "controller",
                "accelerator",
                "duration_seconds",
                "started_at",
                "finished_at",
                "has_screenshot",
            },
        )
        self.assertEqual((row["result"], row["has_screenshot"]), ("failed", True))
        self.assertIs(r.data["restore_test_running"], False)
        self.age(days=8)
        self.tick()
        self.assertIs(self.client.get(self.uri).data["restore_test_running"], True)

    def test_screenshot(self):
        denied = self.shot(self.client)
        self.assertEqual((denied.status_code, denied.data["stepup"]), (403, True))
        with patch("imaging.views.stepup_denied", return_value=None):
            r = self.shot(self.client)
            self.assertEqual(base64.b64decode(r.data["screenshot"]), b"\x89PNG")
            self.assertIn("no-store", r["Cache-Control"])
            foreign = self.other.restore_tests.get().pk
            self.assertEqual(self.shot(self.client, foreign).status_code, 404)
            RestoreTest.objects.update(screenshot=None)
            self.assertEqual(self.shot(self.client).status_code, 404)
        self.assertEqual(
            AuditLog.objects.filter(message__contains="screenshot").count(), 1
        )

    def test_screenshot_needs_restore_right_on_this_device(self):
        with patch("imaging.views.stepup_denied", return_value=None):
            for client, status in (
                (self.user("can_view_images", "can_manage_images"), 403),
                (self.user("can_restore_images", agent=self.other), 403),
                (self.user("can_restore_images", agent=self.agent), 200),
            ):
                self.assertEqual(self.shot(client).status_code, status)

    def test_fleet_and_device_show_only_scoped_devices(self):
        r = self.client.get("/imaging/fleet/")
        rows = {x["agent_id"]: x for x in r.data["rows"]}
        self.assertEqual(rows[self.agent.agent_id]["restore_test"]["result"], "failed")
        self.assertEqual(rows["other-client"]["restore_test"]["result"], "passed")
        self.assertEqual(rows["other-client"]["restore_test_days"], 7)
        self.assertEqual(r.data["counts"][ALERT], 1)
        r = self.client.get("/imaging/fleet/", {"state": ALERT})
        self.assertEqual([x["agent_id"] for x in r.data["rows"]], [self.agent.agent_id])

        limited = self.user("can_view_images", agent=self.other)
        r = limited.get("/imaging/fleet/")
        self.assertEqual([x["agent_id"] for x in r.data["rows"]], ["other-client"])
        self.assertEqual(r.data["counts"][ALERT], 0)
        self.assertEqual(limited.get(self.uri).status_code, 403)

    def test_fleet_without_a_row(self):
        RestoreTest.objects.all().delete()
        row = self.client.get("/imaging/fleet/").data["rows"][0]
        self.assertIsNone(row["restore_test"])
        self.assertEqual(row["restore_test_days"], 7)

    def test_report_query_is_role_scoped_and_hides_secrets(self):
        user = self.create_user_with_roles([])
        user.role.can_view_clients.add(self.agent.site.client)

        def query(**kw):
            return build_queryset(
                resolve_model({"model": "restoretest", **kw}), user=user
            )

        rows = query()
        self.assertEqual([r["result"] for r in rows], ["failed"])
        self.assertNotIn("screenshot", rows[0])
        self.assertNotIn("image_id", rows[0])
        rows = query(only=["agent__hostname"])
        self.assertEqual(rows[0]["agent__hostname"], self.agent.hostname)
        for path in (
            "screenshot",
            "image__native",
            "image__target__params",
            "image__storage_key__wrapped",
            "image__target__storage_key__verifier",
            "agent__restore_tests__screenshot",
        ):
            with self.assertRaises(InvalidDBOperationException):
                query(only=[path])


class TestRestoreSetting(RestoreTestBase):
    def test_restore_test_days_bounds(self):
        for days, valid in ((0, True), (90, True), (-1, False), (91, False)):
            serializer = ConfigSerializer(data={"restore_test_days": days})
            self.assertEqual(serializer.is_valid(), valid)

    def test_policy_sets_it_and_the_agent_document_stays(self):
        self.switch(0)
        before = DeviceBackupState.objects.get(agent=self.agent)
        Profile.objects.filter(agent=self.agent).update(overrides={})
        policy = BackupPolicy.objects.create(
            name="Tests", scope="assigned", config={"restore_test_days": 14}
        )
        Profile.objects.filter(agent=self.agent).update(policy=policy)
        resolver.invalidate()
        profile, state = resolver.resolve_device(self.agent, cause="device")
        self.assertEqual(profile.effective["restore_test_days"], 14)
        self.assertEqual(
            (state.config_doc, state.config_hash, state.config_version),
            (before.config_doc, before.config_hash, before.config_version),
        )
        self.assertNotIn("restore_test_days", state.config_doc)
