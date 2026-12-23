# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import asyncio
import logging
from datetime import timedelta
from itertools import groupby
from statistics import median
from zoneinfo import ZoneInfo

from celery import shared_task
from django.conf import settings
from django.core.cache import cache
from django.db import OperationalError, transaction
from django.db.models import Exists, F, OuterRef, Sum
from django.utils import timezone

from .blocks import verify_point
from .file_index import build_index
from .recovery_jobs import purge_recovery
from .driver_rollout import tick as driver_tick
from .restore_tests import tick as restore_test_tick
from .models import (
    LINUX_FILES_METHOD,
    NATIVE_RECEIVING_REASON,
    OPEN_RUNS,
    RECEIVING_REASON,
    BackupPolicy,
    BackupRun,
    DeviceBackupState,
    Image,
    ImageBlock,
    ImagePart,
    ImageStatus,
    ImagingEventPending,
    Profile,
    RecoveryJob,
    RunStatus,
    StorageTarget,
    Transfer,
    Trigger,
)
from .retention import plan, when
from .unlock import Locked
from .service import (
    NO_INTERNAL,
    append_events,
    audit,
    backup_rows,
    capability,
    clear_alert,
    internal_available,
    keep_blocks,
    next_run,
    queue_capture,
    set_status,
    suspended_hooks,
    update_target,
    update_usage,
    usage_later,
)
from .storage import (
    UNCONFIRMED_STORAGE,
    UnconfirmedStorage,
    directory,
    remove_image_file,
    verify,
)

logger = logging.getLogger(__name__)
DEVICE_DELETED = "Device deleted. Removed after 30 days."
SCHEDULER = "imaging scheduler"
PRUNE_LIMIT = 20
# verified points per device and target whose new_bytes the abnormal-change rule keeps
HISTORY = 10


@shared_task
def wake_imaging_agent(agent_id):
    from ulrmm.nats_utils import abulk_nats_command

    asyncio.run(abulk_nats_command(items=[(agent_id, {"func": "imagingpoll"})]))


@shared_task
def verify_image(image_id, *, recheck=False, retried=False):
    status = ImageStatus.VERIFIED if recheck else ImageStatus.VERIFYING
    with transaction.atomic():
        # The row lock is the claim; a duplicate task returns at once.
        # shortcut: the lock is held for the whole verification, so deleting
        # the device or the operator waits on it; use an advisory lock when
        # verifications of large points block deletes.
        image = (
            Image.objects.select_for_update(skip_locked=True)
            .filter(pk=image_id, status=status)
            .first()
        )
        if image is None:
            # The tick retries only verifying points, and a short request lock
            # can hide the row from a recheck; try once more.
            if (
                recheck
                and not retried
                and Image.objects.filter(pk=image_id, status=status).exists()
            ):
                verify_image.apply_async(
                    (image_id,), {"recheck": True, "retried": True}, countdown=60
                )
            return
        read = []
        try:
            verified, failure = (
                verify_point(image, read) if image.native else (verify(image), None)
            )
        except OSError as error:
            logger.warning("Imaging verification storage error for image %s", image_id)
            # the next run goes on behind these (blocks.Check)
            checked(read)
            if recheck:
                # The tick retries only verifying points; keep the verified text.
                transaction.on_commit(
                    lambda: verify_image.apply_async(
                        (image_id,), {"recheck": True}, countdown=300
                    ),
                    robust=True,
                )
                return
            reason = (
                UNCONFIRMED_STORAGE
                if isinstance(error, UnconfirmedStorage)
                else "Waiting for imaging storage before retrying verification."
            )
            if isinstance(error, Locked):
                reason = "Unlock this backup key to continue verification."
                if image.reason != reason:
                    audit(
                        image.agent,
                        "imaging",
                        f"Verification waiting for key on {image.pk}.",
                    )
            set_status(image, status, reason)
            return
        checked(read)
        if verified:
            image.verified_at = timezone.now()
            fields = ["verified_at"]
            if not recheck:
                fields += _first_verified(image)
            image.save(update_fields=fields)
            set_status(image, ImageStatus.VERIFIED, "")
            if (image.native or {}).get("method") == LINUX_FILES_METHOD or (
                image.capture_manifest or {}
            ).get("mode") == "files":
                pk = str(image.pk)
                transaction.on_commit(lambda: build_index.delay(pk), robust=True)
            if not recheck:
                from .runs import finish, point_verified

                open_runs = list(
                    image.runs.select_for_update().filter(status__in=OPEN_RUNS)
                )
                for run in open_runs:
                    finish(run, RunStatus.SUCCEEDED, "")
                # a deferred row of a verified point never starts
                for run in image.runs.select_for_update().filter(
                    status=RunStatus.DEFERRED
                ):
                    finish(run, RunStatus.CANCELLED, "The point was verified.")
                if not open_runs:
                    pk = image.pk
                    transaction.on_commit(lambda: point_verified(pk), robust=True)
        else:
            set_status(
                image,
                ImageStatus.FAILED,
                failure or "Image size or SHA-256 verification failed.",
            )
            if image.agent_id:
                from .runs import verify_failed

                agent_pk = image.agent_id
                transaction.on_commit(lambda: verify_failed(agent_pk), robust=True)
        audit(
            image.agent,
            "imaging",
            f"Image {image.id} verification status: {image.status}.",
        )


def checked(block_ids, at=None):
    at = at or timezone.now()
    for start in range(0, len(block_ids), 5000):
        ImageBlock.objects.filter(pk__in=block_ids[start : start + 5000]).update(
            checked_at=at
        )


def _first_verified(image):
    """The lock of the device's hold_days and the abnormal-change mark (contract
    4.1), set once; returns the changed fields."""
    fields = []
    hold = (
        Profile.objects.filter(agent_id=image.agent_id)
        .values_list("effective", flat=True)
        .first()
        or {}
    ).get("hold_days", 0)
    if hold and (
        image.locked_until is None
        or (
            image.domain_ref
            and image.locked_until < image.verified_at + timedelta(days=hold)
        )
    ):
        image.locked_until = image.verified_at + timedelta(days=hold)
        fields.append("locked_until")
    if image.native and image.agent_id and image.suspicious_at is None:
        key = str(image.target_id or 0)
        stored = (
            DeviceBackupState.objects.filter(agent_id=image.agent_id)
            .values_list("new_bytes_history", flat=True)
            .first()
            or {}
        )
        # kept apart from the points, so retention that keeps few points
        # still leaves five to compare with
        history = stored.get(key)
        if history is None:
            history = _seed(image)
        previous = history[-5:]
        # counted here, not taken from the agent's raw size
        plain = image.parts.aggregate(total=Sum("block__size"))["total"] or 0
        agent_pk, pk = image.agent_id, image.pk
        if (
            len(previous) == 5
            and image.new_bytes
            > settings.ULRMM_IMAGING_SUSPICIOUS_FACTOR * median(previous)
            and image.new_bytes > settings.ULRMM_IMAGING_SUSPICIOUS_SHARE * plain
        ):
            image.suspicious_at = image.verified_at
            fields.append("suspicious_at")
            transaction.on_commit(lambda: _suspicious(agent_pk, pk), robust=True)
        else:
            # after the commit, like the alert of a mark: no state row lock
            # while the image row is held for the verification
            seed, new_bytes = history, image.new_bytes
            transaction.on_commit(
                lambda: _remember(agent_pk, key, seed, new_bytes), robust=True
            )
    return fields


def _seed(image):
    """The history of a device and target that has none yet: its surviving
    verified points that were never marked."""
    return list(
        reversed(
            Image.objects.filter(
                agent_id=image.agent_id,
                target_id=image.target_id,
                status=ImageStatus.VERIFIED,
                created_at__lt=image.created_at,
                suspicious_at__isnull=True,
            )
            .exclude(pk=image.pk)
            .order_by("-created_at")
            .values_list("new_bytes", flat=True)[:HISTORY]
        )
    )


def _remember(agent_pk, key, seed, new_bytes):
    with transaction.atomic():
        state = (
            DeviceBackupState.objects.select_for_update()
            .filter(agent_id=agent_pk)
            .first()
        )
        if state is None:
            return
        history = state.new_bytes_history.get(key, seed) + [new_bytes]
        state.new_bytes_history = {
            **state.new_bytes_history,
            key: history[-HISTORY:],
        }
        state.save(update_fields=["new_bytes_history", "updated_at"])


def _suspicious(agent_pk, image_pk):
    from agents.models import Agent

    from .runs import alert

    agent = Agent.objects.filter(pk=agent_pk).first()
    image = Image.objects.filter(pk=image_pk).first()
    if agent is None or image is None:
        return
    audit(
        agent,
        "imaging",
        f"Image {image.pk} marked suspicious: {image.new_bytes} new bytes.",
    )
    with transaction.atomic():
        _, state = backup_rows(agent, lock=True)
        alert(
            agent,
            state,
            "suspicious",
            f"Point {image.pk} stored {image.new_bytes} new bytes, far more than "
            "the points before it. Retention of this device and target waits until "
            "the point is acknowledged.",
        )
        state.save(update_fields=["alerts", "updated_at"])


def _advance(profile_id, now):
    from .resolver import missed, next_occurrence

    with transaction.atomic():
        profile = (
            Profile.objects.select_for_update(skip_locked=True)
            .filter(
                pk=profile_id,
                next_run__lte=now,
            )
            .first()
        )
        if profile is None:
            return
        agent, vals = profile.agent, profile.effective
        state = DeviceBackupState.objects.filter(agent=agent).first()
        schedule = vals.get("schedule") or {}
        last = state.last_success_at if state else None
        queued = blocked = None
        if vals.get("catch_up") == "skip" and not agent.is_online:
            audit(
                agent,
                SCHEDULER,
                "Scheduled backup missed while the device was offline.",
            )
        elif (
            schedule.get("kind") == "interval"
            and last
            and now < last + timedelta(hours=schedule["hours"])
        ):
            # the spacing floor alone never queues an interval point
            pass
        elif profile.network_mode == "internal" and not internal_available():
            audit(
                agent,
                SCHEDULER,
                f"Client imaging capture skipped. {NO_INTERNAL}",
            )
        elif (supported := capability(agent))["supported"]:
            queued = queue_capture(profile, SCHEDULER, trigger=Trigger.SCHEDULE)
            blocked = queued is None
        else:
            audit(
                agent,
                SCHEDULER,
                f"Scheduled backup skipped: {supported['reason'].rstrip('.')}."[:255],
            )
        if vals:
            count = missed(vals, state, profile.next_run, now, agent)
            if count > 1:
                audit(
                    agent, SCHEDULER, f"{count} missed backup runs coalesced into one."
                )
            profile.next_run = next_occurrence(vals, state, now, agent)
            spacing = now + timedelta(
                minutes=max(vals.get("min_spacing_minutes", 0), 15)
            )
            if blocked:
                # an open point ends some time; the occurrence is tried again soon
                profile.next_run = spacing
            elif queued is not None and profile.next_run:
                # a queued point waits at least this long before a new one replaces it
                profile.next_run = max(profile.next_run, spacing)
            elif queued is None and profile.next_run:
                # an interval without a new point would be due again at once
                floor = max(
                    vals.get("min_spacing_minutes", 0),
                    60 * schedule.get("hours", 0),
                    15,
                )
                profile.next_run = max(profile.next_run, now + timedelta(minutes=floor))
        else:
            profile.next_run = next_run(profile, now)
        profile.save(update_fields=["next_run"])


def _expire_uploads(now):
    from .runs import expire

    stale = now - timedelta(days=1)
    # a run that a user paused still reports; stale_runs ends a silent one
    reporting = BackupRun.objects.filter(
        image=OuterRef("pk"), status__in=OPEN_RUNS, updated_at__gte=stale
    )
    with transaction.atomic():
        images = Image.objects.select_for_update(skip_locked=True).filter(
            ~Exists(reporting),
            status=ImageStatus.UPLOADING,
            updated_at__lt=stale,
        )[:100]
        for image in images:
            # protect/ takes any status: a protected point keeps what it stored
            if not image.protected:
                try:
                    remove_image_file(image)
                except OSError:
                    logger.warning(
                        "Imaging cleanup storage error for image %s", image.pk
                    )
                    continue
                keep_blocks(image)
                image.parts.all().delete()
            expire(image)
            set_status(image, ImageStatus.FAILED, "Incomplete upload expired.")
            audit(image.agent, "imaging", f"Incomplete image {image.id} expired.")
            if image.agent_id:
                usage_later(image.agent_id)
    Image.objects.filter(
        status=ImageStatus.UPLOADING,
        reason__in=(RECEIVING_REASON, NATIVE_RECEIVING_REASON),
        updated_at__lt=now - timedelta(minutes=3),
    ).update(
        reason="Upload paused. Reconnect to the configured recovery ingress and resume."
    )
    # Keep expired grants briefly so recovery completion can be retried and audited.
    Transfer.objects.filter(expires_at__lt=now - timedelta(days=1)).delete()


def _remove(image, message):
    if image.locked_until and image.locked_until > timezone.now():
        audit(image.agent, "imaging", f"GC denied by retention lock on {image.pk}.")
        return False
    # The caller's query may be older than its row lock; a restore or job that
    # opened in between shows only now. A failed point has no reader.
    if (
        image.status == ImageStatus.VERIFIED
        and Image.objects.filter(_restoring(timezone.now()), pk=image.pk).exists()
    ):
        return False
    try:
        remove_image_file(image)
    except OSError:
        logger.warning("Imaging cleanup storage error for image %s", image.pk)
        return False
    agent, target_id = image.agent, image.target_id
    if agent is None and target_id:
        # no device is left whose usage would refresh the target
        transaction.on_commit(lambda: update_target(target_id), robust=True)
    # Parts cascade; their blocks become orphans for the block sweep.
    image.delete()
    audit(agent, "imaging", message)
    return True


def _restoring(now):
    """An open restore or an unfinished recovery job reads the point. The end of
    the grant or job bounds the hold, so an abandoned one does not keep it."""
    return Exists(
        Transfer.objects.filter(
            image=OuterRef("pk"),
            direction=Transfer.Direction.RESTORE,
            expires_at__gt=now,
            completed_at__isnull=True,
        )
    ) | Exists(
        RecoveryJob.objects.filter(
            image=OuterRef("pk"),
            status__in=("queued", "preparing", "running"),
            expires_at__gt=now,
        )
    )


def _target(point):
    return point.target_id or 0


def retention_plan(profile, vals, points, keep=()):
    """(rules by verified point, newest time by target, zone name) of one
    device; the tick and the preview share it, so both decide alike."""
    zone = vals.get("timezone") or profile.timezone or "UTC"
    rules, newest = {}, {}
    good = [p for p in points if p.status == ImageStatus.VERIFIED]
    for target, group in groupby(sorted(good, key=_target), key=_target):
        group = list(group)
        newest[target] = max(when(p) for p in group)
        opened = {p.id for p in group if p.restoring} | set(keep)
        rules.update(
            plan(
                group,
                vals.get("keep_last", profile.keep_last),
                vals.get("gfs") or {},
                ZoneInfo(zone),
                opened,
            )
        )
    return rules, newest, zone


def failed_due(point, newest, now):
    """A failed point goes after 7 days once its target holds a newer verified one."""
    return point.updated_at < now - timedelta(days=7) and newest.get(
        _target(point), point.created_at
    ) > when(point)


def prune_device(agent_pk, now, limit=PRUNE_LIMIT, keep=()):
    """Retention and the failed-point cleanup of one device (contract 8.2);
    returns the number of removed points."""
    profile = Profile.objects.filter(agent_id=agent_pk).first()
    if profile is None:
        return 0
    points = list(
        Image.objects.filter(agent_id=agent_pk, status=ImageStatus.VERIFIED).annotate(
            restoring=_restoring(now)
        )
    )
    rules, newest, _ = retention_plan(profile, profile.effective or {}, points, keep)
    doomed = [pk for pk, kept in rules.items() if not kept]
    # an unacknowledged abnormal change: nothing of that target goes
    paused = {_target(p) for p in points if p.suspicious_at and not p.acknowledged_at}
    removed = 0
    with transaction.atomic():
        for image in (
            Image.objects.select_for_update(skip_locked=True)
            .filter(
                pk__in=doomed,
                status=ImageStatus.VERIFIED,
                protected=False,
                delete_after__isnull=True,
            )
            .exclude(locked_until__gt=now)
            .exclude(_restoring(now))[:limit]
        ):
            # storage that refuses ends the device's turn: one failed try a tick
            if not _remove(image, f"Image {image.id} removed by retention."):
                break
            removed += 1
        else:
            for image in (
                Image.objects.select_for_update(skip_locked=True)
                .filter(
                    agent_id=agent_pk,
                    status=ImageStatus.FAILED,
                    updated_at__lt=now - timedelta(days=7),
                    protected=False,
                )
                .exclude(locked_until__gt=now)[: max(0, limit - removed)]
            ):
                if _target(image) not in paused and failed_due(image, newest, now):
                    if not _remove(
                        image, f"Failed image {image.id} removed after 7 days."
                    ):
                        break
                    removed += 1
    if removed:
        update_usage(profile.agent, backup_rows(profile.agent)[1])
    return removed


def _batch(key, model, size):
    """The next `size` primary keys after a stored cursor, wrapping around, so
    a beat touches a bounded slice and reaches every row within a few runs."""
    cursor = cache.get(key) or 0
    rows = model.objects.order_by("pk").values_list("pk", flat=True)
    pks = list(rows.filter(pk__gt=cursor)[:size])
    if len(pks) < size:
        pks += list(rows.filter(pk__lte=cursor)[: size - len(pks)])
    cache.set(key, pks[-1] if pks else 0, None)
    return pks


def _prune(now):
    from agents.models import Agent

    budget = PRUNE_LIMIT
    for agent_pk in _batch("imaging:prune:cursor", Agent, 50):
        if budget <= 0:
            return
        try:
            budget -= prune_device(agent_pk, now, budget)
        except Exception:
            logger.exception("Backup retention of agent %s failed", agent_pk)


def _failed(profile_id, now):
    profile = Profile.objects.select_related("agent").filter(pk=profile_id).first()
    logger.exception(
        "Imaging schedule of agent %s failed",
        profile.agent.agent_id if profile else "?",
    )
    if profile is None:
        return
    Profile.objects.filter(pk=profile_id).update(next_run=now + timedelta(minutes=15))
    audit(profile.agent, SCHEDULER, "Scheduled backup failed: internal error.")


def _remove_deleted_devices(now):
    with transaction.atomic():
        marked = list(
            Image.objects.select_for_update(skip_locked=True)
            .filter(agent__isnull=True)
            .exclude(reason=DEVICE_DELETED)
            .values_list("pk", flat=True)
        )
        Image.objects.filter(pk__in=marked).update(
            reason=DEVICE_DELETED, updated_at=now
        )
    with transaction.atomic():
        for image in (
            Image.objects.select_for_update(skip_locked=True)
            .filter(
                agent__isnull=True,
                reason=DEVICE_DELETED,
                updated_at__lt=now - timedelta(days=30),
                protected=False,
            )
            .exclude(locked_until__gt=now)
            .exclude(_restoring(now))[:20]
        ):
            _remove(image, f"Image {image.id} of a deleted device removed.")


def _tombstones(now):
    """Manual deletes whose delay ended (contract 4.1); a protected, locked or
    restoring point stays. An open abnormal-change mark does not hold them:
    it pauses retention only, a user asked for these with step-up and could
    cancel them during the delay."""
    with transaction.atomic():
        for image in (
            Image.objects.select_for_update(skip_locked=True)
            .filter(
                delete_after__lte=now,
                protected=False,
                status__in=(ImageStatus.VERIFIED, ImageStatus.FAILED),
            )
            .exclude(locked_until__gt=now)
            .exclude(_restoring(now))[:20]
        ):
            by = image.delete_requested_by or "a user"
            if not _remove(image, f"Image {image.id} deleted as requested by {by}."):
                break
            if image.agent_id:
                usage_later(image.agent_id)


def sweep_blocks(now):
    """Blocks no point references, a day after their last use (contract 4.3).
    A restarted upload or an ingest that was never attached leaves them. The
    row goes first and commits, then the file: a crash in between leaves a
    file without a row, which the file sweep removes. Only the upload
    namespace of an uploading point is leased; a dedup hit renews created_at
    under its row lock (probe, ingest), so a waiting device never stops the
    sweep of its whole domain."""
    from .blocks import _namespace
    from .vault import staging

    def active_leases():
        return {
            staging(image) if image.domain_ref else _namespace(image)
            for image in Image.objects.filter(
                status=ImageStatus.UPLOADING, native__isnull=False
            ).only("pk", "domain_ref", "agent_id", "destination", "network_mode")
        }

    leases = active_leases()
    held = Image.objects.filter(locked_until__gt=now).count()
    removed = 0
    for _ in range(1000):
        with transaction.atomic():
            orphaned = list(
                ImageBlock.objects.select_for_update(skip_locked=True)
                .exclude(namespace__in=leases)
                .filter(created_at__lt=now - timedelta(days=1))
                .filter(~Exists(ImagePart.objects.filter(block_id=OuterRef("pk"))))[
                    :100
                ]
            )
            # A run could have started after marking. Recheck under the row
            # locks shared with probe and attach before dropping any rows.
            if orphaned:
                leases.update(active_leases())
            gone = [
                b
                for b in orphaned
                if b.namespace not in leases and not b.imagepart_set.exists()
            ]
            ImageBlock.objects.filter(pk__in=[b.pk for b in gone]).delete()
        removed += len(gone)
        for block in gone:
            try:
                remove_image_file(block)
            except OSError:
                logger.warning(
                    "Imaging block file %s left for the file sweep", block.pk
                )
        if len(orphaned) < 100:
            break
    audit(
        None,
        "imaging",
        f"Block GC removed {removed} orphans. Retention locks blocked deletion of {held} points. Active namespaces: {len(leases)}.",
    )


def _ensure_rows():
    from agents.models import Agent

    from .resolver import resolve_now

    missing = list(
        Agent.objects.filter(backup_state__isnull=True)
        .order_by("pk")
        .values_list("pk", flat=True)[:500]
    )
    if missing:
        DeviceBackupState.objects.bulk_create(
            [DeviceBackupState(agent_id=pk) for pk in missing], ignore_conflicts=True
        )
        resolve_now(missing, cause="enrol")


def _first_resolve():
    from .resolver import resolve_now

    pending = list(
        DeviceBackupState.objects.filter(config_version=0)
        .order_by("pk")
        .values_list("agent_id", flat=True)[:500]
    )
    if pending:
        resolve_now(pending, cause="enrol")


def _reachable(ok, now):
    from .resolver import invalidate

    targets = StorageTarget.objects.filter(kind="server")
    changed = (
        targets.exclude(unreachable_since=None).update(unreachable_since=None)
        if ok
        else targets.filter(unreachable_since=None).update(unreachable_since=now)
    )
    if changed:
        invalidate()


def _clear_logs(now):
    cutoff = now - timedelta(days=30)
    old = BackupRun.objects.filter(
        status__in=(
            RunStatus.SUCCEEDED,
            RunStatus.FAILED,
            RunStatus.CANCELLED,
            RunStatus.INTERRUPTED,
        ),
        updated_at__lt=cutoff,
        ended_at__lt=cutoff,
    ).values_list("pk", flat=True)[:500]
    # the new updated_at takes a cleared run out of the next ticks' range
    BackupRun.objects.filter(pk__in=list(old)).update(log=[], updated_at=now)


def _pending_events():
    # an append that failed after its commit is taken up again
    if ImagingEventPending.objects.exists():
        append_events()


@shared_task
def imaging_resolve_all():
    from agents.models import Agent

    from .resolver import resolve_now

    resolve_now(list(Agent.objects.values_list("pk", flat=True)), cause="beat")


@shared_task
def imaging_sweep():
    """The hourly row sweep of unreferenced blocks."""
    sweep_blocks(timezone.now())


@shared_task
def imaging_file_sweep():
    from .integrity import sweep_files

    sweep_files()


@shared_task
def imaging_scrub():
    from .integrity import scrub

    scrub()


@shared_task
def imaging_tick():
    # enrolment must never keep the schedule, uploads and retention from running
    for name, step in (
        ("recovery", purge_recovery),
        ("signing", driver_tick),
        ("rows", _ensure_rows),
        ("first resolve", _first_resolve),
        ("events", _pending_events),
    ):
        try:
            step()
        except Exception:
            logger.exception("Imaging step %s failed", name)
    now = timezone.now()
    try:
        with directory():
            pass
    except OSError:
        _reachable(False, now)
        return
    _reachable(True, now)
    try:
        restore_test_tick()
    except Exception:
        logger.exception("Imaging step restore tests failed")
    from .runs import stale_runs

    stale_runs(now)
    _clear_logs(now)
    for profile_id in Profile.objects.filter(next_run__lte=now).values_list(
        "id", flat=True
    ):
        try:
            _advance(profile_id, now)
        except OperationalError:
            # shortcut: requests lock Agent then Profile, the scheduler the
            # reverse; a deadlock victim runs next minute instead of reordering.
            logger.warning("Imaging schedule for profile %s deferred", profile_id)
        except Exception:
            # one device's data must never stop the schedule of the others
            _failed(profile_id, now)
    _expire_uploads(now)
    _prune(now)
    _tombstones(now)
    _remove_deleted_devices(now)
    retry_after = now - timedelta(minutes=5)
    with transaction.atomic():
        images = Image.objects.select_for_update(skip_locked=True).filter(
            status=ImageStatus.VERIFYING,
            agent__isnull=False,
            updated_at__lt=retry_after,
        )[:100]
        for image in images:
            Image.objects.filter(pk=image.pk).update(updated_at=now)
            transaction.on_commit(
                lambda image_id=str(image.id): verify_image.delay(image_id), robust=True
            )


def _notice(key, severity, title, body=""):
    from notify.dispatch import dispatch

    dispatch(
        {
            "source": "backup",
            "severity": severity,
            "title": title,
            "body": body or title,
            "dedupe_key": key,
            "dedupe_hours": 24,
        }
    )


def _hook_notices(owner, hooks, pinned, where):
    for hook in suspended_hooks(hooks, pinned):
        _notice(
            f"backup:hook:{owner}:{hook['script_id']}:{hook['sha256']}",
            "warning",
            f"Backup hook {hook['name'] or hook['script_id']} of {where} is suspended",
            "The script changed or was deleted after its hash was approved.",
        )


def _watch_device(agent_pk, now):
    from agents.models import Agent

    from .resolver import rpo
    from .runs import alert

    agent = Agent.objects.filter(pk=agent_pk).first()
    if agent is None:
        return
    with transaction.atomic():
        profile, state = backup_rows(agent, lock=True)
        vals = profile.effective
        if not vals:
            return
        if {"quota_exceeded", "quota_high"} & set(state.alerts):
            # a delete or a discard may have freed space since the last result
            update_usage(agent, state)
        limit = rpo(vals, agent, now)
        base = state.last_success_at or state.schedule_since
        if limit and base and now - base > limit:
            alert(
                agent,
                state,
                "stale",
                f"The last verified backup is older than {limit}.",
            )
        quota = vals.get("quota_bytes", 0)
        used = state.usage.get(str(vals.get("target")), 0)
        if quota and used * 10 > quota * 9:
            alert(agent, state, "quota_high", f"{used} of {quota} bytes used.")
        else:
            clear_alert(state, "quota_high")
        if not vals.get("restore_test_days"):
            clear_alert(state, "restore_test_failed")
        if "quota_exceeded" in state.alerts:
            # the claim raises it for the target of an open point, which a move keeps
            ids = {vals.get("target")} | set(
                Image.objects.filter(
                    agent=agent, status__in=(ImageStatus.WAITING, ImageStatus.UPLOADING)
                ).values_list("target_id", flat=True)
            )
            full = StorageTarget.objects.filter(
                pk__in=ids, quota_bytes__gt=0, used_bytes__gte=F("quota_bytes")
            ).exists()
            if not full and not (
                quota and any(state.usage.get(str(t), 0) >= quota for t in ids)
            ):
                clear_alert(state, "quota_exceeded")
        state.save(update_fields=["alerts", "updated_at"])
    if profile.overrides.get("hooks"):
        _hook_notices(
            f"a{agent.pk}",
            profile.overrides["hooks"],
            profile.hooks_pinned,
            f"{agent.hostname} device settings",
        )


@shared_task
def imaging_watch():
    """Staleness, quotas, unreachable targets and suspended hooks (contract 10.3)."""
    from agents.models import Agent

    now = timezone.now()
    for agent_pk in _batch("imaging:watch:cursor", Agent, 500):
        try:
            _watch_device(agent_pk, now)
        except Exception:
            logger.exception("Backup watch of agent %s failed", agent_pk)
    for target in StorageTarget.objects.order_by("pk"):
        if target.quota_bytes and target.used_bytes * 10 > target.quota_bytes * 9:
            _notice(
                f"backup:quota90:{target.pk}",
                "warning",
                f"Backup target {target.name} is over 90 % full",
            )
        if target.unreachable_since and now - target.unreachable_since > timedelta(
            hours=6
        ):
            _notice(
                f"backup:target:{target.pk}",
                "error",
                f"Backup target {target.name} is unreachable",
                f"Unreachable since {target.unreachable_since:%Y-%m-%d %H:%M} UTC.",
            )
    for policy in BackupPolicy.objects.filter(config__has_key="hooks").order_by("pk"):
        _hook_notices(
            policy.pk,
            policy.config["hooks"],
            policy.hooks_pinned,
            f"backup policy {policy.name}",
        )
