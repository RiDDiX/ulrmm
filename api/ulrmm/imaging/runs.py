# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import logging

from django.db import transaction
from django.db.models import Max, Q
from django.db.models.functions import Coalesce
from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response

from ulrmm.constants import AlertSeverity

from .models import (
    OPEN_RUNS,
    BackupRun,
    Image,
    ImageStatus,
    RunStatus,
    RunStep,
    Transfer,
)
from .serializers import PHASES
from .service import (
    audit,
    backup_rows,
    clear_alert,
    keep_blocks,
    raise_alert,
    set_status,
    usage_later,
)

logger = logging.getLogger(__name__)

LOG_KEEP = 2000
WARNINGS_KEEP = 64
HOOKS_KEEP = 16
RUNS_KEPT = 20
STALE = "The agent stopped reporting progress."
ENDED = "This run has ended."
MESSAGES = {
    "run_failed": "A backup run failed.",
    "failures_in_row": "Backup runs failed several times in a row.",
    "interruptions_in_row": "Backup runs were interrupted three times in a row.",
    "stale": "No recent verified backup.",
    "verify_failed": "A backup point failed verification.",
    "quota_exceeded": "The backup quota is used up.",
    "quota_high": "The backup quota is over 90 % used.",
    "smart_warning": "A disk of the backup source reports a SMART warning.",
    "suspicious": "A backup point holds far more changed data than usual.",
    "restore_test_failed": "A backup point did not start in the restore test.",
}
SEVERITY = {
    "run_failed": AlertSeverity.WARNING,
    "failures_in_row": AlertSeverity.ERROR,
    "interruptions_in_row": AlertSeverity.WARNING,
    "stale": AlertSeverity.ERROR,
    "verify_failed": AlertSeverity.ERROR,
    "quota_exceeded": AlertSeverity.ERROR,
    "quota_high": AlertSeverity.WARNING,
    "smart_warning": AlertSeverity.WARNING,
    "suspicious": AlertSeverity.ERROR,
    "restore_test_failed": AlertSeverity.ERROR,
}
CLEARED_BY_SUCCESS = (
    "run_failed",
    "failures_in_row",
    "interruptions_in_row",
    "stale",
    "verify_failed",
)


def alert(agent, state, kind, body=""):
    raise_alert(agent, state, kind, SEVERITY[kind], MESSAGES[kind], body)


def _count(**kw):
    return serializers.IntegerField(
        min_value=0, max_value=2**63 - 1, required=False, **kw
    )


class Writer(serializers.Serializer):
    name = serializers.CharField(max_length=256)
    state = serializers.CharField(max_length=128)
    error = serializers.CharField(max_length=128, allow_blank=True, default="")
    included = serializers.BooleanField()


class CountersSerializer(serializers.Serializer):
    snapshot_engine = serializers.CharField(max_length=128, required=False)
    cbt_mode = serializers.ChoiceField(
        choices=(
            "usn_journal",
            "btrfs_diff",
            "zfs_diff",
            "blksnap",
            "bitmap_hash",
            "raw_full",
        ),
        required=False,
    )
    cbt_fallback_reason = serializers.CharField(
        max_length=512, required=False, allow_blank=True
    )
    app_consistency_status = serializers.CharField(max_length=128, required=False)
    blocks_skipped_unallocated = _count()
    cache_peak_bytes = _count()
    vss_writers = Writer(many=True, max_length=256, required=False)
    bytes_read = _count()
    blocks_read = _count()
    blocks_new = _count()
    bytes_sent = _count()
    rate = _count()
    eta = _count(allow_null=True)
    expected_bytes = _count(allow_null=True)
    dedup_permille = _count()
    compression_permille = _count()
    # stage times of the parallel upload, summed over workers and streams;
    # keys this list does not name are dropped, so older and newer agents pass
    snapshot_ms = _count()
    read_ms = _count()
    hash_dedup_ms = _count()
    compress_ms = _count()
    encrypt_ms = _count()
    net_transfer_ms = _count()
    ms_read = _count()
    ms_pack = _count()
    ms_lookup = _count()
    ms_upload = _count()
    ms_wait = _count()
    ms_throttle = _count()
    streams = _count()
    workers = _count()


class WarningSerializer(serializers.Serializer):
    code = serializers.ChoiceField(choices=("smart", "hook", "window", "vss", "other"))
    detail = serializers.CharField(max_length=512, allow_blank=True, default="")


class HookResultSerializer(serializers.Serializer):
    phase = serializers.ChoiceField(choices=PHASES)
    script_id = serializers.IntegerField(min_value=1, max_value=2**31 - 1)
    sha256 = serializers.RegexField(r"\A([0-9a-f]{64})?\Z", allow_blank=True)
    status = serializers.ChoiceField(
        choices=("ok", "failed", "timeout", "suspended", "skipped")
    )
    exit_code = serializers.IntegerField(
        min_value=-(2**31), max_value=2**32, allow_null=True, default=None
    )
    duration_ms = _count(default=0)
    stdout = serializers.CharField(
        max_length=4096, allow_blank=True, trim_whitespace=False, default=""
    )
    stderr = serializers.CharField(
        max_length=4096, allow_blank=True, trim_whitespace=False, default=""
    )


class FinalSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=("failed", "interrupted", "cancelled"))
    reason = serializers.CharField(max_length=255)


class ProgressSerializer(serializers.Serializer):
    run = serializers.UUIDField()
    state = serializers.ChoiceField(choices=("running", "paused"), required=False)
    step = serializers.ChoiceField(
        choices=("snapshot", "scan", "transfer", "verify", "cleanup"), required=False
    )
    pause_reason = serializers.ChoiceField(
        choices=("", "network", "battery", "manual"), required=False
    )
    counters = CountersSerializer(required=False)
    log = serializers.ListField(
        child=serializers.CharField(
            max_length=512, allow_blank=True, trim_whitespace=False
        ),
        max_length=64,
        required=False,
    )
    warnings = WarningSerializer(many=True, max_length=64, required=False)
    hooks = HookResultSerializer(many=True, max_length=8, required=False)
    final = FinalSerializer(allow_null=True, required=False)


def finish(run, status, reason, by=None):
    """End a run; the device counters and alerts follow after the commit."""
    run.status = status
    run.reason = reason[:255]
    run.ended_at = timezone.now()
    if by is not None:
        run.cancelled_by = by
    run.save(
        update_fields=["status", "reason", "ended_at", "cancelled_by", "updated_at"]
    )
    # a device that loops claim and interrupt keeps a bounded history per point
    old = (
        BackupRun.objects.filter(image_id=run.image_id)
        .exclude(status__in=(RunStatus.DEFERRED, *OPEN_RUNS))
        .order_by("-created_at")
        .values_list("pk", flat=True)[RUNS_KEPT:]
    )
    BackupRun.objects.filter(pk__in=list(old)).delete()
    pk = run.pk
    # the state row is locked after the image locks are gone, as the poll locks it first
    transaction.on_commit(lambda: settle(pk, ended=True), robust=True)


def expire(image):
    now = timezone.now()
    Transfer.objects.filter(
        image=image, direction="capture", expires_at__gt=now
    ).update(expires_at=now)


def interrupt(run, image, reason):
    """A run that stopped without an end: its point waits for the next claim."""
    finish(run, RunStatus.INTERRUPTED, reason)
    if image.status in (ImageStatus.WAITING, ImageStatus.UPLOADING):
        expire(image)
        set_status(image, ImageStatus.WAITING, reason[:255])


def end_quietly(run, image, reason):
    """End an open run that sent no final; a requested cancel still stands.
    True when the point was discarded."""
    if run.cancel_requested:
        finish(run, RunStatus.CANCELLED, reason)
        who = run.cancelled_by.username if run.cancelled_by else "the agent"
        drop(image, f"Backup cancelled by {who}.")
        return True
    interrupt(run, image, reason)
    return False


def drop(image, reason):
    """Fail a point after its run failed or was cancelled."""
    keep_blocks(image)
    image.parts.all().delete()
    expire(image)
    set_status(image, ImageStatus.FAILED, reason[:255])
    audit(image.agent, "imaging", f"Image {image.id} failed: {reason}"[:255])
    if image.agent_id:
        usage_later(image.agent_id)


def point_changed(image):
    """Runs follow a point that the server failed or sealed (contract 9.1)."""
    runs = image.runs.filter(status__in=OPEN_RUNS)
    if image.status == ImageStatus.FAILED:
        # a deferred row of a failed point never starts
        for run in image.runs.select_for_update().filter(
            status__in=(RunStatus.DEFERRED, *OPEN_RUNS)
        ):
            finish(run, RunStatus.FAILED, image.reason or "The backup point failed.")
        if image.verified_at and image.agent_id:
            agent_pk = image.agent_id
            transaction.on_commit(lambda: success_lost([agent_pk]), robust=True)
    elif image.status == ImageStatus.VERIFYING:
        runs.exclude(step=RunStep.VERIFY).update(
            step=RunStep.VERIFY, updated_at=timezone.now()
        )


def settle(run_pk, *, ended):
    from .tasks import prune_device

    with transaction.atomic():
        run = BackupRun.objects.select_related("image__agent").filter(pk=run_pk).first()
        if run is None or run.image.agent is None:
            return
        image, agent = run.image, run.image.agent
        profile, state = backup_rows(agent, lock=True)
        smart = next((w["detail"] for w in run.warnings if w["code"] == "smart"), None)
        if smart is not None:
            alert(agent, state, "smart_warning", smart)
        if ended:
            if smart is None:
                clear_alert(state, "smart_warning")
            if run.status == RunStatus.FAILED:
                state.consecutive_failures += 1
                state.consecutive_interruptions = 0
                alert(agent, state, "run_failed", run.reason)
                limit = (profile.effective or {}).get("alert_failures", 3)
                if state.consecutive_failures >= limit:
                    alert(agent, state, "failures_in_row", run.reason)
            elif run.status == RunStatus.INTERRUPTED:
                state.consecutive_interruptions += 1
                if state.consecutive_interruptions >= 3:
                    alert(agent, state, "interruptions_in_row", run.reason)
            audit(
                agent,
                "imaging",
                f"Backup run {run.pk} {run.status}: {run.reason or 'verified'}.",
            )
        state.save()
        if ended and run.status == RunStatus.SUCCEEDED:
            verified(agent, profile, state, image)
            # the point just verified stays, whatever its snapshot time says
            prune_device(agent.pk, timezone.now(), keep={image.pk})


def verified(agent, profile, state, image):
    """A point passed its first verification: the success time, the next
    interval run and the usage move (contract 3.7)."""
    from .resolver import next_occurrence
    from .service import update_usage

    now = timezone.now()
    state.last_success_at = image.verified_at or now
    state.consecutive_failures = state.consecutive_interruptions = 0
    for kind in CLEARED_BY_SUCCESS:
        clear_alert(state, kind)
    state.save(
        update_fields=[
            "last_success_at",
            "consecutive_failures",
            "consecutive_interruptions",
            "alerts",
            "updated_at",
        ]
    )
    if profile.effective:
        # an occurrence that this point blocked is still to run; an interval
        # counts from this success
        interval = profile.effective["schedule"]["kind"] == "interval"
        profile.next_run = next_occurrence(
            profile.effective,
            state,
            now,
            agent,
            due=None if interval else profile.next_run,
        )
        profile.save(update_fields=["next_run"])
    update_usage(agent, state)


def success_lost(agent_pks):
    """Verified points failed: the last success is that of the newest point left,
    and an interval schedule counts from there."""
    from agents.models import Agent

    from .resolver import next_occurrence

    for agent in Agent.objects.filter(pk__in=agent_pks).order_by("pk"):
        with transaction.atomic():
            profile, state = backup_rows(agent, lock=True)
            newest = (
                Image.objects.filter(agent=agent, verified_at__isnull=False)
                .order_by("-created_at")
                .first()
            )
            if newest and newest.status == ImageStatus.VERIFIED:
                # an older point was lost, the last success stands
                continue
            # the end of its run, as every later check moves verified_at
            last = (
                Image.objects.filter(agent=agent, status=ImageStatus.VERIFIED)
                .annotate(
                    at=Coalesce(
                        Max(
                            "runs__ended_at",
                            filter=Q(runs__status=RunStatus.SUCCEEDED),
                        ),
                        "created_at",
                    )
                )
                .order_by("-at")
                .values_list("at", flat=True)
                .first()
            )
            if state.last_success_at is None or (
                last and last >= state.last_success_at
            ):
                continue
            state.last_success_at = last
            state.save(update_fields=["last_success_at", "updated_at"])
            vals = profile.effective
            if profile.next_run and vals.get("schedule", {}).get("kind") == "interval":
                due = next_occurrence(vals, state, timezone.now(), agent)
                if due < profile.next_run:
                    profile.next_run = due
                    profile.save(update_fields=["next_run"])


def point_verified(image_pk):
    """The first verification of a point that had no run (an offline capture)."""
    from .models import Image

    with transaction.atomic():
        image = Image.objects.select_related("agent").filter(pk=image_pk).first()
        if image is None or image.agent is None:
            return
        profile, state = backup_rows(image.agent, lock=True)
        verified(image.agent, profile, state, image)


def verify_failed(agent_pk):
    from agents.models import Agent

    with transaction.atomic():
        agent = Agent.objects.filter(pk=agent_pk).first()
        if agent is None:
            return
        _, state = backup_rows(agent, lock=True)
        alert(agent, state, "verify_failed")
        state.save(update_fields=["alerts", "updated_at"])


def _hook_audits(agent, run, results, origin):
    from scripts.models import Script

    from .models import BackupPolicy

    if origin["level"] == "device":
        approver, where = agent.profile.hooks_approved_by, "device settings"
    else:
        policy = (
            BackupPolicy.objects.select_related("hooks_approved_by")
            .filter(pk=origin["id"])
            .first()
        )
        approver = policy.hooks_approved_by if policy else None
        where = policy.name if policy else origin["name"]
    names = Script.objects.in_bulk([r["script_id"] for r in results])
    for r in results:
        script = names.get(r["script_id"])
        audit(
            agent,
            "imaging",
            f"Backup hook {script.name if script else r['script_id']} "
            f"({r['sha256'][:12]}) {r['status']} in {r['phase']} for run {run.pk}; "
            f"approved by {approver.username if approver else 'unknown'} for {where}."[
                :255
            ],
        )


def begin_counters(run_id, image, filesystem):
    run = BackupRun.objects.select_for_update().get(pk=run_id)
    # Private accumulator shared with the Go ingest transaction. Keep fractions
    # until seal, even across a restart. new_bytes can span several attempts.
    if not filesystem:
        logger.warning("Storage filesystem unknown for backup run %s", run_id)
    run.counters["_ingest"] = {
        "base": image.new_bytes,
        "blocks": 0,
        "bytes": 0,
        "write_ns": 0,
        "sync_ns": 0,
        "fs": filesystem,
    }
    run.save(update_fields=["counters"])


def record_write(run_id, size, timings):
    run = BackupRun.objects.select_for_update().get(pk=run_id)
    stats = run.counters.get("_ingest")
    if stats is not None:
        stats["blocks"] += 1
        stats["bytes"] += size
        for key in ("write_ns", "sync_ns"):
            stats[key] += timings[key]
        run.save(update_fields=["counters"])


def public_counters(counters):
    result = counters.copy()
    result.pop("_legacy_cleanup", None)
    stats = result.pop("_ingest", None)
    if stats is not None:
        result.update(
            storage_fs=stats["fs"],
            blocks_written=stats["blocks"],
            bytes_transferred=stats["bytes"],
            ingest_write_ms=stats["write_ns"] // 1_000_000,
            fsync_ms=stats["sync_ns"] // 1_000_000,
        )
    return result


def seal_counters(run_id, image, body):
    """Called under the image lock after validation, before verification queues."""
    from .blocks import BLOCK

    run = BackupRun.objects.select_for_update().get(pk=run_id)
    counters = public_counters(run.counters)
    stats = run.counters.get("_ingest")
    if stats and image.new_bytes - stats["base"] != stats["bytes"]:
        # Mixed rollout with an older ingest binary. Never present a partial
        # measurement as a complete one.
        for key in ("blocks_written", "ingest_write_ms", "fsync_ms"):
            counters.pop(key, None)
        counters["bytes_transferred"] = image.new_bytes - stats["base"]
        logger.warning("Incomplete ingest measurements for backup run %s", run_id)
    if "counters" in body:
        serializer = CountersSerializer(data=body["counters"])
        if serializer.is_valid():
            counters.update(serializer.validated_data)
        else:
            # Optional metering must never invalidate a complete restore point.
            logger.warning("Invalid seal counters for backup run %s", run_id)
    else:
        counters["_legacy_cleanup"] = True
    read = (image.raw_size + BLOCK - 1) // BLOCK
    counters.update(blocks_read=read, bytes_read=image.raw_size)
    if "blocks_written" in counters:
        written = counters["blocks_written"]
        # Sparse zero blocks are read but never looked up.
        parts = image.sealed_parts if image.sealed_parts is not None else read
        hits = max(0, parts - written)
        counters.update(
            blocks_new=written,
            blocks_deduped=hits,
            dedup_permille=hits * 1000 // parts if parts else 0,
        )
    run.counters = counters
    run.save(update_fields=["counters"])


def progress(request, grant, image):
    """PATCH progress/ (contract 5.6.1); the caller holds the image lock for a final."""
    serializer = ProgressSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    if grant.run_id is None or data["run"] != grant.run_id:
        return Response({"detail": "This is not the run of this grant."}, status=404)
    run = BackupRun.objects.select_for_update().get(pk=grant.run_id)
    # A PATCH can have passed authorization before seal acquired the image
    # lock. Read the committed state again after locking the run.
    live = (
        run.status in OPEN_RUNS
        and Image.objects.filter(
            pk=image.pk, status__in=(ImageStatus.WAITING, ImageStatus.UPLOADING)
        ).exists()
    )
    final = data.get("final")
    if final and not live:
        return Response({"detail": ENDED}, status=409)
    if data.get("log"):
        log = run.log + data["log"]
        cut = max(0, len(log) - LOG_KEEP)
        run.log, run.log_start = log[cut:], run.log_start + cut
    warnings = data.get("warnings", [])
    run.warnings = (run.warnings + warnings)[:WARNINGS_KEEP]
    fresh, agent = [], image.agent
    # results only for the hooks the claim carried, so the audit names no other script
    carried = {(h["phase"], h["script_id"]) for h in run.claimed_hooks}
    for result in data.get("hooks", []):
        # a resent result after a 409 is the same object and counts once
        if (
            (result["phase"], result["script_id"]) in carried
            and result not in run.hooks
            and len(run.hooks) < HOOKS_KEEP
        ):
            run.hooks = [*run.hooks, result]
            fresh.append(result)
    if live:
        if "state" in data:
            run.status = data["state"]
        for key in ("step", "pause_reason"):
            if key in data:
                setattr(run, key, data[key])
        if "counters" in data:
            run.counters.update(data["counters"])
    elif (
        data.get("step") == "cleanup"
        and data.get("counters")
        and run.counters.pop("_legacy_cleanup", False)
    ):
        # Pre-seal-telemetry clients report their last worker times here.
        for key, value in data["counters"].items():
            if key not in ("blocks_read", "bytes_read", "blocks_new", "dedup_permille"):
                run.counters[key] = value
    run.save()
    if fresh:
        from .resolver import effective

        _hook_audits(agent, run, fresh, effective(agent)["fields"]["hooks"]["origin"])
    if final:
        reason = final["reason"]
        # a requested cancel stands, also when the agent stopped first; only it counts as one
        if final["status"] == "interrupted" or (
            final["status"] == "cancelled" and run.cancel_requested
        ):
            end_quietly(run, image, reason)
        else:
            finish(run, RunStatus.FAILED, reason)
            drop(image, reason)
    else:
        if live:
            from .views import renew

            # hooks and staging send progress but no block for a long time
            renew(grant)
        if any(w["code"] == "smart" for w in warnings):
            pk = run.pk
            transaction.on_commit(lambda: settle(pk, ended=False), robust=True)
    response = {"cancel": run.cancel_requested}
    if run.limits or run.paused_by_user:
        response.update(paused=run.paused_by_user, limits=run.limits)
    return Response(response)


def stale_runs(now):
    """Protocol-2 runs without a PATCH past their pause limit (contract 9.5)."""
    from datetime import timedelta

    from .models import Image

    candidates = list(
        BackupRun.objects.filter(
            status__in=OPEN_RUNS,
            agent_protocol=2,
            image__status__in=(ImageStatus.WAITING, ImageStatus.UPLOADING),
            updated_at__lt=now - timedelta(minutes=15),
        )
        .order_by("updated_at")
        .values_list("pk", "image_id", "pause_max_minutes", "updated_at")[:100]
    )
    for pk, image_id, pause, updated in candidates:
        if updated >= now - timedelta(minutes=pause + 15):
            continue
        with transaction.atomic():
            # image, then run: the lock order of the transfer endpoints
            image = (
                Image.objects.select_for_update(skip_locked=True)
                .filter(pk=image_id)
                .first()
            )
            run = (
                BackupRun.objects.select_for_update(skip_locked=True)
                .filter(pk=pk, status__in=OPEN_RUNS, updated_at=updated)
                .first()
            )
            if image and run:
                end_quietly(run, image, STALE)
