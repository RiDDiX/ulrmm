# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""The scheduled start of the newest verified point of a device, and its result."""

import logging
from datetime import timedelta

from django.db import transaction
from django.db.models import Case, Exists, F, OuterRef, Q, Subquery, When
from django.utils import timezone

from . import blocks, recovery_jobs, recovery_vm, unlock
from .models import (
    ACTIVE_STATUSES,
    Image,
    ImageStatus,
    Profile,
    RecoveryJob,
    RestoreTest,
)
from .retention import when
from .service import audit, backup_rows, clear_alert
from .storage import StoreUnavailable

logger = logging.getLogger(__name__)

ACTOR = "restore test"
ALERT = "restore_test_failed"
KEEP_ROWS = timedelta(days=400)
SCREENSHOTS = 5
SCREENSHOT_MAX = 2 << 20
# devices one tick may answer without a job
CHECKS_PER_TICK = 20
# what a user or an admin can change at any moment, found without much work
SOON = ("missing_tools", "no_kvm", "no_space", "no_memory", "locked", "storage")
QUICK = 300
ZERO_KNOWLEDGE = "The server does not hold the key of this backup. Use Verify boot while the key is unlocked."
Result = RestoreTest.Result


def open_jobs():
    return RecoveryJob.objects.filter(
        operation="boot",
        options__scheduled=True,
        status__in=("queued", "running"),
        expires_at__gt=timezone.now(),
    )


def _wait(last, days):
    """How long the last result of a device stands."""
    if last.result == Result.NOT_POSSIBLE:
        soon = last.reason in SOON and last.duration_seconds < QUICK
        return timedelta(hours=1) if soon else timedelta(days=1)
    if last.reason in ("server_error", "interrupted"):
        return timedelta(days=1)
    return timedelta(days=days)


def _due(row, last, now):
    if last is None:
        return True
    if last.result == Result.FAILED and row.point_at > last.point_at:
        return True
    return last.finished_at <= now - _wait(last, row.effective["restore_test_days"])


def _points(agent, now):
    """The verified points of a device, newest first."""
    return (
        Image.objects.filter(
            agent=agent, status=ImageStatus.VERIFIED, delete_after__isnull=True
        )
        # retention.when() for the database
        .annotate(
            at=Case(
                When(snapshot_at__lte=now, then="snapshot_at"), default="created_at"
            )
        ).order_by("-at", "-created_at")
    )


def _candidates(now):
    """Devices with the setting on, longest without a result first."""
    of_agent = dict(agent=OuterRef("agent"))
    points = _points(OuterRef("agent"), now)
    tests = RestoreTest.objects.filter(**of_agent).order_by("-finished_at")
    rows = list(
        Profile.objects.filter(effective__restore_test_days__gt=0)
        # a running backup goes first
        .exclude(Exists(Image.objects.filter(**of_agent, status__in=ACTIVE_STATUSES)))
        .annotate(
            point=Subquery(points.values("pk")[:1]),
            point_at=Subquery(points.values("at")[:1]),
            last=Subquery(tests.values("pk")[:1]),
            last_at=Subquery(tests.values("finished_at")[:1]),
        )
        .filter(point__isnull=False)
        .order_by(F("last_at").asc(nulls_first=True), "pk")
        .only("agent_id", "effective")
    )
    results = RestoreTest.objects.defer("screenshot").in_bulk(
        [row.last for row in rows if row.last]
    )
    return [row for row in rows if _due(row, results.get(row.last), now)]


def tick():
    now = timezone.now()
    RestoreTest.objects.filter(finished_at__lt=now - KEEP_ROWS).delete()
    with recovery_jobs.exclusive("restore-tick") as held:
        if not held or open_jobs().exists():
            return
        for row in _candidates(now)[:CHECKS_PER_TICK]:
            try:
                if _start(row.point):
                    return
            except Exception:
                # one device's data must never stop the tests of the others
                logger.exception("Restore test of agent %s failed", row.agent_id)


def _start(pk):
    """True when the point got its job; a point that cannot run gets a row."""
    point = (
        Image.objects.select_related("agent", "storage_key", "target")
        .filter(pk=pk, agent__isnull=False)
        .first()
    )
    if point is None:
        return False
    result = _refusal(point)
    if result:
        _record(point, result)
        return False
    with transaction.atomic():
        # retention and a delete skip a point with an open job; the row lock
        # makes sure that they see it
        if (
            not Image.objects.select_for_update(skip_locked=True)
            .filter(pk=pk, status=ImageStatus.VERIFIED, delete_after__isnull=True)
            .exists()
        ):
            return False
        job = RecoveryJob.objects.create(
            image=point,
            operation="boot",
            actor=ACTOR,
            options={"scheduled": True},
            expires_at=timezone.now() + recovery_jobs.WORKING,
        )
        audit(
            point.agent,
            ACTOR,
            f"Recovery queued boot job {job.pk} for image {point.pk}.",
        )
        transaction.on_commit(
            lambda: recovery_jobs.run_recovery.delay(str(job.pk)), robust=True
        )
    return True


def _refusal(point):
    """The result of a point that needs no job to be answered, else None."""

    def answer(result, reason, detail):
        return dict(result=result, reason=reason, detail=detail)

    if point.storage_key_id and point.storage_key.mode == "zk":
        return answer(Result.NOT_POSSIBLE, "locked", ZERO_KNOWLEDGE)
    try:
        missing = recovery_vm.missing_tools(*recovery_vm.plan(point))
    except recovery_vm.NotPossible as e:
        return answer(Result.NOT_POSSIBLE, e.reason, e.detail)
    except unlock.Locked:
        return answer(Result.NOT_POSSIBLE, "locked", ZERO_KNOWLEDGE)
    except StoreUnavailable:
        return answer(
            Result.NOT_POSSIBLE, "storage", "The backup storage is not reachable."
        )
    except blocks.CorruptBlock:
        return answer(
            Result.FAILED, "damaged_block", "A block of this point is damaged."
        )
    except Exception:
        logger.exception("Restore test check of image %s failed", point.pk)
        return answer(
            Result.INCONCLUSIVE, "server_error", "The server could not read this point."
        )
    if missing:
        return answer(
            Result.NOT_POSSIBLE,
            "missing_tools",
            f"Install these packages on the server: {', '.join(missing)}.",
        )
    return None


def finished(job, result, shot):
    """The end of a scheduled boot job, whatever ended it."""
    point = Image.objects.select_related("agent").filter(pk=job.image_id).first()
    if point is not None and point.agent is not None:
        _record(point, result, shot)


def manual(job, result):
    """A passed Verify boot counts like a test when it started the newest point
    or answers the last failed test."""
    point = Image.objects.select_related("agent").filter(pk=job.image_id).first()
    if result["result"] != Result.PASSED or point is None or point.agent is None:
        return
    last = (
        point.agent.restore_tests.filter(result__in=(Result.PASSED, Result.FAILED))
        .order_by("-finished_at")
        .only("result", "point_at")
        .first()
    )
    if last and last.result == Result.FAILED:
        counts = when(point) >= last.point_at
    else:
        # a backup made during the start does not take the result away
        points = _points(point.agent, timezone.now())
        counts = points.filter(created_at__lte=job.created_at).first() == point
    if counts:
        _record(point, result)


def _text(value):
    # names of a guest's files reach the detail; the database takes only UTF-8
    return str(value or "").encode("utf-8", "replace").decode().replace("\0", "")


def _record(point, result, shot=None):
    from .runs import alert

    now = timezone.now()
    agent = point.agent
    seconds = int(result.get("duration_seconds") or 0)
    values = dict(
        image=point,
        client_id=point.client_id,
        point_at=when(point),
        method=_text((point.native or {}).get("method"))[:32],
        result=result["result"],
        reason=result["reason"],
        detail=_text(result.get("detail"))[:255],
        firmware=result.get("firmware") or "",
        controller=result.get("controller") or "",
        accelerator=result.get("accelerator") or "",
        duration_seconds=seconds,
        screenshot=shot if shot and len(shot) <= SCREENSHOT_MAX else None,
        started_at=now - timedelta(seconds=seconds),
        finished_at=now,
    )
    with transaction.atomic():
        _, state = backup_rows(agent, lock=True)
        last = (
            agent.restore_tests.defer("screenshot")
            .select_for_update()
            .order_by("-finished_at")
            .first()
        )
        if (
            last
            and values["result"] == last.result == Result.NOT_POSSIBLE
            and last.reason == values["reason"]
        ):
            # the retries of one obstacle stay one row
            RestoreTest.objects.filter(pk=last.pk).update(**values)
            return
        RestoreTest.objects.create(agent=agent, **values)
        shots = agent.restore_tests.exclude(screenshot=None)
        shots.exclude(
            pk__in=list(
                shots.order_by("-finished_at").values_list("pk", flat=True)[
                    :SCREENSHOTS
                ]
            )
        ).update(screenshot=None)
        if values["result"] == Result.FAILED:
            alert(agent, state, ALERT, values["detail"])
        elif values["result"] == Result.PASSED:
            clear_alert(state, ALERT)
        state.save(update_fields=["alerts", "updated_at"])
        audit(
            agent,
            ACTOR,
            f"Restore test of image {point.pk}: {values['result']} ({values['reason']}).",
        )


def rows(agent):
    """The newest results for the device answer, without the screenshots."""
    return list(
        agent.restore_tests.annotate(has_screenshot=Q(screenshot__isnull=False))
        .order_by("-finished_at")
        .values(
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
        )[:10]
    )


def latest(agent_pks):
    """The last result per device for the fleet."""
    return {
        row.pop("agent"): row
        for row in RestoreTest.objects.filter(agent__in=agent_pks)
        .order_by("agent", "-finished_at")
        .distinct("agent")
        .values("agent", "result", "reason", "finished_at")
    }
