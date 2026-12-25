# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""The imports that run in the background: asked for by a view, done by
tasks.import_task, kept with their report.

A run is alive while the lock of its source carries its name. The lock is
short and a thread renews it, so a long part keeps it and a killed worker
frees the source within LOCK_SECONDS. Whoever then looks at the source marks
the run as cut off. A run that lost its state that way while its worker still
lives stops at the end of the part it is at, which is undone, see Watch."""

import threading
import time
from contextlib import contextmanager, suppress
from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone as djangotime

from .models import ImportRun, RunState
from .sources.base import SNAPSHOT_VERSION

OPEN = (RunState.QUEUED, RunState.RUNNING)
# runs kept per source
KEEP = 20
LOCK_SECONDS = 120
# how long an import waits for a read, a link or an edit that is about to end
LOCK_WAIT = 60
QUEUE_LIMIT = timedelta(minutes=10)
PROGRESS_SECONDS = 3600

OLD_SNAPSHOT = "Read the source again; it was read by an older version."
OLD_FILE = "Upload the file again; it was read by an older version."
CHANGED = "The source was read again since the preview. Check it and import again."
NOT_STARTED = (
    "The import did not start within 10 minutes. Check that the celery service "
    "of this server runs."
)
CUT = "The import was cut off, for example by a restart of the server."
NOT_ALLOWED = "The user who asked for it may not import any more."


class CutOff(Exception):
    """The run was given up, another import may be at work."""


def lock_id(pk: int) -> str:
    return f"importers-source-{pk}"


def _owner(run_id: int) -> str:
    return f"import-{run_id}"


def _progress_key(run_id: int) -> str:
    return f"importers-progress-{run_id}"


def unread(source) -> str:
    """Why there is nothing to import, "" when there is."""
    if not source.last_fetch:
        return (
            "Upload the export file first."
            if source.from_file
            else "Read the source first."
        )
    # an older snapshot lacks marks the import relies on (lost references)
    if (source.snapshot or {}).get("version", 0) < SNAPSHOT_VERSION:
        return OLD_FILE if source.from_file else OLD_SNAPSHOT
    return ""


def queue(source, username: str, parts, activate: bool):
    """The caller holds the lock of the source and starts the task."""
    run = ImportRun.objects.create(
        source=source,
        username=username,
        parts=parts,
        activate=activate,
        snapshot_at=source.last_fetch,
    )
    kept = source.runs.order_by("-pk").values_list("pk", flat=True)[:KEEP]
    source.runs.exclude(pk__in=list(kept)).exclude(state__in=OPEN).delete()
    return run


def open_run(source_id: int) -> int | None:
    """The import of a source that waits or runs. One nobody started in time
    or whose worker is gone is stored as cut off."""
    rows = ImportRun.objects.filter(source_id=source_id)
    rows.filter(
        state=RunState.QUEUED, created_at__lt=djangotime.now() - QUEUE_LIMIT
    ).update(state=RunState.CUT_OFF, error=NOT_STARTED)
    for pk in rows.filter(state=RunState.RUNNING).values_list("pk", flat=True):
        if cache.get(lock_id(source_id)) != _owner(pk):
            # one that ended since it was read is not touched
            rows.filter(pk=pk, state=RunState.RUNNING).update(
                state=RunState.CUT_OFF, error=CUT
            )
    return rows.filter(state__in=OPEN).values_list("pk", flat=True).first()


def busy(source_id: int) -> bool:
    return bool(cache.get(lock_id(source_id))) or open_run(source_id) is not None


@contextmanager
def held(run):
    """Holds the lock of the run's source, False when it stayed taken."""
    key, me = lock_id(run.source_id), _owner(run.pk)
    until = time.monotonic() + LOCK_WAIT
    while not (acquired := cache.add(key, me, LOCK_SECONDS)):
        if time.monotonic() > until:
            break
        time.sleep(1)
    if not acquired:
        yield False
        return
    ended = threading.Event()

    def renew():
        while not ended.wait(LOCK_SECONDS / 4):
            with suppress(Exception):
                # gone after a restart of redis: taken again while it is free
                if not cache.add(key, me, LOCK_SECONDS) and cache.get(key) == me:
                    cache.touch(key, LOCK_SECONDS)

    thread = threading.Thread(target=renew, daemon=True)
    thread.start()
    try:
        yield True
    finally:
        ended.set()
        thread.join()
        if cache.get(key) == me:
            cache.delete(key)


def claim(run) -> bool:
    """True for one caller only, however often the task is delivered; never
    for a run that waited too long."""
    open_run(run.source_id)
    return bool(
        ImportRun.objects.filter(pk=run.pk, state=RunState.QUEUED).update(
            state=RunState.RUNNING, started_at=djangotime.now()
        )
    )


def numbers(report: dict) -> dict:
    """What a list of runs shows of a report."""
    added = (n for k, n in report.items() if isinstance(n, int) and k != "linked")
    return {
        "added": sum(added),
        "left_out": sum(report["skipped_total"].values()),
    }


def end(run, was: str, state: str, error: str = "", **fields) -> None:
    ImportRun.objects.filter(pk=run.pk, state=was).update(
        state=state, error=error, finished_at=djangotime.now(), **fields
    )


class Watch:
    """Follows engine.run for a run."""

    def __init__(self, run):
        self.run, self._finished, self._next = run, [], 0.0

    def at(self, part: str, done: int, total: int) -> None:
        """Tells how far a part is, through the cache: its transaction hides
        what it wrote. An import never fails because of it."""
        now = time.monotonic()
        if done and now < self._next:
            return
        self._next = now + 1
        with suppress(Exception):
            cache.set(
                _progress_key(self.run.pk),
                {"part": part, "done": done, "total": total},
                PROGRESS_SECONDS,
            )

    def finish(self, part: str, report: dict) -> None:
        """Keeps the report so far. Runs in the transaction of the part, so
        neither is there without the other."""
        self._finished = [*self._finished, part]
        if not ImportRun.objects.filter(pk=self.run.pk, state=RunState.RUNNING).update(
            finished=self._finished, result=report, **numbers(report)
        ):
            raise CutOff

    def check(self) -> None:
        """For what follows the parts."""
        rows = ImportRun.objects.filter(pk=self.run.pk, state=RunState.RUNNING)
        if not rows.exists():
            raise CutOff


def progress(run) -> dict | None:
    """Where a run is, or was when it failed or was cut off."""
    if run.state in (RunState.QUEUED, RunState.DONE):
        return None
    at = cache.get(_progress_key(run.pk))
    if not (at or run.finished):
        return None
    return {"part": "", "done": 0, "total": 0, **(at or {}), "finished": run.finished}
