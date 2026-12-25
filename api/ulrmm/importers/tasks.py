# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import functools
import time

from django.utils import timezone as djangotime

from accounts.models import User
from accounts.utils import has_superuser_rights
from logs.models import DebugLog
from ulrmm.celery import app
from ulrmm.middleware import acting_as
from ulrmm.utils import redis_lock

from . import engine, migrate, removal, runs
from .models import ImportedDevice, ImportRun, ImportSource, RunState
from .runs import lock_id
from .sources import SourceError, for_source, validate
from .sources.base import FETCH_SECONDS

# the views answer it, the tasks store it when they find the source in use
BUSY = (
    "The source is being read, imported or its installers are being sent. "
    "Try again when that is done. After a restart of the server that takes "
    "about 2 minutes for an import, 10 for one that had not started yet, up to 6 "
    "for a link, a release, an upload or an edit, and up to 2 hours for a read from "
    "a server or a send of installers."
)


REMOVE_LOCK = "importers-remove"
RECOVER_LOCK = "importers-recover"


def _busy(pk: int) -> str:
    # the view answered 202 before the lock was taken by someone else
    ImportSource.objects.filter(pk=pk).update(last_error=BUSY)
    return "busy"


def fetch(source) -> None:
    """Reads the source and stores the checked snapshot, or the error."""
    ImportSource.objects.filter(pk=source.pk).update(last_error="")
    try:
        client = for_source(source)
        client.deadline = time.monotonic() + FETCH_SECONDS
        snapshot = validate(client.fetch())
    except SourceError as e:
        ImportSource.objects.filter(pk=source.pk).update(last_error=str(e)[:500])
        return
    except Exception as e:
        # the type only: a message can quote the key
        DebugLog.error(message=f"import from {source.name}: {type(e).__name__}")
        ImportSource.objects.filter(pk=source.pk).update(
            last_error=f"unexpected error: {type(e).__name__}"
        )
        return
    ImportSource.objects.filter(pk=source.pk).update(
        snapshot=snapshot, last_fetch=djangotime.now(), last_error=""
    )


@app.task(bind=True)
def fetch_task(self, pk: int) -> str:
    with redis_lock(lock_id(pk), self.app.oid) as acquired:
        if not acquired or runs.open_run(pk):
            return _busy(pk)
        # a file source has no server: it is read by the upload
        if source := ImportSource.objects.filter(pk=pk, from_file=False).first():
            fetch(source)
    return "ok"


@app.task
def import_task(run_id: int) -> str:
    """The import a request asked for; once, however often it is delivered."""
    run = ImportRun.objects.filter(pk=run_id, state=RunState.QUEUED).first()
    if run is None:
        return "not queued"
    with runs.held(run) as acquired:
        if not acquired:
            runs.end(run, RunState.QUEUED, RunState.FAILED, BUSY)
            return "busy"
        if not runs.claim(run):
            return "not queued"
        user = User.objects.filter(username=run.username, is_active=True).first()
        if not (user and has_superuser_rights(user)):
            runs.end(run, RunState.RUNNING, RunState.FAILED, runs.NOT_ALLOWED)
            return "refused"
        # read only now that nothing else writes to it
        source = run.source
        changed = runs.CHANGED if source.last_fetch != run.snapshot_at else ""
        if why := changed or runs.unread(source):
            runs.end(run, RunState.RUNNING, RunState.FAILED, why)
            return "refused"
        try:
            with acting_as(run.username):
                result = engine.run(
                    source, run.parts, run.username, run.activate, runs.Watch(run)
                )
        except Exception as e:
            # the type only: a message can quote what is imported
            why = type(e).__name__
            run.refresh_from_db(fields=["finished"])
            DebugLog.error(
                message=f"import from {source.name}: {why}, finished before it: "
                f"{', '.join(run.finished) or 'nothing'}"
            )
            runs.end(run, RunState.RUNNING, RunState.FAILED, f"unexpected error: {why}")
            return "failed"
        runs.end(
            run,
            RunState.RUNNING,
            RunState.DONE,
            result=result,
            **runs.numbers(result),
        )
    return "ok"


@app.task(bind=True)
def migrate_task(self, pk: int, device_ids: list[int]) -> dict | str:
    with redis_lock(lock_id(pk), self.app.oid) as acquired:
        if not acquired or runs.open_run(pk):
            return _busy(pk)
        source = ImportSource.objects.filter(pk=pk).first()
        if source is None:
            return "gone"
        try:
            return migrate.send(source, device_ids)
        except migrate.MigrateError as e:
            ImportSource.objects.filter(pk=pk).update(last_error=str(e)[:500])
            return str(e)


@app.task(bind=True)
def remove_task(self) -> str:
    """Runs every few minutes; does nothing while no removal waits."""
    # conditional updates: safe without the lock, never held up by a round
    removal.end_stale_claims()
    # two sweeps at once would each fill the free recovery slots
    with redis_lock(RECOVER_LOCK, self.app.oid, ttl=60) as acquired:
        due = removal.recover_due() if acquired else []
    for pk in due:
        try:
            recover_task.delay(pk)
        except Exception as e:
            DebugLog.error(
                message=f"remote-control recovery of {pk}: {type(e).__name__}"
            )
            removal.release(pk)
    # a round of slow answers outlasts the beat interval
    with redis_lock(REMOVE_LOCK, self.app.oid) as acquired:
        if not acquired:
            return "busy"
        waiting = ImportedDevice.objects.filter(remove_state__in=removal.WAITING)
        if not waiting.exists():
            return "idle"
        # the agent table for the serial proof, read once per round
        serials = functools.cache(removal.agent_serials)
        for source in ImportSource.objects.filter(
            pk__in=waiting.values("source_id"), from_file=False
        ):
            try:
                client = for_source(source)
            except SourceError as e:
                ImportSource.objects.filter(pk=source.pk).update(
                    last_error=str(e)[:500]
                )
                continue
            for device in waiting.filter(source=source).select_related("source"):
                # one device that fails never ends the round for the others
                try:
                    removal.step(device, client, serials)
                except Exception as e:
                    why = type(e).__name__
                    DebugLog.error(
                        message=f"removal of the old agent on {device}: {why}"
                    )
        return "ok"


@app.task
def recover_task(pk: int) -> str:
    """One recovery for a device remove_task claimed, see removal.recover_due."""
    # without a claim (a task queued by an older release) nothing is sent
    device = (
        ImportedDevice.objects.filter(pk=pk, recovery_at__isnull=False)
        .select_related("agent")
        .first()
    )
    if device is None:
        return "unclaimed"
    result = removal.recover(device)
    # a row the 7-day cut closed, or another sweep claimed, meanwhile is left
    row = ImportedDevice.objects.filter(
        removal.OPEN_RECOVERY, pk=pk, recovery_at=device.recovery_at
    )
    if not result:
        # not online here: the next sweep looks again
        removal.release(pk)
        return "offline"
    if result.startswith("failed"):
        # the worker is free, the aged claim spaces the retries: due again
        # RECOVERY_RETRY - IN_FLIGHT (about 47 min) after this attempt ended
        row.update(
            recovery=result[:500], recovery_at=djangotime.now() - removal.IN_FLIGHT
        )
    elif result == "ok" and device.recovery != "ok":
        # one confirming pass, see removal.CONFIRM_AGE
        row.update(recovery="ok", recovery_at=djangotime.now() - removal.CONFIRM_AGE)
    else:
        # done, given up or nothing linked: the claim ends
        row.update(recovery=result[:500], recovery_at=None)
    return result
