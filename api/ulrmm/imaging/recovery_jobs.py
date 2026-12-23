# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Asynchronous recovery artifacts, isolated from the immutable CAS."""

import base64
import contextlib
import fcntl
import grp
import logging
import os
import posixpath
import stat
import re
import subprocess
import tarfile
import tempfile
import uuid
from datetime import timedelta
from pathlib import Path

from celery import shared_task
from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from . import blocks, browse, integrity, recovery_vm, unlock, vault
from .models import Image, ImageStatus, RecoveryJob
from .service import audit, set_status
from .storage import DamagedFile, free_bytes, image_file, verify

# nginx_conf_text in riddix/scripts/install_lib.sh runs the nginx workers as www-data
WEB_GROUP = "www-data"
UUID = re.compile("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}")
# Jobs that write a plaintext file; one runs at a time across all workers.
BUILDS = ("export", "files", "push")
# Jobs that only read; several may run at once.
CHECKS = ("scrub",)
# Jobs that start a point in a virtual machine; one runs at a time.
BOOTS = ("boot",)
BUILDING = {"stage": "building"}
# The end of a job that waits or works; its result then lives lifetime().
WORKING = timedelta(days=7)
KEEP = {"export": ("ready",), "files": ("ready",), "push": ("queued", "running")}
NO_SPACE = "The recovery folder reached the imaging free-space reserve. Select fewer files or free space."
WAITS = "Waits for a running restore test."
DEAD = "The recovery worker stopped before the job was complete. Start a new job."


def web_gid():
    try:
        return grp.getgrnam(WEB_GROUP).gr_gid
    except KeyError:
        return None


def directory():
    root = Path(settings.ISO_DIR).parent / "recovery"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    browse.require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o022
    )
    gid = web_gid()
    if gid is not None and info.st_gid != gid:
        # Only a member of the nginx group (uWSGI) can hand the folder over.
        with contextlib.suppress(PermissionError):
            os.chown(root, -1, gid, follow_symlinks=False)
            info = root.lstat()
    mode = 0o710 if info.st_gid == gid else 0o700
    if stat.S_IMODE(info.st_mode) != mode:
        root.chmod(mode)
    return root


def artifact(job):
    return directory() / f"{job.id}.export"


def published(job):
    """The finished file of a job, open. nginx reads it through the group:
    0640 with the nginx group in a 0710 folder, nobody else."""
    directory()
    file = os.fdopen(
        os.open(
            artifact(job), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        ),
        "rb",
    )
    try:
        info = os.fstat(file.fileno())
        browse.require(
            stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1
            and info.st_uid == os.geteuid()
            and not stat.S_IMODE(info.st_mode) & 0o137
        )
        if not settings.DEBUG:
            gid = web_gid()
            browse.require(gid is not None, "The nginx group www-data is missing.")
            try:
                if info.st_gid != gid:
                    os.fchown(file.fileno(), -1, gid)
                os.fchmod(file.fileno(), 0o640)
            except PermissionError:
                raise browse.Invalid(
                    "The API service is not in the nginx group www-data."
                ) from None
        return file
    except BaseException:
        file.close()
        raise


def lifetime(operation):
    if operation not in ("export", "files"):
        return timedelta(days=1)
    seconds = getattr(settings, "RECOVERY_EXPORT_TTL_SECONDS", 86400)
    browse.require(
        type(seconds) is int and 1 <= seconds <= 31536000,
        "Invalid recovery export lifetime.",
    )
    return timedelta(seconds=seconds)


def remove_export(job, actor):
    artifact(job).unlink(missing_ok=True)
    job.status, job.result = "expired", {}
    job.expires_at = min(job.expires_at, timezone.now())
    job.save(update_fields=["status", "result", "expires_at"])
    audit(
        job.image.agent,
        actor,
        f"Recovery {job.operation} {job.pk} removed for image {job.image_id}.",
    )


@contextlib.contextmanager
def exclusive(name="builds", shared=False):
    """True while this process holds the lock of a kind of job: builds and starts
    run one at a time, checks share theirs. The kernel releases it when the
    worker dies."""
    fd = os.open(
        directory() / f"{name}.lock",
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        try:
            kind = fcntl.LOCK_SH if shared else fcntl.LOCK_EX | fcntl.LOCK_NB
            fcntl.flock(fd, kind)
            held = True
        except BlockingIOError:
            held = False
        yield held
    finally:
        os.close(fd)


def working():
    return Q(operation__in=("export", "files"), status="running") | Q(
        operation="push", status="preparing", result=BUILDING
    )


def waiting():
    return Q(operation__in=("export", "files"), status="queued") | Q(
        operation="push", status="preparing", result={}
    )


def oldest(jobs):
    return (
        RecoveryJob.objects.filter(jobs, expires_at__gt=timezone.now())
        .order_by("created_at")
        .values_list("pk", flat=True)
        .first()
    )


def dispatch():
    if pk := oldest(waiting()):
        run_recovery.delay(str(pk))


def next_boot():
    """A person waits for a manual start; a scheduled test can wait."""
    queued = Q(operation__in=BOOTS, status="queued")
    scheduled = Q(options__has_key="scheduled")
    return oldest(queued & ~scheduled) or oldest(queued & scheduled)


def dispatch_boot():
    if pk := next_boot():
        run_recovery.delay(str(pk))


def remove_tree(path):
    # shutil.rmtree holds one open file per level and stops at the limit
    subprocess.run(["rm", "-rf", "--one-file-system", "--", str(path)])
    if path.exists():
        logging.getLogger(__name__).error("Could not delete %s", path)


@contextlib.contextmanager
def scratch(job):
    """A private folder for the disk and the files of one test start."""
    if not os.geteuid():
        # only tests run as root; the virtual machine then has another user
        with tempfile.TemporaryDirectory(prefix="boot-", dir="/tmp") as name:
            yield Path(name)
        return
    path = directory() / f"{job.pk}.boot"
    path.mkdir(mode=0o700)
    try:
        yield path
    finally:
        remove_tree(path)


def boot_ended(job, result, shot=None):
    """Hands the end of a start, whatever it was, to the restore tests."""
    from . import restore_tests

    try:
        if job.options.get("scheduled"):
            image = base64.b64decode(shot) if shot else None
            restore_tests.finished(job, result, image)
        else:
            restore_tests.manual(job, result)
    except Exception:
        logging.getLogger(__name__).exception("Result of start %s is lost", job.pk)


def recover_boots(now):
    """No worker runs a start: a running one lost its worker and its folder."""
    with exclusive("boot") as idle:
        if not idle:
            return
        reap(Q(operation__in=BOOTS, status="running"), now)
        for path in directory().glob("*.boot"):
            remove_tree(path)
    dispatch_boot()


def recover_checks(now):
    """No worker runs a check: a running one lost its worker, and one queued
    for a while lost its place when the queue was cleared."""
    with exclusive("checks") as idle:
        if not idle:
            return
        reap(Q(operation__in=CHECKS, status="running"), now)
    pk = oldest(
        Q(
            operation__in=CHECKS,
            status="queued",
            created_at__lt=now - timedelta(minutes=5),
        )
    )
    # a busy worker may take it much later: do not send it every minute
    if pk and cache.add(f"imaging:recheck:{pk}", 1, 3600):
        run_recovery.delay(str(pk))


def requeue_pushes(now):
    """A push the agent took but never fetched: the answer to it got lost."""
    jobs = RecoveryJob.objects.filter(
        operation="push",
        status="running",
        expires_at__gt=now,
        result__claimed__lt=(now - timedelta(minutes=10)).timestamp(),
    )
    for job in jobs.select_related("image__agent"):
        size = {k: v for k, v in job.result.items() if k != "claimed"}
        if jobs.filter(pk=job.pk).update(status="queued", result=size):
            audit(
                job.image.agent,
                "imaging",
                f"Recovery push {job.pk} for {job.image_id} offered again.",
            )


def scrub(point):
    try:
        return check_parts(point)
    finally:
        vault.forget(point)


def refuse(point, reason):
    """A point that failed its check is not offered as verified any longer."""
    from .runs import verify_failed

    with transaction.atomic():
        row = (
            Image.objects.select_for_update()
            .filter(pk=point.pk, status=ImageStatus.VERIFIED)
            .first()
        )
        if row:
            set_status(row, ImageStatus.FAILED, reason)
            if row.agent_id:
                transaction.on_commit(lambda: verify_failed(row.agent_id), robust=True)
    raise browse.Invalid(f"{reason} The point is marked failed.")


def check_parts(point):
    if not point.native:
        if not verify(point):
            # a missing file can be a missing mount: that ends only the job
            with contextlib.suppress(DamagedFile), image_file(point):
                pass
            refuse(point, "Legacy image checksum failed.")
        return dict(status="verified", blocks=1)
    complete = True
    count = 0
    for part in (
        point.parts.select_related("block").order_by("index").iterator(chunk_size=128)
    ):
        try:
            blocks.checked_block(point, part.block)
        except unlock.Locked:
            # Envelope fields, block length and key/domain references have
            # been validated. Claim no authenticity without verifying the tag.
            complete = False
        except (blocks.CorruptBlock, FileNotFoundError):
            # also fails the other points that use the block, and sends the notice
            integrity._damaged(part.block)
            raise browse.Invalid(
                "A block of this point is damaged or missing. The point is marked failed."
            ) from None
        count += 1
    if not count or point.sealed_parts not in (None, count):
        refuse(point, "Blocks of this point are missing.")
    if complete:
        verified, reason = blocks.verify_point(point)
        if not verified:
            refuse(point, reason or "Point seal did not match.")
    return dict(status="verified" if complete else "structure_only", blocks=count)


def write(chunks, dest):
    """Writes chunks into a new private file; stops at the free-space reserve."""
    size = 0
    with recovery_vm.create_private(dest) as out:
        for data in chunks:
            if (
                free_bytes(out.fileno()) - len(data)
                < settings.ULRMM_IMAGING_RESERVE_BYTES
            ):
                raise browse.Invalid(NO_SPACE)
            out.write(data)
            size += len(data)
    return size


def files(src, options, dest):
    """A plain file for one regular file without archive, else tar.gz."""
    with browse.volume(src, options["partition"], wait=True) as fs:
        nodes = [fs.lookup(p) for p in options["paths"]]
        if options.get("archive", True) or len(nodes) > 1 or nodes[0].directory:
            name = "recovery.tar.gz"
            chunks = browse.gzip_stream(browse.archive(src, fs, nodes))
        else:
            name = posixpath.basename(nodes[0].path)
            chunks = browse.contents(src, fs, nodes[0])
        return dict(status="ready", name=name, size=write(chunks, dest))


def unfinished(pk):
    return RecoveryJob.objects.filter(
        pk=pk,
        expires_at__gt=timezone.now(),
        operation__in=[*CHECKS, *BOOTS, *BUILDS],
    )


@shared_task(soft_time_limit=86400, time_limit=86500)
def run_recovery(job_id):
    jobs = unfinished(job_id)
    operation = jobs.values_list("operation", flat=True).first()
    if operation in BUILDS:
        with exclusive() as held:
            if held:
                run(jobs)
        # A job that missed the lock stays waiting; the tick or the next end
        # of a build dispatches it.
        if held:
            dispatch()
    elif operation in BOOTS:
        with exclusive("boot") as held:
            if held:
                run(unfinished(next_boot()))
            elif RecoveryJob.objects.filter(
                operation__in=BOOTS, status="running", options__has_key="scheduled"
            ).exists():
                jobs.filter(status="queued").exclude(
                    options__has_key="scheduled"
                ).update(result={"detail": WAITS})
        if held:
            dispatch_boot()
    elif operation:
        with exclusive("checks", shared=True):
            run(jobs)


def run(jobs):
    job = jobs.first()
    if job is None:
        return
    push = job.operation == "push"
    boot = job.operation in BOOTS
    if push:
        claimed = jobs.filter(status="preparing", result={}).update(result=BUILDING)
    else:
        claimed = jobs.filter(status="queued").update(status="running", result={})
    if not claimed:
        return
    job = RecoveryJob.objects.select_related("image__agent", "image__storage_key").get(
        pk=job.pk
    )
    point = job.image
    result = dict(status="failed")
    pending = None
    keep = timedelta(days=1)
    try:
        keep = lifetime(job.operation)
        browse.require(
            point.status == ImageStatus.VERIFIED, "The point is no longer verified."
        )
        if job.operation == "scrub":
            result = scrub(point)
        elif boot:
            with scratch(job) as folder:
                timeout = job.options.get("timeout")
                result = recovery_vm.verify_boot(point, folder, timeout)
        else:
            with browse.Source(point) as src:
                pending = artifact(job).with_suffix(".partial")
                if job.operation == "export":
                    result = recovery_vm.export(src, job.options["format"], pending)
                else:
                    result = files(src, job.options, pending)
                if result["status"] == "ready":
                    browse.unlocked(point)
                    info = pending.lstat()
                    browse.require(
                        stat.S_ISREG(info.st_mode)
                        and info.st_nlink == 1
                        and stat.S_IMODE(info.st_mode) == 0o600
                    )
                    pending.replace(artifact(job))
    except unlock.Locked:
        result = dict(status="locked", detail="Unlock the key and start a new job.")
    except FileNotFoundError:
        result = dict(
            status="unavailable_host_capability",
            detail="Missing recovery host tools or storage.",
        )
    except browse.Invalid as e:
        result = dict(status="failed", detail=str(e))
    except (
        OSError,
        ValueError,
        blocks.CorruptBlock,
        subprocess.SubprocessError,
        tarfile.TarError,
    ):
        result = dict(status="failed")
        logging.getLogger(__name__).warning("Recovery job %s failed", job.pk)
    finally:
        if pending:
            pending.unlink(missing_ok=True)
        shot = None
        if boot:
            if "result" not in result:
                detail = result.get("detail") or recovery_vm.SERVER_ERROR
                result = recovery_vm.outcome("inconclusive", "server_error", detail)
            if job.options.get("scheduled"):
                # jobs expire; the restore test keeps the picture
                shot = result.pop("screenshot", None)
        status = result["status"]
        if push:
            # the agent takes a finished archive as before
            status = "queued" if status == "ready" else "failed"
            if status == "queued":
                result = dict(size=result["size"])
        current = (
            Q(status="preparing", result=BUILDING) if push else Q(status="running")
        )
        changed = jobs.filter(current, expires_at__gt=timezone.now()).update(
            status=status, result=result, expires_at=timezone.now() + keep
        )
        if boot:
            boot_ended(job, result, shot)
        if not changed:
            result = dict(status="expired")
            if pending:
                artifact(job).unlink(missing_ok=True)
        audit(
            point.agent,
            job.actor,
            f"Recovery {job.operation} {job.pk} for {point.pk}: {result.get('status', status)}.",
        )


def reap(jobs, now):
    """Under the lock of these jobs: one still marked as working lost its worker."""
    for job in RecoveryJob.objects.filter(jobs, expires_at__gt=now).select_related(
        "image__agent"
    ):
        boot = job.operation in BOOTS
        result = (
            recovery_vm.outcome("inconclusive", "interrupted", DEAD)
            if boot
            else dict(status="failed", detail=DEAD)
        )
        if RecoveryJob.objects.filter(jobs, pk=job.pk).update(
            status="failed", result=result
        ):
            if boot:
                boot_ended(job, result)
            for path in (artifact(job), artifact(job).with_suffix(".partial")):
                path.unlink(missing_ok=True)
            audit(
                job.image.agent,
                "imaging",
                f"Recovery {job.operation} {job.pk} for {job.image_id}: worker stopped.",
            )


@transaction.atomic
def collect(path, now, idle):
    if path.suffix == ".partial":
        # Only a running build writes one, and it holds the lock.
        if idle:
            path.unlink(missing_ok=True)
            audit(None, "imaging", f"Removed abandoned recovery file {path.name}.")
        return
    job = (
        RecoveryJob.objects.select_for_update()
        .filter(pk=uuid.UUID(path.stem), operation__in=BUILDS)
        .first()
    )
    if job and job.expires_at > now and job.status in ("running", "preparing"):
        # The worker renames its file just before it reports.
        return
    if job and job.expires_at > now and job.status in KEEP[job.operation]:
        # Tighten pre-upgrade files in place. Never follow a symlink.
        info = path.lstat()
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            if stat.S_IMODE(info.st_mode) & 0o137:
                path.chmod(0o600)
            return
    if job and job.status == "ready":
        remove_export(job, "imaging")
    else:
        path.unlink(missing_ok=True)
        audit(None, "imaging", f"Removed abandoned recovery file {path.name}.")


def purge_recovery():
    from .file_index import SUFFIXES

    now = timezone.now()
    # Also collect unreferenced files after point deletion or worker death.
    root = Path(settings.ISO_DIR).parent / "recovery"
    if root.exists():
        indexes = {}
        with exclusive() as idle:
            if idle:
                reap(working(), now)
            for path in directory().iterdir():
                if not UUID.fullmatch(path.stem):
                    continue
                if path.suffix in SUFFIXES:
                    indexes.setdefault(path.stem, []).append(path)
                    continue
                if path.suffix not in (".partial", ".export"):
                    continue
                try:
                    collect(path, now, idle)
                except FileNotFoundError:
                    continue
                except OSError:
                    logging.getLogger(__name__).error(
                        "Recovery cleanup failed for %s", path.name
                    )
        if idle:
            dispatch()
        existing = {
            str(pk)
            for pk in Image.objects.filter(pk__in=list(indexes)).values_list(
                "pk", flat=True
            )
        }
        for stem, paths in indexes.items():
            if stem not in existing:
                for path in paths:
                    path.unlink(missing_ok=True)
    recover_boots(now)
    recover_checks(now)
    requeue_pushes(now)
    for job in RecoveryJob.objects.filter(
        operation__in=BOOTS,
        options__has_key="scheduled",
        status="queued",
        expires_at__lte=now,
    ):
        detail = "No recovery worker was free for this test."
        boot_ended(job, recovery_vm.outcome("inconclusive", "interrupted", detail))
    RecoveryJob.objects.filter(expires_at__lte=now).exclude(status="expired").update(
        status="expired", ticket="", result={}
    )
    RecoveryJob.objects.filter(expires_at__lt=now - timedelta(days=30)).delete()
