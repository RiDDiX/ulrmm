# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""The block scrub (contract 4.2) and the file sweep (contract 4.3)."""

import logging
import os
import re
import stat
import time
from datetime import timedelta
from types import SimpleNamespace

from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.db.models import Count, F, OuterRef, Q, Subquery, Sum
from django.utils import timezone

from .blocks import (
    BLOCK,
    CorruptBlock,
    _referenced,
    checked_block,
    report_corrupt_dependency,
    stored,
)
from .models import Image, ImageBlock, StorageKey
from .unlock import Locked, access
from .vault import forget, namespace
from .storage import DESTINATION, UnconfirmedStorage, _private, directory

logger = logging.getLogger(__name__)
# every block of a kept point is read again within TARGET; the scrub takes a
# block once its last read is DUE old, which leaves the rest as slack
TARGET = timedelta(days=30)
DUE = timedelta(days=28)
SCRUB_LOCK = "imaging:scrub:lock"
SCRUB_STATE = "imaging:scrub:state"
SWEEP_STATE = "imaging:filesweep:state"
BATCH = 200
# files of locked keys looked at in one run
LOCKED_FILES = 5000
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
HEX2 = re.compile(r"[0-9a-f]{2}\Z")
# the largest encoded block an upload accepts
BLOCK_FILE_MAX = BLOCK + 65536
FILE_AGE = timedelta(days=2)


def _due(now, skipped, locked, unconfirmed):
    reader = Image.objects.filter(parts__block_id=OuterRef("pk"))
    due = (
        _referenced()
        .filter(Q(checked_at__isnull=True) | Q(checked_at__lt=now - DUE))
        .exclude(pk__in=skipped)
        .exclude(namespace__in=locked)
        # the read follows the store rules of a point that uses the block
        .annotate(
            mode=Subquery(reader.values("network_mode")[:1]),
            compression=Subquery(reader.values("compression")[:1]),
        )
        .order_by(F("checked_at").asc(nulls_first=True), "pk")
    )
    for destination, mode in unconfirmed:
        due = due.exclude(destination=destination, mode=mode)
    return due


def _damaged(block):
    """The corrupt path for a block that failed its read, when it is still
    used: the sweep may have removed it since it was chosen."""
    from .tasks import _notice

    with transaction.atomic():
        row = (
            ImageBlock.objects.select_for_update()
            .filter(pk=block.pk)
            .exclude(namespace__startswith="corrupt/")
            .first()
        )
        if row is None or not row.imagepart_set.exists():
            return False
        report_corrupt_dependency(row)
    _notice(
        f"backup:scrub:{block.pk}",
        "error",
        "Backup integrity check found a damaged block",
        f"Block {block.pk} in {block.destination} failed its read back. The "
        "verified points that use it are marked failed; the next backup of "
        "their devices stores it again.",
    )
    return True


def _read(point, block):
    """None when the block reads back intact, else the damage that retires it
    (blocks.checked_block)."""
    try:
        checked_block(point, block)
        return None
    except (CorruptBlock, FileNotFoundError) as error:
        return error


def _locked():
    """The block namespaces of the zero-knowledge keys nobody has unlocked."""
    found = set()
    for key in StorageKey.objects.filter(mode="zk"):
        try:
            access(key.pk, check=True)
        except Locked:
            found.update(
                namespace(ref)
                for ref in Image.objects.filter(storage_key=key)
                .values_list("domain_ref", flat=True)
                .distinct()
            )
    return found


def _locked_files(locked, after, limit):
    """Without the key only a missing or cut file shows, so this looks at the
    files and reads none. Returns (files, damaged, where the next run goes on)."""
    found = list(
        _referenced()
        .filter(namespace__in=locked, **({"pk__gt": after} if after else {}))
        .annotate(
            mode=Subquery(
                Image.objects.filter(parts__block_id=OuterRef("pk")).values(
                    "network_mode"
                )[:1]
            )
        )
        .order_by("pk")[:LOCKED_FILES]
    )
    corrupt = 0
    away = set()
    for number, block in enumerate(found, 1):
        after = str(block.pk)
        if (block.destination, block.mode) in away:
            continue
        try:
            if not stored(SimpleNamespace(network_mode=block.mode), block):
                corrupt += _damaged(block)
        except OSError:
            # the blocks of another store still get their turn
            logger.warning("Locked backup blocks not checked: storage unavailable")
            away.add((block.destination, block.mode))
        if corrupt >= limit:
            return number, corrupt, after
    return len(found), corrupt, after if len(found) == LOCKED_FILES else None


def scrub(now=None):
    """Reads due blocks back, oldest check first, until the time or byte budget
    of one run is used (contract 4.2). No image row is locked; a later run goes
    on where this one stopped. Returns the run summary, None while another runs."""
    seconds = settings.ULRMM_IMAGING_SCRUB_SECONDS
    budget = settings.ULRMM_IMAGING_SCRUB_BYTES
    limit = max(1, settings.ULRMM_IMAGING_SCRUB_RETIRE_MAX)
    if not cache.add(SCRUB_LOCK, 1, timeout=seconds + 300):
        return None
    readers = {}
    try:
        now = now or timezone.now()
        start = time.monotonic()
        done = {"blocks": 0, "bytes": 0, "corrupt": 0}
        skipped, exhausted, stopped = [], False, False
        locked, unconfirmed = _locked(), set()
        while not (exhausted or stopped):
            batch = list(_due(now, skipped, locked, unconfirmed)[:BATCH])
            if not batch:
                break
            good = []
            for block in batch:
                if time.monotonic() - start >= seconds or done["bytes"] >= budget:
                    exhausted = True
                    break
                if block.namespace in locked:
                    continue
                point = SimpleNamespace(
                    network_mode=block.mode, compression=block.compression
                )
                if block.codec == "v2":
                    if block.namespace not in readers:
                        readers[block.namespace] = Image.objects.filter(
                            parts__block=block
                        ).first()
                    point = readers[block.namespace]
                    if point is None:
                        skipped.append(block.pk)
                        continue
                try:
                    failure = _read(point, block)
                except Locked:
                    # the session ended during the run
                    locked.add(block.namespace)
                    continue
                except UnconfirmedStorage:
                    unconfirmed.add((block.destination, block.mode))
                    # its batch may hold more of them
                    break
                except OSError:
                    # a lost store, disk or sub-mount is not damage of the blocks
                    logger.warning("Backup block scrub stopped: storage unavailable")
                    stopped = True
                    break
                done["bytes"] += block.stored_size
                if failure is None:
                    good.append(block.pk)
                    continue
                done["corrupt"] += _damaged(block)
                if done["corrupt"] >= limit:
                    _too_many(done["corrupt"])
                    stopped = True
                    break
            ImageBlock.objects.filter(pk__in=good).update(checked_at=timezone.now())
            done["blocks"] += len(good)
        state = cache.get(SCRUB_STATE) or {}
        files = 0
        if locked and not stopped:
            files, corrupt, state["locked_after"] = _locked_files(
                locked, state.get("locked_after"), limit - done["corrupt"]
            )
            done["corrupt"] += corrupt
            if done["corrupt"] >= limit:
                _too_many(done["corrupt"])
                stopped = True
        state.update(
            last_run_at=now.isoformat(),
            last_run_blocks=done["blocks"],
            last_run_bytes=done["bytes"],
        )
        if not (exhausted or stopped or skipped or locked or unconfirmed):
            state["cycle_completed_at"] = timezone.now().isoformat()
        state["behind"] = exhausted and _behind(done["bytes"])
        cache.set(SCRUB_STATE, state, None)
        if state["behind"]:
            from .tasks import _notice

            _notice(
                "backup:scrub:behind",
                "warning",
                "Backup integrity check cannot keep up",
                "The hourly block check cannot read every block of the kept points "
                "within 30 days. Raise ULRMM_IMAGING_SCRUB_SECONDS or "
                "ULRMM_IMAGING_SCRUB_BYTES, or use faster storage.",
            )
        from .service import audit

        audit(
            None,
            "imaging",
            f"Scrub checked {done['blocks']} blocks, corrupt {done['corrupt']}, stopped {stopped}. Locked keys, only the files looked at: {files}.",
        )
        return {**done, "exhausted": exhausted, "stopped": stopped}
    finally:
        for reader in readers.values():
            if reader is not None:
                forget(reader)
        cache.delete(SCRUB_LOCK)


def _too_many(count):
    from .tasks import _notice

    logger.error("Backup block scrub stopped after retiring %s blocks", count)
    _notice(
        "backup:scrub:retired",
        "error",
        "Backup integrity check stopped after many damaged blocks",
        f"One run retired {count} blocks and stopped. Check the backup storage "
        "and its mounts before the next hourly run; every retired block fails "
        "the verified points that use it.",
    )


def _behind(read):
    """Whether hourly runs that read `read` bytes each cover the kept blocks
    within the target."""
    total = _referenced().aggregate(total=Sum("stored_size"))["total"] or 0
    return total > read * 24 * TARGET.days


def status(now=None):
    """The integrity panel: counts of the blocks of kept points (contract 4.2)."""
    now = now or timezone.now()
    counts = _referenced().aggregate(
        total=Count("pk"),
        checked=Count("pk", filter=Q(checked_at__gte=now - TARGET)),
        never=Count("pk", filter=Q(checked_at__isnull=True)),
        bytes_24h=Sum("stored_size", filter=Q(checked_at__gte=now - timedelta(days=1))),
    )
    state = cache.get(SCRUB_STATE) or {}
    return {
        "blocks_total": counts["total"],
        "checked_30d": counts["checked"],
        "never_checked": counts["never"],
        "corrupt": ImageBlock.objects.filter(namespace__startswith="corrupt/").count(),
        "bytes_verified_24h": counts["bytes_24h"] or 0,
        "cycle_completed_at": state.get("cycle_completed_at"),
        "last_run_at": state.get("last_run_at"),
        "last_run_blocks": state.get("last_run_blocks"),
        "last_run_bytes": state.get("last_run_bytes"),
        "behind": bool(state.get("behind")),
        "file_sweep": cache.get(SWEEP_STATE),
    }


def _entries(fd):
    with os.scandir(fd) as found:
        return [(e.name, e.stat(follow_symlinks=False)) for e in found]


def _open_dir(parent, name):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        _private(fd)
    except OSError:
        os.close(fd)
        raise
    return fd


def _sweep_dir(fd, cutoff, flat, prefix=""):
    """(removed, unclassified) of one folder of block files. `flat` is the
    destination folder itself, where image files and old block files lie."""
    removed = unclassified = 0
    files = {}
    for name, info in _entries(fd):
        if (
            UUID.fullmatch(name)
            and stat.S_ISREG(info.st_mode)
            and name.replace("-", "").startswith(prefix)
        ):
            files[name] = info
        elif not (flat and HEX2.fullmatch(name) and stat.S_ISDIR(info.st_mode)):
            unclassified += 1
    names = list(files)
    for start in range(0, len(names), 1000):
        chunk = names[start : start + 1000]
        rows = {
            str(pk)
            for pk in ImageBlock.objects.filter(pk__in=chunk).values_list(
                "pk", flat=True
            )
        }
        if flat:
            rows |= {
                str(pk)
                for pk in Image.objects.filter(pk__in=chunk).values_list(
                    "pk", flat=True
                )
            }
        for name in chunk:
            info = files[name]
            if name in rows:
                continue
            # a flat file without any row may be a lost image file
            if flat and info.st_size > BLOCK_FILE_MAX:
                unclassified += 1
                continue
            if info.st_mtime >= cutoff:
                continue
            try:
                os.unlink(name, dir_fd=fd)
                removed += 1
            except FileNotFoundError:
                pass
    return removed, unclassified


def _sweep_destination(folder, cutoff):
    removed, unclassified = _sweep_dir(folder, cutoff, True)
    for first, info in _entries(folder):
        if not (HEX2.fullmatch(first) and stat.S_ISDIR(info.st_mode)):
            continue
        outer = _open_dir(folder, first)
        try:
            for second, sub in _entries(outer):
                if not (HEX2.fullmatch(second) and stat.S_ISDIR(sub.st_mode)):
                    unclassified += 1
                    continue
                inner = _open_dir(outer, second)
                try:
                    r, u = _sweep_dir(inner, cutoff, False, first + second)
                finally:
                    os.close(inner)
                removed += r
                unclassified += u
        finally:
            os.close(outer)
    return removed, unclassified


def sweep_files(now=None):
    """Block files without a row and older than two days, in every destination
    folder and both layouts (contract 4.3). Image files, the marker and every
    file it cannot classify stay; those are counted. Returns (removed,
    unclassified), or None while the store is unavailable."""
    now = now or timezone.now()
    cutoff = (now - FILE_AGE).timestamp()
    removed = unclassified = 0
    try:
        with directory() as root:
            names = [
                name
                for name, info in _entries(root)
                if DESTINATION.fullmatch(name) and stat.S_ISDIR(info.st_mode)
            ]
    except OSError:
        logger.warning("Imaging file sweep skipped: storage unavailable")
        return None
    for name in names:
        try:
            with directory(name) as folder:
                r, u = _sweep_destination(folder, cutoff)
        except OSError as error:
            logger.warning("Imaging file sweep skipped %s: %s", name, error)
            continue
        removed += r
        unclassified += u
    if unclassified:
        logger.warning("Imaging file sweep left %s unknown files", unclassified)
    cache.set(
        SWEEP_STATE,
        {"at": now.isoformat(), "removed": removed, "unclassified": unclassified},
        None,
    )
    return removed, unclassified
