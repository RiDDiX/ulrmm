# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Record index of a file point, scanned instead of every tar header.

A record holds name, kind, mode, size, mtime, uid, gid, data offset, attributes
and hardlink target. The cache file is a chain of compressed AES-GCM chunks
under a key derived from the point's domain key. The build checks names only
through keyed digests in a private SQLite file, so no file name of a point
reaches the disk in plain text and memory stays bounded."""

import fcntl
import hashlib
import hmac
import json
import logging
import os
import sqlite3
import secrets
import struct
import tarfile
import zlib

from celery import shared_task
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.core.cache import cache

from . import blocks, vault
from .browse import Invalid, Pending, Source, partitions, require, safe, unlocked
from .recovery_vm import create_private

logger = logging.getLogger(__name__)
CAP = 5_000_000
# smaller sources build in the request, larger ones in a worker
INLINE = 256 << 20
SUFFIXES = (".index", ".ipart", ".idb", ".ilock")
LABEL = b"ulrmm.imaging.file-index/"
QUEUED = "imaging:file-index:"
REFUSED = "imaging:file-index-refused:"
CHUNK_RECORDS = 8192
CHUNK_BYTES = 1 << 20
FRAME_MAX = 32 << 20
HEADER_MAX = 8 << 20
IMPLICIT, DIRECTORY, FILE, LINK, HARD = range(5)
EXCESSIVE = "Unsupported or excessive archive metadata."
ATTRS = ("ULRMM.security", "ULRMM.attributes", "ULRMM.creation", "atime")


def derive(point):
    """(AES-GCM of the chunks, key of the name digests). Wipe the second."""
    if point.domain_ref:
        dedup, dek = vault.keys(point, "file index")
        vault.wipe(dedup)
    else:
        # Points without a domain key keep plain blocks; this authenticates the cache.
        dek = bytearray(hashlib.sha256(settings.SECRET_KEY.encode()).digest())
    try:
        base = bytearray(hmac.digest(dek, LABEL + point.pk.bytes, "sha256"))
    finally:
        vault.wipe(dek)
    try:
        return AESGCM(base), bytearray(hmac.digest(base, b"names", "sha256"))
    finally:
        vault.wipe(base)


def aad(point, number, last):
    return LABEL + point.pk.bytes + struct.pack(">Q?", number, last)


class Writer:
    def __init__(self, out, aead, point):
        self.out, self.aead, self.point = out, aead, point
        self.batch, self.size, self.number = [], 0, 0

    def add(self, record):
        # A full batch waits for the next record, so only the end is "last".
        if len(self.batch) >= CHUNK_RECORDS or self.size >= CHUNK_BYTES:
            self.flush(False)
        self.batch.append(record)
        attrs = sum(len(k) + len(v) for k, v in record[8].items())
        self.size += 64 + len(record[0]) + attrs

    def flush(self, last):
        nonce = secrets.token_bytes(12)
        data = zlib.compress(json.dumps(self.batch, separators=(",", ":")).encode())
        sealed = self.aead.encrypt(nonce, data, aad(self.point, self.number, last))
        self.out.write(struct.pack(">I", 12 + len(sealed)) + nonce + sealed)
        self.batch, self.size = [], 0
        self.number += 1


class Member(tarfile.TarInfo):
    """tarfile reads the header of a long name or of attributes whole, whatever
    size it claims."""

    def _proc_member(self, tar):
        long = (
            tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
            tarfile.XHDTYPE,
            tarfile.XGLTYPE,
            tarfile.SOLARIS_XHDTYPE,
        )
        require(self.type not in long or self.size <= HEADER_MAX, EXCESSIVE)
        return super()._proc_member(tar)


def members(src):
    src.seek(0)
    with tarfile.open(fileobj=src, mode="r:", tarinfo=Member) as tf:
        for info in tf:
            tf.members.clear()
            name = info.name.rstrip("/")
            if name in ("", "."):
                continue
            if name.startswith("./"):
                name = name[2:]
            safe(name)
            require(
                0 <= info.size <= src.size - info.offset_data
                and not info.sparse
                and sum(len(k) + len(v) for k, v in info.pax_headers.items())
                <= 1 << 20,
                EXCESSIVE,
            )
            yield name, info


def linked(info):
    return (
        not (info.isdir() or info.isfile() or info.islnk())
        or "ULRMM.reparse" in info.pax_headers
    )


def parents(name):
    parts = name.split("/")
    return ["/".join(parts[:i]) for i in range(1, len(parts))]


def build(src, folder, path):
    point = src.point
    stem = str(point.pk)
    temp, part = folder / f"{stem}.idb", folder / f"{stem}.ipart"
    aead, names = derive(point)
    db = None
    try:
        for leftover in (temp, part):
            leftover.unlink(missing_ok=True)
        create_private(temp).close()
        db = sqlite3.connect(temp, isolation_level=None)
        db.executescript(
            "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-65536;"
            "CREATE TABLE n (h INTEGER PRIMARY KEY, kind INTEGER NOT NULL,"
            " ref INTEGER, size INTEGER, emitted INTEGER NOT NULL DEFAULT 0);"
            # one transaction: pages go to disk only when the cache spills
            "BEGIN;"
        )

        def key(name):
            digest = hmac.digest(
                names, name.encode("utf-8", "surrogateescape"), "sha256"
            )
            return int.from_bytes(digest[:8], "big", signed=True)

        def get(h):
            return db.execute(
                "SELECT kind, ref, size, emitted FROM n WHERE h = ?", (h,)
            ).fetchone()

        def insert(h, kind, ref=None, size=None):
            nonlocal count
            count += 1
            require(count <= CAP, EXCESSIVE)
            db.execute(
                "INSERT INTO n (h, kind, ref, size) VALUES (?, ?, ?, ?)",
                (h, kind, ref, size),
            )

        # Pass 1: kinds by keyed digest. A file as parent and hardlinks to
        # anything but an earlier regular file are refused. Of two files with
        # one name the later counts, as in tar: the Linux agent appends a file
        # again that changed while it was read. Other duplicates are refused.
        count = 0
        folders = set()
        for name, info in members(src):
            h = key(name)
            row = get(h)
            if linked(info):
                if row is None:
                    insert(h, LINK)
                else:
                    db.execute("UPDATE n SET kind = ? WHERE h = ?", (LINK, h))
                continue
            for parent in parents(name):
                if parent not in folders:
                    above = get(key(parent))
                    if above is None:
                        insert(key(parent), IMPLICIT)
                    require(above is None or above[0] not in (FILE, HARD))
                    if len(folders) > 4096:
                        folders.clear()
                    folders.add(parent)
            if info.isdir():
                require(row is None or row[0] not in (FILE, HARD))
                if row is None:
                    insert(h, DIRECTORY)
                elif row[0] == IMPLICIT:
                    db.execute("UPDATE n SET kind = ? WHERE h = ?", (DIRECTORY, h))
                continue
            kind, ref, size = FILE, info.offset_data, info.size
            if info.islnk():
                # a link keeps the key of its file, which may come again later
                ref = key(safe(info.linkname))
                original = get(ref)
                require(original and original[0] in (FILE, HARD))
                if original[0] == HARD:
                    ref = original[1]
                kind, size = HARD, None
            if row is None:
                insert(h, kind, ref, size)
            elif row[0] == kind == FILE:
                db.execute("UPDATE n SET ref = ?, size = ? WHERE h = ?", (ref, size, h))
            else:
                require(row[0] == LINK)

        # Pass 2: records in archive order without links and what lies below
        # them; an implicit directory comes once, before its first entry.
        open_dirs = {}
        with create_private(part) as out:
            writer = Writer(out, aead, point)
            for name, info in members(src):
                if linked(info):
                    continue
                h = key(name)
                row = get(h)
                if row[0] == LINK or not all(
                    folder_open(parent, key, get, db, writer, open_dirs)
                    for parent in parents(name)
                ):
                    continue
                if info.islnk():
                    row = get(row[1])
                elif row[0] == FILE and row[1] != info.offset_data:
                    continue
                attrs = {
                    k: v
                    for k, v in info.pax_headers.items()
                    if k.startswith("SCHILY.xattr.") or k in ATTRS
                }
                meta = (info.mode & 0o777, row[2] or 0, int(info.mtime))
                ids = (info.uid, info.gid, row[1] or 0, attrs)
                if info.isdir():
                    if row[3]:
                        continue
                    db.execute("UPDATE n SET emitted = 1 WHERE h = ?", (h,))
                    writer.add([name, "d", meta[0], 0, meta[2], *ids[:2], 0, attrs, ""])
                else:
                    kind, target = ("h", info.linkname) if info.islnk() else ("f", "")
                    writer.add([name, kind, *meta, *ids, target])
            writer.flush(True)
        os.replace(part, path)
    finally:
        vault.wipe(names)
        if db is not None:
            # without a journal, end the transaction by commit, never rollback
            db.commit()
            db.close()
        for leftover in (temp, part):
            leftover.unlink(missing_ok=True)


def folder_open(parent, key, get, db, writer, seen):
    """Whether entries below parent are visible; emits an implicit directory once."""
    if parent not in seen:
        h = key(parent)
        kind, _, _, emitted = get(h)
        if kind == IMPLICIT and not emitted:
            writer.add([parent, "d", 0o755, 0, 0, 0, 0, 0, {}, ""])
            db.execute("UPDATE n SET emitted = 1 WHERE h = ?", (h,))
        if len(seen) > 4096:
            seen.clear()
        seen[parent] = kind != LINK
    return seen[parent]


def ensure(src, wait=False):
    """The index path. Builds a small point here, a larger one in a worker."""
    from .recovery_jobs import directory

    folder = directory()
    pk = str(src.point.pk)
    path = folder / f"{pk}.index"
    if path.exists():
        return path
    if not wait and src.size > INLINE:
        if detail := cache.get(REFUSED + pk):
            raise Invalid(detail)
        if cache.add(QUEUED + pk, 1, 3600):
            build_index.delay(pk)
        raise Pending
    fd = os.open(
        folder / f"{pk}.ilock",
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            raise Pending from None
        if not path.exists():
            build(src, folder, path)
        return path
    finally:
        os.close(fd)


class Index:
    def __init__(self, src, wait=False):
        self.point = src.point
        self.path = ensure(src, wait)
        self.aead, names = derive(self.point)
        vault.wipe(names)

    def records(self):
        """Every record, one authenticated chunk at a time. A damaged cache
        is removed, so the next request builds it again."""
        try:
            with open(
                os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb"
            ) as file:
                end = os.fstat(file.fileno()).st_size
                number = 0
                while True:
                    head = file.read(4)
                    n = struct.unpack(">I", head)[0] if len(head) == 4 else 0
                    if not 28 <= n <= FRAME_MAX:
                        raise InvalidTag
                    body = file.read(n)
                    last = file.tell() == end
                    unlocked(self.point)
                    data = self.aead.decrypt(
                        body[:12], body[12:], aad(self.point, number, last)
                    )
                    yield from json.loads(zlib.decompress(data))
                    if last:
                        return
                    number += 1
        except (InvalidTag, zlib.error, ValueError):
            self.path.unlink(missing_ok=True)
            raise blocks.CorruptBlock from None


@shared_task(soft_time_limit=86400, time_limit=86500)
def build_index(image_id):
    from .models import Image, ImageStatus

    try:
        point = (
            Image.objects.select_related("agent", "storage_key")
            .filter(pk=image_id, status=ImageStatus.VERIFIED)
            .first()
        )
        if point:
            with Source(point) as src:
                if partitions(src)[0].get("format") == "pax":
                    ensure(src, wait=True)
    except Invalid as exc:
        # the requests show why instead of queueing the same build again
        cache.set(REFUSED + str(image_id), str(exc), 3600)
    except Exception as exc:
        # The index is a cache; the point stays as verified as it was.
        logger.warning(
            "File index of image %s not built: %s", image_id, type(exc).__name__
        )
    finally:
        cache.delete(QUEUED + str(image_id))
