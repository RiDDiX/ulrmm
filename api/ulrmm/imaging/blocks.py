# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import _hashlib
import ctypes
import errno
import gzip
import hashlib
import hmac
import io
import os
import re
import socket
import time
import zlib

import zstandard
from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.db.models import Exists, OuterRef
from django.http import HttpResponse
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from .models import (
    CAPTURE_METHOD,
    LINUX_FILES_METHOD,
    NATIVE_RECEIVING_REASON,
    SPARSE_METHODS,
    STREAM_METHODS,
    WINDOWS_VSS_METHOD,
    DeviceBackupState,
    Image,
    ImageBlock,
    ImagePart,
    ImageStatus,
    Profile,
    StorageTarget,
)
from .service import audit, set_status
from .storage import (
    NO_SPACE,
    OTHER_STORE,
    QUOTA_FULL,
    DamagedFile,
    StoreUnavailable,
    _holds,
    directory,
    image_file,
    read_twice,
    remove_image_file,
    sync_file,
)

BLOCK = 2 * 1024**2
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
PARTS_MAX = 512
PARTS_BODY_MAX = 128 * 1024
BATCH_GAP = "Batch entries must continue at the committed block."
SHORT_END = "The capture already ended with a short block."
REPORT = {"entries", "changed", "vanished", "skipped", "reappended", "padding_bytes"}
MEMBER_CAPS = {"layout": 1024**2, "filecheck": 1024**2, "report": 256 * 1024}
LOCATIONS = "The stream member locations are invalid."
SEAL_V2 = b"ulrmm-seal-2\n"
PARTS_PAGE = 2048
# a page of an encrypted point decrypts every block; the restore helper waits 60 s
DECRYPTED_PAGE = 64
# one decoder per process: every frame is checked against the caps first
ZSTD = zstandard.ZstdDecompressor(max_window_size=BLOCK)
INGEST_TTL = 600
INGEST_TYP = "ulrmm-ingest"
INGEST_UP = "imaging:ingest-up:"


class CorruptBlock(ValueError):
    pass


def _zstd(data, size):
    """Exactly one frame within the block caps, decoded to at most `size` bytes."""
    frame = zstandard.get_frame_parameters(data)
    known = frame.content_size != zstandard.CONTENTSIZE_UNKNOWN
    if frame.window_size > BLOCK or (known and not 1 <= frame.content_size <= size):
        raise CorruptBlock
    return ZSTD.decompress(data, max_output_size=size, allow_extra_data=False)


def decode(data, codec, size, digest, dedup_key=None):
    try:
        if codec == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as file:
                data = file.read(size + 1)
        elif codec == "zstd":
            data = _zstd(data, size)
    except (EOFError, OSError, zlib.error, zstandard.ZstdError) as error:
        raise CorruptBlock from error
    actual = (
        hmac.digest(dedup_key, data, "sha256").hex()
        if dedup_key
        else hashlib.sha256(data).hexdigest()
    )
    if len(data) != size or not hmac.compare_digest(actual, digest):
        raise CorruptBlock
    return data


def load_block(image, block):
    block.network_mode = image.network_mode

    def read():
        with image_file(block) as file:
            return file.read(block.stored_size + 1)

    try:
        data = read_twice(read)
    except DamagedFile as error:
        raise CorruptBlock from error
    if len(data) != block.stored_size:
        raise CorruptBlock
    if block.codec == "v2":
        from .vault import open_chunk

        return open_chunk(image, block, data)
    if getattr(image, "domain_ref", None):
        raise CorruptBlock
    return decode(data, block.codec or image.compression, block.size, block.digest)


def _referenced():
    return ImageBlock.objects.exclude(namespace__startswith="corrupt/").filter(
        Exists(ImagePart.objects.filter(block_id=OuterRef("pk")))
    )


def store_holds(block):
    """Whether the destination of a missing block file is still the store: it
    holds one of the newest other blocks stored there. A sub-mount that went
    away leaves an empty folder, which is no damage of the blocks. Every path
    asks before a missing file retires its block."""
    others = list(
        _referenced()
        .filter(destination=block.destination)
        .exclude(pk=block.pk)
        .order_by("-created_at")
        .values_list("pk", "stored_size")[:3]
    )
    if not others:
        return True
    try:
        with directory(
            block.destination, internal=block.network_mode == "internal"
        ) as folder:
            path = f"/proc/self/fd/{folder}"
            return any(_holds(path, str(pk), size, True) for pk, size in others)
    except OSError:
        return False


def checked_block(image, block):
    """load_block before a failure retires the block: the failure must repeat
    on a second read, and a missing file counts only while store_holds, else
    StoreUnavailable and nothing is retired. The caller retires the block on
    CorruptBlock or FileNotFoundError."""
    try:
        return load_block(image, block)
    except (CorruptBlock, FileNotFoundError):
        pass
    try:
        return load_block(image, block)
    except FileNotFoundError:
        if not store_holds(block):
            raise StoreUnavailable(OTHER_STORE) from None
        raise


def stored(image, block):
    block.network_mode = image.network_mode
    try:
        with image_file(block) as file:
            return os.fstat(file.fileno()).st_size == block.stored_size
    except DamagedFile:
        return False
    except FileNotFoundError:
        if not store_holds(block):
            raise StoreUnavailable(OTHER_STORE) from None
        return False


def report_corrupt_dependency(block):
    # Keep all historical manifests and blob files immutable. A future verified
    # upload gets a new file, even when the digest is identical.
    block.namespace = "corrupt/" + str(block.pk)
    ImageBlock.objects.filter(pk=block.pk).update(namespace=block.namespace)

    # Other restores may hold their own image locks. Update their status after
    # releasing this transaction rather than acquiring those locks in reverse order.
    def invalidate():
        from .runs import success_lost

        lost = Image.objects.filter(
            parts__block_id=block.pk, status=ImageStatus.VERIFIED
        )
        agents = set(lost.values_list("agent_id", flat=True))
        lost.update(
            status=ImageStatus.FAILED,
            reason="A required backup block is missing or corrupt.",
            updated_at=timezone.now(),
        )
        success_lost(agents)

    transaction.on_commit(invalidate, robust=True)


def u64(value):
    return value.to_bytes(8, "big")


def seal_start(raw_size, count):
    """The first bytes of the seal digest of a sparse point; u64(index) + raw
    block id per part follow."""
    return SEAL_V2 + u64(raw_size) + u64(count)


class Sha256:
    """SHA-256 whose state can be kept, which hashlib does not offer. The
    state is OpenSSL's SHA256_CTX, 112 bytes since the first version."""

    lib = ctypes.CDLL(_hashlib.__file__)

    def __init__(self, state=None):
        self.ctx = ctypes.create_string_buffer(state or bytes(112), 112)
        if state is None:
            self.lib.SHA256_Init(self.ctx)

    def update(self, data):
        self.lib.SHA256_Update(self.ctx, bytes(data), ctypes.c_size_t(len(data)))

    def hexdigest(self):
        out = ctypes.create_string_buffer(32)
        self.lib.SHA256_Final(out, Sha256(self.ctx.raw).ctx)
        return out.raw.hex()


class Check:
    """How far the full check of a sealed point got. A key session is shorter
    than the check of a large point, and a worker can stop: the next run goes
    on after the last kept block."""

    KEEP = 7 * 86400
    # blocks between two saves, 1 GiB
    EVERY = 512

    def __init__(self, image, start=b""):
        self.key = f"imaging:verify:{image.pk}"
        # another seal is another check
        self.seal = (image.raw_sha256, image.raw_size, image.size, image.sealed_parts)
        self.index, self.total, self.stored, self.count = -1, 0, 0, 0
        self.digest = Sha256()
        self.digest.update(start)
        kept = cache.get(self.key)
        if (
            kept
            and kept["seal"] == self.seal
            # a block found damaged since then fails the point as before
            and not image.parts.filter(
                index__lte=kept["at"][0], block__namespace__startswith="corrupt/"
            ).exists()
        ):
            self.index, self.total, self.stored, self.count = kept["at"]
            self.digest = Sha256(kept["state"])

    def parts(self, image):
        return (
            image.parts.select_related("block")
            .filter(index__gt=self.index)
            .order_by("index")
            .iterator(chunk_size=256)
        )

    def add(self, part, hashed):
        self.digest.update(hashed)
        self.index = part.index
        self.total += part.block.size
        self.stored += part.block.stored_size
        self.count += 1
        if not self.count % self.EVERY:
            self.save()

    def save(self):
        at = (self.index, self.total, self.stored, self.count)
        cache.set(
            self.key, dict(seal=self.seal, at=at, state=self.digest.ctx.raw), self.KEEP
        )


def verify_point(image, read=None):
    """(ok, reason or None) of the full check of a native point; `read` gets
    the ids of the blocks read back intact. An OSError, so also a locked key,
    keeps the progress for the next call."""
    read = [] if read is None else read
    sparse = image.native["method"] in SPARSE_METHODS
    if sparse:
        if image.raw_size is None or image.sealed_parts is None:
            return False, None
        check = Check(image, seal_start(image.raw_size, image.sealed_parts))
    else:
        check = Check(image)
    try:
        result = (_verify_sparse if sparse else _verify_stream)(image, check, read)
    except OSError:
        check.save()
        raise
    cache.delete(check.key)
    return result


def _verify_stream(image, check, read):
    # the files method seals the digest over the block digests in order
    files = image.native["method"] == LINUX_FILES_METHOD
    for part in check.parts(image):
        if part.index != check.count or check.total != check.count * BLOCK:
            return False, None
        try:
            data = checked_block(image, part.block)
        except (CorruptBlock, FileNotFoundError):
            report_corrupt_dependency(part.block)
            return False, None
        read.append(part.block.pk)
        check.add(part, hashlib.sha256(data).digest() if files else data)
    return (
        check.count > 0
        and check.total == image.raw_size
        and check.stored == image.size
        and check.digest.hexdigest() == image.raw_sha256
    ), None


def _verify_sparse(image, check, read):
    raw_size, sealed = image.raw_size, image.sealed_parts
    for part in check.parts(image):
        start, size = part.index * BLOCK, part.block.size
        # a short block only at the very end; gaps between blocks are zeros
        if (
            part.index <= check.index
            or start + size > raw_size
            or (size != BLOCK and start + size != raw_size)
        ):
            return False, None
        try:
            data = checked_block(image, part.block)
        except (CorruptBlock, FileNotFoundError):
            report_corrupt_dependency(part.block)
            return False, None
        read.append(part.block.pk)
        check.add(part, u64(part.index) + hashlib.sha256(data).digest())
    if not (
        check.count > 0
        and check.count == sealed
        and check.stored == image.size
        and check.digest.hexdigest() == image.raw_sha256
    ):
        return False, None
    if image.native["method"] == WINDOWS_VSS_METHOD:
        from .windows import check_point

        return check_point(image)
    return True, None


def _complete(image):
    """A missing row of a sealed sparse point is a gap only while every sealed part is stored."""
    return (
        (image.native or {}).get("method") in SPARSE_METHODS
        and image.sealed_parts is not None
        and image.parts.count() == image.sealed_parts
    )


def read_range(image, offset, length, last=None):
    """Bytes [offset, offset + length) of a point's raw stream with one indexed
    query; gaps read as zeros, every block decoded and checked against its id.
    `last` keeps the last decoded block between calls."""
    if offset < 0 or length < 0 or offset + length > (image.raw_size or 0):
        raise CorruptBlock
    if not length:
        return b""
    first, end = offset // BLOCK, (offset + length - 1) // BLOCK
    blocks = {
        p.index: p.block
        for p in image.parts.select_related("block").filter(
            index__gte=first, index__lte=end
        )
    }
    complete = None
    out = bytearray()
    for index in range(first, end + 1):
        if last is not None and last.get("index") == index:
            data = last["data"]
        elif index in blocks:
            try:
                data = checked_block(image, blocks[index])
            except (CorruptBlock, FileNotFoundError):
                report_corrupt_dependency(blocks[index])
                raise CorruptBlock from None
        else:
            if complete is None:
                complete = _complete(image)
            if not complete:
                raise CorruptBlock
            data = bytes(min(BLOCK, image.raw_size - index * BLOCK))
        if last is not None:
            last.update(index=index, data=data)
        base = index * BLOCK
        out += data[max(offset - base, 0) : offset + length - base]
    if len(out) != length:
        raise CorruptBlock
    return bytes(out)


def _refused(image, index, size):
    """The bounds of one block entry; a refusal of the source size ends the point."""
    if not 0 < size <= BLOCK or index * BLOCK + size > settings.ULRMM_IMAGING_MAX_BYTES:
        raise ValidationError("Block exceeds the image size limit.")
    # Restarted maps keep new_bytes, so the second bound also holds across begin.
    approved = image.native["size"]
    limit = image.native.get("stream_limit") or approved
    if (
        image.native["method"] not in STREAM_METHODS and index * BLOCK + size > approved
    ) or image.new_bytes > 2 * limit:
        # A refused part stays refused on every retry; end the point so the
        # next scheduled run can start a fresh one.
        image.parts.all().delete()
        set_status(
            image, ImageStatus.FAILED, "Upload exceeded the approved source size."
        )
        audit(image.agent, "imaging", f"Image {image.id} failed: {image.reason}")
        return Response({"detail": image.reason}, status=400)
    return None


def _namespace(image):
    if getattr(image, "domain_ref", None):
        from .vault import namespace

        return namespace(image.domain_ref)
    # A namespace cannot be probed across devices, destinations or routes. The
    # codec is stored per block, so a compression change keeps the dedup.
    scope = (image.agent_id, image.destination, image.network_mode)
    return hashlib.sha256(repr(scope).encode()).hexdigest()


def _over_quota(image):
    """The claim-time quotas of the device and its target, with this point's new
    bytes added; the point waits like on a full disk until a quota is raised."""
    effective = (
        Profile.objects.filter(agent_id=image.agent_id)
        .values_list("effective", flat=True)
        .first()
    ) or {}
    quota = effective.get("quota_bytes") or 0
    if quota:
        usage = (
            DeviceBackupState.objects.filter(agent_id=image.agent_id)
            .values_list("usage", flat=True)
            .first()
        ) or {}
        if usage.get(str(image.target_id), 0) + image.new_bytes > quota:
            return True
    target = (
        image.target_id and StorageTarget.objects.filter(pk=image.target_id).first()
    )
    return bool(
        target
        and target.quota_bytes
        and target.used_bytes + image.new_bytes > target.quota_bytes
    )


def _quota_full(image):
    set_status(image, ImageStatus.UPLOADING, QUOTA_FULL)
    return Response({"detail": image.reason, "reason": "QUOTA"}, status=507)


def _limit(name, low, high):
    return min(max(int(getattr(settings, name)), low), high)


def _listening(address):
    try:
        path = address.removeprefix("unix:")
        if path != address:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(1)
                sock.connect(path)
        else:
            host, _, port = address.rpartition(":")
            socket.create_connection(
                (host.strip("[]") or "localhost", int(port)), timeout=1
            ).close()
        return True
    except (OSError, ValueError):
        return False


def ingest_up():
    """Whether nats-api takes connections, probed at most every 30 s; any failure
    reads as down, so agents keep the serial upload instead of retrying 502s."""
    try:
        address = (
            settings.ULRMM_IMAGING_INGEST_PROBE or settings.ULRMM_IMAGING_INGEST_LISTEN
        )
        key = INGEST_UP + hashlib.sha256(address.encode()).hexdigest()[:16]
        up = cache.get(key)
        if up is None:
            up = _listening(address)
            cache.set(key, up, 30)
        return up
    except Exception:
        return False


def ingest(request, grant, image):
    """POST ingest/: a token for the block uploads to nats-api (contract 2.3).
    404 keeps the agent on the serial path."""
    if request.method != "POST":
        return Response(status=405)
    if (
        not image.native
        or image.network_mode == "internal"
        or not settings.ULRMM_IMAGING_INGEST_LISTEN
        or not settings.ENROLL_SIGNING_KEY
        or not ingest_up()
    ):
        return Response(status=404)
    # nats-api takes blocks only while uploading; the agent asks after begin/
    if image.status != ImageStatus.UPLOADING:
        return Response(status=409)
    from deploy.signing import mint
    from .vault import staging

    from .service import origin

    now = int(time.time())
    expires = now + INGEST_TTL
    limit = image.native.get("stream_limit") or image.native["size"]
    token = mint(
        {
            "tid": str(grant.pk),
            "img": str(image.pk),
            "ns": staging(image) if image.domain_ref else _namespace(image),
            **(
                {
                    "domain": image.domain_ref.hex,
                    "batch": image.protection["sync_mode"] == "checkpoint_batch",
                }
                if image.domain_ref
                else {}
            ),
            "dst": image.destination,
            # the bound of _refused
            "max": 2 * limit,
            "iat": now,
            "exp": expires,
        },
        typ=INGEST_TYP,
    )
    response = Response(
        {
            "url": f"{origin(image.network_mode)}/imaging/ingest/{grant.pk}/",
            "token": token,
            "expires": expires,
            # the ingest handler takes at most 8 uploads of a transfer at once
            "streams": _limit("ULRMM_IMAGING_INGEST_STREAMS", 1, 8),
            "window": _limit("ULRMM_IMAGING_INGEST_WINDOW", 4, 256),
            "lookup": _limit("ULRMM_IMAGING_INGEST_LOOKUP", 16, 512),
        }
    )
    response["Cache-Control"] = "no-store"
    return response


def admit(request, image):
    """(entries of a parts/ body, None), or (None, the refusal). A refusal by
    size or quota is stored on the point."""
    length = str(request.META.get("CONTENT_LENGTH") or "")
    if not re.fullmatch(r"[0-9]{1,9}", length) or int(length) > PARTS_BODY_MAX:
        return None, Response(
            {"detail": "A batch body is at most 128 KiB."}, status=413
        )
    entries = request.data.get("parts") if isinstance(request.data, dict) else None
    if (
        not isinstance(entries, list)
        or not 0 < len(entries) <= PARTS_MAX
        or not all(
            isinstance(e, dict)
            and set(e) == {"i", "size", "id"}
            and type(e["i"]) is int
            and type(e["size"]) is int
            and 0 <= e["i"] < 10**9
            and isinstance(e["id"], str)
            and DIGEST.fullmatch(e["id"])
            for e in entries
        )
    ):
        raise ValidationError("Send 1-512 entries of block index, length and SHA-256.")
    sparse = image.native["method"] in SPARSE_METHODS
    if sparse:
        if any(b["i"] <= a["i"] for a, b in zip(entries, entries[1:])):
            raise ValidationError("Batch indices must rise.")
        if image.offset % BLOCK:
            return None, _moved(image, SHORT_END)
        if entries[0]["i"] * BLOCK < image.offset:
            return None, _moved(image, BATCH_GAP)
    else:
        if any(b["i"] != a["i"] + 1 for a, b in zip(entries, entries[1:])):
            raise ValidationError(BATCH_GAP)
        if entries[0]["i"] != image.offset // BLOCK:
            return None, _moved(image, BATCH_GAP)
    for e in entries:
        refused = _refused(image, e["i"], e["size"])
        if refused:
            return None, refused
    if _over_quota(image):
        return None, _quota_full(image)
    return entries, None


def _moved(image, detail):
    return Response({"detail": detail, "offset": image.offset}, status=409)


def append_parts(request, image):
    """POST parts/: attach known blocks in order until the first unknown one
    (contract 5.6.2)."""
    entries, refused = admit(request, image)
    if refused:
        return refused
    return attach(image, entries)


def attach(image, entries):
    sparse = image.native["method"] in SPARSE_METHODS
    namespace = _namespace(image)
    # one query for the whole batch, so a repeated id costs nothing more
    known = {
        b.digest: b
        for b in ImageBlock.objects.select_for_update()
        .filter(namespace=namespace, digest__in={e["id"] for e in entries})
        .order_by("pk")
    }
    present = {}
    attached = []
    for e in entries:
        block = known.get(e["id"])
        if block is None or (
            # a sparse capture skips zero blocks and ends at its first short one
            e["i"] * BLOCK < image.offset or image.offset % BLOCK
            if sparse
            else e["i"] * BLOCK != image.offset
        ):
            break
        if block.size != e["size"]:
            raise ValidationError("Block length differs.")
        if block.pk not in present:
            try:
                present[block.pk] = stored(image, block)
            except StoreUnavailable:
                set_status(image, ImageStatus.UPLOADING, OTHER_STORE)
                return Response({"detail": image.reason}, status=503)
            if not present[block.pk]:
                report_corrupt_dependency(block)
        if not present[block.pk]:
            break
        attached.append(ImagePart(image=image, index=e["i"], block=block))
        image.offset = e["i"] * BLOCK + e["size"]
        image.size = (image.size or 0) + block.stored_size
    if attached:
        ImagePart.objects.bulk_create(attached)
        image.reason = NATIVE_RECEIVING_REASON
        image.updated_at = timezone.now()
        image.save(update_fields=["offset", "size", "reason", "updated_at"])
    done = {p.index for p in attached}
    return Response(
        {
            "attached": len(attached),
            "missing": [e["i"] for e in entries if e["i"] not in done],
            "offset": image.offset,
            # the blocks to upload: not in the namespace or found damaged here
            "unknown": [
                e["i"]
                for e in entries
                if e["id"] not in known or present.get(known[e["id"]].pk) is False
            ],
        }
    )


def append_part(request, image, run_id=None):
    index = request.query_params.get("i", "")
    size = request.query_params.get("size", "")
    digest = request.query_params.get("sha256", "")
    if not (
        re.fullmatch(r"[0-9]{1,9}", index)
        and re.fullmatch(r"[0-9]{1,8}", size)
        and DIGEST.fullmatch(digest)
    ):
        raise ValidationError("Invalid block index, length or SHA-256.")
    index, size = int(index), int(size)
    refused = _refused(image, index, size)
    if refused:
        return refused
    if _over_quota(image):
        return _quota_full(image)
    if (
        index * BLOCK < image.offset or image.offset % BLOCK
        if image.native["method"] in SPARSE_METHODS
        else index * BLOCK != image.offset
    ):
        return Response(
            {"detail": "Block offset differs from the active capture."}, status=409
        )
    namespace = _namespace(image)
    block = (
        ImageBlock.objects.select_for_update()
        .filter(namespace=namespace, digest=digest)
        .first()
    )
    # A dedup hit checks presence and length only; verify_point reads every
    # block and retires a damaged one, so the next capture uploads it again.
    try:
        if block and not stored(image, block):
            report_corrupt_dependency(block)
            block = None
    except StoreUnavailable:
        set_status(image, ImageStatus.UPLOADING, OTHER_STORE)
        return Response({"detail": image.reason}, status=503)
    if block and block.size != size:
        raise ValidationError("Block length differs.")
    if not block and request.method == "POST":
        return Response(status=404)
    if not block:
        length = request.META.get("CONTENT_LENGTH", "")
        if (
            not re.fullmatch(r"[0-9]{1,8}", str(length))
            or not 0 < int(length) <= BLOCK + 65536
            or request.content_type != "application/octet-stream"
        ):
            return Response(
                {"detail": "Invalid encoded block length or content type."}, status=413
            )
        body = request.stream.read(int(length))
        if len(body) != int(length):
            raise ValidationError("Incomplete block.")
        try:
            decode(body, image.compression, size, digest)
        except CorruptBlock:
            raise ValidationError("Invalid block digest or encoding.") from None
        block = ImageBlock(
            namespace=namespace,
            destination=image.destination,
            digest=digest,
            size=size,
            stored_size=len(body),
            codec=image.compression,
        )
        block.network_mode = image.network_mode
        try:
            timings = {"sync_ns": 0}
            with image_file(
                block, write=True, incoming=len(body), timings=timings
            ) as file:
                start = time.monotonic_ns()
                file.write(body)
                file.flush()
                timings["write_ns"] = time.monotonic_ns() - start
                sync_file(file.fileno(), timings)
        except StoreUnavailable:
            set_status(image, ImageStatus.UPLOADING, OTHER_STORE)
            return Response({"detail": image.reason}, status=503)
        except OSError as error:
            remove_image_file(block)
            if error.errno not in (errno.ENOSPC, errno.EDQUOT):
                raise
            set_status(image, ImageStatus.UPLOADING, NO_SPACE)
            return Response({"detail": image.reason}, status=507)
        written = block
    else:
        written = None
    try:
        with transaction.atomic():
            if written:
                block.save(force_insert=True)
                image.new_bytes += block.stored_size
                if run_id:
                    from .runs import record_write

                    record_write(run_id, block.stored_size, timings)
            ImagePart.objects.create(image=image, index=index, block=block)
            image.offset = index * BLOCK + size
            image.size = (image.size or 0) + block.stored_size
            image.reason = NATIVE_RECEIVING_REASON
            image.updated_at = timezone.now()
            image.save(
                update_fields=["new_bytes", "offset", "size", "reason", "updated_at"]
            )
    except Exception:
        # the savepoint dropped the row; the block sweep only finds files by row
        if written:
            try:
                remove_image_file(written)
            except OSError:
                pass
        raise
    return Response(status=204)


def capture(request, image, operation, run_id=None):
    if image.status not in (ImageStatus.WAITING, ImageStatus.UPLOADING):
        return Response(status=409)
    if operation == "begin" and request.method == "POST":
        # Each fresh OS snapshot gets its own map. Already uploaded immutable
        # blocks are reused when the new snapshot contains the same bytes.
        # The dropped map's blocks get a fresh grace before the orphan sweep.
        ImageBlock.objects.filter(imagepart__image=image).update(
            created_at=timezone.now()
        )
        image.parts.all().delete()
        image.offset = image.size = 0
        image.snapshot_at = timezone.now()
        image.save(update_fields=["offset", "size", "snapshot_at"])
        set_status(image, ImageStatus.UPLOADING, NATIVE_RECEIVING_REASON)
        return Response(status=204)
    if image.status == ImageStatus.UPLOADING:
        if operation == "part" and request.method in ("POST", "PUT"):
            return append_part(request, image, run_id)
        if operation == "parts" and request.method == "POST":
            return append_parts(request, image)
        if operation == "seal" and request.method == "POST":
            if image.native["method"] in SPARSE_METHODS:
                return _seal_sparse(request, image)
            size, digest = request.data.get("size"), request.data.get("sha256")
            if (
                type(size) is not int
                or size <= 0
                or size != image.offset
                or not isinstance(digest, str)
                or not DIGEST.fullmatch(digest)
            ):
                raise ValidationError("Final length or SHA-256 is invalid.")
            method = image.native["method"]
            if method not in STREAM_METHODS and size != image.native["size"]:
                raise ValidationError("The capture does not cover the complete media.")
            fields = ["raw_size", "sha256", "raw_sha256"]
            if method == CAPTURE_METHOD:
                from .capture import validate_manifest

                image.capture_manifest = validate_manifest(request.data, image, size)
                fields.append("capture_manifest")
            if method == LINUX_FILES_METHOD:
                index, report = request.data.get("index"), request.data.get("report")
                if not (
                    isinstance(index, dict)
                    and set(index) == {"offset", "size"}
                    and all(type(v) is int for v in index.values())
                    and index["offset"] >= 0
                    and index["size"] > 0
                    and index["offset"] + index["size"] <= size
                ):
                    raise ValidationError("The stream index location is invalid.")
                if not (
                    isinstance(report, dict)
                    and set(report) == REPORT
                    and all(type(v) is int and 0 <= v < 2**63 for v in report.values())
                ):
                    raise ValidationError("The stream report is invalid.")
                image.native = {**image.native, "index": index, "report": report}
                fields.append("native")
            image.raw_size = size
            image.sha256 = image.raw_sha256 = digest
            image.save(update_fields=fields)
            return _verifying(image)
    return Response(status=409)


def _verifying(image):
    set_status(
        image,
        ImageStatus.VERIFYING,
        "Verifying the full restore point and all block dependencies.",
    )
    from .tasks import verify_image

    transaction.on_commit(lambda: verify_image.delay(str(image.pk)), robust=True)
    return Response(status=202)


def _seal_sparse(request, image):
    body = request.data if isinstance(request.data, dict) else {}
    size, parts, digest = body.get("size"), body.get("parts"), body.get("sha256")
    if (
        type(size) is not int
        or not image.offset <= size <= settings.ULRMM_IMAGING_MAX_BYTES
        or (image.offset % BLOCK and size != image.offset)
        or not isinstance(digest, str)
        or not DIGEST.fullmatch(digest)
    ):
        raise ValidationError("Final length or SHA-256 is invalid.")
    if type(parts) is not int or parts != image.parts.count():
        raise ValidationError("The part count differs from the stored parts.")
    members = {}
    for name, cap in MEMBER_CAPS.items():
        loc = body.get(name)
        if not (
            isinstance(loc, dict)
            and set(loc) == {"offset", "size"}
            and all(type(v) is int for v in loc.values())
            and loc["offset"] >= 0
            and 0 < loc["size"] <= cap
            and loc["offset"] + loc["size"] <= size
        ):
            raise ValidationError(LOCATIONS)
        members[name] = loc
    image.raw_size = size
    image.sha256 = image.raw_sha256 = digest
    image.sealed_parts = parts
    image.native = {**image.native, "members": members}
    image.save(
        update_fields=["raw_size", "sha256", "raw_sha256", "sealed_parts", "native"]
    )
    return _verifying(image)


def download(image, offset):
    if offset >= image.raw_size:
        return Response(status=416)
    index = offset // BLOCK
    try:
        part = image.parts.select_related("block").filter(index=index).first()
        if part is None:
            if not _complete(image):
                raise ImagePart.DoesNotExist
            data = bytes(min(BLOCK, image.raw_size - index * BLOCK))
        else:
            try:
                data = checked_block(image, part.block)
            except (CorruptBlock, FileNotFoundError):
                report_corrupt_dependency(part.block)
                raise
    except StoreUnavailable:
        return Response({"detail": OTHER_STORE}, status=503)
    except (ImagePart.DoesNotExist, CorruptBlock, FileNotFoundError):
        set_status(
            image, ImageStatus.FAILED, "A required backup block is missing or corrupt."
        )
        return Response({"detail": image.reason}, status=409)
    response = HttpResponse(
        data[offset % BLOCK :], content_type="application/octet-stream"
    )
    response["Cache-Control"] = "no-store"
    return response


def part_list(request, image):
    """GET parts/list/: one page of the stored parts of a verified point."""
    after = request.query_params.get("after", "-1")
    if not re.fullmatch(r"(-1|[0-9]{1,10})", after):
        raise ValidationError("Provide a valid part index.")
    page = DECRYPTED_PAGE if image.domain_ref else PARTS_PAGE
    rows = list(
        image.parts.filter(index__gt=int(after))
        .order_by("index")
        .values_list("index", "block__digest", "block__size", "block__stored_size")[
            : page + 1
        ]
    )
    more = len(rows) > page
    rows = rows[:page]
    if image.domain_ref:
        # Legacy restore helpers verify a plaintext map against the stream seal.
        # Only an authorized, unlocked restore can obtain this translation.
        parts = (
            image.parts.select_related("block")
            .filter(index__in=[row[0] for row in rows])
            .order_by("index")
        )
        rows = [
            (
                p.index,
                hashlib.sha256(checked_block(image, p.block)).hexdigest(),
                p.block.size,
                p.block.stored_size,
            )
            for p in parts
        ]
    response = Response(
        {
            "raw_size": image.raw_size,
            "parts_count": (
                image.sealed_parts
                if image.sealed_parts is not None
                else image.parts.count()
            ),
            "seal": image.raw_sha256,
            "sparse": image.native["method"] in SPARSE_METHODS,
            "parts": [
                {"i": i, "id": digest, "size": size, "stored": stored}
                for i, digest, size, stored in rows
            ],
            "next": rows[-1][0] if more else None,
        }
    )
    response["Cache-Control"] = "no-store"
    return response
