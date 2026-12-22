# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""A signed PUT only stages a chunk. A checkpoint publishes authenticated parts."""

import hashlib
import os
import time
from contextlib import suppress

from django.db import connection, transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from . import blocks, runs, vault
from .models import ImageBlock, ImageStatus
from .storage import (
    OTHER_STORE,
    StoreUnavailable,
    directory,
    image_file,
    remove_image_file,
    sync_file,
)
from .service import audit


def _ids(request):
    length = str(request.META.get("CONTENT_LENGTH") or "")
    if not length.isdecimal() or len(length) > 8 or int(length) > blocks.PARTS_BODY_MAX:
        raise ValidationError("Checkpoint body exceeds 128 KiB.")
    entries = request.data.get("parts") if isinstance(request.data, dict) else None
    if not isinstance(entries, list) or not 1 <= len(entries) <= blocks.PARTS_MAX:
        raise ValidationError("Invalid checkpoint length.")
    if not all(
        isinstance(e, dict)
        and isinstance(e.get("id"), str)
        and blocks.DIGEST.fullmatch(e["id"])
        for e in entries
    ):
        raise ValidationError("Invalid chunk identifier.")
    return {e["id"] for e in entries}


def probe(request, image):
    # The caller can only probe keyed IDs inside its frozen trust domain.
    ids = _ids(request)
    known = {}
    # Wait out GC if it selected a former orphan; a hit then gets a fresh
    # created_at, so the day of grace covers it until the checkpoint.
    for block in (
        ImageBlock.objects.select_for_update()
        .filter(namespace=blocks._namespace(image), digest__in=ids)
        .order_by("pk")
    ):
        if blocks.stored(image, block):
            known[block.digest] = block.pk
        else:
            blocks.report_corrupt_dependency(block)
    ImageBlock.objects.filter(pk__in=known.values()).update(created_at=timezone.now())
    return Response({"missing": sorted(ids - known.keys())})


def stage(request, image, grant):
    """Serial path for internal targets and installations without Go ingest."""
    digest = request.query_params.get("sha256", "")
    size = request.query_params.get("size", "")
    length = request.META.get("CONTENT_LENGTH", "")
    if (
        not blocks.DIGEST.fullmatch(digest)
        or not size.isdecimal()
        or len(size) > 8
        or not 0 < int(size) <= blocks.BLOCK
        or not length.isdecimal()
        or len(length) > 8
        or not 72 < int(length) <= blocks.BLOCK + 65536
        or request.content_type != "application/octet-stream"
    ):
        raise ValidationError("Invalid encrypted upload.")
    if blocks._over_quota(image) or image.new_bytes + int(length) > 2 * (
        image.native.get("stream_limit") or image.native["size"]
    ):
        return blocks._quota_full(image)
    ns = vault.staging(image)
    if ImageBlock.objects.filter(namespace=ns, digest=digest).exists():
        return Response(status=200)
    body = request.stream.read(int(length))
    if len(body) != int(length):
        raise ValidationError("Incomplete encrypted block.")
    block = ImageBlock(
        namespace=ns,
        destination=image.destination,
        network_mode=image.network_mode,
        digest=digest,
        size=int(size),
        stored_size=len(body),
        codec="v2",
    )
    timings = {"sync_ns": 0}
    try:
        with image_file(block, write=True, incoming=len(body), timings=timings) as file:
            start = time.monotonic_ns()
            file.write(body)
            file.flush()
            timings["write_ns"] = time.monotonic_ns() - start
            sync_file(file.fileno(), timings)
    except OSError:
        with suppress(OSError):
            remove_image_file(block)
        raise
    block.save(force_insert=True)
    image.new_bytes += len(body)
    image.save(update_fields=["new_bytes"])
    runs.record_write(grant.run_id, len(body), timings)
    return Response(status=201)


def barrier(image, run_id):
    # PUTs have already synced their open files and parents. Also sync the
    # destination at the publication boundary, including the final seal.
    if not image.new_bytes:
        return
    with directory(image.destination, internal=image.network_mode == "internal") as fd:
        start = time.monotonic_ns()
        os.fsync(fd)
        elapsed = time.monotonic_ns() - start
    run = runs.BackupRun.objects.select_for_update().get(pk=run_id)
    if "_ingest" in run.counters:
        run.counters["_ingest"]["sync_ns"] += elapsed
        run.save(update_fields=["counters"])


def commit(request, image, grant):
    ids = _ids(request)
    if request.data.get("offset") != image.offset:
        return Response(
            {"detail": "Checkpoint already advanced.", "offset": image.offset},
            status=409,
        )
    # Before anything is promoted, so the reason of a refusal stays stored.
    entries, refused = blocks.admit(request, image)
    if refused:
        return refused
    # Serialize promotions within this domain, never across domains. A CAS
    # loser uses the winner and leaves its own staged file to orphan GC.
    with connection.cursor() as cur:
        cur.execute(
            "SELECT pg_advisory_xact_lock(%s)",
            [
                int.from_bytes(
                    hashlib.sha256(image.domain_ref.bytes).digest()[:8],
                    "big",
                    signed=True,
                )
            ],
        )
    ns = blocks._namespace(image)
    known = set(
        ImageBlock.objects.filter(namespace=ns, digest__in=ids).values_list(
            "digest", flat=True
        )
    )
    pending = list(
        ImageBlock.objects.select_for_update().filter(
            namespace=vault.staging(image), digest__in=ids - known
        )
    )
    if len(known) + len(pending) != len(ids):
        raise ValidationError("Missing staged backup data.")
    for block in pending:
        try:
            blocks.checked_block(image, block)
        except (blocks.CorruptBlock, FileNotFoundError):
            # No promotion yet. Keep the key-access event on this rejection.
            audit(
                image.agent, "imaging", f"Block authentication failed for {image.pk}."
            )
            return Response(
                {"detail": "The encrypted block failed authentication."}, status=400
            )
    if pending:
        barrier(image, grant.run_id)
        ImageBlock.objects.filter(pk__in=[b.pk for b in pending]).update(
            namespace=ns, created_at=timezone.now()
        )
    result = blocks.attach(image, entries)
    if result.status_code == 503:
        # The caller rolls the promotion back and then stores the reason.
        raise StoreUnavailable(OTHER_STORE)
    if result.data["missing"]:
        transaction.set_rollback(True)
        return Response({"detail": "Checkpoint incomplete."}, status=409)
    return result


def operate(request, grant, image, operation):
    if not grant.run_id or image.status not in (
        ImageStatus.WAITING,
        ImageStatus.UPLOADING,
    ):
        return Response(status=409)
    if image.storage_key.mode == "zk":
        from .unlock import access

        access(image.storage_key_id, check=True)
    if operation == "begin" and request.method == "POST":
        if image.status == ImageStatus.UPLOADING:
            # PUTs may be durable even though the next checkpoint never ran.
            # These are retry hints only. Publication still authenticates them.
            staged = ImageBlock.objects.filter(namespace=vault.staging(image)).order_by(
                "-created_at"
            )[: blocks.PARTS_MAX]
            return Response(
                {
                    "offset": image.offset,
                    "staged": [b.digest for b in staged if blocks.stored(image, b)],
                }
            )
        return blocks.capture(request, image, operation, grant.run_id)
    if image.status != ImageStatus.UPLOADING:
        return Response(status=409)
    if operation == "part" and request.method == "PUT":
        return stage(request, image, grant)
    if request.method == "POST":
        if operation == "probe":
            return probe(request, image)
        if operation == "parts":
            return commit(request, image, grant)
        if operation == "seal":
            barrier(image, grant.run_id)
            return blocks.capture(request, image, operation, grant.run_id)
    return Response(status=409)
