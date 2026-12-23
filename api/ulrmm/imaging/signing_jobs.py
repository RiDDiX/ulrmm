# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Persist only public signed output, proofs and bounded input awaiting a worker."""

import json
import os
import re
import stat
import tempfile
from datetime import timedelta
from pathlib import Path

import requests
from celery import shared_task
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from . import signing_pki as pki, signing_remote as remote, signing_tools as tools
from .models import SigningArtifact, SigningProvider
from .service import audit
from .signing_pki import Refused, check


def directory():
    root = Path(settings.ISO_DIR).parent / "code-signing"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(
        not root.is_symlink() and (root.stat().st_mode & 0o077) == 0,
        "Signing directory must be private.",
    )
    return root


def path(job, part="signed"):
    return directory() / f"{job.id}.{part}"


def queue(provider, authority, actor, upload, test):
    pki.active(provider)
    pki.active(authority)
    check(authority.kind == pki.INTERNAL)
    check(
        upload
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126}", upload.name)
        and Path(upload.name).suffix.lower() not in (".key", ".pem", ".pfx", ".p12")
        and upload.name.lower() not in ("cosign.bundle", "signed.cab")
        and 0 < upload.size <= tools.LIMIT,
        "Select a valid artifact up to 512 MiB.",
    )
    job = SigningArtifact(
        provider=provider, authority=authority, actor=actor, name=upload.name, test=test
    )
    src = path(job, "input")
    try:
        with os.fdopen(
            os.open(src, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as file:
            for block in upload.chunks():
                check(file.tell() + len(block) <= tools.LIMIT)
                file.write(block)
        job.source_digest = tools.digest(src)
        with transaction.atomic():
            job.save(force_insert=True)
            audit(
                None,
                actor,
                f"Queued {'test ' if test else ''}signature {job.id} using {provider.id}, SHA256 {job.source_digest}.",
            )
    except Exception:
        src.unlink(missing_ok=True)
        raise
    transaction.on_commit(lambda: sign.delay(str(job.pk)))
    return job


def execute(job, src, folder):
    row = job.provider
    kind = row.kind
    ext = Path(job.name).suffix.lower()
    output = job.name
    dst = folder / output
    tsa = ""
    method = "manifest"
    bundle = folder / "cosign.bundle"
    if kind == pki.MS:
        check(ext in (".zip", ".hlkx"))
        output = "microsoft-signed.zip"
        dst = folder / output
        if not remote.microsoft(job, src, dst):
            return None
        method = "microsoft"
    elif kind in (pki.SP, pki.AZURE):
        check(
            ext in (".exe", ".dll", ".msi"),
            "This provider supports user-mode artifacts only.",
        )
        if kind == pki.SP:
            if not remote.signpath(job, src, dst):
                return None
        else:
            tsa = remote.azure(row, src, dst)
        method = "authenticode"
    elif kind == pki.COSIGN:
        remote.cosign(row, src, bundle, ext == ".oci")
        method = "cosign"
        dst = src
    elif ext in tools.PE:
        check(kind != pki.CERTUM or ext in (".exe", ".dll", ".msi"))
        tsa = tools.authenticode(row, src, dst)
        method = "authenticode"
    elif ext == ".ko":
        tools.module(row, src, dst)
        method = "pkcs7"
    else:
        check(
            kind == pki.INTERNAL and row.pk == job.authority_id,
            "Use internal PKI or Cosign for detached signatures.",
        )
        dst = src
    if dst == src:
        check(tools.digest(src) == job.source_digest)
    proof = {}
    if bundle.exists():
        proof["bundle_sha256"] = tools.digest(bundle)
        os.replace(bundle, path(job, "bundle"))
    check(0 < dst.stat().st_size <= tools.LIMIT)
    doc = dict(
        id=str(job.id),
        name=job.name,
        file=output,
        provider=str(row.pk),
        sha256=tools.digest(dst),
        size=dst.stat().st_size,
        method=method,
        tsa=tsa,
        original=job.source_digest,
        **proof,
    )
    pki.sign_manifest(job, doc)
    os.chmod(dst, 0o600)
    os.replace(dst, path(job))
    return doc


def verify(job):
    check(job.status == "signed")
    doc = pki.verify_manifest(job)
    file = path(job)
    check(
        stat.S_ISREG(file.lstat().st_mode) and tools.digest(file) == doc["sha256"],
        "Signed artifact digest mismatch.",
    )
    if doc.get("bundle_sha256"):
        check(tools.digest(path(job, "bundle")) == doc["bundle_sha256"])
    if doc["method"] == "pkcs7":
        tools.verify_module(job.provider, file)
    if doc["method"] == "authenticode":
        tools.verify_pe(file, job.provider)
    return doc


@shared_task(soft_time_limit=1000, time_limit=1100)
def sign(pk):
    started = timezone.now()
    if not SigningArtifact.objects.filter(
        pk=pk, status__in=["queued", "pending"]
    ).update(status="processing", started_at=started):
        return
    job = SigningArtifact.objects.select_related("provider", "authority").get(pk=pk)
    job.status = "failed"
    job.detail = ""
    # before this run: a submission whose upload broke off never completes
    submitted = bool(job.submission)
    try:
        pki.active(job.provider)
        pki.active(job.authority)
        src = path(job, "input")
        check(
            job.created_at > timezone.now() - timedelta(days=7),
            "Provider signing window expired.",
        )
        check(tools.digest(src) == job.source_digest, "Unsigned artifact changed.")
        with tempfile.TemporaryDirectory(dir=directory()) as tmp:
            result = execute(job, src, Path(tmp))
        job.status = "signed" if result else "pending"
        if result:
            verify(job)
    except (remote.Unavailable, requests.RequestException):
        # the next tick asks again, up to the end of the signing window
        job.detail = "Signing service unavailable."
        job.status = "pending" if submitted else "failed"
    except Refused as e:
        job.detail = str(e)
        job.status = "failed"
    except Exception:
        # Remote exception strings can contain credentials or a pre-signed URL.
        job.detail = "Signing failed. Check provider credentials, artifact format and worker tools."
        job.status = "failed"
    with transaction.atomic():
        rows = (
            SigningProvider.objects.select_for_update()
            .filter(pk__in=[job.provider_id, job.authority_id])
            .order_by("pk")
        )
        for provider in rows:
            if provider.revoked:
                job.status = "failed"
                job.detail = "Signing identity revoked."
        # driver_rollout.tick fails a claim that stalled; never revive it
        claimed = SigningArtifact.objects.filter(
            pk=job.pk, status="processing", started_at=started
        ).update(
            status=job.status,
            detail=job.detail,
            manifest=job.manifest,
            signature=job.signature,
        )
        if not claimed:
            job.status = "failed"
        elif job.test:
            SigningProvider.objects.filter(pk=job.provider_id).update(
                last_test=job.detail or job.status
            )
        if claimed and job.status != "pending":
            audit(
                None,
                job.actor,
                f"Signature {job.id} via {job.provider_id} authority {job.authority_id} {job.status}. "
                + (
                    json.loads(job.manifest)["sha256"]
                    if job.status == "signed"
                    else job.detail
                ),
            )
    if job.status != "pending":
        path(job, "input").unlink(missing_ok=True)
    if job.status == "failed":
        for part in ["bundle", "signed"]:
            path(job, part).unlink(missing_ok=True)
