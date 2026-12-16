# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Administrative signing and the authenticated driver channel."""

import io
import secrets
from functools import wraps

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import transaction
from django.db.models import Case, Count, IntegerField, Value, When
from django.http import FileResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from rest_framework.decorators import api_view
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response

from apiv3.views import _token_agent
from . import driver_rollout, signing_jobs as jobs, signing_pki as pki
from .models import (
    DriverAssignment,
    DriverHost,
    DriverRollout,
    SigningArtifact,
    SigningProvider,
)
from .native import _ImagingView, sealed_or_none
from .recovery import authorize, ident, number
from .service import audit
from .signing_pki import Refused, check


def guarded(fn):
    @wraps(fn)
    def call(*args, **kwargs):
        try:
            response = fn(*args, **kwargs)
        except Refused as e:
            response = Response({"detail": str(e)}, status=400)
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            ValidationError,
            x509.ExtensionNotFound,
            InvalidSignature,
            UnsupportedAlgorithm,
            OSError,
        ):
            response = Response(
                {"detail": "Invalid artifact, signing identity or request."}, status=400
            )
        response["Cache-Control"] = "private, no-store"
        response["X-Content-Type-Options"] = "nosniff"
        return response

    return call


def overview():
    hosts = [
        dict(
            agent=h.agent.agent_id,
            name=h.agent.hostname,
            platform=h.agent.plat,
            arch=h.agent.goarch,
            authority=h.authority_id,
            seen=h.seen,
            **h.telemetry,
        )
        for h in DriverHost.objects.select_related("agent").order_by("agent__hostname")
    ]
    rolls = []
    for r in DriverRollout.objects.order_by("-created_at")[:100]:
        counts = {}
        for wave, status, n in (
            r.driverassignment_set.values_list("wave", "status")
            .annotate(n=Count("id"))
            .order_by()
        ):
            counts.setdefault(wave, {})[status] = n
        items = list(
            r.driverassignment_set.annotate(
                problem=Case(
                    When(status__in=driver_rollout.BAD, then=Value(0)),
                    default=Value(1),
                    output_field=IntegerField(),
                )
            )
            .order_by("problem", "-updated_at")
            .values(
                "id", "wave", "status", "detail", "updated_at", "host__agent__agent_id"
            )[:200]
        )
        rolls.append(
            dict(
                id=r.pk,
                artifact=r.artifact_id,
                wave=r.wave,
                paused=r.paused,
                reason=r.reason,
                items=items,
                counts=counts,
                soak=r.soak_seconds,
                threshold=r.error_percent,
                watchdog=r.watchdog_seconds,
            )
        )
    return dict(
        providers=[
            pki.public(r) for r in SigningProvider.objects.order_by("-created_at")
        ],
        artifacts=list(
            SigningArtifact.objects.order_by("-created_at").values(
                "id",
                "provider",
                "name",
                "status",
                "detail",
                "test",
                "submission",
                "manifest",
                "created_at",
            )[:100]
        ),
        rollouts=rolls,
        hosts=hosts,
    )


def provider(data, key="provider"):
    return get_object_or_404(SigningProvider, pk=ident(data.get(key)))


@transaction.atomic
def retire(row, rotate, actor):
    row = SigningProvider.objects.select_for_update().get(pk=row.pk)
    check(not row.revoked)
    replacement = None
    if rotate:
        check(row.kind == pki.INTERNAL)
        replacement = pki.create(pki.INTERNAL, row.name, row.options, {}, actor)
    row.revoked = True
    row.encrypted = ""
    row.save(update_fields=["revoked", "encrypted"])
    count = DriverHost.objects.filter(authority=row).update(authority=replacement)
    audit(
        None,
        actor,
        f"Revoked signing provider {row.pk}, replacement {replacement.pk if replacement else '-'}, affected hosts {count}.",
    )
    return Response(pki.public(replacement or row))


@sensitive_post_parameters()
@api_view(["POST"])
@guarded
@sensitive_variables()
def admin(request, action):
    if denied := authorize(request):
        return denied
    data = request.data
    check(isinstance(data, dict))
    actor = request.user.username
    if action == "status":
        return Response(overview())
    if action == "create":
        try:
            with transaction.atomic():
                created = pki.create(
                    data["kind"],
                    data["name"],
                    data.get("options", {}),
                    data.get("credentials", {}),
                    actor,
                )
            return Response(pki.public(created), status=201)
        except Exception:
            audit(None, actor, "Code signing provider configuration refused.")
            raise
    if action in ("revoke", "rotate"):
        return retire(provider(data), action == "rotate", actor)
    if action == "trust":
        with transaction.atomic():
            row = provider(data) if data.get("provider") else None
            if row:
                pki.active(row)
                check(row.kind == pki.INTERNAL)
            ids = data["agents"]
            check(
                isinstance(ids, list)
                and 1 <= len(ids) <= 10000
                and all(isinstance(s, str) for s in ids)
            )
            hosts = list(
                DriverHost.objects.select_for_update()
                .select_related("agent")
                .filter(agent__agent_id__in=ids)
            )
            check(len(hosts) == len(ids))
            for host in hosts:
                host.authority = row
                host.save(update_fields=["authority"])
                audit(
                    host.agent,
                    actor,
                    f"Code signing trust assigned {row.pk if row else 'remove'}.",
                )
        return Response(status=204)
    if action == "certificate":
        row = provider(data)
        check(row.chain)
        chain = pki.certificates(row)
        part = data.get("part", "root")
        check(part in ("root", "publisher", "chain"))
        raw = (
            row.chain.encode()
            if part == "chain"
            else chain[0 if part == "publisher" else -1].public_bytes(
                serialization.Encoding.DER
            )
        )
        return FileResponse(
            io.BytesIO(raw),
            as_attachment=True,
            filename=part + (".pem" if part == "chain" else ".cer"),
        )
    if action in ("sign", "test"):
        row = provider(data)
        ca = row if row.kind == pki.INTERNAL else provider(data, "authority")
        file = request.FILES.get("file")
        if action == "test" and row.kind == pki.INTERNAL and not file:
            file = SimpleUploadedFile("challenge.bin", secrets.token_bytes(64))
        check(
            file,
            "Select an artifact supported by this provider. Testing performs a real signature.",
        )
        job = jobs.queue(row, ca, actor, file, action == "test")
        return Response({"id": job.pk}, status=202)
    if action in ("verify", "download", "proof", "bundle", "rollout"):
        job = get_object_or_404(SigningArtifact, pk=ident(data.get("artifact")))
        try:
            doc = jobs.verify(job)
            audit(None, actor, f"Verified signed artifact {job.pk} for {action}.")
        except Exception:
            audit(None, actor, f"Refused signed artifact {job.pk} for {action}.")
            raise
        if action == "verify":
            return Response(doc)
        if action == "proof":
            return FileResponse(
                io.BytesIO(
                    pki.canonical(
                        dict(
                            manifest=job.manifest,
                            signature=job.signature,
                            chain=job.authority.chain,
                        )
                    )
                ),
                as_attachment=True,
                filename="manifest.json",
            )
        if action == "bundle":
            check(doc.get("bundle_sha256"))
            return FileResponse(
                jobs.path(job, "bundle").open("rb"),
                as_attachment=True,
                filename="cosign.bundle",
            )
        if action == "download":
            return FileResponse(
                jobs.path(job).open("rb"), as_attachment=True, filename=doc["file"]
            )
        roll = driver_rollout.schedule(
            job,
            data.get("members"),
            number(data, "soak", 3600, 1, 604800),
            number(data, "threshold", 5, 0, 100),
            number(data, "watchdog", 300, 30, 3600),
            data.get(pki.OPT_IN) is True,
            actor,
        )
        return Response({"id": roll.pk}, status=201)
    if action == "pause":
        with transaction.atomic():
            roll = get_object_or_404(
                DriverRollout.objects.select_for_update(), pk=ident(data.get("rollout"))
            )
            driver_rollout.pause(roll, None, "Paused by " + actor[:96])
        return Response(status=204)
    raise Refused("Unknown signing operation.")


class DriverChannel(_ImagingView):
    @guarded
    @transaction.atomic
    def post(self, request, agentid):
        agent = _token_agent(request, agentid)
        data = request.data
        check(isinstance(data, dict))
        host, _ = DriverHost.objects.select_for_update().get_or_create(agent=agent)
        if "id" in data:
            driver_rollout.result(
                host, ident(data["id"]), data["status"], data.get("detail", "")
            )
            return Response(status=204)
        fields = (
            "secure_boot",
            "testsigning",
            "root",
            "publisher",
            "mok",
            "module",
            "cbt",
            "sync",
            "diagnostic",
        )
        values = {k: data.get(k, "") for k in fields}
        check(all(isinstance(v, str) and len(v) <= 256 for v in values.values()))
        if host.telemetry != values:
            audit(
                agent,
                "agent",
                f"Driver trust sync {values['sync'][:32]}, CBT {values['cbt'][:32]}, root {values['root'][:64]}, status {values['diagnostic'][:80]}.",
            )
        host.telemetry = values
        host.seen = timezone.now()
        host.save()
        command = driver_rollout.claim(host)
        response = sealed_or_none(agent, request, command)
        if response is None:
            raise PermissionDenied(
                "A registered identity and sealed driver channel are required."
            )
        return response

    @guarded
    def get(self, request, agentid):
        agent = _token_agent(request, agentid)
        item = get_object_or_404(
            DriverAssignment.objects.select_related("rollout__artifact", "host"),
            pk=ident(request.query_params.get("id")),
            host__agent=agent,
            status="activating",
            rollout__paused=False,
        )
        row = item.rollout.artifact
        check(row.authority_id == item.host.authority_id)
        doc = pki.verify_manifest(row)
        audit(agent, "agent", f"Downloading driver {row.pk} for activation {item.pk}.")
        return FileResponse(
            jobs.path(row).open("rb"), as_attachment=True, filename=doc["file"]
        )
