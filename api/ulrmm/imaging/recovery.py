# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Audited recovery control plane, agent queue and scoped media capabilities."""

import hashlib
import hmac
import re
import secrets
import tarfile
import zipfile
from datetime import timedelta
from functools import partial, wraps

from django.conf import settings
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.http import FileResponse, Http404, HttpResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.http import content_disposition_header
from rest_framework import serializers
from rest_framework.decorators import (
    api_view,
    authentication_classes,
    permission_classes,
)
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from agents.models import Agent
from apiv3.views import _token_agent
from core.utils import stepup_denied
from groups.models import DeviceGroup
from deploy.iso import IsoError
from packages.utils import TOKEN_RE
from ulrmm.util_settings import get_backend_url

from . import blocks, browse, recovery_jobs, recovery_media, recovery_vm, unlock
from .browse import require
from .models import Image, ImageStatus, RecoveryDriver, RecoveryJob, RecoveryProfile
from .native import _ImagingView, sealed_or_none
from .protection import _admin
from .service import audit, origin

# A redeemed restore session lives a day past its last use, at most a week.
SESSION = timedelta(hours=24)
SESSION_CAP = timedelta(days=7)
LINK_TTL = 10 * 60
FILES = ("export", "files")
MOVED = "The source or target device moved to another client or was removed. Start a new job."


def protected(fn):
    @wraps(fn)
    def call(*args, **kwargs):
        try:
            response = fn(*args, **kwargs)
        except unlock.Locked:
            response = Response(
                dict(detail="Unlock this backup key first."), status=423
            )
        except browse.Pending:
            response = Response(
                dict(detail="The file index is being built. Try again shortly."),
                status=409,
            )
        except (
            browse.Invalid,
            tarfile.TarError,
            zipfile.BadZipFile,
            IsoError,
            UnicodeError,
        ) as e:
            response = Response(
                dict(
                    detail=(
                        str(e)
                        if isinstance(e, browse.Invalid)
                        else "Invalid recovery data."
                    )
                ),
                status=400,
            )
        except (blocks.CorruptBlock, FileNotFoundError):
            response = Response(
                dict(detail="Recovery data unavailable or corrupt."), status=409
            )
        response["Cache-Control"] = "private, no-store"
        response["X-Content-Type-Options"] = "nosniff"
        return response

    return call


def authorize(request):
    _admin(request)
    return stepup_denied(request, "Recovery access requires recent re-authentication.")


def record(point, actor, action):
    audit(point.agent, actor, f"Recovery {action} for image {point.pk}.")


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def number(data, key, default, low, high):
    return serializers.IntegerField(min_value=low, max_value=high).run_validation(
        data.get(key, default)
    )


def ident(key):
    return serializers.UUIDField().run_validation(key)


def selection(data):
    paths = data.get("paths")
    require(
        isinstance(paths, list) and 1 <= len(paths) <= 128, "Select one or more files."
    )
    return [browse.requested(p) for p in paths]


def deliver(job, name):
    """The finished file through nginx; the transfer holds no uWSGI worker.
    Expiry, key and step-up are checked before this."""
    file = recovery_jobs.published(job)
    if settings.DEBUG:
        response = FileResponse(file, content_type="application/octet-stream")
    else:
        file.close()
        response = HttpResponse(content_type="application/octet-stream")
        response["X-Accel-Redirect"] = f"/private/recovery/{job.pk}.export"
    response["Content-Disposition"] = content_disposition_header(True, name)
    return response


def file_name(job):
    if job.operation == "export":
        return "recovery." + job.options["format"]
    # Linux names may hold control characters; headers and saved files may not
    return re.sub(r"[\x00-\x1f\x7f]", "_", job.result.get("name") or "recovery.tar.gz")


def link_key(token):
    return "imaging:recovery-link:" + hashlib.sha256(token.encode()).hexdigest()


def job_info(job):
    return dict(
        id=job.pk,
        action=job.operation,
        status=job.status,
        result=job.result,
        scheduled=bool(job.options.get("scheduled")),
        created_at=job.created_at,
        expires_at=job.expires_at,
    )


@api_view(["POST"])
@protected
def point_action(request, image_id, action):
    if denied := authorize(request):
        return denied
    statuses = [ImageStatus.VERIFIED]
    if action in ("jobs", "delete_export", "revoke"):
        # a scrub fails a damaged point; its result and its exports stay in reach
        statuses.append(ImageStatus.FAILED)
    point = get_object_or_404(
        Image.objects.select_related("agent", "storage_key"),
        pk=image_id,
        status__in=statuses,
    )
    actor = request.user.username
    data = request.data
    require(isinstance(data, dict))
    index = number(data, "partition", 0, 0, 4095)
    require(
        action
        in (
            "jobs",
            "revoke",
            "artifact",
            "link",
            "delete_export",
            "download",
            "list",
            "partitions",
            "profile",
            "export",
            "boot",
            "scrub",
            "push",
        )
    )
    if action != "jobs":
        record(
            point,
            actor,
            f"{action[:48]} partition {index} selection {digest(str(data.get('paths', data.get('path', ''))))}",
        )
    if action == "jobs":
        browse.unlocked(point)
        jobs = point.recoveryjob_set.filter(expires_at__gt=timezone.now()).order_by(
            "-created_at"
        )[:30]
        profiles = point.recoveryprofile_set.order_by("-expires_at")[:50]
        return Response(
            dict(
                jobs=[job_info(j) for j in jobs],
                profiles=[
                    dict(
                        id=p.id,
                        expires_at=p.expires_at,
                        uses=p.uses,
                        max_uses=p.max_uses,
                        revoked=p.revoked,
                        mac=p.options["mac"],
                        group=p.options["group"],
                    )
                    for p in profiles
                ],
            )
        )
    if action == "revoke":
        profile = get_object_or_404(
            RecoveryProfile, image=point, pk=ident(data.get("profile"))
        )
        profile.revoked = True
        profile.save(update_fields=["revoked"])
        record(point, actor, f"revoked pairing {profile.pk}")
        return Response(status=204)
    if action == "delete_export":
        with transaction.atomic():
            job = get_object_or_404(
                RecoveryJob.objects.select_for_update(),
                image=point,
                pk=ident(data.get("job")),
                operation__in=FILES,
                status="ready",
            )
            recovery_jobs.remove_export(job, actor)
        return Response(status=204)
    if action != "scrub":
        browse.unlocked(point)
    if action in ("artifact", "link"):
        job = get_object_or_404(
            RecoveryJob,
            image=point,
            pk=ident(data.get("job")),
            operation__in=FILES,
            status="ready",
            expires_at__gt=timezone.now(),
        )
        if action == "artifact":
            return deliver(job, file_name(job))
        # A browser streams a link to disk instead of holding a POST answer.
        token = secrets.token_urlsafe(32)
        cache.set(link_key(token), str(job.pk), LINK_TTL)
        record(point, actor, f"download link for job {job.pk}")
        base = get_backend_url(
            settings.ALLOWED_HOSTS[0], settings.ULRMM_PROTO, settings.ULRMM_BACKEND_PORT
        )
        return Response(dict(url=f"{base}/imaging/recovery/file/{token}/"))
    if action in ("list", "partitions"):
        with browse.Source(point) as src:
            if action == "partitions":
                return Response(browse.partitions(src))
            query = data.get("search", "")
            require(isinstance(query, str) and len(query) <= 256)
            return Response(browse.browse(src, index, data.get("path", ""), query))
    if action == "profile":
        return new_profile(point, actor, data)
    options = {}
    target = None
    status = "queued"
    if action == "export":
        fmt = data.get("format")
        require(fmt in ("raw", "qcow2", "vhdx", "vmdk"))
        options["format"] = fmt
    elif action == "boot":
        # without one the limits of recovery_vm apply
        if "timeout" in data:
            options["timeout"] = number(data, "timeout", 90, 10, 180)
        elif point.storage_key_id and point.storage_key.mode == "zk":
            # those limits outlast an unlocked key, which ends the job. Windows
            # needs the time; the user can extend the unlock
            if (point.native or {}).get("method") != browse.WINDOWS_VSS_METHOD:
                options["timeout"] = 180
    elif action == "download":
        # A worker checks the paths and writes the file; artifact/ serves it.
        action = "files"
        options = dict(
            partition=index, paths=selection(data), archive=data.get("archive") is True
        )
    elif action == "push":
        target = get_object_or_404(Agent, agent_id=data.get("target"))
        require(
            point.agent_id and target.site.client_id == point.agent.site.client_id,
            "Target is outside the authorized tenant.",
        )
        conflict = data.get("conflict", "skip")
        require(conflict in ("skip", "overwrite", "rename", "custom_target_dir"))
        folder = data.get("directory", "")
        require(
            isinstance(folder, str) and len(folder) <= 1024 and "\x00" not in folder
        )
        require(conflict != "custom_target_dir" or folder, "Choose a target directory.")
        # A worker checks the paths and builds the archive, then the agent
        # sees the job as queued.
        options = dict(
            partition=index, paths=selection(data), directory=folder, conflict=conflict
        )
        status = "preparing"
    # refuses an invalid setting before the work
    recovery_jobs.lifetime(action)
    with transaction.atomic():
        # a delete that holds the row does not see the new job
        get_object_or_404(
            Image.objects.select_for_update(),
            pk=point.pk,
            status=ImageStatus.VERIFIED,
        )
        job = RecoveryJob.objects.create(
            image=point,
            operation=action,
            actor=actor,
            target=target,
            options=options,
            status=status,
            expires_at=timezone.now() + recovery_jobs.WORKING,
        )
    record(
        point,
        actor,
        f"queued {action} job {job.pk} target {target.pk if target else '-'}",
    )
    transaction.on_commit(lambda: recovery_jobs.run_recovery.delay(str(job.pk)))
    return Response(job_info(job), status=202)


@api_view(["GET"])
@authentication_classes([])
@permission_classes([AllowAny])
@protected
def fetch(request, token):
    """GET recovery/file/<token>/: a link of link/, reusable until it expires."""
    if not request.is_secure():
        raise PermissionDenied("HTTPS required.")
    pk = cache.get(link_key(token)) if TOKEN_RE.fullmatch(token) else None
    job = (
        RecoveryJob.objects.select_related("image__agent", "image__storage_key")
        .filter(
            pk=pk,
            operation__in=FILES,
            status="ready",
            expires_at__gt=timezone.now(),
            image__status=ImageStatus.VERIFIED,
        )
        .first()
        if pk
        else None
    )
    if job is None:
        return HttpResponse(status=404)
    browse.unlocked(job.image)
    record(job.image, job.actor, f"downloaded job {job.pk} through a link")
    return deliver(job, file_name(job))


@api_view(["GET", "POST"])
@protected
def drivers(request):
    if denied := authorize(request):
        return denied
    if request.method == "GET":
        return Response(
            list(RecoveryDriver.objects.order_by("name", "version").values())
        )
    file = request.FILES.get("package")
    require(file, "Choose a driver ZIP.")
    recovery_media.package(file)
    name = request.data.get("name", "")
    version = request.data.get("version", "")
    tags = request.data.get("tags", "").split(",")
    require(
        all(re.fullmatch(r"[\w .+-]{1,64}", v) for v in [name, version, *tags])
        and len(tags) <= 32,
        "Invalid driver metadata.",
    )
    sha = hashlib.sha256()
    for part in file.chunks():
        sha.update(part)
    row = RecoveryDriver(name=name, version=version, tags=tags, digest=sha.hexdigest())
    path = recovery_jobs.directory() / f"{row.pk}.zip"
    try:
        with transaction.atomic():
            row.save(force_insert=True)
            with recovery_vm.create_private(path) as out:
                for part in file.chunks():
                    out.write(part)
            audit(
                None,
                request.user.username,
                f"Added recovery driver {row.pk} {row.digest}.",
            )
    except IntegrityError:
        path.unlink(missing_ok=True)
        return Response(dict(detail="Driver version or digest exists."), status=409)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return Response(dict(id=row.pk, sha256=row.digest), status=201)


def same_client(job, agent):
    source = job.image.agent
    return source is not None and agent.site.client_id == source.site.client_id


class AgentRestore(_ImagingView):
    @protected
    def get(self, request, agentid):
        agent = _token_agent(request, agentid)
        jobs = RecoveryJob.objects.filter(
            target=agent,
            operation="push",
            expires_at__gt=timezone.now(),
            image__status=ImageStatus.VERIFIED,
        )
        if key := request.query_params.get("job"):
            job = get_object_or_404(jobs, pk=ident(key), status="running")
            require(same_client(job, agent))
            browse.unlocked(job.image)
            # fetched, so it is not offered again
            if job.result.pop("claimed", None):
                require(
                    jobs.filter(pk=job.pk, status="running").update(result=job.result)
                )
            record(job.image, job.actor, f"stream to {agent.pk} job {job.pk}")
            return deliver(job, "recovery.tar.gz")
        with transaction.atomic():
            # A locked key holds back its own jobs only.
            locked = False
            for job in (
                jobs.select_for_update(of=("self",), skip_locked=True)
                .select_related("image__storage_key", "image__agent__site")
                .filter(status="queued")
                .order_by("created_at")[:50]
            ):
                if not same_client(job, agent):
                    job.status, job.result = "failed", dict(detail=MOVED)
                    job.save(update_fields=["status", "result"])
                    transaction.on_commit(
                        partial(recovery_jobs.artifact(job).unlink, missing_ok=True)
                    )
                    record(job.image, job.actor, f"push job {job.pk} failed: {MOVED}")
                    continue
                try:
                    browse.unlocked(job.image)
                except unlock.Locked:
                    locked = True
                    continue
                break
            else:
                job = None
            if job:
                response = sealed_or_none(
                    agent,
                    request,
                    dict(
                        id=str(job.pk),
                        directory=job.options["directory"],
                        conflict=job.options["conflict"],
                    ),
                )
                if response is None:
                    raise PermissionDenied(
                        "Recovery requires a registered agent and sealed command."
                    )
                job.status = "running"
                job.result = {**job.result, "claimed": timezone.now().timestamp()}
                job.save(update_fields=["status", "result"])
                record(job.image, job.actor, f"claimed by {agent.pk} job {job.pk}")
                return response
        # after the commit, which keeps the jobs failed above
        if locked:
            raise unlock.Locked
        return Response(status=204)

    @protected
    def post(self, request, agentid):
        agent = _token_agent(request, agentid)
        job = get_object_or_404(
            RecoveryJob,
            pk=ident(request.data.get("id")),
            target=agent,
            operation="push",
            status="running",
        )
        return finish(job, request.data)


def report(data):
    fields = (
        "blocks_compared",
        "blocks_matched_skipped",
        "blocks_written",
        "bytes_written_saved",
        "restore_duration_ms",
        "files_written",
        "files_skipped",
    )
    result = {k: number(data, k, 0, 0, 2**63 - 1) for k in fields}
    require(result["blocks_matched_skipped"] <= result["blocks_compared"])
    if skipped := number(data, "attributes_skipped", 0, 0, 2**63 - 1):
        result["attributes_skipped"] = skipped
    error = data.get("error")
    if isinstance(error, str) and data.get("ok") is not True:
        if clean := "".join(c if c.isprintable() else " " for c in error[:500]).strip():
            result["detail"] = clean
    return ("restored" if data.get("ok") is True else "failed"), result


def finish(job, data):
    job.status, result = report(data)
    # A restore keeps its ticket digest until expiry, only for a repeated report.
    require(
        RecoveryJob.objects.filter(pk=job.pk, status="running").update(
            status=job.status, result=result
        )
    )
    if job.operation == "push":
        recovery_jobs.artifact(job).unlink(missing_ok=True)
    record(job.image, job.actor, f"job {job.pk} reported {job.status}: {result}")
    return Response(status=204)


def mac(value):
    require(isinstance(value, str))
    clean = value.lower().replace(":", "").replace("-", "")
    require(re.fullmatch("[0-9a-f]{12}", clean), "Expected a network MAC address.")
    return clean


def new_profile(point, actor, data):
    pin = data.get("pin", "")
    server = origin(point.network_mode)
    require(
        server
        and re.fullmatch(r"https://[a-zA-Z0-9.:\[\]-]+", server)
        and isinstance(pin, str)
        and re.fullmatch("[0-9a-fA-F]{64}", pin),
        "Set the HTTPS imaging origin and SHA-256 leaf certificate pin.",
    )
    address = mac(data["mac"]) if data.get("mac") else ""
    group = number(data, "group", 0, 0, 2**31 - 1)
    if group:
        get_object_or_404(DeviceGroup, pk=group)
    device = data.get("device", "")
    auto = data.get("unattended") is True
    require(
        isinstance(device, str)
        and len(device) < 512
        and (
            not auto
            or device
            and (group or address)
            and data.get("confirm") == str(point.pk)
        ),
        "Unattended recovery requires a host or group, exact device and point confirmation.",
    )
    selected = data.get("drivers", [])
    require(isinstance(selected, list) and len(selected) <= 32)
    drivers = {
        str(row.id): row.digest
        for row in RecoveryDriver.objects.filter(pk__in=[ident(v) for v in selected])
    }
    require(len(drivers) == len(selected))
    mapping = data.get("mapping", {})
    require(
        isinstance(mapping, dict)
        and len(mapping) <= 128
        and all(
            isinstance(s, str) and re.fullmatch(r"[a-zA-Z0-9-]{1,80}", s)
            for pair in mapping.items()
            for s in pair
        )
    )
    win = data.get("windows_volume", "")
    require(isinstance(win, str) and (not win or re.fullmatch("[A-WYZa-wyz]:", win)))
    services = data.get("services", [])
    require(
        isinstance(services, list)
        and len(services) <= 32
        and all(
            isinstance(s, str) and re.fullmatch(r"[\w.-]{1,64}", s) for s in services
        )
    )
    with browse.Source(point) as src:
        recovery_vm.descriptor(src)
    token = secrets.token_urlsafe(32)
    profile = RecoveryProfile.objects.create(
        image=point,
        digest=digest(token),
        options=dict(
            server=server,
            pin=pin.lower(),
            mac=address,
            group=group,
            device=device,
            unattended=auto,
            delta=data.get("delta", True) is True,
            full_fallback=data.get("full_fallback") is True,
            universal=data.get("universal") is True,
            root_partition=number(data, "root_partition", 0, 0, 4096),
            efi_partition=number(data, "efi_partition", 0, 0, 4096),
            windows_volume=win.upper(),
            drivers=drivers,
            mapping=mapping,
            services=services,
        ),
        expires_at=timezone.now()
        + timedelta(seconds=number(data, "ttl", 900, 30, 86400)),
        max_uses=number(data, "max_uses", 1, 1, 1000),
    )
    record(
        point,
        actor,
        f"created profile {profile.id} expires {profile.expires_at.isoformat()} max {profile.max_uses}",
    )
    return Response(
        dict(id=profile.id, token=token, server=server, expires_at=profile.expires_at),
        status=201,
    )


def allowed(profile, request):
    opts = profile.options
    if not opts["mac"] and not opts["group"]:
        return True
    supplied = request.headers.get("X-Recovery-MAC", "")
    if not supplied:
        return False
    actual = mac(supplied)
    if opts["mac"] and actual != opts["mac"]:
        return False
    if opts["group"]:
        group = get_object_or_404(DeviceGroup, pk=opts["group"])
        for network, wmi in (
            group.agents().values_list("network_info", "wmi_detail").iterator()
        ):
            for value in re.findall(
                r"(?i)(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}", str((network, wmi))
            ):
                if mac(value) == actual:
                    return True
        return False
    return True


def session(profile, request, finished=False):
    now = timezone.now()
    job = get_object_or_404(
        RecoveryJob,
        profile=profile,
        status__in=("restored", "failed") if finished else ("running",),
        operation="restore",
        ticket=digest(request.headers.get("X-Recovery-Session", "")),
        expires_at__gt=now,
    )
    # Each use, even one a locked key refuses, moves the end a day ahead.
    until = min(now + SESSION, job.created_at + SESSION_CAP)
    if not finished and until - job.expires_at >= timedelta(hours=1):
        RecoveryJob.objects.filter(pk=job.pk, status="running").update(expires_at=until)
        job.expires_at = until
    return job


@transaction.atomic
def redeem(profile, request):
    # the point first, in the order of a delete, which does not see the new job
    get_object_or_404(
        Image.objects.select_for_update(),
        pk=profile.image_id,
        status=ImageStatus.VERIFIED,
    )
    locked = RecoveryProfile.objects.select_for_update().get(pk=profile.pk)
    if (
        locked.revoked
        or locked.expires_at <= timezone.now()
        or locked.uses >= locked.max_uses
        or not allowed(locked, request)
    ):
        raise PermissionDenied("Recovery token denied.")
    locked.uses += 1
    locked.save(update_fields=["uses"])
    ticket = secrets.token_urlsafe(32)
    job = RecoveryJob.objects.create(
        profile=locked,
        image=locked.image,
        operation="restore",
        actor="recovery",
        options={
            "mac": (
                mac(request.headers.get("X-Recovery-MAC", ""))
                if locked.options["mac"] or locked.options["group"]
                else ""
            )
        },
        status="running",
        ticket=digest(ticket),
        expires_at=timezone.now() + SESSION,
    )
    record(
        job.image,
        job.actor,
        f"redeemed profile {locked.id}, job {job.pk}, use {locked.uses}",
    )
    return job, ticket


@api_view(["GET", "POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@protected
def media(request, profile_id, operation):
    if not request.is_secure():
        raise PermissionDenied("HTTPS required.")
    p = get_object_or_404(
        RecoveryProfile.objects.select_related("image__agent", "image__storage_key"),
        pk=profile_id,
    )
    point = p.image
    token = operation in ("linux", "winpe", "ipxe", "open")
    # Expiry and uses bound the token; a redeemed session has its own end.
    if (
        p.revoked
        or token
        and p.expires_at <= timezone.now()
        or point.status != ImageStatus.VERIFIED
    ):
        record(point, "recovery", f"denied inactive profile {p.id}")
        raise PermissionDenied("Inactive recovery profile.")
    desc = None
    if token:
        secret = request.headers.get("X-Recovery-Token", "")
        if not hmac.compare_digest(p.digest, digest(secret)) or p.uses >= p.max_uses:
            record(point, "recovery", f"denied token for profile {p.id}")
            raise PermissionDenied("Invalid or consumed recovery token.")
        record(point, "recovery", f"{operation} for profile {p.id}")
        browse.unlocked(point)
        if operation in ("linux", "winpe"):
            config = recovery_media.configuration(p, secret)
            return (
                recovery_media.linux(config)
                if operation == "linux"
                else recovery_media.winpe(config)
            )
        # A refused key or layout must not spend a use.
        with browse.Source(point) as src:
            desc = recovery_vm.descriptor(src)
        job, ticket = redeem(p, request)
        if operation == "ipxe":
            return recovery_media.script(p, ticket)
    elif operation == "complete" and request.method == "POST":
        try:
            job = session(p, request)
        except Http404:
            # The answer to a report got lost; an identical repeat is no error.
            job = session(p, request, finished=True)
            require((job.status, job.result) == report(request.data))
            return Response(status=204)
        browse.unlocked(point)
        return finish(job, request.data)
    else:
        job = session(p, request)
        browse.unlocked(point)
        ticket = request.headers["X-Recovery-Session"]
    if operation in ("kernel", "initrd", "manifest"):
        record(point, "recovery", f"{operation} for job {job.pk}")
    if operation in ("open", "manifest"):
        if (
            not allowed(p, request)
            or job.options.get("mac")
            and mac(request.headers.get("X-Recovery-MAC", "")) != job.options["mac"]
        ):
            raise PermissionDenied("Recovery host denied.")
        if desc is None:
            with browse.Source(point) as src:
                desc = recovery_vm.descriptor(src)
        return Response(
            dict(
                id=job.pk,
                ticket=ticket,
                settings=p.options,
                block_size=blocks.BLOCK,
                **desc,
            )
        )
    if operation == "kernel":
        return FileResponse((recovery_media.assets() / "vmlinuz").open("rb"))
    if operation == "initrd":
        return recovery_media.initrd(p, ticket)
    if operation == "driver":
        key = str(ident(request.query_params.get("id")))
        require(key in p.options["drivers"])
        record(point, "recovery", f"driver {key} for job {job.id}")
        return FileResponse((recovery_jobs.directory() / f"{key}.zip").open("rb"))
    if operation == "block":
        index = number(
            request.query_params, "index", -1, 0, (point.raw_size - 1) // blocks.BLOCK
        )
        pos = index * blocks.BLOCK
        with browse.Source(point) as src:
            data = src.at(pos, min(blocks.BLOCK, point.raw_size - pos))
        checksum = hashlib.sha256(data).hexdigest()
        matched = (
            p.options["delta"] and request.headers.get("X-Block-SHA256") == checksum
        )
        response = HttpResponse(
            b"" if matched else data,
            content_type="application/octet-stream",
            status=204 if matched else 200,
        )
        response["X-Block-SHA256"] = checksum
        return response
    raise browse.Invalid("Unknown media operation.")
