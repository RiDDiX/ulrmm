# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Administrative controls. Never put key material into policy documents."""

from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.module_loading import import_string
from django.views.decorators.debug import sensitive_variables, sensitive_post_parameters
from rest_framework import serializers
from rest_framework.decorators import api_view
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response

from core.utils import stepup_denied

from . import resolver, unlock, vault
from .models import (
    OPEN_RUNS,
    BackupPolicy,
    BackupRun,
    Image,
    ImageStatus,
    StorageKey,
    StorageTarget,
)
from .serializers import ThrottleSerializer
from .service import audit

SCOPES = ("device", "site", "tenant", "global")


class Limits(serializers.Serializer):
    throttle = ThrottleSerializer(required=False)
    upload_mib = serializers.IntegerField(min_value=0, max_value=1024, default=0)
    cpu_percent = serializers.IntegerField(min_value=1, max_value=100, default=100)
    priority = serializers.ChoiceField(choices=("normal", "background"), required=False)


class Capture(serializers.Serializer):
    mode = serializers.ChoiceField(
        choices=("native", "disk", "partition", "files"), default="native"
    )
    source = serializers.CharField(max_length=1024, allow_blank=True, default="")
    cache_mib = serializers.IntegerField(min_value=8, max_value=4096, default=512)
    include = serializers.ListField(
        child=serializers.CharField(max_length=1024), max_length=128, default=list
    )
    exclude = serializers.ListField(
        child=serializers.CharField(max_length=1024), max_length=128, default=list
    )
    max_size = serializers.IntegerField(min_value=0, max_value=2**63 - 1, default=0)
    encryption = serializers.ChoiceField(
        choices=("logical", "raw_encrypted"), default="logical"
    )
    writer_policy = serializers.ChoiceField(
        choices=("strict", "warn_and_continue"), default="strict"
    )
    exclude_paging = serializers.BooleanField(default=True)
    exclude_shadow = serializers.BooleanField(default=False)
    snapshot_mib = serializers.IntegerField(
        min_value=16, max_value=1048576, default=1024
    )
    freeze = serializers.BooleanField(default=False)

    def validate(self, data):
        if data["mode"] != "native" and not data["source"]:
            raise ValidationError("Select an absolute path, disk or volume.")
        if data["mode"] == "files" and data["encryption"] == "raw_encrypted":
            raise ValidationError("File capture requires an unlocked volume.")
        if data["mode"] != "files" and (
            data["include"] or data["exclude"] or data["max_size"]
        ):
            raise ValidationError("File filters require file capture.")
        return data


class Options(Limits):
    capture = Capture(required=False)
    mode = serializers.ChoiceField(choices=("escrow", "zk"), default="escrow")
    dedup_scope = serializers.ChoiceField(choices=SCOPES, default="site")
    sync_mode = serializers.ChoiceField(
        choices=("per_chunk", "checkpoint_batch"), default="checkpoint_batch"
    )
    lock_mode = serializers.ChoiceField(
        choices=("governance", "compliance"), default="governance"
    )
    lock_days = serializers.IntegerField(min_value=0, max_value=36500, default=0)


def select_rule(profile, members, target):
    tab = resolver.table()
    candidates = [
        tab["global"],
        tab["client"].get(members.get("client")),
        tab["site"].get(members.get("site")),
        *resolver._shared(members, tab),
        tab["policies"].get(profile.policy_id),
    ]
    ids = [p["id"] for p in candidates if p]
    policies = BackupPolicy.objects.filter(
        pk__in=ids, storage_key__isnull=False
    ).in_bulk()
    policy = next((policies[pk] for pk in reversed(ids) if pk in policies), None)
    base = target if target and target.storage_key_id else None
    rule = policy or base
    if not rule:
        return None, {}
    options = rule.protection.copy()
    if base and policy:
        if "capture" in base.protection:
            defaults = base.protection["capture"]
            selected = options.setdefault("capture", defaults.copy())
            options["capture"] = {
                **selected,
                "cache_mib": min(selected["cache_mib"], defaults["cache_mib"]),
            }
        options["dedup_scope"] = min(
            options["dedup_scope"], base.protection["dedup_scope"], key=SCOPES.index
        )
        options["lock_days"] = max(options["lock_days"], base.protection["lock_days"])
        if base.protection["lock_mode"] == "compliance":
            options["lock_mode"] = "compliance"
        if base.protection["mode"] == "zk" and options["mode"] != "zk":
            raise ValidationError("This target requires zero-knowledge encryption.")
    return rule, options


def _admin(request):
    if not request.user.is_superuser or not request.is_secure():
        raise PermissionDenied(
            "Backup key administration requires an administrator over HTTPS."
        )


def _describe(obj):
    return {
        "options": obj.protection,
        "key": str(obj.storage_key_id) if obj.storage_key_id else None,
    }


@sensitive_post_parameters()
@api_view(["GET", "PUT"])
@transaction.atomic
@sensitive_variables()
def configure(request, kind, pk):
    _admin(request)
    model = StorageTarget if kind == "target" else BackupPolicy
    obj = get_object_or_404(model.objects.select_for_update(), pk=pk)
    if request.method == "GET":
        return Response(_describe(obj))
    if denied := stepup_denied(
        request, "Changing backup protection requires re-authentication."
    ):
        return denied
    serializer = Options(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    if (
        data["dedup_scope"] == "global"
        and request.data.get("accept_global") is not True
    ):
        raise ValidationError(
            "Global deduplication exposes content equality across tenants. Explicit approval is required."
        )
    if data["lock_mode"] == "compliance" and not data["lock_days"]:
        raise ValidationError("Set a nonzero compliance retention period.")
    if (
        not obj.storage_key_id
        or obj.storage_key.mode != data["mode"]
        or request.data.get("rotate") is True
    ):
        obj.storage_key = vault.create_key(
            data["mode"], request.data.get("passphrase"), request.user.username
        )
    obj.protection = data
    obj.save(update_fields=["storage_key", "protection"])
    audit(None, request.user.username, f"Storage v2 {kind} {pk} configured: {data}.")
    return Response(_describe(obj))


@sensitive_post_parameters()
@api_view(["POST"])
@sensitive_variables()
def session(request, key_id, action):
    _admin(request)
    if denied := stepup_denied(
        request, "Accessing an encrypted backup requires re-authentication."
    ):
        return denied
    key = get_object_or_404(StorageKey, pk=key_id, mode="zk")
    actor = request.user.username
    if action == "lock":
        try:
            unlock.access(key.pk, revoke=True)
        except unlock.Locked:
            audit(None, actor, f"Could not confirm revocation of backup key {key.pk}.")
            return Response(
                {"detail": "Key revocation could not be confirmed."}, status=503
            )
        audit(None, actor, f"Revoked backup key session {key.pk}.")
        return Response(status=204)
    seconds = serializers.IntegerField(min_value=1, max_value=900).run_validation(
        request.data.get("ttl", 300)
    )
    try:
        expires = vault.unlock_key(key, request.data.get("passphrase"), seconds, actor)
    except (ValidationError, unlock.Locked):
        audit(None, actor, f"Unlock refused for backup key {key.pk}.")
        return Response(
            {"detail": "Unable to unlock this key."},
            status=400,
        )
    return Response({"expires_at": expires})


def retain(image):
    days = image.protection.get("lock_days", 0)
    if not days:
        return
    deadline = timezone.now() + timedelta(days=days)
    image.locked_until = max(deadline, image.locked_until or deadline)
    backend = getattr(settings, "ULRMM_IMAGING_WORM_BACKEND", None)
    if backend:
        # Installation-owned callable. An error must abort publication.
        import_string(backend)(
            image=image, until=image.locked_until, mode=image.protection["lock_mode"]
        )
    image.save(update_fields=["locked_until"])
    audit(
        image.agent,
        "imaging",
        f"Set {image.protection['lock_mode']} lock on {image.pk} until {image.locked_until}.",
    )


@api_view(["POST"])
@transaction.atomic
def release(request, image_id):
    _admin(request)
    image = get_object_or_404(Image.objects.select_for_update(), pk=image_id)
    if image.protection.get("lock_mode") != "governance" or not image.protection.get(
        "lock_days"
    ):
        audit(
            image.agent, request.user.username, f"Lock override denied for {image.pk}."
        )
        return Response(
            {"detail": "Only governance locks can be released."}, status=409
        )
    if denied := stepup_denied(
        request, "Break-glass release of a backup retention lock."
    ):
        return denied
    reason = serializers.CharField(max_length=255).run_validation(
        request.data.get("reason")
    )
    image.locked_until = None
    image.save(update_fields=["locked_until"])
    audit(
        image.agent,
        request.user.username,
        f"Break-glass release of {image.pk}: {reason}",
    )
    return Response(status=204)


@api_view(["POST"])
@transaction.atomic
def control(request, agent_id, run_id):
    from .views import _agent, MANAGE

    agent = _agent(request.user, agent_id, MANAGE)
    image = get_object_or_404(
        Image.objects.select_for_update(of=("self",)), runs__pk=run_id, agent=agent
    )
    run = get_object_or_404(
        BackupRun.objects.select_for_update(of=("self",)),
        pk=run_id,
        image__agent=agent,
        status__in=OPEN_RUNS,
    )
    if run.step == "verify":
        return Response(status=409)
    if "retention" in request.data:
        _admin(request)
        if denied := stepup_denied(
            request, "Changing backup retention requires re-authentication."
        ):
            return denied
        new = request.data["retention"]
        if not image.domain_ref or not isinstance(new, dict):
            raise ValidationError("Run retention requires a storage v2 point.")
        days = serializers.IntegerField(min_value=1, max_value=36500).run_validation(
            new.get("lock_days")
        )
        mode = serializers.ChoiceField(
            choices=("governance", "compliance")
        ).run_validation(new.get("lock_mode"))
        if days < image.protection["lock_days"] or (
            image.protection["lock_mode"] == "compliance" and mode != "compliance"
        ):
            raise ValidationError("A run cannot weaken policy retention.")
        image.protection.update(lock_days=days, lock_mode=mode)
        image.save(update_fields=["protection"])
        audit(
            agent,
            request.user.username,
            f"Run {run.pk} retention increased to {mode} for {days} days.",
        )
    if "paused" in request.data:
        run.paused_by_user = serializers.BooleanField().run_validation(
            request.data["paused"]
        )
    if "limits" in request.data:
        limits = Limits(data=request.data["limits"], partial=True)
        limits.is_valid(raise_exception=True)
        run.limits.update(limits.validated_data)
    run.save(update_fields=["paused_by_user", "limits"])
    audit(
        agent,
        request.user.username,
        f"Run {run.id} paused={run.paused_by_user}, limits={run.limits}.",
    )
    return Response({"paused": run.paused_by_user, "limits": run.limits})


@api_view(["POST"])
@transaction.atomic
def synthetic(request, agent_id, image_id):
    from .views import _agent, MANAGE

    agent = _agent(request.user, agent_id, MANAGE)
    point = get_object_or_404(
        Image.objects.select_for_update(),
        pk=image_id,
        agent=agent,
        status=ImageStatus.VERIFIED,
        native__isnull=False,
    )
    if denied := stepup_denied(
        request, "Create a synthetic full from this verified point."
    ):
        return denied
    # Native maps are already complete. Clone their immutable references in
    # one SQL statement, preserving snapshot identity, seal and retention.
    import uuid
    from django.db import connection

    old = point.pk
    point.pk = uuid.uuid4()
    point.new_bytes = 0
    point.delete_after = None
    point.delete_requested_by = point.delete_reason = ""
    point.operator = request.user
    point.save(force_insert=True)
    with connection.cursor() as cur:
        cur.execute(
            "INSERT INTO imaging_imagepart (image_id, index, block_id) SELECT %s, index, block_id FROM imaging_imagepart WHERE image_id=%s",
            [point.pk, old],
        )
    retain(point)
    audit(
        agent, request.user.username, f"Synthetic full {point.pk} created from {old}."
    )
    return Response({"image_id": str(point.pk)}, status=201)
