# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Import from another RMM. Superusers only: an import writes clients,
sites, scripts, keystore entries, policies, roles and users for everyone."""

import json
from contextlib import contextmanager

from django.conf import settings
from django.shortcuts import get_object_or_404
from django.utils import timezone as djangotime
from rest_framework import permissions, serializers
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.utils import DELETE_NEEDS_TOTP, has_superuser_rights, verify_fresh_totp
from accounts.views import _body
from logs.models import AuditLog, DebugLog
from ulrmm.constants import REDIS_LOCK_EXPIRE, AuditActionType, AuditObjType
from ulrmm.helpers import notify_error
from ulrmm.utils import redis_lock

from . import engine, link, removal, runs
from .models import ImportedDevice, ImportRun, ImportSource, MigrateState, SourceKind
from .runs import lock_id
from .sources import SourceError, file, reach, source_class
from .sources.base import URL_RE
from .tasks import BUSY, fetch_task, import_task, migrate_task

MAX_DEVICES = 20000
REFUSED = "was refused an export file for"
NO_SERVER = "A source read from a file has no server behind it."
NO_INSTALL = (
    f"{NO_SERVER} Install the agent with a deployment link or by hand; "
    "the device links by host name and site when it enrolls."
)
NO_REMOVE = (
    f"{NO_SERVER} Remove the old agent on each device by hand, before the "
    "ulrmm agent is installed there."
)
# a request killed by the harakiri never releases its lock
HARAKIRI = int(getattr(settings, "UWSGI_HARAKIRI", 300))
REQUEST_LOCK = HARAKIRI + 30 if HARAKIRI > 0 else REDIS_LOCK_EXPIRE


class ImportPerms(permissions.BasePermission):
    def has_permission(self, r, view) -> bool:
        return has_superuser_rights(r.user)


@contextmanager
def _locked(pk: int, what: str):
    """The source as it is once nothing else writes to it; None while a read,
    an import or a send still does, or an import waits to start."""
    with redis_lock(lock_id(pk), what, ttl=REQUEST_LOCK) as acquired:
        free = acquired and runs.open_run(pk) is None
        yield get_object_or_404(ImportSource, pk=pk) if free else None


def _audit(request, source, message: str, **counts) -> None:
    AuditLog.objects.create(
        username=request.user.username,
        object_type=AuditObjType.BULK,
        action=AuditActionType.MODIFY,
        message=f"{request.user.username} {message} {source.name}"[:255],
        after_value={"source": source.name, **counts},
    )


def _secrets(source) -> dict:
    try:
        return json.loads(source.secret) if source.secret else {}
    except ValueError:
        return {}


class SourceSerializer(serializers.ModelSerializer):
    # required for a source with a server, see validate
    url = serializers.RegexField(
        URL_RE,
        max_length=255,
        required=False,
        allow_blank=True,
        error_messages={"invalid": "https://host[:port][/path]"},
    )
    name = serializers.CharField(max_length=100)
    options = serializers.DictField(
        child=serializers.CharField(max_length=255, allow_blank=True),
        required=False,
    )
    # write-only: a missing or blank key keeps the stored one, null deletes it
    secrets = serializers.DictField(
        child=serializers.CharField(
            max_length=4096, allow_blank=True, allow_null=True, trim_whitespace=False
        ),
        write_only=True,
        required=False,
    )

    class Meta:
        model = ImportSource
        fields = (
            "id",
            "kind",
            "name",
            "url",
            "verify_tls",
            "from_file",
            "options",
            "secrets",
            "last_fetch",
            "last_import",
            "last_error",
        )
        read_only_fields = ("last_fetch", "last_import", "last_error")

    def to_representation(self, instance):
        ret = super().to_representation(instance)
        cls = source_class(instance.kind)
        names = () if instance.from_file else cls.SECRETS
        stored = _secrets(instance)
        plats, removes = reach(instance)
        ret["secrets_set"] = [k for k in names if stored.get(k)]
        ret["push_plats"] = list(plats)
        ret["parts"] = list(cls.PARTS)
        ret["removes_agent"] = removes
        # the import that waits or runs, so a page that was reloaded finds it
        ret["run"] = runs.open_run(instance.pk)
        return ret

    def validate_kind(self, value):
        if self.instance and value != self.instance.kind:
            raise ValidationError("The kind of a source cannot change.")
        return value

    def validate_from_file(self, value):
        if self.instance and value != self.instance.from_file:
            raise ValidationError("A source cannot switch between a server and a file.")
        return value

    def validate(self, attrs):
        inst = self.instance
        kind = attrs.get("kind") or (inst and inst.kind)
        if kind not in SourceKind.values:
            raise ValidationError({"kind": "Choose a source."})
        if attrs.get("from_file", inst and inst.from_file):
            if not source_class(kind).FILE:
                label = SourceKind(kind).label
                raise ValidationError(
                    {"from_file": f"{label} cannot be imported from a file."}
                )
            if any(attrs.get("secrets", {}).values()):
                raise ValidationError(
                    {"secrets": "A source read from a file takes no credentials."}
                )
            attrs.pop("secrets", None)
            # set by the first upload, see Upload
            if inst:
                attrs.pop("url", None)
            else:
                attrs["url"] = ""
            return attrs
        if not attrs.get("url", inst and inst.url):
            raise ValidationError({"url": "This field is required."})
        names = source_class(kind).SECRETS
        stored = _secrets(inst) if inst else {}
        given = attrs.pop("secrets", {})
        unknown = set(given) - set(names)
        if unknown:
            raise ValidationError({"secrets": f"unknown: {', '.join(sorted(unknown))}"})
        if inst and "url" in attrs and attrs["url"].rstrip("/") != inst.url.rstrip("/"):
            # its device rows hold ids of the old server
            if inst.devices.exists():
                raise ValidationError(
                    {
                        "url": "This source holds devices of its server. For "
                        "another server add a new source."
                    }
                )
            # stored secrets never follow the address to another host
            kept = [k for k in names if stored.get(k) and not given.get(k)]
            if kept:
                raise ValidationError(
                    {"secrets": f"The address changed, enter {', '.join(kept)} again."}
                )
            # what was read from or created by the old host is not this one's
            attrs.update(snapshot={}, last_fetch=None, created={})
        for k, v in given.items():
            if v is None:
                stored.pop(k, None)
            elif v and not v.isascii():
                # a request header cannot carry it, and the error would quote it
                raise ValidationError(
                    {"secrets": f"{k} may only hold plain ASCII characters."}
                )
            elif v:
                stored[k] = v
        attrs["secret"] = json.dumps(stored) if stored else ""
        return attrs

    def update(self, instance, validated_data):
        if validated_data.get("created") == {}:
            # the address changed: ids of the old server
            instance.known.all().delete()
        return super().update(instance, validated_data)


class Sources(APIView):
    permission_classes = [IsAuthenticated, ImportPerms]

    def get(self, request):
        return Response(
            SourceSerializer(
                ImportSource.objects.defer("snapshot").order_by("pk"), many=True
            ).data
        )

    def post(self, request):
        s = SourceSerializer(data=request.data)
        s.is_valid(raise_exception=True)
        return Response(SourceSerializer(s.save()).data, status=201)


class SourceDetail(APIView):
    permission_classes = [IsAuthenticated, ImportPerms]

    def get(self, request, pk):
        return Response(SourceSerializer(get_object_or_404(ImportSource, pk=pk)).data)

    def put(self, request, pk):
        # a save during a fetch or import would write stale rows back
        with _locked(pk, "edit") as source:
            if source is None:
                return Response(BUSY, status=409)
            s = SourceSerializer(source, data=request.data, partial=True)
            s.is_valid(raise_exception=True)
            return Response(SourceSerializer(s.save()).data)

    def delete(self, request, pk):
        # its rows would go away under a running fetch, import or link
        with _locked(pk, "delete") as source:
            if source is None:
                return Response(BUSY, status=409)
            source.delete()
        return Response("The source was deleted")


class Fetch(APIView):
    """Reads the source in the background; poll the source for last_fetch."""

    permission_classes = [IsAuthenticated, ImportPerms]

    def post(self, request, pk):
        source = get_object_or_404(ImportSource, pk=pk)
        if source.from_file:
            return notify_error(
                "This source has no server to read. Upload the export file instead."
            )
        if runs.busy(source.pk):
            return Response(BUSY, status=409)
        # the page polls right away: an old error is not this run's
        ImportSource.objects.filter(pk=source.pk).update(last_error="")
        fetch_task.delay(source.pk)
        return Response({"queued": True}, status=202)


class Upload(APIView):
    """Reads an export file into the source's snapshot, see sources/file.py."""

    permission_classes = [IsAuthenticated, ImportPerms]

    def post(self, request, pk):
        source = get_object_or_404(ImportSource, pk=pk)
        if not source.from_file:
            return notify_error("This source is read from its server, not from a file.")
        upload, key = request.FILES.get("file"), request.data.get("key")
        if upload is None or not isinstance(key, str) or not key.strip():
            return notify_error("Choose the export file and enter its file key.")
        if upload.size > file.MAX_FILE:
            return notify_error(f"The file is larger than {file.MAX_FILE // 2**20} MB.")
        with redis_lock(lock_id(source.pk), "upload", ttl=REQUEST_LOCK) as acquired:
            if not acquired or runs.open_run(source.pk):
                return Response(BUSY, status=409)
            try:
                snapshot, origin = file.read(upload.read(), key, source.kind)
            except SourceError as e:
                _audit(request, source, REFUSED, reason=str(e)[:500])
                return notify_error(str(e))
            except Exception as e:
                # the type only: a message could quote the file
                _audit(request, source, REFUSED, reason=type(e).__name__)
                DebugLog.error(
                    message=f"export file for {source.name}: {type(e).__name__}"
                )
                return notify_error(f"unexpected error: {type(e).__name__}")
            source = get_object_or_404(ImportSource, pk=pk)
            # what was created from one server is never completed from another
            if source.url and source.url.rstrip("/") != origin.rstrip("/"):
                _audit(request, source, REFUSED, reason=f"it is of {origin}")
                return notify_error(
                    f"This file is an export of {origin}. This source holds "
                    f"{source.url}. For another server add a new source; for the "
                    f"same server export it again with the address {source.url}."
                )
            ImportSource.objects.filter(pk=source.pk).update(
                url=origin,
                snapshot=snapshot,
                last_fetch=djangotime.now(),
                last_error="",
            )
            _audit(
                request,
                source,
                "uploaded an export file to",
                origin=origin,
                clients=len(snapshot["clients"]),
                devices=len(snapshot["devices"]),
            )
        return Response(SourceSerializer(get_object_or_404(ImportSource, pk=pk)).data)


class Plan(APIView):
    permission_classes = [IsAuthenticated, ImportPerms]

    def get(self, request, pk):
        source = get_object_or_404(ImportSource, pk=pk)
        if refused := _unread(source):
            return refused
        return Response(engine.plan(source))


class Import(APIView):
    """Starts an import in the background; poll its run, see RunDetail."""

    permission_classes = [IsAuthenticated, ImportPerms]

    def post(self, request, pk):
        source = get_object_or_404(ImportSource, pk=pk)
        parts = _body(request).get("parts")
        activate = _body(request).get("activate", False)
        if (
            not isinstance(parts, list)
            or not parts
            or any(p not in engine.PARTS for p in parts)
        ):
            return notify_error(f"parts: a list of {', '.join(engine.PARTS)}")
        if not isinstance(activate, bool):
            return notify_error("activate: true or false")
        with _locked(source.pk, "import") as source:
            if source is None:
                return Response(BUSY, status=409)
            if refused := _unread(source):
                return refused
            parts = [p for p in engine.PARTS if p in parts]
            run = runs.queue(source, request.user.username, parts, activate)
            # one cut off by a restart writes no entry with its result
            _audit(request, source, "started an import from", parts=parts)
        import_task.delay(run.pk)
        return Response({"run": run.pk}, status=202)


class RunSerializer(serializers.ModelSerializer):
    class Meta:
        model = ImportRun
        fields = (
            "id",
            "username",
            "parts",
            "activate",
            "state",
            "created_at",
            "started_at",
            "finished_at",
            "error",
            "added",
            "left_out",
        )


class Runs(APIView):
    """The last imports of a source, the newest first."""

    permission_classes = [IsAuthenticated, ImportPerms]

    def get(self, request, pk):
        source = get_object_or_404(ImportSource.objects.defer("snapshot"), pk=pk)
        runs.open_run(source.pk)
        rows = source.runs.defer("result").order_by("-pk")
        return Response(RunSerializer(rows, many=True).data)


class RunDetail(APIView):
    """One import with its progress and, once it ended, its report."""

    permission_classes = [IsAuthenticated, ImportPerms]

    def get(self, request, pk, run):
        runs.open_run(pk)
        row = get_object_or_404(ImportRun.objects.defer("result"), source=pk, pk=run)
        return Response(
            {
                **RunSerializer(row).data,
                "progress": runs.progress(row),
                "result": None if row.state in runs.OPEN else row.result or None,
            }
        )


class Devices(APIView):
    permission_classes = [IsAuthenticated, ImportPerms]

    def get(self, request, pk):
        source = get_object_or_404(ImportSource, pk=pk)
        rows = source.devices.select_related(
            "site__client", "agent__alert_template"
        ).order_by("site__client__name", "site__name", "hostname")[:MAX_DEVICES]
        return Response(
            [
                {
                    "id": d.pk,
                    "hostname": d.hostname,
                    "plat": d.plat,
                    "os_name": d.os_name,
                    "monitoring_type": d.monitoring_type,
                    "client": d.site.client.name if d.site else "",
                    "site": d.site.name if d.site else "",
                    "agent_id": d.agent.agent_id if d.agent else None,
                    "agent_status": d.agent.status if d.agent else None,
                    "migrate_state": d.migrate_state,
                    "migrate_error": d.migrate_error,
                    "sent_at": d.sent_at,
                    "remove_requested_at": d.remove_requested_at,
                    "remove_state": d.remove_state,
                    "remove_at": d.remove_at,
                    "remove_reason": d.remove_reason,
                    "recovery": d.recovery,
                    # device-level objects the link step could not take
                    "link_skipped": (d.data or {}).get("link_skipped", []),
                    # checks, tasks and patch policy that wait for Release
                    "held": link.held(d),
                }
                for d in rows
            ]
        )


class Link(APIView):
    permission_classes = [IsAuthenticated, ImportPerms]

    def post(self, request, pk):
        with _locked(pk, "link") as source:
            if source is None:
                return Response(BUSY, status=409)
            linked = link.link_source(source)
            _audit(request, source, "linked devices of", linked=linked)
            return Response({"linked": linked})


class Release(APIView):
    """Hands the given devices the checks, tasks and patch policies the import
    held back for a review, see link.release."""

    permission_classes = [IsAuthenticated, ImportPerms]

    def post(self, request, pk):
        ids = _ids(request)
        if ids is None:
            return notify_error("devices: a list of device ids")
        with _locked(pk, "release") as source:
            if source is None:
                return Response(BUSY, status=409)
            devices = source.devices.filter(pk__in=ids)
            waiting = [d for d in devices if link.held(d)]
            for device in waiting:
                link.release(device)
            _audit(
                request,
                source,
                "released checks, tasks and patch policies of devices of",
                released=len(waiting),
                devices=[d.hostname for d in waiting],
            )
        return Response({"released": len(waiting)})


def _unread(source):
    why = runs.unread(source)
    return notify_error(why) if why else None


def _ids(request):
    ids = _body(request).get("devices")
    if (
        not isinstance(ids, list)
        or not ids
        or len(ids) > MAX_DEVICES
        or not all(isinstance(i, int) and not isinstance(i, bool) for i in ids)
    ):
        return None
    return ids


def _can_remove(source):
    if source.from_file:
        return notify_error(NO_REMOVE)
    if not reach(source)[1]:
        return notify_error(
            f"{source.get_kind_display()} cannot remove its agent from a device."
        )
    return None


def _source_ids(source, ids) -> list[int]:
    return list(
        ImportedDevice.objects.filter(source=source, pk__in=ids).values_list(
            "pk", flat=True
        )
    )


class Migrate(APIView):
    """Sends the installer to the given devices in the background. With
    remove_old the old agent is removed later, see removal.py."""

    permission_classes = [IsAuthenticated, ImportPerms]

    def post(self, request, pk):
        source = get_object_or_404(ImportSource, pk=pk)
        ids = _ids(request)
        if ids is None:
            return notify_error("devices: a list of device ids")
        remove_old = _body(request).get("remove_old", False)
        if not isinstance(remove_old, bool):
            return notify_error("remove_old: true or false")
        if source.from_file:
            return notify_error(NO_INSTALL)
        if remove_old and (refused := _can_remove(source)):
            return refused
        if not reach(source)[0]:
            return notify_error(
                f"{source.get_kind_display()} cannot run commands on its devices. "
                "Install the agent with a deployment; it links on enrollment."
            )
        # before the code: a refusal here must not use it up
        if runs.busy(source.pk):
            return Response(BUSY, status=409)
        # single use, so checked after every other refusal
        if remove_old and not verify_fresh_totp(
            request.user, _body(request).get("totp_code")
        ):
            return notify_error(DELETE_NEEDS_TOTP)
        ids = _source_ids(source, ids)
        # queued: the state comes back once the device was handled
        ImportedDevice.objects.filter(pk__in=ids, agent=None).update(
            migrate_state=MigrateState.NONE, migrate_error=""
        )
        requested = (
            removal.request(source, ids, request.user.username) if remove_old else 0
        )
        ImportSource.objects.filter(pk=source.pk).update(last_error="")
        migrate_task.delay(source.pk, ids)
        return Response({"queued": len(ids), "remove_requested": requested}, status=202)


class Remove(APIView):
    """Asks for the removal of the old agent without sending an installer,
    for devices whose agent was installed another way."""

    permission_classes = [IsAuthenticated, ImportPerms]

    def post(self, request, pk):
        source = get_object_or_404(ImportSource, pk=pk)
        ids = _ids(request)
        if ids is None:
            return notify_error("devices: a list of device ids")
        if refused := _can_remove(source):
            return refused
        if not verify_fresh_totp(request.user, _body(request).get("totp_code")):
            return notify_error(DELETE_NEEDS_TOTP)
        ids = _source_ids(source, ids)
        return Response(
            {"remove_requested": removal.request(source, ids, request.user.username)}
        )


class Withdraw(APIView):
    """Withdraws the removal of the old agent where it was not sent yet;
    in_flight counts the devices it came too late for."""

    permission_classes = [IsAuthenticated, ImportPerms]

    def post(self, request, pk):
        source = get_object_or_404(ImportSource, pk=pk)
        ids = _ids(request)
        if ids is None:
            return notify_error("devices: a list of device ids")
        return Response(removal.withdraw(source, ids, request.user.username))
