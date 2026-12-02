# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import asyncio
import datetime as dt
import re

from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone as djangotime
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from agents.models import Agent
from clients.models import Site
from integrations.models import OpnsenseFirewall, UniFiController
from integrations.views import _restricted
from logs.models import AuditLog
from ulrmm.constants import AuditActionType, AuditObjType
from ulrmm.helpers import notify_error
from ulrmm.middleware import get_debug_info
from ulrmm.permissions import _has_perm, _has_perm_on_agent, _has_perm_on_site
from ulrmm.throttles import NetmonTestThrottle

from . import supplies
from .models import (
    MAX_DEVICES,
    NetworkDevice,
    Vlan,
    agent_ips,
    probe_scope,
    site_vlans,
    with_local_ips,
)
from .permissions import NetworkDevicePerms, VlanPerms
from .probe import probe
from .serializers import NetworkDeviceSerializer, VlanSerializer
from .vlans import MAX_IPS, agent_check, device_check, import_plan

MAX_LIST = 5000
_SITE_RE = re.compile(r"[0-9]{1,10}")


def _site_arg(value) -> int:
    if not _SITE_RE.fullmatch(str(value)):
        raise ValidationError({"site": "A site id."})
    return int(value)


def _site_scope(user, value) -> int:
    """The site of a body or query, 403 outside the user's sites."""
    if isinstance(value, dict):
        value = value.get("site")
    site = get_object_or_404(Site, pk=_site_arg(value)).pk
    if not _has_perm_on_site(user, site):
        raise PermissionDenied()
    return site


class GetAddNetworkDevices(APIView):
    permission_classes = [IsAuthenticated, NetworkDevicePerms]

    def get(self, request):
        devices = list(
            NetworkDevice.objects.filter_by_role(request.user)  # type: ignore
            .select_related("site__client")
            .order_by("site__client__name", "site__name", "name")
        )
        context = {"vlans": site_vlans({d.site_id for d in devices})}
        return Response(
            NetworkDeviceSerializer(devices, many=True, context=context).data
        )

    def post(self, request):
        serializer = NetworkDeviceSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if not _has_perm_on_site(request.user, serializer.validated_data["site"].pk):
            raise PermissionDenied()
        if NetworkDevice.objects.count() >= MAX_DEVICES:
            return notify_error(f"The server monitors at most {MAX_DEVICES} devices.")

        device = serializer.save()
        return Response(f"{device.name} was added")


class GetEditDeleteNetworkDevice(APIView):
    permission_classes = [IsAuthenticated, NetworkDevicePerms]

    def get(self, request, pk):
        device = get_object_or_404(NetworkDevice, pk=pk)
        context = {"vlans": site_vlans([device.site_id])}
        return Response(NetworkDeviceSerializer(device, context=context).data)

    def put(self, request, pk):
        device = get_object_or_404(NetworkDevice, pk=pk)
        serializer = NetworkDeviceSerializer(
            instance=device, data=request.data, partial=True
        )
        serializer.is_valid(raise_exception=True)
        # the permission class checked the current site, this is the new one
        site = serializer.validated_data.get("site", device.site)
        if not _has_perm_on_site(request.user, site.pk):
            raise PermissionDenied()

        serializer.save()
        return Response(f"{device.name} was edited")

    def delete(self, request, pk):
        device = get_object_or_404(NetworkDevice, pk=pk)
        device.delete()
        return Response(f"{device.name} was deleted")


class TestNetworkDevice(APIView):
    permission_classes = [IsAuthenticated, NetworkDevicePerms]
    throttle_classes = [NetmonTestThrottle]

    def post(self, request, pk):
        device = get_object_or_404(NetworkDevice, pk=pk)
        vlans = site_vlans([device.site_id])[device.site_id]
        try:
            target = device.probe_target(*probe_scope(), vlans)
        except ValueError as e:
            return notify_error(str(e))

        lock = f"netmon_test_{device.pk}"
        if not cache.add(lock, request.user.pk, 30):
            return notify_error("This device is being tested already.")
        try:
            AuditLog.objects.create(
                username=request.user.username,
                object_type=AuditObjType.NETWORK_DEVICE,
                action=AuditActionType.CHECK_RUN,
                message=f"{request.user.username} tested {device}",
                debug_info=get_debug_info(),
            )
            result = asyncio.run(probe(target))
        finally:
            cache.delete(lock)

        return Response(result)


class DeviceSupplies(APIView):
    permission_classes = [IsAuthenticated, NetworkDevicePerms]

    def get(self, request, pk):
        device = get_object_or_404(NetworkDevice, pk=pk)
        today = djangotime.localdate(timezone=djangotime.get_default_timezone())
        since = today - dt.timedelta(days=supplies.HISTORY_DAYS)
        readings = (
            device.supply_readings.filter(day__gte=since)
            .order_by("day")
            .values("day", "key", "name", "color", "percent", "pages")
        )
        printer = (device.last_result or {}).get("printer")
        monitors = [m for m in device.monitors if m.get("type") == "printer"]
        threshold = monitors[0]["threshold"] if monitors else None
        return Response(supplies.report(printer, readings, today, threshold))


def _lock(site: int) -> None:
    """Serializes the VLAN changes of a site: the overlap check and the cap
    read the other VLANs."""
    Site.objects.select_for_update().get(pk=site)


def _save(serializer) -> Vlan:
    try:
        return serializer.save()
    except IntegrityError:
        # a second request added the same VLAN id meanwhile
        raise ValidationError({"vid": "This VLAN exists at this site already."})


class GetAddVlans(APIView):
    permission_classes = [IsAuthenticated, VlanPerms]

    def get(self, request):
        vlans = Vlan.objects.filter_by_role(request.user)  # type: ignore
        if "site" in request.query_params:
            site = _site_scope(request.user, request.query_params["site"])
            vlans = vlans.filter(site_id=site)
        vlans = vlans.order_by("site_id", "vid")[:MAX_LIST]
        return Response(VlanSerializer(vlans, many=True).data)

    def post(self, request):
        # before validation: its errors name the site's other VLANs
        site = _site_scope(request.user, request.data)
        with transaction.atomic():
            _lock(site)
            serializer = VlanSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            vlan = _save(serializer)
        return Response(f"{vlan} was added")


class EditDeleteVlan(APIView):
    permission_classes = [IsAuthenticated, VlanPerms]

    def put(self, request, pk):
        site = get_object_or_404(Vlan, pk=pk).site_id
        with transaction.atomic():
            _lock(site)
            vlan = get_object_or_404(Vlan, pk=pk)
            serializer = VlanSerializer(instance=vlan, data=request.data, partial=True)
            serializer.is_valid(raise_exception=True)
            _save(serializer)
        return Response(f"{vlan} was edited")

    def delete(self, request, pk):
        # under the lock: an update that waits for it finds the VLAN gone
        site = get_object_or_404(Vlan, pk=pk).site_id
        with transaction.atomic():
            _lock(site)
            vlan = get_object_or_404(Vlan, pk=pk)
            vlan.delete()
        return Response(f"{vlan} was deleted")


class ImportVlans(APIView):
    """GET: how many VLANs an import would create now, POST: the import."""

    permission_classes = [IsAuthenticated, VlanPerms]

    def site(self, request, value) -> int:
        # the integrations' networks are global, not per client; VlanPerms
        # lets a GET through with the list flag only
        if (
            not _has_perm(request, "can_manage_network_devices")
            or not _has_perm(request, "can_list_agents")
            or _restricted(request.user)
        ):
            raise PermissionDenied()
        return _site_scope(request.user, value)

    def plan(self, site: int) -> tuple[list, list]:
        entries = []
        for model in (UniFiController, OpnsenseFirewall):
            source = model.get()
            if source.enabled and isinstance(source.vlans, list):
                entries += [v for v in source.vlans if isinstance(v, dict)]
        existing = Vlan.objects.filter(site_id=site).values("vid", "name", "subnets")
        return import_plan(entries, list(existing))

    def get(self, request):
        new, _ = self.plan(self.site(request, request.query_params.get("site")))
        return Response({"available": len(new)})

    def post(self, request):
        site = self.site(request, request.data)
        created = 0
        with transaction.atomic():
            _lock(site)
            new, skipped = self.plan(site)
            for row in new:
                try:
                    with transaction.atomic():
                        Vlan(site_id=site, **row).save()
                except IntegrityError:
                    reason = "created elsewhere at the same time"
                    skipped.append({"vid": row["vid"], "reason": reason})
                    continue
                created += 1
        return Response({"created": created, "skipped": skipped})


class CheckVlans(APIView):
    permission_classes = [IsAuthenticated, VlanPerms]

    def get(self, request):
        site_id = _site_scope(request.user, request.query_params.get("site"))
        site = site_vlans([site_id])[site_id]
        rows = []
        devices = NetworkDevice.objects.filter(site_id=site_id).order_by("name")
        for device in devices.only("pk", "name", "kind", "host"):
            rows.append(
                {
                    "type": "device",
                    "id": device.pk,
                    "name": device.name,
                    "kind": device.kind,
                    "ips": [device.host],
                    **device_check(device.kind, device.host, site),
                }
            )
        # addresses and types of agents are agent data
        if not _has_perm(request, "can_list_agents"):
            return Response(rows)
        agents = (
            Agent.objects.filter_by_role(request.user)  # type: ignore
            .filter(site_id=site_id)
            .only("pk", "agent_id", "hostname", "monitoring_type", "plat")
            .order_by("hostname")
        )
        for agent in with_local_ips(agents)[:MAX_LIST].iterator(chunk_size=500):
            ips = agent_ips(agent)
            # the addresses that count first
            shown = sorted(ips, key=lambda ip: site.vlan_of(ip) is None)
            rows.append(
                {
                    "type": "agent",
                    "id": agent.agent_id,
                    "name": agent.hostname,
                    "kind": agent.monitoring_type,
                    "ips": shown[:MAX_IPS],
                    **agent_check(agent.monitoring_type, ips, site),
                }
            )
        return Response(rows)


class AgentVlan(APIView):
    permission_classes = [IsAuthenticated, VlanPerms]

    def get(self, request, agent_id):
        if not _has_perm(request, "can_list_agents") or not _has_perm_on_agent(
            request.user, agent_id
        ):
            raise PermissionDenied()
        agents = Agent.objects.only("pk", "site", "monitoring_type", "plat")
        agent = get_object_or_404(with_local_ips(agents), agent_id=agent_id)
        site = site_vlans([agent.site_id])[agent.site_id]
        return Response(agent_check(agent.monitoring_type, agent_ips(agent), site))
