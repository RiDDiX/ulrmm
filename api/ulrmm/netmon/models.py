# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import json
import socket
from collections import defaultdict
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Optional

import psutil
from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models.fields.json import KeyTransform

from core.utils import get_core_settings
from logs.models import BaseAuditModel
from remote.utils import decrypt_secret
from ulrmm.constants import AgentMonType, AlertSeverity, AlertType
from ulrmm.helpers import has_script_actions, has_webhook
from ulrmm.models import PermissionQuerySet

from .probe import AUTH_PROTOCOLS, address_error, clean, own_ok
from .vlans import MAX_ADAPTER_IPS, MAX_PARTS, SiteVlans, device_check, ipv4s

if TYPE_CHECKING:
    from alerts.models import Alert, AlertTemplate

# never change: stored secrets could no longer be decrypted
HKDF_INFO = b"netmon.NetworkDevice.snmp"
MAX_DEVICES = 256


class SnmpVersion(models.TextChoices):
    OFF = "off", "Off"
    V2C = "v2c", "v2c"
    V3 = "v3", "v3 (authPriv, AES-128)"


class DeviceKind(models.TextChoices):
    PRINTER = "printer", "Printer"
    SWITCH = "switch", "Switch"
    ROUTER = "router", "Router"
    FIREWALL = "firewall", "Firewall"
    AP = "ap", "Access point"
    NAS = "nas", "NAS"
    UPS = "ups", "UPS"
    OTHER = "other", "Other"


# VLAN rules name device types and agent monitoring types
VLAN_KINDS = DeviceKind.choices + AgentMonType.choices


class DeviceStatus(models.TextChoices):
    PENDING = "pending", "Pending"
    UP = "up", "Up"
    DEGRADED = "degraded", "Degraded"
    DOWN = "down", "Down"
    ERROR = "error", "Error"


def probe_scope() -> tuple[set[IPv4Network], set[IPv4Address]]:
    """(probeable nets, own addrs). attached privates + NETMON_ALLOWED_NETWORKS."""
    from agents.utils import server_networks

    own = {
        IPv4Address(a.address)
        for addrs in psutil.net_if_addrs().values()
        for a in addrs
        if a.family == socket.AF_INET
    }
    nets = {
        n
        for n in server_networks()
        if n.is_private and not n.is_loopback and not n.is_link_local
    }
    nets |= {IPv4Network(n) for n in getattr(settings, "NETMON_ALLOWED_NETWORKS", ())}
    return nets, own


class NetworkDevice(BaseAuditModel):
    objects = PermissionQuerySet.as_manager()

    site = models.ForeignKey(
        "clients.Site", related_name="network_devices", on_delete=models.CASCADE
    )
    name = models.CharField(max_length=255)
    kind = models.CharField(
        max_length=10,
        choices=DeviceKind.choices,
        default=DeviceKind.OTHER,
        db_default=DeviceKind.OTHER,
    )
    # an IPv4 literal, never a name, see probe.address_error
    host = models.GenericIPAddressField(protocol="IPv4")
    enabled = models.BooleanField(default=True)
    maintenance_mode = models.BooleanField(default=False)
    interval = models.PositiveIntegerField(default=300)  # seconds
    ping = models.BooleanField(default=True)
    tcp_ports = ArrayField(models.PositiveIntegerField(), default=list, blank=True)
    snmp_version = models.CharField(
        max_length=5, choices=SnmpVersion.choices, default=SnmpVersion.OFF
    )
    snmp_port = models.PositiveIntegerField(default=161)
    snmp_v3_user = models.CharField(max_length=32, blank=True, default="")
    snmp_v3_auth_proto = models.CharField(
        max_length=10,
        choices=[
            (k, "SHA-1" if k == "sha" else f"SHA-{k[3:]}") for k in AUTH_PROTOCOLS
        ],
        default="sha256",
    )
    # Fernet token of {"community"} or {"auth_key", "priv_key"}, never returned
    snmp_secret = models.TextField(blank=True, default="")
    # HTTP(S) and DNS monitors, validated by serializers.MonitorSerializer
    monitors = models.JSONField(default=list, blank=True)
    fails_b4_alert = models.PositiveIntegerField(default=2)
    dashboard_alert = models.BooleanField(default=False)
    email_alert = models.BooleanField(default=False)
    text_alert = models.BooleanField(default=False)

    # written by the poller with update(), left out of the audit log
    status = models.CharField(
        max_length=10, choices=DeviceStatus.choices, default=DeviceStatus.PENDING
    )
    last_checked = models.DateTimeField(null=True, blank=True)
    fail_count = models.PositiveIntegerField(default=0)
    last_result = models.JSONField(default=dict, blank=True)

    def __str__(self) -> str:
        return f"{self.name} ({self.host})"

    @staticmethod
    def serialize(device):
        from . import serializers

        return serializers.NetworkDeviceAuditSerializer(device).data

    def secret(self) -> dict:
        """Raises cryptography.fernet.InvalidToken after a SECRET_KEY change."""
        if not self.snmp_secret:
            return {}
        return json.loads(decrypt_secret(self.snmp_secret, HKDF_INFO))

    def probe_target(self, networks, own, vlans=None) -> dict:
        """Arguments for probe.probe. ValueError says why this device is not
        probed. The address is checked again here, the networks can change.
        vlans: the SiteVlans of the device's site, see site_vlans."""
        target = {
            "host": self.host,
            "ping": self.ping,
            "tcp_ports": list(self.tcp_ports),
            "snmp": self.snmp_version != SnmpVersion.OFF,
            "monitors": list(self.monitors),
            "vlan": device_check(self.kind, self.host, vlans or SiteVlans()),
        }
        if reason := address_error(self.host, networks, own, own_ok(target)):
            raise ValueError(reason)
        if target["snmp"]:
            try:
                secret = self.secret()
            except Exception:
                secret = {}
            keys = ("community",) if self.snmp_version == SnmpVersion.V2C else ()
            keys = keys or ("auth_key", "priv_key")
            if not all(secret.get(k) for k in keys):
                raise ValueError("The SNMP credentials must be entered again.")
            target["snmp"] = {
                "port": self.snmp_port,
                "version": self.snmp_version,
                "secret": {k: secret[k] for k in keys},
                "user": self.snmp_v3_user,
                "auth_proto": self.snmp_v3_auth_proto,
            }
        else:
            target["snmp"] = None
        return target

    def summary(self) -> str:
        """One line about the last result for notifications."""
        r = self.last_result or {}
        parts = []
        if r.get("error"):
            parts.append(r["error"])
        if r.get("ping") is False:
            parts.append("no ping reply")
        closed = [p for p, is_open in (r.get("ports") or {}).items() if not is_open]
        if closed:
            parts.append("closed: " + ", ".join(closed))
        if (r.get("snmp") or {}).get("error"):
            parts.append("SNMP: " + r["snmp"]["error"])
        for m in r.get("monitors") or []:
            if m.get("status") != "ok":
                parts.append(f"{m.get('label')}: {m.get('message')}")
        return clean("; ".join(parts), 300)

    @property
    def alert_severity(self) -> str:
        # a failing monitor is an error, a certificate warning is not
        monitors = (self.last_result or {}).get("monitors") or []
        if self.status == DeviceStatus.DOWN or any(
            m.get("status") == "error" for m in monitors
        ):
            return AlertSeverity.ERROR
        return AlertSeverity.WARNING

    def get_alert_template(self) -> "Optional[AlertTemplate]":
        # site, then client, then the default. Devices use the check settings.
        site = self.site
        for template in (
            site.alert_template,
            site.client.alert_template,
            get_core_settings().alert_template,
        ):
            if (
                template
                and template.is_active
                and not template.excluded_sites.filter(pk=site.pk).exists()
                and not template.excluded_clients.filter(pk=site.client_id).exists()
            ):
                return template
        return None

    def should_create_alert(self, alert_template) -> bool:
        if any((self.dashboard_alert, self.email_alert, self.text_alert)):
            return True
        if not alert_template:
            return False
        always = (
            alert_template.check_always_alert,
            alert_template.check_always_email,
            alert_template.check_always_text,
        )
        return (
            any(always)
            or has_webhook(alert_template, "check")
            or has_script_actions(alert_template, "check")
        )

    def get_or_create_alert_if_needed(self, alert_template) -> "Optional[Alert]":
        from alerts.models import Alert

        if self.maintenance_mode:
            return None
        alert = Alert.objects.filter(network_device=self, resolved=False).last()
        if alert or not self.should_create_alert(alert_template):
            return alert
        return Alert.objects.create(
            network_device=self,
            alert_type=AlertType.NETWORK,
            severity=self.alert_severity,
            message=clean(
                f"{self} in {self.site.client.name}, {self.site.name} failed its network checks.",
                500,
            ),
            hidden=True,
        )


class Vlan(BaseAuditModel):
    objects = PermissionQuerySet.as_manager()

    site = models.ForeignKey(
        "clients.Site", related_name="vlans", on_delete=models.CASCADE
    )
    vid = models.PositiveSmallIntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(4094)]
    )
    name = models.CharField(max_length=64)
    # IPv4 networks in network form, see vlans.parse_subnet
    subnets = ArrayField(models.CharField(max_length=18), default=list, blank=True)
    allowed_kinds = ArrayField(
        models.CharField(max_length=12, choices=VLAN_KINDS), default=list, blank=True
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["site", "vid"], name="unique_site_vlan")
        ]

    def __str__(self) -> str:
        return f"VLAN {self.vid} {self.name}"

    @staticmethod
    def serialize(vlan):
        from . import serializers

        return serializers.VlanSerializer(vlan).data


def site_vlans(site_ids) -> dict[int, SiteVlans]:
    """{site pk: SiteVlans} in one query, an empty one for a site without
    VLANs."""
    by_site = defaultdict(list)
    rows = Vlan.objects.filter(site_id__in=site_ids).order_by("vid")
    for row in rows.values("site_id", "vid", "name", "subnets", "allowed_kinds"):
        by_site[row.pop("site_id")].append(row)
    return defaultdict(SiteVlans, {k: SiteVlans(v) for k, v in by_site.items()})


def with_local_ips(agents):
    """Agents with the two wmi_detail keys Agent.local_ips reads, without
    loading the rest of it."""
    return agents.annotate(
        posix_ips=KeyTransform("local_ips", "wmi_detail"),
        win_config=KeyTransform("network_config", "wmi_detail"),
    )


def agent_ips(agent) -> list[str]:
    """IPv4 addresses of an agent from with_local_ips. Read from an unsaved
    copy: the queried agent must never carry the partial wmi_detail into a
    save."""
    from agents.models import Agent

    def head(value, size=MAX_PARTS):
        # agent supplied, can be huge
        return value[:size] if isinstance(value, list) else []

    def adapter(rows):
        # an adapter's address list is agent supplied too
        return [
            (
                {**r, "IPAddress": head(r["IPAddress"], MAX_ADAPTER_IPS)}
                if isinstance(r, dict) and "IPAddress" in r
                else r
            )
            for r in head(rows)
        ]

    detail = {
        "local_ips": head(agent.posix_ips),
        "network_config": [adapter(a) for a in head(agent.win_config)],
    }
    return ipv4s(Agent(plat=agent.plat, wmi_detail=detail).local_ips)


class SupplyReading(models.Model):
    """The last printer supply reading of a day, see tasks.record."""

    device = models.ForeignKey(
        NetworkDevice, related_name="supply_readings", on_delete=models.CASCADE
    )
    day = models.DateField()
    key = models.CharField(max_length=16)
    name = models.CharField(max_length=64)
    color = models.CharField(max_length=32, blank=True, default="")
    percent = models.SmallIntegerField(null=True)
    pages = models.BigIntegerField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["device", "key", "day"], name="unique_supply_reading"
            )
        ]
