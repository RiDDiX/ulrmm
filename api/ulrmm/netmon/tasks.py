# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import asyncio
import datetime as dt

from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone as djangotime

from agents.models import Agent
from alerts.models import Alert
from alerts.tasks import notify_once
from core.utils import get_core_settings
from notify.dispatch import dispatch, notify_alert
from ulrmm.celery import app
from ulrmm.constants import (
    MINUTE_LOCK_EXPIRE,
    NETMON_POLL_LOCK,
    NETMON_VLAN_LOCK,
    AgentMonType,
    AlertSeverity,
    AlertType,
)
from ulrmm.utils import redis_lock

from .models import (
    DeviceStatus,
    NetworkDevice,
    SupplyReading,
    Vlan,
    agent_ips,
    probe_scope,
    site_vlans,
    with_local_ips,
)
from .probe import clean, probe_all
from .vlans import agent_check

FAILING = (DeviceStatus.DOWN, DeviceStatus.DEGRADED)


def record(device: NetworkDevice, result: dict, checked: dt.datetime) -> None:
    """Stores a probe result and raises or resolves the device's alert."""
    status = result["status"]
    if status in FAILING:
        device.fail_count += 1
    elif status == DeviceStatus.UP:
        device.fail_count = 0
    device.status = status
    device.last_checked = checked
    device.last_result = result
    printer = result.get("printer") or {}
    supplies = [s for s in printer.get("supplies") or [] if s.get("key")]
    with transaction.atomic():
        # update(), so the poller never lands in the audit log; the row stays
        # locked, a delete waits for the supply rows
        if not NetworkDevice.objects.filter(pk=device.pk).update(
            status=status,
            fail_count=device.fail_count,
            last_checked=device.last_checked,
            last_result=result,
        ):
            return  # deleted during the poll
        if supplies:
            day = djangotime.localdate(checked, djangotime.get_default_timezone())
            # one row per supply and day, the last reading wins
            SupplyReading.objects.bulk_create(
                [
                    SupplyReading(
                        device_id=device.pk,
                        day=day,
                        key=s["key"],
                        name=s["name"],
                        color=s.get("color", ""),
                        percent=s["percent"],
                        pages=printer.get("pages"),
                    )
                    for s in supplies
                ],
                update_conflicts=True,
                unique_fields=["device", "key", "day"],
                update_fields=["name", "color", "percent", "pages"],
            )

    if status in FAILING and device.fail_count >= device.fails_b4_alert:
        Alert.handle_alert_failure(device)
    elif (
        status == DeviceStatus.UP
        and Alert.objects.filter(network_device=device, resolved=False).exists()
    ):
        Alert.handle_alert_resolve(device)


@app.task(soft_time_limit=55)
def poll_network_devices() -> str:
    lock = redis_lock(
        NETMON_POLL_LOCK, poll_network_devices.app.oid, MINUTE_LOCK_EXPIRE
    )
    with lock as acquired:
        if not acquired:
            return "already running"

        now = djangotime.now()
        devices = [
            d
            for d in NetworkDevice.objects.filter(enabled=True)
            .select_related("site__client")
            .order_by(F("last_checked").asc(nulls_first=True))
            # a few seconds early, the beat fires once a minute
            if not d.last_checked
            or d.last_checked + dt.timedelta(seconds=d.interval - 5) <= now
        ]
        if not devices:
            return "ok"

        networks, own = probe_scope()
        vlans = site_vlans({d.site_id for d in devices})
        targets, due = [], []
        for device in devices:
            try:
                site = vlans[device.site_id]
                targets.append(device.probe_target(networks, own, site))
                due.append(device)
            except ValueError as e:
                error = {"status": DeviceStatus.ERROR, "error": str(e), "ports": {}}
                record(device, error, now)

        for device, result in zip(due, asyncio.run(probe_all(targets))):
            if result:
                record(device, result, now)

    return "ok"


def check_vlans_of_agents() -> str:
    """Raises a VLAN alert for an online agent in a VLAN its type is not
    allowed in, resolves it once the agent is fine again."""
    agent_kinds = list(AgentMonType.values)
    sites = set(
        Vlan.objects.filter(allowed_kinds__overlap=agent_kinds).values_list(
            "site_id", flat=True
        )
    )
    vlans = site_vlans(sites)
    open_alerts = {
        a.agent_id: a
        for a in Alert.objects.filter(
            alert_type=AlertType.VLAN, resolved=False, agent__isnull=False
        )
    }
    agents = with_local_ips(
        Agent.objects.filter(
            Q(site_id__in=sites) | Q(pk__in=list(open_alerts)),
            maintenance_mode=False,
        )
        .select_related("site__client")
        .only(
            "pk",
            "agent_id",
            "hostname",
            "plat",
            "monitoring_type",
            "last_seen",
            "offline_time",
            "maintenance_mode",
            "site__name",
            "site__client__name",
        )
    )
    raised = resolved = 0
    for agent in agents.iterator(chunk_size=500):
        if not agent.is_online:
            continue
        ips = agent_ips(agent)
        # no address data says nothing about the VLAN, the open alert stays;
        # a site without rules for agents still resolves it
        if not ips and agent.site_id in sites:
            continue
        check = agent_check(agent.monitoring_type, ips, vlans[agent.site_id])
        alert = open_alerts.get(agent.pk)
        if check["status"] == "warning" and not alert:
            alert = Alert.objects.create(
                agent=agent,
                alert_type=AlertType.VLAN,
                severity=AlertSeverity.WARNING,
                message=check["message"],
            )
            dispatch(
                {
                    "source": "vlan",
                    "severity": AlertSeverity.WARNING,
                    "title": f"{agent.hostname}: {check['message']}",
                    "body": clean(
                        f"{agent.site.client.name}, {agent.site.name},"
                        f" addresses {', '.join(ips)}",
                        500,
                    ),
                    "agent": agent,
                    "alert": alert,
                    "dedupe_key": f"alert:{alert.pk}:{alert.severity}",
                    "dedupe_hours": 0,
                }
            )
            raised += 1
        elif check["status"] != "warning" and alert:
            alert.resolve()
            notify_alert(alert, resolved=True)
            resolved += 1
    return f"{raised} raised, {resolved} resolved"


@app.task(soft_time_limit=600)
def check_agent_vlans() -> str:
    lock = redis_lock(NETMON_VLAN_LOCK, check_agent_vlans.app.oid, MINUTE_LOCK_EXPIRE)
    with lock as acquired:
        if not acquired:
            return "already running"
        return check_vlans_of_agents()


def _notify(pk: int, channel: str, resolved: bool, alert_interval=None) -> str:
    alert = (
        Alert.objects.select_related("network_device__site__client")
        .filter(pk=pk, network_device__isnull=False)
        .first()
    )
    if not alert:
        return "alert not found"

    field = f"{'resolved_' if resolved else ''}{channel}_sent"
    return notify_once(
        alert, field, lambda: _send(alert, channel, resolved), alert_interval
    )


def _send(alert: Alert, channel: str, resolved: bool) -> tuple[str, bool]:
    device = alert.network_device
    site = device.site
    if resolved:
        state = "is back up"
    else:
        # a failing monitor raises the severity, the device still answers
        down = alert.severity == AlertSeverity.ERROR
        if down and device.status != DeviceStatus.DEGRADED:
            state = "is down"
        else:
            state = "is degraded"
    # user and device supplied text, one printable line
    subject = clean(f"{site.client.name}, {site.name}, {device} {state}", 200)
    text = subject
    if not resolved and (summary := device.summary()):
        text += f": {summary}"

    core = get_core_settings()
    template = device.get_alert_template()
    if channel == "email":
        return core.send_mail(subject, text, alert_template=template)
    return core.send_sms(text, alert_template=template)


@app.task(ignore_result=True)
def network_alert_email_task(pk: int, alert_interval=None) -> str:
    return _notify(pk, "email", False, alert_interval)


@app.task(ignore_result=True)
def network_alert_sms_task(pk: int, alert_interval=None) -> str:
    return _notify(pk, "sms", False, alert_interval)


@app.task(ignore_result=True)
def network_resolved_email_task(pk: int) -> str:
    return _notify(pk, "email", True)


@app.task(ignore_result=True)
def network_resolved_sms_task(pk: int) -> str:
    return _notify(pk, "sms", True)
