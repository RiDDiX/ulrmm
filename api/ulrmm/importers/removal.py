# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Takes the other RMM's agent off a device that runs ours.

The other server's removal sends the uninstall without waiting and deletes
its row at once; a device that is offline there keeps the old agent for
good. So the removal is sent only when the device is linked here, has
checked in here since the installer was sent (or, installed by hand, since
the request) and is online here, the other
server shows it online, and both sides show the same machine. Until then it
waits and remove_task tries again, for REMOVE_DAYS at most. A row is claimed
(state "sending") before the call, and the time of the call is kept. The
documented answer marks it removed; so does the other side no longer
listing a device a call was tried for, whose answer got lost.

After a removal the remote-control agent is checked and repaired, on every
platform: remove_task hands each due device to recover_task, RECOVERY_DELAY
after the removal and again after each failure, for REMOVE_DAYS at most. The
first repair is checked once more RECOVERY_DELAY later."""

import asyncio
import datetime as dt
import ipaddress
import re

from django.db import transaction
from django.db.models import F, Q
from django.db.models.functions import Lower, Trim
from django.utils import timezone as djangotime

from agents.models import Agent
from logs.models import AuditLog, DebugLog
from ulrmm.constants import AGENT_STATUS_ONLINE, AuditActionType, AuditObjType

from . import link
from .link import short
from .models import ImportedDevice, RemoveState
from .sources import SourceError
from .sources.base import NoAnswer, NotFound

REMOVE_DAYS = 7
# the old uninstaller can take the remote-control agent along
RECOVERY_DELAY = 300
# a Windows reinstall of the remote-control agent answers after up to ~16.5 min
RECOVER_TIMEOUT = 1000
# a recovery claim this old is due again: a worker that stopped, or the wait
# after an attempt that failed (each one can be a full reinstall)
RECOVERY_RETRY = dt.timedelta(hours=1)
# after the first "ok" the claim is kept, aged so that it is due again
# RECOVERY_DELAY later: the old uninstaller may still be running
CONFIRM_AGE = RECOVERY_RETRY - dt.timedelta(seconds=RECOVERY_DELAY)
# each recovery can hold a worker for RECOVER_TIMEOUT
RECOVER_PARALLEL = 5
# a claim this young may still have its command out; a failed attempt and a
# first "ok" age theirs past it (CONFIRM_AGE is older)
IN_FLIGHT = dt.timedelta(seconds=RECOVER_TIMEOUT + 60)
# the agent's wording when no remote-control agent is installed: it cannot
# install one on Linux, macOS or FreeBSD, so retrying never helps
MESH_MISSING = "mesh agent not installed"
# a claim this old belongs to a worker that stopped
STALE_CLAIM = dt.timedelta(hours=1)
WAITING = (RemoveState.WAITING_HERE, RemoveState.WAITING_THERE)
# serials with JSON escapes slipped past the text search _serial_unique once
# used; such a serial still proves nothing
SERIAL_RE = re.compile(r"[A-Za-z0-9 ._:/-]+")
GONE = "the other server no longer lists the device"


def _audit(username: str, message: str, **after) -> None:
    AuditLog.objects.create(
        username=username,
        object_type=AuditObjType.AGENT,
        action=AuditActionType.DELETE,
        message=message[:255],
        after_value=after,
    )


def request(source, ids, username: str) -> int:
    """Asks for the removal on the chosen devices. A device whose old agent
    was removed, or whose removal is being sent, is left alone."""
    now = djangotime.now()
    with transaction.atomic():
        rows = list(
            ImportedDevice.objects.select_for_update()
            .filter(source=source, pk__in=ids)
            .exclude(remove_state__in=(RemoveState.REMOVED, RemoveState.SENDING))
            .values_list("pk", "hostname")
        )
        ImportedDevice.objects.filter(pk__in=[pk for pk, _ in rows]).update(
            remove_requested_at=now,
            remove_state=RemoveState.WAITING_HERE,
            remove_at=now,
            remove_reason="",
            recovery="",
        )
        if rows:
            _audit(
                username,
                f"{username} asked to remove the old agent from {len(rows)} "
                f"devices of {source.name}",
                source=source.name,
                devices=[h for _, h in rows],
            )
    return len(rows)


def withdraw(source, ids, username: str) -> dict:
    """Withdraws the removal of the chosen devices that wait for it, here or
    over there. One whose removal is being sent is left alone and counted in
    in_flight; a removed one stays removed."""
    now = djangotime.now()
    with transaction.atomic():
        rows = list(
            ImportedDevice.objects.select_for_update()
            .filter(source=source, pk__in=ids, remove_state__in=WAITING)
            .values_list("pk", "hostname")
        )
        ImportedDevice.objects.filter(pk__in=[pk for pk, _ in rows]).update(
            remove_requested_at=None,
            remove_state=RemoveState.NONE,
            remove_at=now,
            remove_reason=f"withdrawn by {username}"[:500],
        )
        in_flight = ImportedDevice.objects.filter(
            source=source, pk__in=ids, remove_state=RemoveState.SENDING
        ).count()
        if rows:
            _audit(
                username,
                f"{username} withdrew the removal of the old agent from "
                f"{len(rows)} devices of {source.name}",
                source=source.name,
                devices=[h for _, h in rows],
            )
    return {"withdrawn": len(rows), "in_flight": in_flight}


def _claim(device, now) -> bool:
    return bool(
        ImportedDevice.objects.filter(
            pk=device.pk, remove_state__in=WAITING, remove_requested_at__isnull=False
        ).update(remove_state=RemoveState.SENDING, remove_at=now)
    )


def _release(device, state: str, reason: str, now, **fields) -> None:
    ImportedDevice.objects.filter(
        pk=device.pk, remove_state=RemoveState.SENDING
    ).update(remove_state=state, remove_reason=reason[:500], remove_at=now, **fields)


def _here(device, agent) -> str:
    if agent is None:
        return "not linked to an agent here yet"
    # an agent installed by hand and linked by name: the request is the mark
    since = device.sent_at or device.remove_requested_at
    if not agent.last_seen or agent.last_seen <= since:
        if device.sent_at:
            return "no check-in here since the installer was sent"
        return "no check-in here since the removal was requested"
    if agent.status != AGENT_STATUS_ONLINE:
        return "offline here"
    return ""


def _ipv4(text) -> set:
    """Local IPv4 addresses of an agent's local_ips text ("a, b/24, ...")."""
    found = set()
    for part in str(text or "").split(","):
        try:
            ip = ipaddress.ip_address(part.strip().split("/")[0])
        except ValueError:
            continue
        if ip.version == 4 and not (ip.is_loopback or ip.is_link_local):
            found.add(ip)
    return found


def agent_serials() -> dict:
    """The agents here by real serial number. Reads the whole agent table: a
    removal round reads it once, see tasks.remove_task."""
    found = {}
    rows = Agent.objects.values_list(
        "pk", "plat", "wmi_detail__bios", "wmi_detail__serialnumber"
    )
    # only the parts serial_number reads
    for pk, plat, bios, number in rows.iterator():
        wmi = {"bios": bios, "serialnumber": number}
        if serial := link.real_serial(Agent(plat=plat, wmi_detail=wmi).serial_number):
            found.setdefault(serial, set()).add(pk)
    return found


def _serial_unique(serial: str, agent, device, serials=agent_serials) -> bool:
    """No other agent here and no other device of the source has it."""
    if not SERIAL_RE.fullmatch(serial):
        return False
    if serials().get(serial, set()) - {agent.pk}:
        return False
    return not (
        ImportedDevice.objects.filter(source_id=device.source_id)
        .exclude(pk=device.pk)
        .annotate(s=Lower(Trim("serial")))
        .filter(s=serial)
        .exists()
    )


def same_machine(detail: dict, agent, device, serials=agent_serials) -> str:
    """Why the other server's device is not proven to be the agent here."""
    if short(str(detail.get("hostname") or "")) != short(agent.hostname):
        return "the host names differ on both sides"
    if detail.get("plat") != agent.plat:
        return "the platforms differ on both sides"
    wmi = detail.get("wmi_detail")
    theirs = Agent(plat=agent.plat, wmi_detail=wmi if isinstance(wmi, dict) else {})
    serial = link.real_serial(theirs.serial_number)
    ours = link.real_serial(agent.serial_number)
    # clones share names and addresses, never a real serial number
    if serial and ours and serial != ours:
        return "the serial numbers differ on both sides"
    # bridge addresses repeat on many hosts behind one public address, so one
    # common address proves nothing; all of them have to match
    public = str(detail.get("public_ip") or "").strip()
    local = _ipv4(agent.local_ips)
    if (
        public
        and public == str(agent.public_ip or "").strip()
        and local
        and local == _ipv4(detail.get("local_ips"))
    ):
        return ""
    # checked second: the uniqueness test reads the whole agent table
    if serial and serial == ours and _serial_unique(serial, agent, device, serials):
        return ""
    return (
        "not proven to be the same machine: no serial number only this machine "
        "has, and the public address and the local IPv4 addresses are not the "
        "same on both sides"
    )


def step(device, client, serials=agent_serials) -> str:
    """One try for one device; returns the state it is left in. serials:
    agent_serials, or a round's cached reading of it."""
    now = djangotime.now()
    if device.remove_requested_at is None:
        return ""
    expired = device.remove_requested_at < now - dt.timedelta(days=REMOVE_DAYS)
    if expired and device.remove_tried_at is None:
        ImportedDevice.objects.filter(
            pk=device.pk, remove_state__in=WAITING, remove_tried_at__isnull=True
        ).update(
            remove_state=RemoveState.NOT_REMOVED,
            remove_reason=(
                device.remove_reason or f"not removed within {REMOVE_DAYS} days"
            ),
            remove_at=now,
        )
        return RemoveState.NOT_REMOVED
    if not _claim(device, now):
        # withdrawn, or another worker has it
        return ""
    # a round that loaded the row earlier may have missed another's call
    device.refresh_from_db()
    try:
        return _send(device, client, now, expired, serials)
    except Exception as e:
        # the type only: a message can quote the key
        DebugLog.error(
            message=f"removal of the old agent on {device}: {type(e).__name__}"
        )
        why = f"unexpected error: {type(e).__name__}"
        # past the days a tried device stops here too, as in _send's wait()
        state = RemoveState.NOT_REMOVED if expired else RemoveState.WAITING_THERE
        _release(device, state, (device.remove_reason or why) if expired else why, now)
        return state


def _removed(device, now, reason: str = "") -> str:
    _release(device, RemoveState.REMOVED, reason, now, recovery="pending")
    return RemoveState.REMOVED


def _send(device, client, now, expired: bool, serials) -> str:
    agent = (
        Agent.objects.filter(pk=device.agent_id).first() if device.agent_id else None
    )
    tried = device.remove_tried_at is not None
    here = _here(device, agent)
    if here and not tried:
        _release(device, RemoveState.WAITING_HERE, here, now)
        return RemoveState.WAITING_HERE

    def wait(why: str) -> str:
        if expired:
            why = device.remove_reason or why
            _release(device, RemoveState.NOT_REMOVED, why, now)
            return RemoveState.NOT_REMOVED
        _release(device, RemoveState.WAITING_THERE, why, now)
        return RemoveState.WAITING_THERE

    # a call that was tried may have taken effect, so the other side is asked
    # first: a device it no longer lists lost the old agent
    try:
        detail = client.device(device.ref)
    except NotFound:
        if tried:
            return _removed(device, now, f"{GONE}, its answer was lost or unclear")
        _release(device, RemoveState.NOT_REMOVED, GONE, now)
        return RemoveState.NOT_REMOVED
    except SourceError as e:
        return wait(str(e))
    if tried:
        # still listed: the earlier call did not take effect
        ImportedDevice.objects.filter(pk=device.pk).update(remove_tried_at=None)
    if expired:
        return wait(f"not removed within {REMOVE_DAYS} days")
    if here:
        _release(device, RemoveState.WAITING_HERE, here, now)
        return RemoveState.WAITING_HERE
    if detail.get("status") != "online":
        return wait("offline on the other server")
    if why := same_machine(detail, agent, device, serials):
        return wait(why)

    ImportedDevice.objects.filter(pk=device.pk).update(remove_tried_at=now)
    try:
        client.remove(device.ref, str(detail.get("hostname")))
    except NoAnswer as e:
        # the call may have taken effect: the mark stays, see _send above
        error = str(e)
    except SourceError as e:
        # an answer, if an error one: the call did not take effect
        ImportedDevice.objects.filter(pk=device.pk).update(remove_tried_at=None)
        error = str(e)
    except Exception as e:
        error = f"unexpected error: {type(e).__name__}"
    else:
        error = ""
    _audit(
        "importer",
        f"importer sent the removal of the old agent to {device.hostname}"
        + (f": {error}" if error else ""),
        source=device.source.name,
        device=device.hostname,
        agent_id=agent.agent_id,
        confirmed=not error,
    )
    if error:
        return wait(error)
    return _removed(device, now)


def end_stale_claims() -> int:
    """A worker that stopped during a removal leaves its claim behind. The
    next round asks the other side first: a device it no longer lists was
    removed, one it still lists never got the call."""
    return ImportedDevice.objects.filter(
        remove_state=RemoveState.SENDING,
        remove_at__lt=djangotime.now() - STALE_CLAIM,
    ).update(
        remove_state=RemoveState.WAITING_THERE,
        remove_reason="the removal was interrupted",
    )


OPEN_RECOVERY = (
    Q(recovery="pending")
    | Q(recovery__startswith="failed")
    # a first "ok" until its confirming pass answers, see CONFIRM_AGE
    | Q(recovery="ok", recovery_at__isnull=False)
)


def recover_due() -> list[int]:
    """Claims the removed devices whose recovery is still open and due, at
    most RECOVER_PARALLEL commands out at a time, and returns them. A claim
    (recovery_at) is held while the command is out and kept, aged by
    IN_FLIGHT, after a failed attempt; it is due again after RECOVERY_RETRY.
    Past REMOVE_DAYS after the removal the recovery is given up with the last
    reason."""
    now = djangotime.now()
    rows = ImportedDevice.objects.filter(
        OPEN_RECOVERY,
        Q(recovery_at=None) | Q(recovery_at__lt=now - RECOVERY_RETRY),
        remove_state=RemoveState.REMOVED,
    )
    old = now - dt.timedelta(days=REMOVE_DAYS)
    for pk, last in rows.filter(remove_at__lt=old).values_list("pk", "recovery"):
        if last == "ok":
            last = "the repair was never confirmed"
        last = "never answered" if last == "pending" else last.removeprefix("failed: ")
        ImportedDevice.objects.filter(OPEN_RECOVERY, pk=pk).update(
            recovery=f"given up: {last}"[:500], recovery_at=None
        )
    # only commands that can still be out hold a worker: a failed attempt and
    # a first "ok" free their slot at once, a task that stopped after IN_FLIGHT
    held = ImportedDevice.objects.filter(
        OPEN_RECOVERY,
        remove_state=RemoveState.REMOVED,
        recovery_at__gte=now - IN_FLIGHT,
    ).count()
    due = rows.filter(
        remove_at__lte=now - dt.timedelta(seconds=RECOVERY_DELAY)
    ).order_by(F("recovery_at").asc(nulls_first=True), "pk")
    return [
        pk
        for pk in due.values_list("pk", flat=True)[: max(RECOVER_PARALLEL - held, 0)]
        if rows.filter(pk=pk).update(recovery_at=now)
    ]


def release(pk: int) -> None:
    """Ends a claim whose command was not sent: due on the next sweep. A first
    "ok" keeps a stale claim instead, without one it reads as confirmed."""
    row = ImportedDevice.objects.filter(OPEN_RECOVERY, pk=pk, recovery_at__isnull=False)
    row.exclude(recovery="ok").update(recovery_at=None)
    row.filter(recovery="ok").update(recovery_at=djangotime.now() - RECOVERY_RETRY)


def recover(device) -> str:
    """Has the linked agent check and repair its remote-control agent; any
    answer but "ok" is the reason it failed, a missing one ends it at once.
    "" when the agent is not online here: nothing was sent."""
    if device.agent is None:
        return "no agent is linked here"
    if device.agent.status != AGENT_STATUS_ONLINE:
        return ""
    data = {"func": "recover", "payload": {"mode": "mesh"}}
    try:
        reply = asyncio.run(device.agent.nats_cmd(data, timeout=RECOVER_TIMEOUT))
    except Exception as e:
        return f"failed: {type(e).__name__}"
    if reply == "ok":
        return "ok"
    if isinstance(reply, str) and reply.startswith(MESH_MISSING):
        return f"given up: {reply}"
    return f"failed: {reply}"
