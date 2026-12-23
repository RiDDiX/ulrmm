# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Commands and scripts that wait for a device and run at most once.

A row is committed as sent before the command leaves the server and is never
sent again. It goes back to pending only when the command certainly did not go
out; a run without a result ends as unknown.
"""

import asyncio
import datetime as dt
import hashlib
import json
from types import SimpleNamespace

import msgpack
import nats
from asgiref.sync import async_to_sync, sync_to_async
from django.core.cache import cache
from django.db import transaction
from django.db.models import Count, Q
from django.http import Http404
from django.utils import timezone as djangotime

from accounts.models import User
from agents.models import Agent, AgentHistory
from logs.models import (
    QUEUE_INFO,
    AuditLog,
    PendingAction,
    mask_env_vars,
    mask_script_args,
)
from ulrmm.constants import (
    AGENT_DEFER,
    AGENT_TBL_PEND_ACTION_CNT_CACHE_PREFIX,
    QUEUED_RUNS,
    AgentHistoryType,
    AuditActionType,
    PAAction,
    PAStatus,
)
from ulrmm.helpers import setup_nats_options
from ulrmm.logger import logger
from ulrmm.nats_utils import a_nats_cmd, a_nats_send_once
from ulrmm.permissions import _has_perm, _has_perm_on_agent

MAX_QUEUED = 20
MIN_EXPIRY, MAX_EXPIRY = 10, 43200  # minutes
MAX_TIMEOUT = 3600
MAX_PAYLOAD = 64 * 1024
# the way to the device takes a while (handshake, signature window, the slots
# of the agent); nothing may start there after the expiry
MARGIN = dt.timedelta(seconds=120)
SEND_MARGIN = dt.timedelta(seconds=60)
RESULT_GRACE = dt.timedelta(seconds=120)
PING_WAIT = 5
REPLY_WAIT = 5
BACK_DEBOUNCE = 10
CHUNK = 200
PARALLEL = 50
OPEN = (PAStatus.PENDING, PAStatus.SENT)


class QueueError(ValueError):
    pass


class NotRun(Exception):
    """Why a waiting run is refused when its device is back."""


def queued_runs():
    # a row of these types without an expiry is not one of ours
    return PendingAction.objects.filter(
        action_type__in=QUEUED_RUNS, expires_at__isnull=False
    )


def is_queued_run(action: PendingAction) -> bool:
    return action.action_type in QUEUED_RUNS and action.expires_at is not None


def load_payload(row: PendingAction) -> dict:
    from remote.utils import decrypt_secret

    return json.loads(decrypt_secret(row.payload, QUEUE_INFO))


def script_digest(code: str, shell: str, run_as_user: bool) -> str:
    return hashlib.sha256(json.dumps([code, shell, run_as_user]).encode()).hexdigest()


# queue


def script_payload(script, **run) -> dict:
    return {
        "script_pk": script.pk,
        "sha256": script_digest(script.code, script.shell, script.run_as_user),
        **run,
    }


def queue_run(user, agents, kind, payload, details, expires_minutes):
    """(rows, agents left out because their queue is full). agents need their
    site loaded. details is shown in the list and must not hold secrets."""
    from remote.utils import encrypt_secret

    if (
        not isinstance(expires_minutes, int)
        or isinstance(expires_minutes, bool)
        or not MIN_EXPIRY <= expires_minutes <= MAX_EXPIRY
    ):
        raise QueueError(
            f"expires_minutes must be between {MIN_EXPIRY} and {MAX_EXPIRY}"
        )
    if not 1 <= payload["timeout"] <= MAX_TIMEOUT:
        raise QueueError(
            f"timeout must be between 1 and {MAX_TIMEOUT} seconds for queued runs"
        )
    text = json.dumps(payload)
    if len(text) > MAX_PAYLOAD:
        raise QueueError("The command is too large to queue.")

    # shortcut: counted without a lock, two requests at once can pass the limit
    # by a few rows; lock the agents when that matters
    full = set(
        queued_runs()
        .filter(agent__in=[a.pk for a in agents], status__in=OPEN)
        .order_by()
        .values("agent")
        .annotate(n=Count("pk"))
        .filter(n__gte=MAX_QUEUED)
        .values_list("agent", flat=True)
    )
    token = encrypt_secret(text, QUEUE_INFO)
    expires_at = djangotime.now() + dt.timedelta(minutes=expires_minutes)
    details = {
        **details,
        "timeout": payload["timeout"],
        "run_as_user": payload["run_as_user"],
        "username": user.username,
    }
    rows = [
        PendingAction(
            agent=agent,
            action_type=kind,
            details={**details, "client_id": agent.site.client_id},
            expires_at=expires_at,
            queued_by=user,
            payload=token,
        )
        for agent in agents
        if agent.pk not in full
    ]
    PendingAction.objects.bulk_create(rows, batch_size=500)
    pks = [row.agent_id for row in rows]
    recount(pks)
    transaction.on_commit(lambda: _start(pks))
    return rows, len(full)


def audit_queued(row: PendingAction, payload: dict, debug_info) -> None:
    after = {"pending_action": row.pk, "expires_at": row.expires_at.isoformat()}
    if row.action_type == PAAction.RUN_CMD:
        after["command"] = payload["cmd"]
    else:
        after["args"] = mask_script_args(payload["args"])
        after["env_vars"] = mask_env_vars(payload["env_vars"])
    who = row.details["username"]
    _audit(
        row,
        who,
        f"{who} queued {row.description} for {row.agent.hostname}",
        debug_info=debug_info,
        after_value=after,
    )


def _audit(row, username, message, debug_info=None, **values) -> None:
    AuditLog._agent_entry(
        username,
        row.agent,
        debug_info,
        action=(
            AuditActionType.EXEC_COMMAND
            if row.action_type == PAAction.RUN_CMD
            else AuditActionType.EXEC_SCRIPT
        ),
        message=message,
        **values,
    )


def recount(agent_pks) -> None:
    keys = [f"{AGENT_TBL_PEND_ACTION_CNT_CACHE_PREFIX}{pk}" for pk in agent_pks]
    transaction.on_commit(lambda: cache.delete_many(keys), robust=True)


# start a delivery


def _start(agent_pks) -> None:
    from agents.tasks import deliver_queued_task

    try:
        for i in range(0, len(agent_pks), CHUNK):
            deliver_queued_task.delay(agent_pks[i : i + CHUNK])
    except Exception as e:
        # the tick tries again
        logger.error("queued commands: no task could be started: %s", e)


def _back_key(agent_pk: int) -> str:
    return f"queued-back:{agent_pk}"


def device_back(agent_pk: int) -> None:
    """The device just called in. Never fails, a check-in must go through."""
    try:
        if (
            queued_runs().filter(agent=agent_pk, status=PAStatus.PENDING).exists()
            # config, check interval and tick come close together
            and cache.add(_back_key(agent_pk), 1, BACK_DEBOUNCE)
        ):
            _start([agent_pk])
    except Exception as e:
        logger.error("queued commands of agent %s not started: %s", agent_pk, e)


def _next(agent_pk: int) -> None:
    """After the run in flight ended: the one behind it, without the debounce."""

    def go():
        cache.delete(_back_key(agent_pk))
        device_back(agent_pk)

    transaction.on_commit(go, robust=True)


# delivery


def deliver(agent_pks) -> None:
    # async_to_sync keeps the database work on this thread
    async_to_sync(_deliver)(agent_pks)


async def _deliver(agent_pks) -> None:
    try:
        nc = await nats.connect(**setup_nats_options())
    except Exception as e:
        logger.error("queued commands: no NATS connection: %s", e)
        return
    gate = asyncio.Semaphore(PARALLEL)
    try:
        done = await asyncio.gather(
            *(_deliver_one(nc, gate, pk) for pk in agent_pks), return_exceptions=True
        )
    finally:
        await nc.close()
    for pk, error in zip(agent_pks, done):
        if isinstance(error, Exception):
            logger.error("queued command of agent %s: %s", pk, type(error).__name__)


async def _deliver_one(nc, gate, agent_pk: int) -> None:
    async with gate:
        agent_id = await sync_to_async(_waiting_agent)(agent_pk)
        if agent_id is None:
            return
        # most devices that are off never get as far as the claim
        pong = await a_nats_cmd(
            nc=nc, sub=agent_id, data={"func": "ping"}, timeout=PING_WAIT
        )
        if pong != "pong":
            return
        claimed = await sync_to_async(claim)(agent_pk)
        if claimed is None:
            return
        row, message = claimed
        state = await a_nats_send_once(
            nc=nc,
            sub=agent_id,
            payload=message,
            timeout=REPLY_WAIT,
            not_after=row.expires_at - SEND_MARGIN,
        )
        if state == "not_sent":
            await sync_to_async(_not_sent)(row)


def _waiting_agent(agent_pk: int):
    """agent_id when a run waits, none is in flight and the device can send
    its result."""
    from deploy.models import AgentCredential, CredentialKind

    rows = queued_runs().filter(agent=agent_pk)
    if (
        not rows.filter(status=PAStatus.PENDING).exists()
        or rows.filter(status=PAStatus.SENT).exists()
    ):
        return None
    # the agent does not repeat a result the server answers with 401; the next
    # config or check interval request follows a token refresh
    unusable = Q(revoked_at__isnull=False) | Q(
        kind=CredentialKind.FAMILY, access_expires__lte=djangotime.now()
    )
    if AgentCredential.objects.filter(unusable, agent=agent_pk).exists():
        return None
    return Agent.objects.filter(pk=agent_pk).values_list("agent_id", flat=True).first()


def claim(agent_pk: int):
    """(row, message) of the next run, committed as sent; None when there is
    none. One run per device at a time, in the order they were queued."""
    # durable: the state must be committed when the command goes out
    with transaction.atomic(durable=True):
        agent = (
            Agent.objects.select_for_update(no_key=True, of=("self",))
            .select_related("site__client")
            .defer(*AGENT_DEFER)
            .filter(pk=agent_pk)
            .first()
        )
        rows = queued_runs().filter(agent=agent_pk)
        if agent is None or rows.filter(status=PAStatus.SENT).exists():
            return None
        waiting = rows.filter(
            status=PAStatus.PENDING, expires_at__gt=djangotime.now() + MARGIN
        ).order_by("pk")
        for row in waiting:
            row.agent = agent
            try:
                # a failure undoes the row's state and history together
                with transaction.atomic():
                    message = _prepare(row)
            except NotRun as e:
                _end(row, PAStatus.PENDING, PAStatus.FAILED, str(e))
            except Exception as e:
                logger.error("queued command %s: %s", row.pk, type(e).__name__)
                reason = "The command could not be prepared."
                _end(row, PAStatus.PENDING, PAStatus.FAILED, reason)
            else:
                if message is not None:
                    recount([agent_pk])
                    return row, message
    return None


def _prepare(row: PendingAction):
    """Marks the row sent, writes its history and returns the packed message;
    None when somebody cancelled it meanwhile."""
    taken = queued_runs().filter(pk=row.pk, status=PAStatus.PENDING)
    if not taken.update(status=PAStatus.SENT, sent_at=djangotime.now()):
        return None
    payload = load_payload(row)
    check_still_allowed(row, payload)
    if row.action_type == PAAction.RUN_CMD:
        history, message = _command(row, payload)
    else:
        history, message = _script(row, payload)
    queued_runs().filter(pk=row.pk).update(history=history)
    row.history = history
    who = row.details["username"]
    _audit(row, who, f"queued command of {who} was sent to {row.agent.hostname}")
    return msgpack.dumps(message)


def _history(row, **fields) -> AgentHistory:
    return AgentHistory.objects.create(
        agent=row.agent, username=row.details["username"][:50], **fields
    )


def _command(row, payload):
    from scripts.tasks import command_message

    cmd = payload["cmd"]
    history = _history(row, type=AgentHistoryType.CMD_RUN, command=cmd)
    return history, command_message(
        history.pk, cmd, payload["shell"], payload["timeout"], payload["run_as_user"]
    )


def _script(row, payload):
    from scripts.models import Script
    from scripts.tasks import _agent_field, script_message

    script = Script.objects.filter(pk=payload["script_pk"]).first()
    if script is None:
        raise NotRun("The script was deleted.")
    history = _history(
        row,
        type=AgentHistoryType.SCRIPT_RUN,
        script=script,
        custom_field=_agent_field(payload["custom_field_pk"]),
        collector_all_output=payload["collector_all_output"],
        save_to_agent_note=payload["save_to_agent_note"],
    )
    message = script_message(
        script,
        row.agent,
        history.pk,
        payload["args"],
        payload["env_vars"],
        payload["timeout"],
        payload["run_as_user"],
    )
    # of the code that goes out, snippets included
    digest = script_digest(message["payload"]["code"], script.shell, script.run_as_user)
    if digest != payload["sha256"]:
        raise NotRun("The script was changed after it was queued. Queue it again.")
    return history, message


def check_still_allowed(row: PendingAction, payload: dict) -> None:
    """The user's rights and the device's client as they are now."""
    from scripts.views import GLOBAL_PLACEHOLDER

    user = User.objects.select_related("role").filter(pk=row.queued_by_id).first()
    if user is None or not user.is_active:
        raise NotRun("The user who queued it no longer exists or is disabled.")
    # an API-only account is blocked from the dashboard and works with its key
    valid_key = Q(expiration=None) | Q(expiration__gt=djangotime.now())
    if user.block_dashboard_login and not user.api_key.filter(valid_key).exists():
        raise NotRun("The user who queued it is blocked from dashboard login.")
    flags = [
        "can_send_cmd" if row.action_type == PAAction.RUN_CMD else "can_run_scripts"
    ]
    if row.details.get("bulk"):
        flags = ["can_run_bulk"]
    values = payload.get("args", []) + payload.get("env_vars", [])
    if any(isinstance(v, str) and GLOBAL_PLACEHOLDER.search(v) for v in values):
        flags.append("can_view_global_keystore")
    if not all(_has_perm(SimpleNamespace(user=user), flag) for flag in flags):
        raise NotRun("The user who queued it no longer has the permission.")
    try:
        in_scope = _has_perm_on_agent(user, row.agent.agent_id)
    except Http404:
        in_scope = False
    if not in_scope:
        raise NotRun("The user who queued it can no longer access this device.")
    if row.agent.site.client_id != row.details.get("client_id"):
        raise NotRun("The device was moved to another client.")


def _not_sent(row: PendingAction) -> None:
    """Back to waiting: the command did not leave the server."""
    with transaction.atomic():
        sent = queued_runs().filter(pk=row.pk, status=PAStatus.SENT)
        if not sent.update(status=PAStatus.PENDING, sent_at=None, history=None):
            return
        AgentHistory.objects.filter(pk=row.history.pk).delete()
        _audit(
            row,
            "system",
            f"queued command of {row.details['username']} did not go out to "
            f"{row.agent.hostname}, it waits again",
        )
        recount([row.agent_id])


# the end of a run


def _end(row, old, status, reason: str, username="system") -> bool:
    """False when the row is no longer in the old state."""
    details = {**row._details(), "reason": reason}
    with transaction.atomic():
        rows = queued_runs().filter(pk=row.pk, status=old)
        if not rows.update(status=status, details=details, payload=""):
            return False
        _audit(
            row,
            username,
            f"queued command of {details.get('username')} on "
            f"{row.agent.hostname}: {PAStatus(status).label}. {reason}",
        )
        recount([row.agent_id])
    return True


def finish(history: AgentHistory) -> None:
    """The result of a run arrived; call it in the transaction that stores it."""
    row = (
        queued_runs()
        .select_for_update()
        .filter(history=history, status__in=(PAStatus.SENT, PAStatus.UNKNOWN))
        .first()
    )
    if row is None:
        return
    details = {k: v for k, v in row._details().items() if k != "reason"}
    queued_runs().filter(pk=row.pk).update(
        status=PAStatus.COMPLETED, details=details, payload=""
    )
    _next(row.agent_id)


def close(row: PendingAction, username: str) -> bool:
    """Stops waiting for the result of a run that was sent."""
    reason = f"{username} stopped waiting for the result. It may have run."
    if not _end(row, PAStatus.SENT, PAStatus.UNKNOWN, reason, username):
        return False
    _next(row.agent_id)
    return True


def sweep() -> None:
    from core.stats import _offline_q

    now = djangotime.now()
    rows = queued_runs().select_related("agent").order_by("pk")
    rows = rows.defer(*(f"agent__{name}" for name in AGENT_DEFER))
    for row in rows.filter(status=PAStatus.PENDING, expires_at__lte=now):
        reason = "The device was not online in time."
        _end(row, PAStatus.PENDING, PAStatus.EXPIRED, reason)
    for row in rows.filter(status=PAStatus.SENT, sent_at__lte=now - RESULT_GRACE):
        limit = dt.timedelta(seconds=row._details().get("timeout") or MAX_TIMEOUT)
        if row.sent_at + limit + RESULT_GRACE <= now:
            reason = "The device sent no result. It may have run."
            if _end(row, PAStatus.SENT, PAStatus.UNKNOWN, reason):
                _next(row.agent_id)

    due = queued_runs().filter(status=PAStatus.PENDING, expires_at__gt=now + MARGIN)
    in_flight = queued_runs().filter(status=PAStatus.SENT)
    online = (
        Agent.objects.filter(pk__in=due.values("agent"))
        .exclude(_offline_q())
        .exclude(pk__in=in_flight.values("agent"))
        .values_list("pk", flat=True)
    )
    _start([pk for pk in online if cache.add(_back_key(pk), 1, BACK_DEBOUNCE)])


def hold_all() -> int:
    """After a restore: what waited in the backup may have run since."""
    reason = "The server was restored from a backup. It may have run already."
    rows = queued_runs().filter(status__in=OPEN).select_related("agent")
    return sum(_end(row, row.status, PAStatus.UNKNOWN, reason) for row in rows)
