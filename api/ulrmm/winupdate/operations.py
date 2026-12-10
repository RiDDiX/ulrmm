# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import time
from uuid import uuid4

from django.core.cache import cache

from ulrmm.constants import REDIS_LOCK_EXPIRE

from .installing import INSTALLING_TTL
from .posix import POSIX_SCRIPT_TIMEOUTS

RETRY_INTERVAL = 60
SCAN_RETRIES = REDIS_LOCK_EXPIRE // RETRY_INTERVAL + 1
ACTIVE_STATES = {"queued", "running"}
RESULT_TTL = 5 * 60
RUN_TTL = {
    "scan": POSIX_SCRIPT_TIMEOUTS["scan"] + 60,
    "install": POSIX_SCRIPT_TIMEOUTS["install"] + POSIX_SCRIPT_TIMEOUTS["scan"] + 120,
}
QUEUE_TTL = SCAN_RETRIES * RETRY_INTERVAL + 5 * 60
WINDOWS_REQUEST_TTL = {"scan": 15 * 60, "install": INSTALLING_TTL}
OPERATION_TTL = max(
    QUEUE_TTL + max(RUN_TTL.values()) + RESULT_TTL, max(WINDOWS_REQUEST_TTL.values())
)


def package_lock_key(agent_pk: int) -> str:
    return f"posix-packages-{agent_pk}"


def _latest_key(agent_pk: int, kind: str) -> str:
    return f"patch-operation-{agent_pk}-{kind}"


def _state_key(operation: str) -> str:
    return f"patch-operation-{operation}"


def set_operation(operation: str, kind: str, state: str, guids=()) -> None:
    ttl = {
        "queued": QUEUE_TTL,
        "running": RUN_TTL[kind],
        "requested": WINDOWS_REQUEST_TTL[kind],
    }.get(state, RESULT_TTL)
    cache.set(
        _state_key(operation),
        dict(
            id=operation,
            kind=kind,
            state=state,
            expires_at=int((time.time() + ttl) * 1000),
            guids=guids,
        ),
        ttl,
    )


def clear_operation(operation: str | None) -> None:
    if operation:
        cache.delete(_state_key(operation))


def start_operation(agent_pk: int, kind: str, state: str) -> str:
    operation = uuid4().hex
    set_operation(operation, kind, state)
    # Each worker only changes its own state, even if a newer request replaces it.
    cache.set(_latest_key(agent_pk, kind), operation, OPERATION_TTL)
    return operation


def latest_windows_request(agent_pk: int, kind: str) -> str | None:
    operation = cache.get(_latest_key(agent_pk, kind))
    if operation:
        state = cache.get(_state_key(operation))
        if state and state["state"] == "requested":
            return operation
    return None


def queue_operation(agent_pk: int, kind: str, task, *args) -> None:
    operation = start_operation(agent_pk, kind, "queued")
    try:
        task.delay(agent_pk, *args, operation=operation)
    except Exception:
        set_operation(operation, kind, "failed")
        raise


def get_operations(agent_pk: int) -> list[dict]:
    lock_key = package_lock_key(agent_pk)
    operations = dict.fromkeys(
        (
            cache.get(_latest_key(agent_pk, "scan")),
            cache.get(_latest_key(agent_pk, "install")),
            cache.get(lock_key),
        )
    )
    return [
        state
        for operation in operations
        if operation
        if (state := cache.get(_state_key(operation)))
        if state["state"] != "running" or operation == cache.get(lock_key)
    ]
