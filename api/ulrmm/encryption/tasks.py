# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import asyncio
import logging

from asgiref.sync import async_to_sync, sync_to_async
from django.core.cache import cache

from agents.models import Agent
from ulrmm.celery import app
from ulrmm.constants import ONLINE_AGENTS
from ulrmm.utils import redis_lock

from .utils import COLLECT_TIMEOUT, COLLECTORS, collect_payload, parse_collect, store

logger = logging.getLogger("ulrmm")

CONCURRENCY = 10
COLLECT_LOCK = "encryption-collect-lock"
# the task runs hourly to meet laptops, each device answers once a day
TRY_EVERY = 20 * 3600


async def _collect(agents: list[Agent]) -> None:
    payloads = {plat: collect_payload(plat) for plat in {a.plat for a in agents}}
    sem = asyncio.Semaphore(CONCURRENCY)

    async def one(agent: Agent) -> None:
        async with sem:
            out = await agent.nats_cmd(
                payloads[agent.plat], timeout=COLLECT_TIMEOUT + 10
            )
        await sync_to_async(store)(agent, parse_collect(agent.plat, out))

    results = await asyncio.gather(*(one(a) for a in agents), return_exceptions=True)
    for agent, result in zip(agents, results):
        if isinstance(result, Exception):
            logger.error(f"recovery key collection on {agent.agent_id}: {result}")


@app.task
def collect_recovery_keys_task() -> None:
    """Disk encryption of the online agents, with the BitLocker keys on Windows.

    A device is tried at most once in TRY_EVERY, whether or not it answers.
    """
    with redis_lock(COLLECT_LOCK, collect_recovery_keys_task.app.oid) as acquired:
        if not acquired:
            return
        agents = [
            a
            for a in Agent.objects.filter(plat__in=list(COLLECTORS)).only(
                *ONLINE_AGENTS
            )
            if a.is_online and cache.add(f"encryption-try-{a.pk}", 1, TRY_EVERY)
        ]
        # async_to_sync keeps the orm on this thread and its connection
        async_to_sync(_collect)(agents)
