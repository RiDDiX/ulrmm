# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import asyncio

from django.shortcuts import get_object_or_404
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from agents.models import Agent
from ulrmm.helpers import notify_error
from ulrmm.permissions import _has_perm, _has_perm_on_agent
from ulrmm.utils import get_default_timezone, redis_lock

from .installing import SCAN_CMD, get_installing, mark_installing
from .models import WinUpdate
from .operations import (
    ACTIVE_STATES,
    clear_operation,
    get_operations,
    queue_operation,
    start_operation,
)
from .permissions import AgentWinUpdatePerms
from .posix import managed_reason
from .serializers import WinUpdateSerializer
from .tasks import posix_install_updates_task, posix_refresh_task

NO_APPROVED_UPDATES = "There are no approved updates to install"


def _request_windows_operation(agent, kind, command):
    operation = (
        start_operation(agent.pk, kind, "requested") if agent.is_online else None
    )
    try:
        result = asyncio.run(agent.nats_cmd(command, wait=False))
    except Exception:
        clear_operation(operation)
        raise
    if result == "natsdown":
        clear_operation(operation)
    return result


class GetWindowsUpdates(APIView):
    permission_classes = [IsAuthenticated, AgentWinUpdatePerms]

    def get(self, request, agent_id):
        agent = get_object_or_404(Agent, agent_id=agent_id)
        installing_guids = get_installing(agent.pk)
        if agent.is_posix:
            for operation in get_operations(agent.pk):
                if operation["kind"] == "install" and operation["state"] == "running":
                    installing_guids.update(operation["guids"])
        ctx = dict(default_tz=get_default_timezone(), installing_guids=installing_guids)
        rows = WinUpdate.objects.filter(agent=agent).order_by("-id", "installed")
        return Response(WinUpdateSerializer(rows, many=True, context=ctx).data)


class ScanWindowsUpdates(APIView):
    permission_classes = [IsAuthenticated, AgentWinUpdatePerms]

    def post(self, request, agent_id):
        agent = get_object_or_404(Agent, agent_id=agent_id)
        if reason := managed_reason(agent):
            return notify_error(reason)
        if agent.is_posix:
            with redis_lock(
                f"posix-patch-scan-queue-{agent.pk}", agent.pk, ttl=30
            ) as acquired:
                if any(
                    op["kind"] == "scan" and op["state"] in ACTIVE_STATES
                    for op in get_operations(agent.pk)
                ):
                    return Response(
                        f"A package update scan is already queued or running on {agent.hostname}"
                    )
                if not acquired:
                    return notify_error(
                        "A package update scan is being queued. Try again."
                    )
                queue_operation(agent.pk, "scan", posix_refresh_task, "scan")
            return Response(f"A package update scan was queued on {agent.hostname}")

        agent.delete_superseded_updates()
        _request_windows_operation(agent, "scan", SCAN_CMD)
        return Response(f"Windows update scan queued for {agent.hostname}.")


class InstallWindowsUpdates(APIView):
    permission_classes = [IsAuthenticated, AgentWinUpdatePerms]

    def post(self, request, agent_id):
        if not _has_perm(request, "can_install_patches_now"):
            raise PermissionDenied()

        agent = get_object_or_404(Agent, agent_id=agent_id)
        if reason := managed_reason(agent):
            return notify_error(reason)
        agent.delete_superseded_updates()
        agent.approve_updates()
        guids = agent.get_approved_update_guids()
        # an empty run would still end in the policy's reboot
        if not guids:
            return notify_error(NO_APPROVED_UPDATES)

        if agent.is_posix:
            queue_operation(
                agent.pk,
                "install",
                posix_install_updates_task,
                guids,
                request.user.username,
            )
            return Response(
                f"Approved package updates were queued for install on {agent.hostname}"
            )

        result = _request_windows_operation(
            agent, "install", {"func": "installwinupdates", "guids": guids}
        )
        if agent.is_online and result != "natsdown":
            mark_installing(agent.pk, guids)
        return Response(f"Approved patches will now be installed on {agent.hostname}")


class EditWindowsUpdates(APIView):
    permission_classes = [IsAuthenticated, AgentWinUpdatePerms]

    def put(self, request, pk):
        if not _has_perm(request, "can_approve_patches"):
            raise PermissionDenied()

        update = get_object_or_404(WinUpdate.objects.select_related("agent"), pk=pk)
        if not _has_perm_on_agent(request.user, update.agent.agent_id):
            raise PermissionDenied()

        # only the decision is editable, never what the agent reported
        action = request.data.get("action") if hasattr(request.data, "get") else None
        serializer = WinUpdateSerializer(
            instance=update, data={"action": action}, partial=True
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(
            f"Windows update {update.kb or update.title} was changed to {update.action}"
        )
