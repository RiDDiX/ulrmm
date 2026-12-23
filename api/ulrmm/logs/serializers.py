# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from cryptography.fernet import InvalidToken
from rest_framework import serializers

from agents.queued import load_payload
from clients.serializers import SiteMinimumSerializer
from ulrmm.constants import PAAction

from .models import AuditLog, DebugLog, PendingAction

COMMAND_PREVIEW = 200


class DebugLogSerializer(serializers.ModelSerializer):
    class Meta:
        fields = "__all__"
        model = DebugLog

    agent = serializers.ReadOnlyField(source="agent.hostname")
    entry_time = serializers.ReadOnlyField()


class PendingActionSerializer(serializers.ModelSerializer):
    class Meta:
        exclude = ("payload",)
        model = PendingAction

    hostname = serializers.ReadOnlyField(source="agent.hostname")
    client = serializers.ReadOnlyField(source="agent.client.name")
    site = serializers.ReadOnlyField(source="agent.site.name")
    due = serializers.ReadOnlyField()
    description = serializers.ReadOnlyField()
    command = serializers.SerializerMethodField()

    def get_command(self, obj):
        if obj.action_type != PAAction.RUN_CMD or not self.context.get("show_commands"):
            return None
        # a final row has no payload, its text is in the agent history
        if obj.payload:
            try:
                return load_payload(obj)["cmd"][:COMMAND_PREVIEW]
            except InvalidToken:
                return None
        return (obj.history.command or "")[:COMMAND_PREVIEW] if obj.history else None


class AuditLogSerializer(serializers.ModelSerializer):
    class Meta:
        fields = "__all__"
        model = AuditLog

    entry_time = serializers.ReadOnlyField()
    ip_address = serializers.ReadOnlyField(source="debug_info.ip")
    site = serializers.SerializerMethodField()

    def get_site(self, obj):
        # the view loads the sites of one page at once: {agent_id: Site}
        if not obj.agent_id:
            return None
        site = self.context.get("sites", {}).get(obj.agent_id)
        return None if site is None else SiteMinimumSerializer(site).data
