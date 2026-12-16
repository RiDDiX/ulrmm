# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from unittest.mock import patch

from django.conf import settings
from model_bakery import baker

from agents.models import AgentHistory
from ulrmm.test import ULRMMTestCase


class TestWindowsUninstall(ULRMMTestCase):
    def setUp(self):
        self.setup_coresettings()
        self.agent = baker.make_recipe(
            "agents.online_agent", version=settings.UNINSTALL_MIN_AGENT
        )
        self.url = f"/software/{self.agent.agent_id}/"

    def test_inventory_to_command_history(self):
        self.setup_client()
        self.authenticate_agent(self.agent)
        command = (
            r' "%ProgramFiles%\Vendor App\unins.exe" /config="C:\a b.ini" '
            + "x" * 1100
            + " /S "
        )
        row = {
            "name": "Vendor App",
            "uninstall": r"C:\Program Files\Vendor App\unins.exe",
            "quiet_uninstall": command,
        }
        report = {"agent_id": self.agent.agent_id, "software": [row]}
        reply = self.client.post("/api/v3/software/", report, format="json")
        self.assertEqual(reply.status_code, 200)
        self.authenticate()
        self.assertEqual(self.client.get(self.url).data["software"], [row])
        data = {
            "name": row["name"],
            "command": command,
            "timeout": 90,
            "run_as_user": True,
        }
        with patch("agents.models.Agent.nats_cmd") as send:
            reply = self.client.post(self.url + "uninstall/", data, format="json")
        self.assertEqual(reply.status_code, 200)
        hist = AgentHistory.objects.get(agent=self.agent, command=command)
        send.assert_awaited_once_with(
            {
                "func": "rawcmd",
                "id": hist.pk,
                "payload": {"command": command, "shell": "uninstall"},
                "timeout": 90,
                "run_as_user": True,
            },
            wait=False,
        )

    def test_old_agent_is_refused(self):
        self.agent.version = "1.16.12.2026"
        self.agent.save(update_fields=["version"])
        self.authenticate()
        data = {
            "name": "App",
            "command": r"C:\App\un.exe",
            "timeout": 10,
            "run_as_user": False,
        }
        with patch("agents.models.Agent.nats_cmd") as send:
            reply = self.client.post(self.url + "uninstall/", data, format="json")
        self.assertEqual(reply.status_code, 400)
        self.assertIn("update the agent first", reply.data)
        send.assert_not_awaited()
        self.assertFalse(AgentHistory.objects.filter(agent=self.agent).exists())

    def test_oversize_command_is_never_run_as_a_prefix(self):
        self.setup_client()
        self.authenticate_agent(self.agent)
        command = r"C:\Remove.exe " + "x" * 8192
        report = {"agent_id": self.agent.agent_id, "software": [{"uninstall": command}]}
        reply = self.client.post("/api/v3/software/", report, format="json")
        self.assertEqual(reply.status_code, 200)
        self.authenticate()
        self.assertEqual(
            self.client.get(self.url).data["software"], [{"uninstall": ""}]
        )
        data = {"name": "App", "command": command, "timeout": 10, "run_as_user": False}
        with patch("agents.models.Agent.nats_cmd") as send:
            reply = self.client.post(self.url + "uninstall/", data, format="json")
        self.assertEqual(reply.status_code, 400)
        send.assert_not_awaited()
