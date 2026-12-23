# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import datetime as dt
import json
from concurrent.futures import ThreadPoolExecutor
from io import StringIO
from pathlib import Path
from threading import Barrier, Event
from types import SimpleNamespace
from unittest.mock import patch

import msgpack
from asgiref.sync import sync_to_async
from django.conf import settings
from django.core.cache import cache
from django.core.management import call_command
from django.db import connections
from django.test import TransactionTestCase, override_settings
from django.utils import timezone as djangotime
from model_bakery import baker
from nats.errors import NoRespondersError
from nats.errors import TimeoutError as NatsTimeoutError

from agents import queued
from agents.models import AgentCustomField, AgentHistory, Note
from agents.tasks import deliver_queued_task, queued_commands_tick
from core.models import CoreSettings, GlobalKVStore
from deploy.models import AgentCredential, CredentialKind
from logs.models import AuditLog, PendingAction
from ulrmm.constants import PAAction, PAStatus
from ulrmm.test import LOCMEM_CACHE, TEST_MESH_KEY, ULRMMTestCase

MINUTE = dt.timedelta(minutes=1)
SECRET = "hunter2-token"


class FakeNats:
    """Answers a ping for the devices in online; every other message is kept
    with the state the database shows while it is on its way."""

    def __init__(self, *online, answer="ok"):
        self.online = {a.agent_id for a in online}
        self.answer = answer
        self.sent, self.states, self.pings = [], [], 0
        self.on_send = None

    async def request(self, subject, payload, timeout=1):
        data = msgpack.loads(payload)
        if data["func"] == "ping":
            self.pings += 1
            if subject not in self.online:
                raise NatsTimeoutError
            return SimpleNamespace(data=msgpack.dumps("pong"))
        if self.answer is NoRespondersError:
            raise NoRespondersError
        self.sent.append(data)
        self.states.append(await sync_to_async(self._state)(data["id"]))
        if self.on_send:
            await sync_to_async(self.on_send)(data)
        if isinstance(self.answer, type):
            raise self.answer
        return SimpleNamespace(data=msgpack.dumps(self.answer))

    def _state(self, history_pk):
        row = PendingAction.objects.get(history=history_pk)
        return row.status, row.sent_at is not None

    async def close(self):
        pass

    def deliver(self, *agents):
        with patch("agents.queued.nats.connect", return_value=self):
            deliver_queued_task([a.pk for a in agents])


@override_settings(CACHES=LOCMEM_CACHE)
class QueueCase(ULRMMTestCase):
    def setUp(self):
        cache.clear()
        self.authenticate()
        self.setup_coresettings()
        self.setup_base_instance()
        self.agent = self.device(self.site1)
        # what a commit would hand to celery
        self.enterContext(
            patch("agents.tasks.deliver_queued_task.delay", side_effect=self._delay)
        )
        self.started = []

    def _delay(self, pks):
        self.started.append(pks)

    def device(self, site, online=True, **kwargs):
        seen = djangotime.now() - (MINUTE * 0 if online else MINUTE * 60)
        return baker.make_recipe(
            "agents.online_agent", site=site, last_seen=seen, **kwargs
        )

    def login(self, *flags, clients=()):
        user = self.create_user_with_roles(list(flags))
        user.role.can_view_clients.set(clients)
        self.client.force_authenticate(user=user)
        return user

    def cmd(self, agent=None, cmd="echo hi", **kwargs):
        data = {"cmd": cmd, "shell": "/bin/bash", "timeout": 30, "run_as_user": False}
        data.update(queue=True, expires_minutes=60)
        data.update(kwargs)
        agent = agent or self.agent
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.post(
                f"/agents/{agent.agent_id}/cmd/", data, format="json"
            )

    def queue(self, *args, **kwargs) -> PendingAction:
        r = self.cmd(*args, **kwargs)
        self.assertEqual(r.status_code, 200, r.data)
        return PendingAction.objects.get(pk=r.data["queued"])

    def script(self, script, **kwargs):
        data = {"script": script.pk, "output": "forget", "args": [], "env_vars": []}
        data.update(timeout=30, run_as_user=False, queue=True, expires_minutes=60)
        data.update(kwargs)
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.post(
                f"/agents/{self.agent.agent_id}/runscript/", data, format="json"
            )

    def queue_script(self, script, **kwargs) -> PendingAction:
        r = self.script(script, **kwargs)
        self.assertEqual(r.status_code, 200, r.data)
        return PendingAction.objects.get(pk=r.data["queued"])

    def deliver(self, *agents, online=True, answer="ok") -> FakeNats:
        agents = agents or (self.agent,)
        nc = FakeNats(*(agents if online else ()), answer=answer)
        nc.deliver(*agents)
        return nc

    def result(self, row, agent=None, text="done"):
        """The agent's own PATCH; the dashboard user is back afterwards."""
        row.refresh_from_db()
        agent = agent or self.agent
        user = self.client.handler._force_user
        if not hasattr(agent, "test_user"):
            agent.test_user = self.authenticate_agent(agent)
        self.client.force_authenticate(user=agent.test_user)
        if row.action_type == PAAction.RUN_CMD:
            data = {"results": text}
        else:
            data = {
                "script_results": {
                    "stdout": text,
                    "stderr": "",
                    "retcode": 0,
                    "execution_time": 1.0,
                }
            }
        with self.captureOnCommitCallbacks(execute=True):
            r = self.client.patch(
                f"/api/v3/{row.history_id}/{agent.agent_id}/histresult/",
                data,
                format="json",
            )
        self.client.force_authenticate(user=user)
        return r

    def check(self, row, status, reason=None):
        row.refresh_from_db()
        self.assertEqual(row.status, status, row.details)
        self.assertEqual(row.details.get("reason"), reason)

    def age(self, row, **stamps):
        PendingAction.objects.filter(pk=row.pk).update(**stamps)

    def tick(self):
        with self.captureOnCommitCallbacks(execute=True):
            return queued_commands_tick()


class TestQueue(QueueCase):
    def test_queue_command_stores_encrypted_payload_and_audit(self):
        r = self.cmd(cmd=f"login {SECRET}")
        self.assertEqual(r.status_code, 200)
        row = PendingAction.objects.get()
        self.assertEqual(
            r.data,
            {
                "queued": row.pk,
                "expires_at": row.expires_at.isoformat(),
                "message": f"Queued for {self.agent.hostname}. It runs once when the "
                "device is online.",
            },
        )
        self.assertEqual(row.status, PAStatus.PENDING)
        self.assertEqual(row.queued_by, self.john)
        self.assertNotIn(SECRET, row.payload + json.dumps(row.details))
        self.assertEqual(queued.load_payload(row)["cmd"], f"login {SECRET}")
        self.assertEqual(self.started, [[self.agent.pk]])
        self.assertFalse(AgentHistory.objects.exists())
        audit = AuditLog.objects.get(action="execute_command")
        self.assertEqual(
            audit.message,
            f"john queued Command (/bin/bash) for {self.agent.hostname}",
        )
        self.assertEqual(audit.after_value["pending_action"], row.pk)

    def test_queue_script_refuses_server_run_and_waiting_output(self):
        script = baker.make("scripts.Script", script_body="id", shell="shell")
        for extra, text in (
            ({"run_on_server": True}, "Server scripts cannot be queued."),
            (
                {"output": "wait"},
                "Queued scripts save their output to the history.",
            ),
            ({"queue": "yes"}, "queue must be true or false"),
        ):
            r = self.script(script, **extra)
            self.assertEqual((r.status_code, r.data), (400, text))
        self.assertFalse(PendingAction.objects.exists())
        self.assertFalse(AuditLog.objects.filter(action="execute_script").exists())

    def test_expiry_bounds_and_types(self):
        for value, ok in (
            (9, False),
            (10, True),
            (43200, True),
            (43201, False),
            (True, False),
            ("60", False),
            (None, False),
        ):
            with self.subTest(value=value):
                r = self.cmd(expires_minutes=value)
                self.assertEqual(r.status_code, 200 if ok else 400)
                if not ok:
                    self.assertEqual(
                        r.data, "expires_minutes must be between 10 and 43200"
                    )

    def test_timeout_and_size_limits(self):
        self.assertEqual(self.cmd(timeout=3600).status_code, 200)
        for timeout in (0, 3601):
            self.assertEqual(self.cmd(timeout=timeout).status_code, 400)
        r = self.cmd(cmd="x" * (64 * 1024))
        self.assertEqual(r.data, "The command is too large to queue.")

    def test_limit_per_device(self):
        for _ in range(queued.MAX_QUEUED):
            self.queue()
        r = self.cmd()
        self.assertEqual(
            (r.status_code, r.data),
            (400, "This device already has 20 queued commands."),
        )
        PendingAction.objects.filter(pk=PendingAction.objects.first().pk).update(
            status=PAStatus.COMPLETED
        )
        self.assertEqual(self.cmd().status_code, 200)

    @patch("agents.models.Agent.nats_cmd", return_value="hi")
    def test_without_queue_flag_behaviour_is_unchanged(self, nats_cmd):
        r = self.cmd(queue=False, timeout=5000)
        self.assertEqual((r.status_code, r.data), (200, "hi"))
        self.assertEqual(nats_cmd.call_args.args[0]["timeout"], 290)
        self.assertFalse(PendingAction.objects.exists())
        self.assertEqual(AgentHistory.objects.count(), 1)

    def test_queueing_survives_a_broker_that_is_down(self):
        with patch(
            "agents.tasks.deliver_queued_task.delay", side_effect=ConnectionError
        ):
            self.assertEqual(self.cmd().status_code, 200)

    def test_cached_count_follows(self):
        self.assertEqual(self.agent.pending_actions_count, 0)
        row = self.queue()
        self.assertEqual(self.agent.pending_actions_count, 1)
        with self.captureOnCommitCallbacks(execute=True):
            self.client.delete(f"/logs/pendingactions/{row.pk}/")
        self.assertEqual(self.agent.pending_actions_count, 0)


class TestDelivery(QueueCase):
    def test_offline_ping_leaves_row_pending(self):
        row = self.queue()
        nc = self.deliver(online=False)
        self.assertEqual((nc.pings, nc.sent), (1, []))
        self.check(row, PAStatus.PENDING)
        self.assertFalse(AgentHistory.objects.exists())

    def test_status_is_sent_and_committed_before_the_send(self):
        row = self.queue()
        nc = self.deliver()
        self.assertEqual(nc.states, [(PAStatus.SENT, True)])
        history = AgentHistory.objects.get()
        self.assertEqual(
            nc.sent,
            [
                {
                    "func": "rawcmd",
                    "timeout": 30,
                    "payload": {"command": "echo hi", "shell": "/bin/bash"},
                    "run_as_user": False,
                    "id": history.pk,
                }
            ],
        )
        self.assertEqual((history.username, history.command), ("john", "echo hi"))
        self.check(row, PAStatus.SENT)
        self.assertTrue(
            AuditLog.objects.filter(
                username="john",
                message=f"queued command of john was sent to {self.agent.hostname}",
            ).exists()
        )

    def test_device_back_events_enqueue_delivery(self):
        self.queue()
        self.started.clear()
        user = self.authenticate_agent(self.agent)
        for url in ("config", "checkinterval"):
            cache.clear()
            self.client.force_authenticate(user=user)
            r = self.client.get(f"/api/v3/{self.agent.agent_id}/{url}/")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(self.started.pop(), [self.agent.pk])
        # the other event right after it and the tick start nothing more
        self.client.get(f"/api/v3/{self.agent.agent_id}/config/")
        self.tick()
        self.assertEqual(self.started, [])

    def test_no_event_task_without_a_waiting_run(self):
        self.authenticate_agent(self.agent)
        self.client.get(f"/api/v3/{self.agent.agent_id}/config/")
        self.assertEqual(self.started, [])

    def test_nats_admission_starts_nothing(self):
        self.queue()
        self.started.clear()
        self.client.force_authenticate(user=None)
        self.client.get(
            "/api/v3/natsauth/", ULRMM_NATS_URI=f"/natsws/{self.agent.agent_id}"
        )
        self.assertEqual(self.started, [])

    def test_checkin_survives_broker_down(self):
        self.queue()
        self.authenticate_agent(self.agent)
        with patch("agents.queued.cache.add", side_effect=ConnectionError):
            r = self.client.get(f"/api/v3/{self.agent.agent_id}/checkinterval/")
        self.assertEqual(r.status_code, 200)

    def test_expired_access_token_waits_for_the_refresh(self):
        row = self.queue()
        cred = AgentCredential.objects.create(
            agent=self.agent,
            kind=CredentialKind.FAMILY,
            access_digest="a",
            access_expires=djangotime.now() - MINUTE,
        )
        nc = self.deliver()
        self.assertEqual((nc.pings, nc.sent), (0, []))
        cred.access_expires = djangotime.now() + MINUTE
        cred.revoked_at = djangotime.now()
        cred.save()
        self.assertEqual(self.deliver().sent, [])
        self.check(row, PAStatus.PENDING)
        cred.revoked_at = None
        cred.save()
        self.assertEqual(len(self.deliver().sent), 1)

    def test_not_sent_returns_to_pending_and_removes_history(self):
        row = self.queue()
        nc = self.deliver(answer=NoRespondersError)
        self.assertEqual(nc.sent, [])
        self.check(row, PAStatus.PENDING)
        self.assertEqual((row.sent_at, row.history), (None, None))
        self.assertFalse(AgentHistory.objects.exists())
        self.assertTrue(AuditLog.objects.filter(message__contains="waits again"))
        self.assertEqual(len(self.deliver().sent), 1)

    def test_no_reply_never_sent_again(self):
        row = self.queue()
        self.assertEqual(len(self.deliver(answer=NatsTimeoutError).sent), 1)
        for _ in range(3):
            self.tick()
            cache.clear()
            queued.device_back(self.agent.pk)
            nc = self.deliver()
            self.assertEqual((nc.pings, nc.sent), (0, []))
        self.check(row, PAStatus.SENT)

    def test_output_text_timeout_is_not_an_error(self):
        row = self.queue()
        self.deliver(answer="timeout")
        self.check(row, PAStatus.SENT)
        self.result(row, text="timeout")
        self.check(row, PAStatus.COMPLETED)

    def test_worker_death_between_claim_and_send_becomes_unknown(self):
        row = self.queue()
        self.assertIsNotNone(queued.claim(self.agent.pk))
        self.assertEqual(self.deliver().sent, [])
        self.tick()
        self.check(row, PAStatus.SENT)
        # timeout 30 s plus the grace
        self.age(row, sent_at=djangotime.now() - dt.timedelta(seconds=149))
        self.tick()
        self.check(row, PAStatus.SENT)
        self.age(row, sent_at=djangotime.now() - dt.timedelta(seconds=151))
        self.tick()
        reason = "The device sent no result. It may have run."
        self.check(row, PAStatus.UNKNOWN, reason)
        self.assertEqual(row.payload, "")
        self.assertEqual(self.deliver().sent, [])

    def test_late_result_turns_unknown_into_completed(self):
        row = self.queue()
        self.deliver(answer=NatsTimeoutError)
        self.age(row, sent_at=djangotime.now() - MINUTE * 60)
        self.tick()
        self.assertEqual(self.result(row).status_code, 200)
        self.check(row, PAStatus.COMPLETED)

    def test_order_of_three(self):
        rows = [self.queue(cmd=c) for c in "abc"]
        seen = []
        for row in rows:
            nc = self.deliver()
            seen += [m["payload"]["command"] for m in nc.sent]
            self.assertEqual(self.deliver().sent, [])
            self.started.clear()
            self.assertEqual(self.result(row).status_code, 200)
            self.check(row, PAStatus.COMPLETED)
            self.assertEqual(row.payload, "")
            # the next one starts at once, past the debounce, the last starts none
            more = row is not rows[-1]
            self.assertEqual(self.started, [[self.agent.pk]] if more else [])
        self.assertEqual(seen, ["a", "b", "c"])
        # a second result is refused and changes nothing
        self.assertEqual(self.result(rows[0]).status_code, 400)

    def test_result_and_state_are_one_transaction(self):
        row = self.queue()
        self.deliver()
        with patch("apiv3.views.finish", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.result(row)
        self.assertIsNone(AgentHistory.objects.get().results)
        self.client.force_authenticate(user=self.john)
        self.assertEqual(self.result(row).status_code, 200)
        self.check(row, PAStatus.COMPLETED)

    def test_placeholder_uses_value_at_delivery_and_is_not_stored(self):
        kv = GlobalKVStore.objects.create(name="tok", value="first")
        script = baker.make(
            "scripts.Script", script_body="id", shell="shell", name="Login"
        )
        row = self.queue_script(
            script,
            args=["{{global.tok}}", SECRET],
            env_vars=["T={{global.tok}}", f"PW={SECRET}"],
        )
        payload = queued.load_payload(row)
        self.assertEqual(payload["args"], ["{{global.tok}}", SECRET])
        kv.value = "second"
        kv.save()
        nc = self.deliver()
        self.assertIn("second", nc.sent[0]["script_args"][0])
        self.assertEqual(nc.sent[0]["env_vars"], ["T=second", f"PW={SECRET}"])
        self.assertEqual(nc.sent[0]["func"], "runscriptfull")
        self.result(row)
        self.check(row, PAStatus.COMPLETED)
        self.assertEqual(row.payload, "")
        stored = json.dumps(
            list(AuditLog.objects.values("message", "after_value", "before_value"))
        ) + json.dumps(row.details)
        self.assertNotIn(SECRET, stored)

    def test_one_failing_device_does_not_stop_the_others(self):
        other = self.device(self.site1)
        for agent in (self.agent, other):
            self.queue(agent)
        real = queued.claim

        def claim(pk):
            if pk == self.agent.pk:
                raise RuntimeError
            return real(pk)

        with patch("agents.queued.claim", side_effect=claim):
            self.assertEqual(len(self.deliver(self.agent, other).sent), 1)

    def test_no_broker_connection_claims_nothing(self):
        row = self.queue()
        with patch("agents.queued.nats.connect", side_effect=OSError):
            deliver_queued_task([self.agent.pk])
        self.check(row, PAStatus.PENDING)

    def test_unreadable_payload_is_not_run(self):
        row, after = self.queue(), self.queue(cmd="second")
        self.age(row, payload="broken")
        nc = self.deliver()
        self.check(row, PAStatus.FAILED, "The command could not be prepared.")
        self.assertEqual(nc.sent[0]["payload"]["command"], "second")
        self.check(after, PAStatus.SENT)
        self.assertEqual(AgentHistory.objects.count(), 1)

    def test_tick_starts_only_devices_that_are_online(self):
        off = self.device(self.site1, online=False)
        self.queue()
        self.queue(off)
        self.started.clear()
        self.assertEqual(self.tick(), "ok")
        self.assertEqual(self.started, [[self.agent.pk]])

    def test_maintenance_mode_does_not_hold(self):
        self.agent.maintenance_mode = True
        self.agent.save(update_fields=["maintenance_mode"])
        self.queue()
        self.assertEqual(len(self.deliver().sent), 1)


class TestExpiry(QueueCase):
    def test_expired_never_sent(self):
        row = self.queue()
        self.age(row, expires_at=djangotime.now() - dt.timedelta(seconds=1))
        self.assertEqual(self.deliver().sent, [])
        self.tick()
        self.check(row, PAStatus.EXPIRED, "The device was not online in time.")
        self.assertEqual(row.payload, "")
        self.assertEqual(self.deliver().sent, [])
        audit = AuditLog.objects.get(username="system")
        self.assertEqual(
            audit.message,
            f"queued command of john on {self.agent.hostname}: Expired. "
            "The device was not online in time.",
        )

    def test_inside_margin_not_sent_then_expired(self):
        row = self.queue()
        self.age(row, expires_at=djangotime.now() + dt.timedelta(seconds=115))
        self.assertEqual(self.deliver().sent, [])
        self.tick()
        self.check(row, PAStatus.PENDING)
        self.age(row, expires_at=djangotime.now())
        self.tick()
        self.check(row, PAStatus.EXPIRED, "The device was not online in time.")

    def test_stall_between_claim_and_send(self):
        row = self.queue()
        real = queued.claim

        def slow(pk):
            claimed = real(pk)
            claimed[0].expires_at = djangotime.now() + dt.timedelta(seconds=59)
            return claimed

        with patch("agents.queued.claim", side_effect=slow):
            self.assertEqual(self.deliver().sent, [])
        self.check(row, PAStatus.PENDING)
        self.assertFalse(AgentHistory.objects.exists())

    def test_row_without_expiry_is_not_delivered(self):
        row = baker.make(
            "logs.PendingAction", agent=self.agent, action_type=PAAction.RUN_CMD
        )
        self.assertEqual(self.deliver().pings, 0)
        self.tick()
        row.refresh_from_db()
        self.assertEqual(row.status, PAStatus.PENDING)


class TestRights(QueueCase):
    GONE = "The user who queued it no longer exists or is disabled."
    BLOCKED = "The user who queued it is blocked from dashboard login."
    FLAG = "The user who queued it no longer has the permission."
    SCOPE = "The user who queued it can no longer access this device."

    def refused(self, row, reason):
        self.assertEqual(self.deliver().sent, [])
        self.check(row, PAStatus.FAILED, reason)
        self.assertEqual(row.payload, "")
        self.assertFalse(AgentHistory.objects.exists())
        self.assertIn("Not run", AuditLog.objects.latest("pk").message)

    def test_user_disabled_or_deleted(self):
        user = self.login("can_send_cmd")
        row = self.queue()
        user.is_active = False
        user.save(update_fields=["is_active"])
        self.refused(row, self.GONE)
        user.is_active = True
        user.save(update_fields=["is_active"])
        row = self.queue()
        user.delete()
        self.refused(row, self.GONE)

    def test_dashboard_login_blocked(self):
        user = self.login("can_send_cmd")
        now = djangotime.now()
        for expiration, runs in (
            (False, False),
            (now - MINUTE, False),
            (now + MINUTE, True),
            (None, True),
        ):
            with self.subTest(expiration=expiration):
                user.block_dashboard_login = False
                user.save(update_fields=["block_dashboard_login"])
                row = self.queue()
                user.block_dashboard_login = True
                user.save(update_fields=["block_dashboard_login"])
                user.api_key.all().delete()
                if expiration is not False:
                    baker.make("accounts.APIKey", user=user, expiration=expiration)
                if not runs:
                    self.refused(row, self.BLOCKED)
                    continue
                self.assertEqual(len(self.deliver().sent), 1)
                queued.finish(AgentHistory.objects.latest("pk"))

    def test_role_reduced(self):
        user = self.login("can_send_cmd", "can_run_scripts")
        row = self.queue()
        user.role.can_send_cmd = False
        user.role.save()
        self.refused(row, self.FLAG)

    def test_scope_removed(self):
        user = self.login("can_send_cmd", clients=[self.company1])
        row = self.queue()
        user.role.can_view_clients.set([self.company2])
        self.refused(row, self.SCOPE)

    def test_keystore_permission_removed(self):
        user = self.login("can_run_scripts", "can_view_global_keystore")
        script = baker.make("scripts.Script", script_body="id", shell="shell")
        row = self.queue_script(script, args=["{{global.tok}}"])
        user.role.can_view_global_keystore = False
        user.role.save()
        self.refused(row, self.FLAG)

    def test_device_moved_to_other_client_refused(self):
        row = self.queue()
        self.agent.site = self.site3
        self.agent.save(update_fields=["site"])
        self.refused(row, "The device was moved to another client.")

    def test_move_inside_client_runs(self):
        self.queue()
        self.agent.site = self.site2
        self.agent.save(update_fields=["site"])
        self.assertEqual(len(self.deliver().sent), 1)

    def test_script_edited_deleted_or_snippet_changed_refused(self):
        changed = "The script was changed after it was queued. Queue it again."
        snippet = baker.make("scripts.ScriptSnippet", name="lib", code="one")
        script = baker.make("scripts.Script", script_body="{{lib}}", shell="shell")
        row = self.queue_script(script)
        snippet.code = "two"
        snippet.save()
        self.refused(row, changed)
        for field, value in (("run_as_user", True), ("script_body", "rm x")):
            row = self.queue_script(script)
            setattr(script, field, value)
            script.save()
            self.refused(row, changed)
        # not part of what runs
        row = self.queue_script(script)
        script.description = "new"
        script.save()
        self.assertEqual(len(self.deliver().sent), 1)
        self.result(row)
        AgentHistory.objects.all().delete()
        row = self.queue_script(script)
        script.delete()
        self.refused(row, "The script was deleted.")

    def test_scoped_role_cannot_queue_list_or_cancel_foreign_device(self):
        theirs = self.device(self.site3)
        row = self.queue(theirs)
        self.login(
            "can_send_cmd",
            "can_list_pendingactions",
            "can_manage_pendingactions",
            clients=[self.company1],
        )
        self.assertEqual(self.cmd(theirs).status_code, 403)
        self.assertEqual(self.client.get("/logs/pendingactions/").data, [])
        for query in ("", "?close=true"):
            r = self.client.delete(f"/logs/pendingactions/{row.pk}/{query}")
            self.assertEqual(r.status_code, 403)
        self.login("can_list_pendingactions")
        self.assertEqual(self.cmd().status_code, 403)
        r = self.client.delete(f"/logs/pendingactions/{row.pk}/")
        self.assertEqual(r.status_code, 403)


class TestBulkQueue(QueueCase):
    def bulk(self, **kwargs):
        data = {"mode": "command", "target": "all", "monType": "all", "osType": "all"}
        data.update(cmd="id", shell="/bin/bash", timeout=30, run_as_user=False)
        data.update(queue_offline=True, expires_minutes=60)
        data.update(kwargs)
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.post("/agents/actions/bulk/", data, format="json")

    def test_bulk_mixed_online_offline_queues_all(self):
        off = self.device(self.site3, online=False)
        r = self.bulk()
        self.assertEqual(
            r.data,
            "Command queued for 2 devices (1 offline). Devices that are online run it "
            "now, the others once they are back.",
        )
        self.assertEqual(self.started, [[self.agent.pk, off.pk]])
        audit = AuditLog.objects.get(action="bulk_action")
        self.assertEqual(audit.after_value["agents_sent_to"], 2)
        self.assertEqual(audit.after_value["offline_skipped"], 0)
        self.assertTrue(audit.after_value["queue_offline"])
        nc = FakeNats(self.agent)
        nc.deliver(self.agent, off)
        self.assertEqual(len(nc.sent), 1)
        states = dict(PendingAction.objects.values_list("agent", "status"))
        self.assertEqual(states, {self.agent.pk: "sent", off.pk: "pending"})
        self.assertEqual(len(self.deliver(off).sent), 1)

    def test_bulk_all_offline_and_full_queues(self):
        off = self.device(self.site3, online=False)
        pick = {"target": "agents", "agents": [off.agent_id]}
        self.assertEqual(self.bulk(**pick).status_code, 200)
        for _ in range(queued.MAX_QUEUED - 1):
            self.queue(off)
        r = self.bulk(**pick)
        self.assertEqual(
            (r.status_code, r.data),
            (400, "The queue of every selected device is full."),
        )
        self.assertTrue(
            self.bulk().data.endswith(
                "back, 1 devices were skipped because their queue is full."
            )
        )
        r = self.bulk(target="site", site=self.site2.pk)
        self.assertEqual(r.status_code, 400)

    def test_other_modes_and_bad_values(self):
        for extra, text in (
            (
                {"mode": "patch", "patchMode": "scan"},
                "Only commands and scripts can be queued.",
            ),
            ({"queue_offline": 1}, "queue_offline must be true or false"),
            ({"expires_minutes": 5}, "expires_minutes must be between 10 and 43200"),
            (
                {"timeout": 86400},
                "timeout must be between 1 and 3600 seconds for queued runs",
            ),
        ):
            r = self.bulk(**extra)
            self.assertEqual((r.status_code, r.data), (400, text))
        self.assertFalse(PendingAction.objects.exists())

    @patch("scripts.tasks.bulk_command_task.delay")
    def test_bulk_without_flag_still_skips(self, delay):
        self.device(self.site3, online=False)
        r = self.bulk(queue_offline=False)
        self.assertIn("1 offline agents were skipped", r.data)
        self.assertEqual(delay.call_args.kwargs["agent_pks"], [self.agent.pk])
        self.assertFalse(PendingAction.objects.exists())

    def test_bulk_queue_stays_in_scope(self):
        self.device(self.site3)
        user = self.login("can_run_bulk", clients=[self.company1])
        self.assertIn("queued for 1 devices", self.bulk().data)
        self.assertEqual(PendingAction.objects.get().agent, self.agent)
        # bulk needs its own flag, not the one of a single command
        user.role.can_run_bulk = False
        user.role.can_send_cmd = True
        user.role.save()
        self.assertEqual(self.deliver().sent, [])
        self.check(PendingAction.objects.get(), PAStatus.FAILED, TestRights.FLAG)

    def test_bulk_collector_and_note_saved(self):
        script = baker.make(
            "scripts.Script", script_body="id", shell="shell", name="Id"
        )
        r = self.bulk(
            mode="script",
            script=script.pk,
            args=[],
            env_vars=[],
            custom_field=self.agent_customfield.pk,
            collector_all_output=False,
            save_to_agent_note=True,
        )
        self.assertTrue(r.data.startswith("Id queued for 1 devices (0 offline)"))
        self.deliver()
        self.result(PendingAction.objects.get(), text="first\nlast")
        field = AgentCustomField.objects.get(agent=self.agent)
        self.assertEqual(field.value, "last")
        self.assertEqual(Note.objects.get().note, "first\nlast")


class TestListAndCancel(QueueCase):
    url = "/logs/pendingactions/"

    def test_command_text_only_with_history_permission(self):
        row = self.queue(cmd="x" * 300)
        shown = self.client.get(self.url).data[0]
        self.assertNotIn("payload", shown)
        self.assertEqual(shown["command"], "x" * 200)
        self.assertEqual(shown["description"], "Command (/bin/bash)")
        self.deliver()
        self.result(row)
        self.assertEqual(self.client.get(self.url).data[0]["command"], "x" * 200)
        self.login("can_list_pendingactions")
        r = self.client.get(f"/agents/{self.agent.agent_id}/pendingactions/")
        self.assertIsNone(r.data[0]["command"])
        self.login("can_list_pendingactions", "can_list_agent_history")
        self.assertEqual(self.client.get(self.url).data[0]["command"], "x" * 200)

    def test_only_open_rows_are_decrypted(self):
        rows = [self.queue() for _ in range(3)]
        self.deliver()
        self.result(rows[0])
        with patch("logs.serializers.load_payload", wraps=queued.load_payload) as load:
            self.assertEqual(len(self.client.get(self.url).data), 3)
        self.assertEqual(load.call_count, 2)

    def test_status_filter(self):
        rows = [self.queue() for _ in range(3)]
        self.deliver()
        self.age(rows[2], status=PAStatus.EXPIRED)

        def pks(**params):
            r = self.client.get(self.url, params)
            data = r.data["actions"] if "page" in params else r.data
            return [a["id"] for a in data]

        self.assertEqual(pks(status="open"), [rows[0].pk, rows[1].pk])
        self.assertEqual(pks(status="finished", page=1), [rows[2].pk])
        self.assertEqual(len(pks(status="pending")), 3)
        self.assertEqual(self.client.get(self.url + "count/").data, {"pending": 1})

    def test_only_the_cancel_of_a_reboot_is_throttled(self):
        def cancel(rows):
            return [
                self.client.delete(f"{self.url}{row.pk}/").status_code for row in rows
            ]

        reboots = baker.make(
            "logs.PendingAction",
            agent=self.agent,
            action_type=PAAction.CHOCO_INSTALL,
            _quantity=2,
        )
        with patch("logs.views.CancelThrottle.rate", "1/minute", create=True):
            self.assertEqual(cancel([self.queue() for _ in range(3)]), [200] * 3)
            self.assertNotEqual(cancel(reboots[:1]), [429])
            self.assertEqual(cancel(reboots[1:]), [429])

    def test_cancel_by_state(self):
        row = self.queue(cmd=f"login {SECRET}")
        r = self.client.delete(f"{self.url}{row.pk}/?close=true")
        self.assertEqual(r.status_code, 400)
        r = self.client.delete(f"{self.url}{row.pk}/")
        self.assertEqual(
            r.data, f"{self.agent.hostname}: Command (/bin/bash) was cancelled"
        )
        entry = AuditLog.objects.get(action="delete")
        self.assertIn("john cancelled pending action", entry.message)
        self.assertNotIn(SECRET, json.dumps(entry.before_value))
        self.assertNotIn("payload", entry.before_value)
        self.assertEqual(self.deliver().sent, [])

        row = self.queue()
        self.deliver()
        r = self.client.delete(f"{self.url}{row.pk}/")
        self.assertEqual(
            (r.status_code, r.data),
            (
                400,
                "This command was already sent to the device and cannot be cancelled.",
            ),
        )
        self.result(row)
        r = self.client.delete(f"{self.url}{row.pk}/")
        self.assertEqual(
            r.data, f"{self.agent.hostname}: Command (/bin/bash) was removed"
        )
        self.assertTrue(AgentHistory.objects.exists())

    def test_close_a_sent_run(self):
        row, after = self.queue(), self.queue(cmd="second")
        self.deliver(answer=NatsTimeoutError)
        self.started.clear()
        self.login("can_list_pendingactions")
        r = self.client.delete(f"{self.url}{row.pk}/?close=true")
        self.assertEqual(r.status_code, 403)
        user = self.login("can_manage_pendingactions")
        with self.captureOnCommitCallbacks(execute=True):
            r = self.client.delete(f"{self.url}{row.pk}/?close=true")
        self.assertEqual(r.status_code, 200)
        self.assertIn("does not stop it", r.data)
        reason = f"{user.username} stopped waiting for the result. It may have run."
        self.check(row, PAStatus.UNKNOWN, reason)
        self.assertTrue(AuditLog.objects.filter(username=user.username).exists())
        self.assertEqual(self.started, [[self.agent.pk]])
        nc = self.deliver()
        self.assertEqual(nc.sent[0]["payload"]["command"], "second")
        # the closed run still delivers its result
        self.result(row)
        self.check(row, PAStatus.COMPLETED)
        self.check(after, PAStatus.SENT)

    def test_history_shows_queued_status(self):
        self.queue()
        baker.make("agents.AgentHistory", agent=self.agent)
        self.deliver()
        for query in ("", "?newest=5"):
            r = self.client.get(f"/agents/{self.agent.agent_id}/history/{query}")
            self.assertCountEqual(
                [h["queued_status"] for h in r.data], [None, PAStatus.SENT]
            )

    def test_timeline_shows_no_payload(self):
        row = self.queue(cmd=SECRET)
        r = self.client.get(f"/timeline/{self.agent.agent_id}/")
        self.assertEqual(r.status_code, 200)
        text = json.dumps(r.data, default=str)
        self.assertIn("Run Command", text)
        self.assertNotIn(row.payload, text)


class TestMaintenance(QueueCase):
    def test_hold_queued_commands(self):
        rows = [self.queue() for _ in range(2)]
        reboot = baker.make(
            "logs.PendingAction", agent=self.agent, action_type="agentupdate"
        )
        self.deliver()
        out = StringIO()
        call_command("hold_queued_commands", stdout=out)
        self.assertIn("2 queued commands", out.getvalue())
        reason = "The server was restored from a backup. It may have run already."
        for row in rows:
            self.check(row, PAStatus.UNKNOWN, reason)
        reboot.refresh_from_db()
        self.assertEqual(reboot.status, PAStatus.PENDING)
        self.assertEqual(self.deliver().sent, [])

    def test_restore_holds_them_before_a_service_starts(self):
        text = (Path(settings.BASE_DIR).parents[1] / "restore.sh").read_text()
        hold = text.index("manage hold_queued_commands || lib_die")
        self.assertLess(text.index("manage migrate ||"), hold)
        self.assertNotIn("celery", text[text.index("manage migrate ||") : hold])
        self.assertGreater(text.index("systemctl enable", hold), hold)

    def test_reports_cannot_read_the_payload(self):
        from reporting.constants import can_read

        self.assertFalse(can_read("logs.PendingAction", "payload", unrestricted=True))
        self.assertTrue(can_read("logs.PendingAction", "status"))

    def test_key_rotation_covers_the_payload(self):
        import base64

        new = base64.b64encode(b"n" * 32).decode()
        row = self.queue()
        before = row.payload
        with override_settings(FIELD_ENCRYPTION_KEYS=[new]):
            call_command("rotate_field_keys", stdout=StringIO())
            row.refresh_from_db()
            self.assertNotEqual(row.payload, before)
            with patch.object(settings, "SECRET_KEY", "another"):
                self.assertEqual(queued.load_payload(row)["cmd"], "echo hi")


@override_settings(CACHES=LOCMEM_CACHE, MESH_TOKEN_KEY=TEST_MESH_KEY)
class TestRaces(TransactionTestCase):
    """Two real database connections against each other."""

    def setUp(self):
        cache.clear()
        CoreSettings.objects.create()
        self.agent = baker.make_recipe("agents.online_agent")
        self.user = baker.make("accounts.User", is_superuser=True, is_active=True)
        self.rows = [self.queue("a"), self.queue("b")]

    def queue(self, cmd):
        with patch("agents.tasks.deliver_queued_task.delay"):
            rows, _ = queued.queue_run(
                self.user,
                [self.agent],
                PAAction.RUN_CMD,
                {"cmd": cmd, "shell": "sh", "timeout": 5, "run_as_user": False},
                {"shell": "sh"},
                60,
            )
        return rows[0]

    def both(self, *jobs):
        def run(job):
            try:
                return job()
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            return [f.result(timeout=30) for f in [pool.submit(run, j) for j in jobs]]

    def test_two_workers_claim_once_and_two_rows_never_in_flight(self):
        barrier = Barrier(2)

        def claim():
            barrier.wait(timeout=10)
            return queued.claim(self.agent.pk)

        claimed = [c for c in self.both(claim, claim) if c]
        self.assertEqual([row.pk for row, _ in claimed], [self.rows[0].pk])
        self.assertEqual(PendingAction.objects.filter(status="sent").count(), 1)
        self.assertEqual(AgentHistory.objects.count(), 1)

    def test_two_deliveries_send_once(self):
        nc = FakeNats(self.agent)
        with patch("agents.queued.nats.connect", return_value=nc):
            job = lambda: deliver_queued_task([self.agent.pk])  # noqa: E731
            self.both(job, job)
        self.assertEqual([m["payload"]["command"] for m in nc.sent], ["a"])
        self.assertEqual(nc.states, [("sent", True)])

    def cancel(self, row):
        from rest_framework.test import APIClient

        client = APIClient()
        client.force_authenticate(user=self.user)
        return client.delete(f"/logs/pendingactions/{row.pk}/").status_code

    def test_cancel_waits_for_the_claim_and_is_refused(self):
        taken, go = Event(), Event()
        real = queued.load_payload

        def slow(row):
            # the state is written, the claim is not committed yet
            taken.set()
            go.wait(timeout=10)
            return real(row)

        def cancel():
            taken.wait(timeout=10)
            # lets the claim finish while the cancel waits for the row
            pool.submit(lambda: (Event().wait(0.5), go.set()))
            return self.cancel(self.rows[0])

        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            patch("agents.queued.load_payload", side_effect=slow),
        ):
            claimed, code = self.both(lambda: queued.claim(self.agent.pk), cancel)
        self.assertEqual((claimed[0].pk, code), (self.rows[0].pk, 400))
        self.assertEqual(PendingAction.objects.get(pk=self.rows[0].pk).status, "sent")

    def test_cancel_first_and_the_claim_takes_the_next(self):
        listed, go = Event(), Event()
        real = queued._prepare

        def late(row):
            # the claim has read the rows, the cancel comes before its update
            if not listed.is_set():
                listed.set()
                go.wait(timeout=10)
            return real(row)

        def cancel():
            listed.wait(timeout=10)
            code = self.cancel(self.rows[0])
            go.set()
            return code

        with patch("agents.queued._prepare", side_effect=late):
            claimed, code = self.both(lambda: queued.claim(self.agent.pk), cancel)
        self.assertEqual((claimed[0].pk, code), (self.rows[1].pk, 200))
        self.assertFalse(PendingAction.objects.filter(pk=self.rows[0].pk).exists())
