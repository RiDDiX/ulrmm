# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""What acts on devices arrives switched off and waits for a review, and what
the preview says about it. Also what a source holds that must not get lost."""

import json
from contextlib import contextmanager
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase
from django.utils import timezone as djangotime
from model_bakery import baker

from accounts.models import User
from alerts.models import AlertTemplate
from automation.models import Policy
from autotasks.models import AutomatedTask
from clients.models import Client, Site
from core.models import CoreSettings, CustomField
from logs.models import AuditLog
from scripts.models import Script
from ulrmm.test import ULRMMTestCase
from winupdate.models import WinUpdatePolicy

from . import build, engine, link
from .known import Known
from .models import ImportedDevice, ImportSource
from .sources import file, validate
from .test_file import NO_NETWORK, ORIGIN, _file_source, ex, sealed
from .tests import BASE, SNAPSHOT, _recorded, import_now

SERVERS = "Servers baseline"


def _defaults(answers):
    for p in answers["/automation/policies/"]:
        p["default_server_policy"] = p["name"] == SERVERS


@patch("autotasks.tasks.create_win_task_schedule.delay")
class TestReview(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_coresettings()
        self.src = self.source()

    def source(self, edit=None) -> ImportSource:
        return baker.make(
            ImportSource,
            kind="upstream",
            name="old",
            url="https://old.example.com",
            snapshot=_recorded(edit),
            last_fetch=djangotime.now(),
        )

    def enroll(self, hostname="CONTOSO-DC01"):
        agent = baker.make(
            "agents.Agent",
            site=Site.objects.get(name="Berlin HQ"),
            hostname=hostname,
            plat="windows",
            monitoring_type="server",
        )
        WinUpdatePolicy.objects.create(agent=agent)
        with self.captureOnCommitCallbacks(execute=True):
            link.on_enroll(agent)
        agent.refresh_from_db()
        return agent, ImportedDevice.objects.get(agent=agent)

    def release(self, *devices):
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.post(
                f"{BASE}/{self.src.pk}/release/",
                {"devices": [d.pk for d in devices]},
                format="json",
            )

    def test_arrives_switched_off_unless_told(self, delay):
        plan = engine.plan(self.src)
        on = [p["name"] for p in self.src.snapshot["policies"] if p["active"]]
        self.assertEqual(plan["policies"]["review"], on)
        self.assertEqual(plan["policies"]["review_count"], 3)
        done = engine.run(self.src, engine.PARTS)
        self.assertEqual(done["policies"], 3)
        self.assertFalse(Policy.objects.filter(active=True).exists())
        self.assertFalse(AlertTemplate.objects.filter(is_active=True).exists())
        for row in done["filled"]["policies"] + done["filled"]["alert_templates"]:
            self.assertTrue(row["reason"].endswith("once you switch it on"), row)
        # still listed until someone switches them on
        Policy.objects.filter(name=SERVERS).update(active=True)
        on.remove(SERVERS)
        plan = engine.plan(self.src)
        self.assertEqual(plan["policies"]["review"], on)
        self.assertEqual(plan["alert_templates"]["review_count"], 4)
        entry = AuditLog.objects.filter(object_type="bulk").latest("pk")
        self.assertIs(entry.after_value["switched_on"], False)

    def test_values_of_clients_already_here_are_announced(self, delay):
        # the first login makes a client and a site before any import
        for c in self.src.snapshot["clients"]:
            client = baker.make(Client, name=c["name"].upper())
            for s in c["sites"]:
                baker.make(Site, client=client, name=s["name"])
        plan = engine.plan(self.src)
        self.assertEqual(plan["clients"]["new_count"], 0)
        want = [
            name
            for name, _, _, row in engine._client_rows(Known(self.src))
            if any(v not in link.EMPTY for v in row["custom_fields"].values())
        ]
        self.assertTrue(want)
        self.assertEqual(plan["clients"]["to_complete"], want)
        engine.run(self.src, ("custom_fields", "clients"))
        self.assertEqual(engine.plan(self.src)["clients"]["to_complete_count"], 0)

    def test_field_of_another_type_here_takes_no_values(self, delay):
        text = next(
            f for f in self.src.snapshot["custom_fields"] if f["type"] == "text"
        )
        name = f"{text['model']}: {text['name']}"
        mine = baker.make(
            CustomField, model=text["model"], name=text["name"].upper(), type="number"
        )
        plan = engine.plan(self.src)
        reason = (
            "a number field here, a text field over there; its values are not taken "
            "over"
        )
        want = [{"name": name, "reason": reason}]
        self.assertEqual(plan["custom_fields"]["skipped"], want)
        done = engine.run(self.src, engine.PARTS)
        self.assertEqual(done["skipped"]["custom_fields"], want)
        # and without that part where the values are
        done = engine.run(self.src, ["clients", "devices"])
        listed = done["skipped"].get("clients", []) + done["skipped"].get("devices", [])
        self.assertIn(want[0], listed)
        mine.refresh_from_db()
        self.assertEqual(mine.type, "number")
        rows = getattr(mine, f"{text['model']}_fields")
        self.assertFalse(rows.exists())
        for d in ImportedDevice.objects.all():
            if text["model"] == "agent":
                self.assertNotIn(text["name"], d.data["custom_fields"])
        self.assertEqual(engine.plan(self.src)["clients"]["to_complete_count"], 0)

    def test_text_field_here_takes_any_value(self, delay):
        for f in self.src.snapshot["custom_fields"]:
            baker.make(CustomField, model=f["model"], name=f["name"], type="text")
        self.assertEqual(engine.plan(self.src)["custom_fields"]["skipped"], [])
        engine.run(self.src, engine.PARTS)
        self.assertEqual(engine.plan(self.src)["clients"]["to_complete_count"], 0)

    def test_switched_on_when_told(self, delay):
        done = engine.run(self.src, engine.PARTS, activate=True)
        self.assertEqual(Policy.objects.filter(active=True).count(), 3)
        self.assertEqual(AlertTemplate.objects.filter(is_active=True).count(), 4)
        self.assertTrue(
            done["filled"]["policies"][0]["reason"].endswith("takes effect at once")
        )
        self.assertEqual(engine.plan(self.src)["policies"]["review"], [])
        agent, device = self.enroll()
        self.assertEqual(link.held(device), [])
        self.assertEqual(agent.agentchecks.count(), 1)

    def test_device_checks_and_tasks_wait_for_the_release(self, delay):
        for d in self.src.snapshot["devices"]:
            if d["hostname"] == "CONTOSO-DC01":
                d["patch_policy"]["critical"] = "approve"
        engine.run(self.src, engine.PARTS)
        agent, device = self.enroll()
        # settings and texts come along, nothing that runs on the device
        self.assertEqual((agent.time_zone, agent.check_interval), ("Europe/Berlin", 45))
        self.assertEqual((agent.agentchecks.count(), agent.autotasks.count()), (0, 0))
        self.assertEqual(agent.winupdatepolicy.get().critical, "inherit")
        delay.assert_not_called()
        rows = self.client.get(f"{BASE}/{self.src.pk}/devices/").data
        held = next(d for d in rows if d["id"] == device.pk)["held"]
        self.assertEqual(held[0], "patch policy")
        self.assertIn("task Local nightly job", held)

        # a new import, even one with everything switched on, releases nothing
        engine.run(self.src, ["devices"], activate=True)
        self.assertEqual(agent.agentchecks.count(), 0)

        r = self.release(device)
        self.assertEqual((r.status_code, r.data), (200, {"released": 1}))
        self.assertEqual((agent.agentchecks.count(), agent.autotasks.count()), (1, 1))
        self.assertEqual(agent.winupdatepolicy.get().critical, "approve")
        delay.assert_called_once()
        entry = AuditLog.objects.filter(object_type="bulk").latest("pk")
        self.assertEqual(entry.username, "john")
        self.assertEqual(entry.after_value["devices"], ["CONTOSO-DC01"])

        # released once, released for good
        engine.run(self.src, ["devices"])
        self.assertEqual(self.release(device).data, {"released": 0})
        self.assertEqual(agent.agentchecks.count(), 1)

    def test_release_before_the_agent_enrolls(self, delay):
        engine.run(self.src, engine.PARTS)
        row = ImportedDevice.objects.get(hostname="CONTOSO-DC01")
        self.assertEqual(self.release(row).data, {"released": 1})
        agent, _ = self.enroll()
        self.assertEqual((agent.agentchecks.count(), agent.autotasks.count()), (1, 1))

    def test_release_refusals(self, delay):
        engine.run(self.src, engine.PARTS)
        other = self.source()
        engine.run(other, ["devices"])
        foreign = other.devices.get(hostname="CONTOSO-DC01")
        self.assertEqual(self.release(foreign).data, {"released": 0})
        self.assertTrue(link.held(foreign))
        self.assertEqual(self.release().status_code, 400)
        r = self.client.post(
            f"{BASE}/{self.src.pk}/import/",
            {"parts": ["policies"], "activate": "yes"},
            format="json",
        )
        self.assertEqual(r.status_code, 400)
        role = baker.make("accounts.Role", can_edit_agent=True)
        self.client.force_authenticate(user=baker.make(User, role=role))
        self.assertEqual(self.release(foreign).status_code, 403)

    def test_policy_in_use_gets_nothing_unasked(self, delay):
        # its script comes later, after the policy was switched on here
        engine.run(self.src, [p for p in engine.PARTS if p != "scripts"])
        policy = Policy.objects.get(name=SERVERS)
        policy.active = True
        policy.save()
        before = policy.policychecks.count(), policy.autotasks.count()
        done = engine.run(self.src, ["scripts", "policies"])
        self.assertIn(
            {"name": SERVERS, "reason": engine.ACTIVE_HERE}, done["skipped"]["policies"]
        )
        self.assertEqual(
            (policy.policychecks.count(), policy.autotasks.count()), before
        )
        done = engine.run(self.src, ["policies"], activate=True)
        self.assertNotIn("policies", done["skipped"])
        self.assertGreater(
            policy.policychecks.count() + policy.autotasks.count(), sum(before)
        )

    def test_preview_names_what_is_here_and_what_is_assigned(self, delay):
        src = self.source(_defaults)
        first = src.snapshot["clients"][0]["name"]
        baker.make(Client, name=first.upper())
        plan = engine.plan(src)
        self.assertEqual(plan["clients"]["existing"], [first])
        assigned = plan["policies"]["assigned"]
        self.assertIn({"name": "default server policy", "reason": SERVERS}, assigned)
        done = engine.run(src, engine.PARTS)
        self.assertEqual(
            sorted(a["name"] for a in assigned),
            sorted(f["name"] for f in done["filled"]["policies"]),
        )
        self.assertEqual(
            sorted(a["name"] for a in plan["alert_templates"]["assigned"]),
            sorted(f["name"] for f in done["filled"]["alert_templates"]),
        )
        self.assertEqual(CoreSettings.objects.get().server_policy.name, SERVERS)

    def test_own_default_policy_stays(self, delay):
        mine = baker.make(Policy, name="Mine")
        CoreSettings.objects.update(server_policy=mine)
        src = self.source(_defaults)
        names = [a["name"] for a in engine.plan(src)["policies"]["assigned"]]
        self.assertNotIn("default server policy", names)
        engine.run(src, engine.PARTS)
        self.assertEqual(CoreSettings.objects.get().server_policy, mine)

    def test_nothing_of_an_object_is_dropped(self, delay):
        def edit(answers):
            field = next(f for f in answers["/core/customfields/"] if f["id"] == 2)
            field.update(required=True, hide_in_ui=True, options=list("abc") * 50)
            answers["/scripts/2/"].update(hidden=True, favorite=True)
            answers["/accounts/users/"][0]["block_dashboard_login"] = True

        src = self.source(edit)
        engine.run(src, engine.PARTS)
        field = CustomField.objects.get(model="site", name="Site Tier")
        self.assertEqual(field.default_value, "Silver")
        self.assertEqual((field.required, field.hide_in_ui), (True, True))
        self.assertEqual(len(field.options), 150)
        self.assertEqual(Script.objects.filter(hidden=True, favorite=True).count(), 1)
        blocked = User.objects.get(
            block_dashboard_login=True, username=src.snapshot["users"][0]["username"]
        )
        self.assertFalse(blocked.is_active)

    def test_what_would_differ_here_is_named(self, delay):
        def edit(answers):
            roles = answers["/accounts/roles/"]
            roles[0].update(can_manage_winupdates=True)
            answers["/accounts/users/"][2]["is_active"] = False
            answers["/accounts/users/"][2]["social_accounts"] = [{"id": 1}]
            template = answers["/alerts/templates/"][1]
            template.update(action=2, action_type="server")
            task = next(t for t in answers["/tasks/"] if t.get("policy") == 2)
            task.update(task_type="onboarding")
            check = next(c for c in answers["/checks/"] if c.get("script"))
            check["env_vars"] = ["PATH=/x"]

        src = self.source(edit)
        plan = engine.plan(src)
        done = engine.run(src, engine.PARTS, activate=True)
        # its own page asks for a second factor, the import does not
        name = src.snapshot["alert_templates"][1]["name"]
        self.assertFalse(AlertTemplate.objects.get(name=name).is_active)
        role, user = src.snapshot["roles"][0]["name"], src.snapshot["users"][2]
        self.assertEqual(plan["users"]["disabled"], [user["username"]])
        self.assertEqual(plan["users"]["sso"], [user["username"]])
        for part, reason in (
            ("roles", engine.SPLIT_PERM),
            ("alert_templates", engine.SERVER_ACTION),
            ("policies", build.ONBOARDING),
            ("policies", build.env_text(["PATH"])),
        ):
            want = [s for s in done["skipped"][part] if s["reason"] == reason]
            self.assertEqual(len(want), 1, reason)
            self.assertIn(want[0], plan[part]["skipped"])
        self.assertIn(role, str(plan["roles"]["skipped"]))
        self.assertEqual(plan["roles"]["existing_count"], 0)
        onboarding = AutomatedTask.objects.get(task_type="onboarding")
        self.assertFalse(onboarding.enabled)

    def test_other_monitoring_type_is_listed(self, delay):
        engine.run(self.src, engine.PARTS)
        ImportedDevice.objects.update(monitoring_type="workstation")
        _, device = self.enroll()
        self.assertEqual(device.data["link_skipped"][0]["name"], "monitoring type")

    def test_too_long_is_left_out_never_cut(self, delay):
        long = "x" * 1_000_001

        def edit(answers):
            answers["/reporting/htmltemplates/"][0]["html"] = long
            answers["/scripts/snippets/"][0]["code"] = long
            answers["/core/urlaction/"][0]["rest_body"] = long
            answers["/reporting/dataqueries/"][0]["json_query"] = {"a": long}

        src = self.source(edit)
        plan, done = engine.plan(src), engine.run(src, engine.PARTS)
        for part, count in (("snippets", 1), ("url_actions", 1), ("reports", 3)):
            self.assertEqual(plan[part]["skipped_count"], count, part)
            self.assertEqual(plan[part]["skipped"], done["skipped"][part])
        self.assertEqual(done["reports"], 0)

    def test_upload_and_link_are_audited(self, delay):
        _, data, key = sealed()
        src = _file_source()
        with NO_NETWORK:
            r = self.client.post(
                f"{BASE}/{src.pk}/upload/",
                {"file": SimpleUploadedFile("e.ulrmm", data), "key": key},
                format="multipart",
            )
        self.assertEqual(r.status_code, 200)
        entry = AuditLog.objects.filter(object_type="bulk").latest("pk")
        self.assertEqual(entry.after_value["origin"], ORIGIN)
        self.assertNotIn(key, json.dumps(entry.after_value) + entry.message)
        with NO_NETWORK:
            r = self.client.post(
                f"{BASE}/{src.pk}/upload/",
                {"file": SimpleUploadedFile("e.ulrmm", data[:-1]), "key": key},
                format="multipart",
            )
        self.assertEqual(r.status_code, 400)
        entry = AuditLog.objects.filter(object_type="bulk").latest("pk")
        self.assertIn("was refused an export file", entry.message)
        self.assertNotIn(key, json.dumps(entry.after_value))
        self.client.post(f"{BASE}/{self.src.pk}/link/")
        entry = AuditLog.objects.filter(object_type="bulk").latest("pk")
        self.assertEqual(entry.after_value, {"source": "old", "linked": 0})

    def test_link_writes_an_entry_and_queues_the_templates_after_it(self, delay):
        engine.run(self.src, engine.PARTS)
        agent, _ = self.enroll()
        entry = AuditLog.objects.filter(agent_id=agent.agent_id).latest("pk")
        self.assertEqual((entry.username, entry.agent), ("importer", "CONTOSO-DC01"))
        self.assertIn("task Local nightly job", entry.after_value["waiting"])
        self.assertEqual(entry.after_value["acts"], [])

    def test_import_and_link_cache_the_templates_once_more(self, delay):
        with patch("importers.engine.cache_agents_alert_template.delay") as again:
            engine.run(self.src, ["clients"])
            before = again.call_count
            engine.run(self.src, ["alert_templates"])
            self.assertGreater(again.call_count, before)
        baker.make("agents.Agent", hostname="CONTOSO-DC01", plat="windows")
        engine.run(self.src, ["devices"])
        ImportedDevice.objects.update(site=None)
        with patch("importers.link.cache_agents_alert_template.delay") as again:
            self.assertEqual(link.link_source(self.src), 1)
            again.assert_called_once()

    def test_renamed_client_keeps_its_devices(self, delay):
        engine.run(self.src, engine.PARTS)
        site = ImportedDevice.objects.get(hostname="CONTOSO-DC01").site
        old = site.client.name
        site.client.name = "Renamed here"
        site.client.save()
        # the second run makes a client of the old name once more
        for parts in (["devices"], engine.PARTS):
            done = engine.run(self.src, parts)
            self.assertNotIn("devices", done["skipped"])
            device = ImportedDevice.objects.get(hostname="CONTOSO-DC01")
            self.assertEqual(device.site, site)
        # moved over there: the site of that name
        ref = next(
            s["ref"]
            for c in self.src.snapshot["clients"]
            for s in c["sites"]
            if c["name"] != old
        )
        for d in self.src.snapshot["devices"]:
            d["site_ref"] = ref
        engine.run(self.src, ["devices"])
        device.refresh_from_db()
        self.assertNotEqual(device.site.client.name, old)
        self.assertNotEqual(device.site, site)

    def test_a_release_outlives_the_next_import(self, delay):
        engine.run(self.src, engine.PARTS)
        row = ImportedDevice.objects.get(hostname="CONTOSO-DC01")
        self.assertEqual(self.release(row).json(), {"released": 1})
        engine.run(self.src, ["devices"])
        row.refresh_from_db()
        self.assertEqual(link.held(row), [])
        # new over there: nobody has reviewed that yet
        there = next(d for d in self.src.snapshot["devices"] if d["checks"])
        there["checks"].append({**there["checks"][0], "ref": "new", "desc": "New"})
        engine.run(self.src, ["devices"])
        row.refresh_from_db()
        self.assertIn("check New", link.held(row))

    def test_an_agent_that_enrolls_meanwhile_gets_its_data(self, delay):
        """Release and import work on rows they read before the agent came."""
        engine.run(self.src, engine.PARTS)
        stale = ImportedDevice.objects.get(hostname="CONTOSO-DC01")
        agent, _ = self.enroll()
        self.assertEqual(agent.agentchecks.count(), 0)
        with self.captureOnCommitCallbacks(execute=True):
            link.release(stale)
        self.assertEqual(agent.agentchecks.count(), 1)
        self.assertEqual(agent.autotasks.count(), 1)
        # linked already: neither linked again nor given its data twice
        self.assertFalse(link.apply(stale, agent))
        twin = ImportedDevice.objects.get(pk=stale.pk)
        twin.pk, twin.ref, twin.agent = None, "twin", None
        twin.save()
        self.assertFalse(link.apply(twin, agent))
        self.assertEqual(agent.agentchecks.count(), 1)

    def test_new_checks_of_a_managed_device_are_listed_not_kept(self, delay):
        engine.run(self.src, engine.PARTS)
        agent, row = self.enroll()
        self.release(row)
        there = next(d for d in self.src.snapshot["devices"] if d["ref"] == row.ref)
        there["checks"].append({**there["checks"][0], "ref": "new", "desc": "New"})
        late = {"name": "CONTOSO-DC01: check New", "reason": engine.LINKED_ALREADY}
        self.assertEqual(engine.plan(self.src)["devices"]["skipped"], [late])
        done = engine.run(self.src, ["devices"])
        self.assertEqual(done["skipped"]["devices"], [late])
        # nor does it act unseen on the agent installed again
        agent.delete()
        engine.run(self.src, ["devices"])
        row.refresh_from_db()
        self.assertIn("check New", link.held(row))

    def test_rows_of_the_release_before(self, delay):
        """No "held" and no "site_ref" with the device."""
        engine.run(self.src, engine.PARTS)
        row = ImportedDevice.objects.get(hostname="CONTOSO-DC01")
        site = row.site
        old = {k: v for k, v in row.data.items() if k not in ("held", "site_ref")}
        ImportedDevice.objects.filter(pk=row.pk).update(data=old)
        agent, row = self.enroll()
        self.assertEqual(agent.agentchecks.count(), 0)
        self.assertEqual(len(link.held(row)), 2)
        # moved over there: by the names of the sites
        other = next(
            s["ref"]
            for c in self.src.snapshot["clients"]
            for s in c["sites"]
            if s["name"] != site.name
        )
        ImportedDevice.objects.filter(pk=row.pk).update(data=old, agent=None)
        for d in self.src.snapshot["devices"]:
            d["site_ref"] = other
        engine.run(self.src, ["devices"])
        row.refresh_from_db()
        self.assertNotEqual(row.site, site)
        # a reference the source does not explain moves nothing
        kept = row.site
        for d in self.src.snapshot["devices"]:
            d["site_ref"] = ""
        engine.run(self.src, ["devices"])
        row.refresh_from_db()
        self.assertEqual(row.site, kept)

    def test_templates_of_an_older_source_still_exclude(self, delay):
        engine.run(self.src, engine.PARTS)
        created = {k: v for k, v in self.src.created.items() if k != "alert_templates"}
        ImportSource.objects.filter(pk=self.src.pk).update(created=created)
        self.src.refresh_from_db()
        rows = self.src.snapshot["alert_templates"]
        rows.append({**rows[0], "name": "One more"})
        self.assertEqual(engine.run(self.src, engine.PARTS)["alert_templates"], 1)
        there = next(d for d in self.src.snapshot["devices"] if d["excluded_templates"])
        site = ImportedDevice.objects.get(ref=there["ref"]).site
        agent = baker.make("agents.Agent", site=site, hostname=there["hostname"])
        with self.captureOnCommitCallbacks(execute=True):
            link.on_enroll(agent)
        template = AlertTemplate.objects.get(name=there["excluded_templates"][0])
        self.assertIn(agent, template.excluded_agents.all())

    def test_a_template_made_here_excludes_nobody(self, delay):
        there = next(d for d in self.src.snapshot["devices"] if d["excluded_templates"])
        name = there["excluded_templates"][0]
        # all of them: this source creates none
        for t in self.src.snapshot["alert_templates"]:
            baker.make(AlertTemplate, name=t["name"])
        mine = AlertTemplate.objects.get(name=name)
        engine.run(self.src, engine.PARTS)
        site = ImportedDevice.objects.get(ref=there["ref"]).site
        agent = baker.make("agents.Agent", site=site, hostname=there["hostname"])
        with self.captureOnCommitCallbacks(execute=True):
            link.on_enroll(agent)
        self.assertFalse(mine.excluded_agents.exists())
        skipped = ImportedDevice.objects.get(agent=agent).data["link_skipped"]
        self.assertIn(
            {
                "name": f"exclusion from alert template {name}",
                "reason": link.FOREIGN.format("alert template"),
            },
            skipped,
        )

    def test_preview_of_what_an_active_policy_lacks(self, delay):
        parts = [p for p in engine.PARTS if p != "scripts"]
        engine.run(self.src, parts)
        Policy.objects.filter(name=SERVERS).update(active=True)
        engine.run(self.src, ["scripts"])
        row = {"name": SERVERS, "reason": engine.ACTIVE_HERE}
        plan = engine.plan(self.src)["policies"]
        self.assertIn(row, plan["skipped"])
        self.assertNotIn(SERVERS, plan["to_complete"])
        self.assertIn(row, engine.run(self.src, ["policies"])["skipped"]["policies"])

    def test_preview_of_a_policy_whose_template_is_left_out(self, delay):
        snap = self.src.snapshot
        p = next(p for p in snap["policies"] if p["alert_template"])
        t = next(t for t in snap["alert_templates"] if t["name"] == p["alert_template"])
        t["action"] = {"name": "Gone", "shell": "shell"}
        t["fields"]["action_type"] = "script"
        row = {
            "name": f"{p['name']}: alert template {t['name']}",
            "reason": "it is not here",
        }
        self.assertIn(row, engine.plan(self.src)["policies"]["skipped"])
        done = engine.run(self.src, engine.PARTS)
        self.assertIn(row, done["skipped"]["policies"])

    def test_devices_without_their_site_are_listed(self, delay):
        done = engine.run(self.src, ["devices"])
        self.assertIn(
            {"name": "CONTOSO-DC01", "reason": engine.NO_SITE},
            done["skipped"]["devices"],
        )

    def test_what_another_request_wrote_is_kept(self, delay):
        """The row a request read before it had the lock is not written back."""
        from importers import views

        real, runs = views.redis_lock, []

        @contextmanager
        def late(*args, **kwargs):
            # the first import ends while the second request waits for the lock
            if not runs:
                runs.append(engine.run(self.src, ["roles", "policies"]))
            with real(*args, **kwargs) as acquired:
                yield acquired

        with patch("importers.views.redis_lock", late):
            import_now(self, self.src, ["roles"])
        self.src.refresh_from_db()
        self.assertEqual(len(self.src.created["policies"]), 3)
        runs.clear()
        self.src.created = {}
        self.src.save()
        Policy.objects.all().delete()
        with patch("importers.views.redis_lock", late):
            r = self.client.put(
                f"{BASE}/{self.src.pk}/", {"name": "renamed"}, format="json"
            )
        self.assertEqual(r.status_code, 200)
        self.src.refresh_from_db()
        self.assertEqual(len(self.src.created["policies"]), 3)


class TestSnapshot(SimpleTestCase):
    def test_long_exclusions_are_never_cut(self):
        names = [f"Client {i}" for i in range(250)]
        data = validate(
            {
                **SNAPSHOT,
                "policies": [{"name": "P", "excluded_clients": names}],
                "roles": [{"name": "R", "fields": {}, "clients": names}],
            }
        )
        self.assertEqual(data["policies"][0]["excluded_clients"], names)
        self.assertEqual(data["roles"][0]["clients"], names)

    def test_what_the_database_cannot_hold_is_named_or_dropped(self):
        data = validate(
            {
                **SNAPSHOT,
                "custom_fields": [
                    {"model": "client", "name": n, "type": "text", "order": order}
                    for n, order in (("a", 2**40), ("b", -1), ("c", 3), ("d\ud800", 0))
                ],
                "keystore": [
                    {"name": "MY  KEY", "value": "1"},
                    {"name": "MY KEY", "value": "2"},
                    {"name": "my key", "value": "3"},
                ],
            }
        )
        fields = [(f["name"], f.get("order")) for f in data["custom_fields"]]
        self.assertEqual(fields, [("a", None), ("b", None), ("c", 3), ("d?", 0)])
        kept = [(k["name"], k["value"]) for k in data["keystore"]]
        self.assertEqual(kept, [("MY KEY", "1"), ("my key", "3")])
        self.assertEqual(data["repeated"]["keystore"], ["MY KEY"])

    def test_file_of_the_first_format_still_reads(self):
        answers, _, _ = sealed()
        old = {k: v for k, v in answers.items() if k != file.SCRIPTS}
        old[file.SCRIPTS_1] = answers[file.SCRIPTS]
        with patch.object(ex, "FORMAT", 1):
            data, key = ex.seal(old, ORIGIN)
        self.assertEqual(data[8], 1)
        with NO_NETWORK:
            self.assertEqual(
                file.read(data, key, "upstream")[0],
                file.read(*sealed()[1:], "upstream")[0],
            )
