# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""An object keeps its counterpart here by its id over there: renamed on either
side, deleted, or its name given to another one. In all of it the preview says
what the import then does."""

import copy
from unittest.mock import patch

from django.db import transaction
from django.test import SimpleTestCase
from django.utils import timezone as djangotime
from model_bakery import baker

from accounts.models import Role, User
from agents.models import AgentCustomField
from alerts.models import AlertTemplate
from automation.models import Policy
from autotasks.models import AutomatedTask
from checks.models import Check
from clients.models import Client, ClientCustomField, Site, SiteCustomField
from core.models import CoreSettings, CustomField
from reporting.models import ReportTemplate
from scripts.models import Script
from ulrmm.test import ULRMMTestCase
from winupdate.models import WinUpdatePolicy

from . import engine, link
from .known import KINDS, TAKEN
from .models import ImportedDevice, ImportSource
from .sources.base import Source, _stamp, validate
from .sources.ninjaone import NinjaOne
from .test_sources import Recorded
from .tests import BASE, _recorded

PATHS = {
    "client": "/clients/",
    "custom_field": "/core/customfields/",
    "script": "/scripts/",
    "snippet": "/scripts/snippets/",
    "keystore": "/core/keystore/",
    "url_action": "/core/urlaction/",
    "alert_template": "/alerts/templates/",
    "policy": "/automation/policies/",
    "role": "/accounts/roles/",
    "user": "/accounts/users/",
    "report_html": "/reporting/htmltemplates/",
    "report_query": "/reporting/dataqueries/",
    "report_template": "/reporting/templates/",
}
# kinds whose lists over there have no creation time
NO_TIME = ("client", "site", "script", "snippet", "user")
WS = "CONTOSO-WS014"


def _rows(answers, kind) -> list:
    if kind == "site":
        return answers["/clients/"][0]["sites"]
    return answers[PATHS[kind]]


def _field(kind) -> str:
    return KINDS[kind][3][-1] if kind in ("user", "site") else "name"


def _refs(answers):
    """References the recorded server does not have."""
    policies = answers["/automation/policies/"]
    templates = answers["/alerts/templates/"]
    policies[0].update(excluded_clients=[2], excluded_sites=[2])
    policies[1]["excluded_agents"] = templates[2]["excluded_agents"] = [2]
    templates[0].update(action_type="rest", action_rest=1, excluded_clients=[2])
    next(t for t in answers["/tasks/"] if t["id"] == 2)["custom_field"] = 3
    for rows in answers.values():
        for row in rows if isinstance(rows, list) else ():
            if row.get("hostname") == WS and "custom_fields" in row:
                row["custom_fields"] = [{"field": 3, "value": "INV-9"}]


def _renamed(kinds, name="There-{}"):
    """An edit: all rows of these kinds have another name over there."""

    def edit(answers):
        _refs(answers)
        for kind in kinds:
            for row in _rows(answers, kind):
                row[_field(kind)] = name.format(row["id"])

    return edit


def _paths(answers, kind, old, new):
    """The answers of their own a row's id stands in."""
    path = {"script": "/scripts/{}/", "site": "/agents/?site={}"}.get(kind)
    if path:
        answers[path.format(new)] = answers[path.format(old)]


def _add(answers, kind, **values):
    """One more row of a kind over there, like its first one but for values"""
    first = _rows(answers, kind)[0]
    _rows(answers, kind).append({**copy.deepcopy(first), **values})
    _paths(answers, kind, first["id"], values["id"])


@patch("autotasks.tasks.create_win_task_schedule.delay")
class TestKnown(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_coresettings()
        self.src = self.source(_refs)

    def source(self, edit=None, **kw) -> ImportSource:
        kw = {"url": "https://old.example.com", **kw}
        return baker.make(
            ImportSource,
            kind="upstream",
            name="old",
            snapshot=_recorded(edit),
            last_fetch=djangotime.now(),
            **kw,
        )

    def read(self, edit):
        self.src.snapshot = _recorded(edit)
        self.src.save(update_fields=["snapshot"])

    def mine(self, kind, ref) -> int:
        return self.src.known.get(kind=kind, ref=str(ref)).local_id

    def first(self, kind) -> int:
        """The object here of the first row of a kind."""
        rows = {"site": self.src.snapshot["clients"][0]["sites"]}
        return self.mine(kind, (rows.get(kind) or self.rows(kind))[0]["ref"])

    def rows(self, kind):
        return self.src.snapshot[KINDS[kind][1]]

    def rename(self, kind, pk, name):
        updated = KINDS[kind][2].objects.filter(pk=pk).update(**{_field(kind): name})
        self.assertEqual(updated, 1, kind)

    def rename_all(self, kinds):
        for e in self.src.known.filter(kind__in=kinds):
            self.rename(e.kind, e.local_id, f"Here-{e.local_id}")

    def count(self) -> dict:
        return {kind: k[2].objects.count() for kind, k in KINDS.items()}

    def both(self, src=None, **kw) -> tuple:
        """Preview and import of everything; one says what the other does."""
        src = src or self.src
        src.refresh_from_db()
        plan, done = engine.plan(src), engine.run(src, engine.PARTS, **kw)

        def lines(rows):
            return sorted((r["name"], r["reason"]) for r in rows)

        for part in (*engine.PARTS, "sites"):
            row = plan[part]
            self.assertEqual(row["new_count"], done[part], part)
        for part in engine.PARTS:
            got = done["skipped"].get(part, [])
            self.assertEqual(lines(plan[part]["skipped"]), lines(got), part)
        for part in ("alert_templates", "policies"):
            self.assertEqual(
                sorted(r["name"] for r in plan[part]["assigned"]),
                sorted(r["name"] for r in done["filled"].get(part, [])),
            )
        completed = done["completed"]["policies"]
        self.assertEqual(plan["policies"]["to_complete_count"], completed)
        return plan, done

    def nothing(self, src=None) -> dict:
        """One more import adds and changes nothing; returns its preview."""
        before = self.count()
        plan, done = self.both(src)
        for key in ("skipped", "skipped_total", "completed"):
            done.pop(key)
        self.assertEqual({k: v for k, v in done.items() if v}, {})
        self.assertEqual(self.count(), before)
        return plan

    def enroll(self):
        agent = baker.make(
            "agents.Agent",
            site_id=ImportedDevice.objects.get(source=self.src, hostname=WS).site_id,
            hostname=WS,
            plat="windows",
            monitoring_type="workstation",
        )
        WinUpdatePolicy.objects.create(agent=agent)
        with self.captureOnCommitCallbacks(execute=True):
            link.on_enroll(agent)
        agent.refresh_from_db()
        return agent, ImportedDevice.objects.get(agent=agent)

    def graph(self, agent) -> dict:
        """What refers to what here, by the ids over there."""
        ids = {(e.kind, e.local_id): e.ref for e in self.src.known.all()}

        def ref(kind, pk):
            return ids[kind, pk] if pk else None

        def refs(kind, rows):
            return sorted(ids[kind, o.pk] for o in rows.all())

        def values(model, **owner):
            rows = model.objects.filter(**owner).select_related("field")
            return {ref("custom_field", v.field_id): v.value for v in rows}

        def scripts(owner):
            return sorted(
                (c.check_type, ref("script", c.script_id))
                for c in Check.objects.filter(**owner)
            ), sorted(
                (
                    t.name,
                    ref("custom_field", t.custom_field_id),
                    [ref("script", a["script"]) for a in t.actions if "script" in a],
                )
                for t in AutomatedTask.objects.filter(**owner)
            )

        def slots(o):
            return (
                ref("policy", o.server_policy_id),
                ref("policy", o.workstation_policy_id),
                ref("alert_template", o.alert_template_id),
            )

        core = CoreSettings.objects.first()
        return {
            "clients": {
                ref("client", c.pk): (*slots(c), values(ClientCustomField, client=c))
                for c in Client.objects.filter(pk__in=self.pks("client"))
            },
            "sites": {
                ref("site", s.pk): (*slots(s), values(SiteCustomField, site=s))
                for s in Site.objects.filter(pk__in=self.pks("site"))
            },
            "default": ref("alert_template", core.alert_template_id),
            "policies": {
                ref("policy", p.pk): (
                    ref("alert_template", p.alert_template_id),
                    refs("client", p.excluded_clients),
                    refs("site", p.excluded_sites),
                    scripts({"policy": p}),
                )
                for p in Policy.objects.all()
            },
            "templates": {
                ref("alert_template", t.pk): (
                    ref("script", t.action_id),
                    ref("script", t.resolved_action_id),
                    ref("url_action", t.action_rest_id),
                    refs("client", t.excluded_clients),
                    refs("site", t.excluded_sites),
                )
                for t in AlertTemplate.objects.all()
            },
            "roles": {
                ref("role", r.pk): (
                    refs("client", r.can_view_clients),
                    refs("site", r.can_view_sites),
                )
                for r in Role.objects.all()
            },
            "users": {
                ref("user", u.pk): ref("role", u.role_id)
                for u in User.objects.filter(pk__in=self.pks("user"))
            },
            "reports": {
                ref("report_template", r.pk): ref("report_html", r.template_html_id)
                for r in ReportTemplate.objects.all()
            },
            "devices": {
                d.ref: ref("site", d.site_id) for d in ImportedDevice.objects.all()
            },
            "agent": (
                ref("policy", agent.policy_id),
                values(AgentCustomField, agent=agent),
                scripts({"agent": agent}),
                refs("policy", agent.policy_exclusions),
                refs("alert_template", agent.alert_exclusions),
            ),
        }

    def pks(self, kind) -> list[int]:
        return list(self.src.known.filter(kind=kind).values_list("local_id", flat=True))

    def step_by_step(self, here=False, there=False) -> dict:
        """Imports part by part. After each part all it brought gets another
        name, so every later part refers to renamed objects."""
        self.src.refresh_from_db()
        parts = ["custom_fields", *(p for p in engine.PARTS if p != "custom_fields")]
        # the reports once more: the HTML template has another name by then
        parts.insert(parts.index("reports"), "reports")
        gone = []
        for part in parts:
            ReportTemplate.objects.all().delete()
            engine.run(self.src, [part], activate=part != "devices")
            kinds = [k for k, v in KINDS.items() if v[0] == part]
            if here:
                self.rename_all(kinds)
            if there:
                gone += kinds
                self.read(_renamed(gone))
        engine.run(self.src, ["reports"])
        agent, device = self.enroll()
        self.assertFalse(agent.agentchecks.exists())
        link.release(device)
        device.refresh_from_db()
        self.assertEqual(device.data.get("link_skipped", []), [])
        return self.graph(agent)

    def test_renamed_on_either_side(self, delay):
        with transaction.atomic():
            want = self.step_by_step()
            transaction.set_rollback(True)
        # the references are there at all
        self.assertEqual(want["clients"]["2"][:3], ("2", "3", "3"))
        self.assertEqual(want["policies"]["1"][:3], ("1", ["2"], ["2"]))
        self.assertIn(("script", "2"), want["policies"]["3"][3][0])
        self.assertIn(("Weekly cleanup", "3", ["2"]), want["policies"]["2"][3][1])
        self.assertEqual(want["templates"]["1"][2:4], ("1", ["2"]))
        self.assertEqual(want["roles"]["1"], (["1"], ["1", "2"]))
        self.assertEqual((want["users"]["2"], want["reports"]["1"]), ("1", "1"))
        policy, values, (_, tasks), policies, templates = want["agent"]
        self.assertEqual((policy, values["3"]), ("3", "INV-9"))
        self.assertEqual(tasks, [("Local manual script", None, ["2"])])
        self.assertEqual((policies, templates), (["2"], ["3"]))
        for here, there in ((True, False), (False, True), (True, True)):
            with self.subTest(here=here, there=there), transaction.atomic():
                self.assertEqual(self.step_by_step(here, there), want)
                # and all of it once more
                if here:
                    self.rename_all(KINDS)
                if there:
                    self.read(_renamed(KINDS, "Last-{}"))
                plan = self.nothing()
                for part in engine.PARTS[:-1]:
                    row = plan[part]
                    self.assertGreater(row["existing_count"], 0, part)
                    for name in row["existing"]:
                        self.assertIn(" (here: ", name)
                transaction.set_rollback(True)

    def test_preview_shows_both_names(self, delay):
        self.both()
        self.rename("client", self.mine("client", 1), "Contoso Ltd")
        self.rename("custom_field", self.mine("custom_field", 1), "Contract")
        self.rename("report_html", self.mine("report_html", 1), "Frame")
        # the case alone is no other name
        self.rename("role", self.mine("role", 1), "HELPDESK")
        plan = self.nothing()
        shown = "Contoso GmbH (here: Contoso Ltd)"
        self.assertEqual(plan["clients"]["existing"], [shown, "Fabrikam AG"])
        shown = "Contoso GmbH / Berlin HQ (here: Contoso Ltd / Berlin HQ)"
        self.assertEqual(plan["sites"]["existing"][0], shown)
        shown = "client: Contract ID (here: Contract)"
        self.assertEqual(plan["custom_fields"]["existing"][0], shown)
        shown = "HTML template: Corporate frame (here: Frame)"
        self.assertEqual(plan["reports"]["existing"][0], shown)
        self.assertEqual(plan["roles"]["existing"], ["Helpdesk", "Auditor"])

    def second(self, answers, renamed: bool):
        """One more object of every kind, and others that refer to them. With
        renamed the first ones got another name over there and the new ones
        have their old name."""
        _refs(answers)
        for kind in KINDS:
            row = _rows(answers, kind)[0]
            name = row[_field(kind)] if renamed else "Second"
            if renamed:
                row[_field(kind)] = "First"
            values = {"id": 99, "created_time": None, _field(kind): name}
            if kind == "client":
                office = {"id": 97, "name": "Office", "custom_fields": []}
                office["server_policy"] = 97
                values |= {"sites": [office], "server_policy": None}
            _add(answers, kind, **values)
        answers["/agents/?site=97"] = [
            {"agent_id": "A97", "hostname": "office-pc", "plat": "windows"}
        ]
        more = {"alert_template": None, "excluded_sites": []}
        _add(answers, "policy", id=98, name="P98", **{**more, "excluded_clients": [99]})
        more.update(excluded_clients=[], alert_template=99)
        _add(answers, "policy", id=97, name="P97", **more)
        checks, tasks = answers["/checks/"], answers["/tasks/"]
        script = next(c for c in checks if c["script"])
        checks.append({**script, "id": 97, "policy": 97, "script": 99})
        manual = next(t for t in tasks if t["name"] == "Manual tool run")
        actions = [{**manual["actions"][0], "script": 99}]
        tasks.append({**manual, "id": 97, "policy": 97, "actions": actions})
        _add(answers, "alert_template", id=98, name="T98", action_rest=99)
        _add(answers, "role", id=98, name="R98", can_view_clients=[99])
        _add(answers, "user", id=98, username="u98", role=99)
        _add(answers, "report_template", id=98, name="RT98", template_html=99)

    def test_name_taken_by_a_renamed_one(self, delay):
        for renamed in (False, True):
            with self.subTest(renamed=renamed), transaction.atomic():
                self.src.refresh_from_db()
                engine.run(self.src, engine.PARTS)
                if not renamed:
                    for kind in KINDS:
                        self.rename(kind, self.first(kind), "Second")
                firsts = {kind: self.first(kind) for kind in KINDS}
                before = self.count()
                self.read(lambda answers: self.second(answers, renamed))
                plan, done = self.both()
                # P97, u98; the others wait for what they refer to
                want = {**before, "policy": before["policy"] + 1}
                self.assertEqual(self.count(), {**want, "user": before["user"] + 1})
                skipped = [r for rows in done["skipped"].values() for r in rows]
                left = [r for r in skipped if r["reason"].startswith("the name is")]
                self.assertEqual(len(left), len(KINDS))
                called = '"First"' if renamed else '"Contoso GmbH"'
                self.assertIn(TAKEN.format(called), [r["reason"] for r in left])
                reasons = {r["name"]: r["reason"] for r in skipped}
                self.assertEqual(reasons["office-pc"], engine.NO_SITE)
                if not renamed:
                    for shown, why in {
                        "Second / Office": "client Second is not here",
                        "P98": "it excludes Second, which is not here yet",
                        "P97: alert template Second": "it is not here",
                        "P97: Manual tool run": "script Second is not here",
                        "T98": "URL action Second is not here",
                        "R98": "client Second is not here",
                        "u98: role Second": engine.NO_ROLE,
                        "Report: RT98": "HTML template Second is not here",
                    }.items():
                        self.assertEqual(reasons[shown], why, shown)
                self.nothing()
                # the name is free again
                for kind, pk in firsts.items():
                    self.assertEqual(self.first(kind), pk)
                    self.rename(kind, pk, "Moved away")
                plan, done = self.both()
                self.assertEqual(plan["policies"]["to_complete"], ["P97"])
                # the second one of each kind and what waited for it
                more = dict.fromkeys(KINDS, 1) | {"site": 2, "role": 2}
                more |= {"policy": 3, "alert_template": 2, "user": 2}
                more["report_template"] = 2
                want = {kind: n + more[kind] for kind, n in before.items()}
                self.assertEqual(self.count(), want)
                self.nothing()
                transaction.set_rollback(True)

    def test_deleted_here_comes_again(self, delay):
        self.both()
        gone = {kind: self.first(kind) for kind in KINDS}
        before = self.count()
        for kind, pk in gone.items():
            KINDS[kind][2].objects.filter(pk=pk).delete()
        self.read(_renamed(KINDS))
        self.both()
        self.assertEqual(self.count(), before)
        for kind, pk in gone.items():
            self.assertNotEqual(self.first(kind), pk, kind)
            self.assertTrue(KINDS[kind][2].objects.filter(pk=self.first(kind)).exists())
        self.nothing()

    def test_deleted_and_made_again_over_there(self, delay):
        self.both()
        had = {kind: self.first(kind) for kind in KINDS}

        def edit(answers):
            _refs(answers)
            for kind in KINDS:
                row = _rows(answers, kind)[0]
                _paths(answers, kind, row["id"], 99)
                row["id"] = 99

        self.read(edit)
        before = self.count()
        engine.run(self.src, engine.PARTS[:-1])  # without the devices
        self.assertEqual(self.count(), before)
        for kind, pk in had.items():
            self.assertEqual(self.mine(kind, 99), pk, kind)
            self.assertEqual(self.src.known.filter(kind=kind, local_id=pk).count(), 1)
        self.nothing()

    def test_a_name_of_one_deleted_over_there(self, delay):
        """What came from it was given the name of a new one here."""
        self.both()
        pk = self.first("url_action")
        self.rename("url_action", pk, "Fresh")

        def edit(answers):
            _refs(answers)
            _rows(answers, "url_action")[0].update(id=99, name="Fresh")

        self.read(edit)
        plan, _ = self.both()
        left = {"name": "Fresh", "reason": TAKEN.format("another one")}
        self.assertIn(left, plan["url_actions"]["skipped"])
        self.assertFalse(self.src.known.filter(kind="url_action", ref="99").exists())

    def test_ids_of_another_server(self, delay):
        """Another server answers at the address, or the old one was set back:
        its ids are other objects."""
        self.both()
        had = {kind: self.first(kind) for kind in KINDS}
        # set back: this one is the same as before
        self.rename("client", self.mine("client", 2), "Fabrikam Ltd")
        before = self.count()

        def edit(answers):
            _refs(answers)
            for kind in KINDS:
                row = _rows(answers, kind)[0]
                row[_field(kind)] = "Other"
                if kind not in NO_TIME:
                    row["created_time"] = "2031-01-01T00:00:00Z"

        self.read(edit)
        plan, _ = self.both()
        for kind, pk in had.items():
            self.assertNotEqual(self.first(kind), pk, kind)
            self.assertTrue(KINDS[kind][2].objects.filter(pk=pk).exists(), kind)
        after = self.count()
        # with the client its two sites
        self.assertEqual(after.pop("site"), before.pop("site") + 2)
        self.assertEqual(after, {k: n + 1 for k, n in before.items()})
        shown = "Fabrikam AG (here: Fabrikam Ltd)"
        self.assertIn(shown, plan["clients"]["existing"])
        self.nothing()

    def test_one_other_time_is_enough(self, delay):
        """Lists without times go by it, also when they are imported later."""
        self.both()
        had = {kind: self.first(kind) for kind in NO_TIME}

        def edit(answers):
            _refs(answers)
            for kind in NO_TIME:
                _rows(answers, kind)[0][_field(kind)] = "Other"
            field = _rows(answers, "custom_field")[0]
            field["created_time"] = "2031-01-01T00:00:00Z"

        self.read(edit)
        self.both()
        for kind, pk in had.items():
            self.assertNotEqual(self.first(kind), pk, kind)
        self.nothing()

    def test_an_id_listed_twice(self, delay):
        """It is the first row's, the other one goes by its name."""

        def edit(answers):
            _refs(answers)
            _add(answers, "url_action", id=1, name="Twin")

        self.read(edit)
        self.both()
        self.nothing()
        name = self.rows("url_action")[0]["name"]
        self.rename("url_action", self.first("url_action"), "Moved")
        existing = self.nothing()["url_actions"]["existing"]
        self.assertIn(f"{name} (here: Moved)", existing)
        self.assertIn("Twin", existing)

    def test_a_time_in_another_zone_is_the_same(self, delay):
        self.both()

        def edit(answers):
            _renamed(KINDS)(answers)
            for path in PATHS.values():
                for row in answers[path]:
                    if row.get("created_time"):
                        when = djangotime.datetime.fromisoformat(row["created_time"])
                        zone = djangotime.get_fixed_timezone(330)
                        row["created_time"] = when.astimezone(zone).isoformat()

        self.read(edit)
        self.nothing()

    def test_source_of_an_older_release(self, delay):
        engine.run(self.src, engine.PARTS)
        self.src.known.all().delete()
        had = self.count()
        # the first import finds everything by name and remembers it
        self.nothing()
        rows = [r for kind in KINDS if kind != "site" for r in self.rows(kind)]
        rows += [s for c in self.src.snapshot["clients"] for s in c["sites"]]
        self.assertEqual(self.src.known.count(), len(rows))
        self.rename_all(KINDS)
        self.read(_renamed(KINDS))
        self.nothing()
        self.assertEqual(self.count(), had)

    def test_what_was_made_here_stays_foreign(self, delay):
        """Found by name, then renamed: still not created by this source."""
        role = baker.make(Role, name="Helpdesk", is_superuser=True)
        policy = baker.make(Policy, name="Workstations baseline")
        template = baker.make(AlertTemplate, name="Strict paging")
        self.both()
        made = copy.deepcopy(self.src.created)
        for obj, kind in ((role, "role"), (policy, "policy")):
            self.assertEqual(self.mine(kind, 1 if obj is role else 3), obj.pk)
        self.rename_all(["role", "policy", "alert_template"])
        User.objects.filter(username="helen.help").delete()
        plan, _ = self.both()
        foreign = {"name": "helen.help: role Helpdesk", "reason": engine.FOREIGN_ROLE}
        self.assertIn(foreign, plan["users"]["skipped"])
        self.assertIsNone(User.objects.get(username="helen.help").role)
        self.src.refresh_from_db()
        self.assertEqual(self.src.created, made)
        self.assertFalse(policy.policychecks.exists() or policy.autotasks.exists())
        self.assertFalse(Client.objects.filter(workstation_policy=policy).exists())
        agent, device = self.enroll()
        self.assertIsNone(agent.policy)
        self.assertFalse(template.excluded_agents.exists())
        left = {r["name"]: r["reason"] for r in device.data["link_skipped"]}
        self.assertEqual(left["policy Workstations baseline"], link.FOREIGN_POLICY)
        self.assertEqual(
            left["exclusion from alert template Strict paging"],
            link.FOREIGN.format("alert template"),
        )

    def test_two_sources_with_the_same_ids(self, delay):
        self.both()
        before = self.count()
        other = self.source(_renamed(KINDS, "Two-{}"), url="https://two.example.com")
        self.both(other)
        rows = {k: self.src.known.filter(kind=k).count() for k in KINDS}
        # the sites of the second client keep their name in both
        self.assertEqual(self.count(), {k: before[k] + n for k, n in rows.items()})
        self.assertFalse(
            {(e.kind, e.local_id) for e in self.src.known.all()}
            & {(e.kind, e.local_id) for e in other.known.all()}
        )
        # one that has the same names shares the objects, each knows its own ids
        third = self.source(_refs, url="https://three.example.com")
        had = self.count()
        self.both(third)
        self.assertEqual(self.count(), had)
        self.rename_all(KINDS)
        for src in (self.src, other, third):
            self.nothing(src)

    def test_devices_stored_before_a_rename(self, delay):
        """What a stored device refers to is found while its part is not
        imported again, also when another one has the name over there by now."""
        self.both()
        policy = Policy.objects.get(name="Workstations baseline")

        def edit(answers):
            _refs(answers)
            rows = _rows(answers, "policy")
            rows[2]["name"] = "Old workstations"
            _add(answers, "policy", id=99, name=policy.name)

        self.rename("policy", policy.pk, "Here")
        self.read(edit)
        self.assertEqual(engine.run(self.src, ["policies"])["policies"], 1)
        new = Policy.objects.get(name=policy.name)
        with transaction.atomic():
            self.assertEqual(self.enroll()[0].policy, policy)
            transaction.set_rollback(True)
        # stored again they name it as it is called now
        engine.run(self.src, ["devices"])
        self.assertEqual(self.mine("policy", 99), new.pk)
        self.assertEqual(self.enroll()[0].policy, policy)

    def test_a_device_gone_over_there_keeps_what_it_meant(self, delay):
        """Its row is not stored again while its names change and go to others."""
        self.both()
        script = Script.objects.get(name="Disk Usage Report")
        policy = Policy.objects.get(name="Workstations baseline")

        def edit(name, taken):
            def change(answers):
                _renamed(["script", "policy", "custom_field"], name)(answers)
                if taken:
                    _add(answers, "policy", id=99, name=policy.name)
                    same = {"name": script.name, "shell": script.shell}
                    _add(answers, "script", id=99, **same)
                    answers["/scripts/99/"] = {**answers["/scripts/99/"], **same}
                for path, rows in answers.items():
                    if isinstance(rows, list):
                        answers[path] = [r for r in rows if r.get("hostname") != WS]

            return change

        for name, taken in (("Then-{}", False), ("Later-{}", True)):
            self.read(edit(name, taken))
            self.assertNotIn(WS, [d["hostname"] for d in self.src.snapshot["devices"]])
            engine.run(self.src, engine.PARTS)
        self.assertEqual(Script.objects.filter(name=script.name).count(), 1)

        agent, device = self.enroll()
        self.assertEqual(agent.policy, policy)
        self.assertTrue(link.held(device))
        with self.captureOnCommitCallbacks(execute=True):
            link.release(device)
        device.refresh_from_db()
        self.assertEqual(device.data["link_skipped"], [])
        used = [a["script"] for t in agent.autotasks.all() for a in t.actions]
        self.assertIn(script.pk, used)

        # one that was deleted here meanwhile is not replaced by its namesake
        refs = link.Linked(self.src, device.data["were"])
        Policy.objects.filter(pk=policy.pk).delete()
        self.assertEqual(refs.pks("policy", policy.name), [])

    def test_a_name_two_had_before_the_devices_came(self, delay):
        """The device was stored when the first one had it."""
        self.both()
        policy = Policy.objects.get(name="Workstations baseline")
        self.rename("policy", policy.pk, "Here")

        def edit(name, gone):
            def change(answers):
                _renamed(["policy"], "There-{}")(answers)
                _add(answers, "policy", id=99, name=name)
                for path, rows in answers.items():
                    if gone and isinstance(rows, list):
                        answers[path] = [r for r in rows if r.get("hostname") != WS]

            return change

        self.read(edit(policy.name, False))
        engine.run(self.src, ["policies"])
        self.assertTrue(Policy.objects.filter(name=policy.name).exists())
        self.read(edit("Later", True))
        engine.run(self.src, engine.PARTS)
        self.assertEqual(self.enroll()[0].policy, policy)

    def test_a_name_that_went_to_another_one(self, delay):
        """Deleted over there and made again, while the one here has another
        name: the devices mean the new one."""
        self.both()
        self.rename("policy", self.mine("policy", 3), "Here")

        def edit(answers):
            _refs(answers)
            _rows(answers, "policy")[2]["id"] = 99
            for path, answer in answers.items():
                if path.startswith("/agents/") and isinstance(answer, dict):
                    if answer.get("policy") == 3:
                        answer["policy"] = 99

        self.read(edit)
        self.assertEqual(self.both()[1]["policies"], 1)
        self.assertEqual(self.enroll()[0].policy_id, self.mine("policy", 99))
        self.assertFalse(self.src.known.filter(kind="policy", ref="3").exists())

    def test_time_known_later(self, delay):
        """Reports of older servers come without a time."""
        self.both()
        entries = self.src.known.filter(kind="report_html")
        stamp = entries.get().stamp
        self.assertTrue(stamp)
        entries.update(stamp="")
        self.nothing()
        self.assertEqual(entries.get().stamp, stamp)
        self.src.snapshot["report_html"][0]["stamp"] = ""
        self.src.save(update_fields=["snapshot"])
        self.nothing()
        self.assertEqual(entries.get().stamp, stamp)

    def test_link_leaves_a_renamed_one_alone(self, delay):
        """The policy of the device is not here; another one of the source
        has its name."""
        self.both()
        gone = Policy.objects.get(name="Workstations baseline")
        gone.delete()
        self.rename("policy", self.mine("policy", 1), "Workstations baseline")
        agent, device = self.enroll()
        self.assertIsNone(agent.policy)
        self.assertIn(
            {"name": "policy Workstations baseline", "reason": "it is not here"},
            device.data["link_skipped"],
        )

    def test_new_address_forgets(self, delay):
        engine.run(self.src, [p for p in engine.PARTS if p != "devices"])
        self.assertTrue(self.src.known.exists())
        url = f"{BASE}/{self.src.pk}/"
        r = self.client.put(url, {"name": "renamed"}, format="json")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(self.src.known.exists())
        new = {"url": "https://new.example.com", "secrets": {"api_key": "K"}}
        r = self.client.put(url, new, format="json")
        self.assertEqual(r.status_code, 200, r.content)
        self.assertFalse(self.src.known.exists())

    def test_rows_without_an_id_go_by_name(self, delay):
        for kind in KINDS:
            if kind != "site":
                for row in self.rows(kind):
                    row["ref"] = ""
        self.src.save(update_fields=["snapshot"])
        self.both()
        self.assertEqual(set(self.src.known.values_list("kind", flat=True)), {"site"})
        self.rename("script", Script.objects.latest("pk").pk, "Here")
        self.assertEqual(engine.plan(self.src)["scripts"]["new_count"], 1)

    def test_another_field_of_that_name(self, delay):
        """Values go to the field of the source, not to one that has its name."""
        engine.run(self.src, ["custom_fields"])
        mine = self.mine("custom_field", 1)
        self.rename("custom_field", mine, "Contract")
        baker.make(CustomField, model="client", name="Contract ID", type="number")
        plan, _ = self.both()
        self.assertEqual(plan["custom_fields"]["skipped"], [])
        rows = ClientCustomField.objects.all()
        self.assertEqual(set(rows.values_list("field_id", flat=True)), {mine})

    def test_a_ninjaone_field_with_a_new_label(self, delay):
        rec = Recorded("ninjaone")
        url = "https://eu.ninjarmm.com"
        source = NinjaOne(url, True, {"client_id": "C"}, {"client_secret": "S"})
        src = baker.make(ImportSource, kind="ninjaone", name="ninja", url=url)
        for label in ("Asset Tag", "Inventory"):
            rec.answers["/v2/device-custom-fields"][0].update(
                label=label, definitionScope=["NODE", "LOCATION"]
            )
            with patch.object(Source, "call", lambda s, *a, **k: rec(s, *a, **k)):
                src.snapshot = validate(source.fetch())
            src.save(update_fields=["snapshot"])
            engine.run(src, ["custom_fields"])
        fields = CustomField.objects.filter(name__in=("Asset Tag", "Inventory"))
        self.assertEqual(
            sorted(fields.values_list("model", "name")),
            [("agent", "Asset Tag"), ("site", "Asset Tag")],
        )


class TestStamp(SimpleTestCase):
    def test_times(self):
        self.assertEqual(
            _stamp("2026-11-14T13:13:52.952713+02:00"),
            _stamp("2026-11-14T11:13:52.952713Z"),
        )
        for value in (None, 5, "", "soon", "2026-13-40T00:00:00Z", ["x"]):
            self.assertEqual(_stamp(value), "")
        # before the first year in UTC
        self.assertEqual(_stamp("0001-01-01T00:00:00+14:00"), "")
