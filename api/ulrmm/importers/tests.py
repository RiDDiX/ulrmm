# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import base64
import copy
import json
from unittest.mock import patch

import pyotp
from django.core.cache import cache
from django.db import connection
from django.test import override_settings
from django.utils import timezone as djangotime
from model_bakery import baker

from accounts.models import Role, User
from accounts.tests import wrong_code
from accounts.utils import DELETE_NEEDS_TOTP
from agents.models import AgentCustomField, Note
from alerts.models import AlertTemplate
from automation.models import Policy
from clients.models import Client, Deployment, Site
from core.models import CoreSettings, CustomField, GlobalKVStore, URLAction
from logs.models import AuditLog
from reporting.models import ReportTemplate
from scripts.models import Script, ScriptSnippet
from winupdate.models import WinUpdatePolicy
from ulrmm.test import LOCMEM_CACHE, ULRMMTestCase

from . import engine, link, migrate
from .models import ImportedDevice, ImportSource, MigrateState
from .sources import SourceError, validate
from .runs import OLD_SNAPSHOT, lock_id
from .sources.base import SNAPSHOT_VERSION, Source
from .tasks import BUSY, fetch, fetch_task, import_task, migrate_task

BASE = "/importers/sources"

SNAPSHOT = {
    "clients": [
        {
            "ref": "1",
            "name": "Acme",
            "custom_fields": {"Contract": "gold"},
            "sites": [
                {"ref": "11", "name": "HQ", "custom_fields": {}},
                {"ref": "12", "name": "Branch", "custom_fields": {}},
            ],
        },
        {"ref": "2", "name": "Globex", "custom_fields": {}, "sites": []},
    ],
    "custom_fields": [
        {"model": "client", "name": "Contract", "type": "text", "options": []},
        {"model": "agent", "name": "Owner", "type": "text", "options": []},
        {"model": "agent", "name": "Managed", "type": "checkbox", "options": []},
    ],
    "scripts": [
        {"name": "Clean temp", "shell": "powershell", "body": "Remove-Item $env:TEMP"},
        {"name": "Uptime", "shell": "shell", "body": "uptime", "timeout": 30},
    ],
    "snippets": [{"name": "Helpers", "code": "function x {}"}],
    "keystore": [{"name": "LICENSE", "value": "abc-123"}],
    "devices": [
        {
            "ref": "d1",
            "site_ref": "11",
            "hostname": "ws01.acme.local",
            "plat": "windows",
            "monitoring_type": "workstation",
            "description": "front desk",
            "notes": ["new disk 2026"],
            "custom_fields": {"Owner": "Bob", "Managed": True},
        },
        {"ref": "d2", "site_ref": "11", "hostname": "srv01", "plat": "linux"},
        {"ref": "d3", "site_ref": "12", "hostname": "mac01", "plat": "darwin"},
        {"ref": "d4", "site_ref": "99", "hostname": "lost01", "plat": "windows"},
    ],
}


class FakeSource(Source):
    SECRETS = ("api_key",)
    PUSH_PLATS = ("windows", "linux")
    pushed: list = []

    def fetch(self):
        return SNAPSHOT

    def push(self, ref, plat, command, url=""):
        if ref == "d2-fail":
            raise SourceError("agent offline")
        FakeSource.pushed.append((ref, plat, command, url))


def _source(**kw) -> ImportSource:
    return baker.make(
        ImportSource,
        kind="upstream",
        name="old",
        url="https://old.example.com",
        snapshot=validate(SNAPSHOT),
        last_fetch=djangotime.now(),
        **kw,
    )


def import_now(case, src, parts, **body) -> dict:
    """Asks for an import, does it like the worker would and returns its
    report."""
    base = f"{BASE}/{src.pk}"
    with patch("importers.views.import_task.delay", import_task):
        r = case.client.post(f"{base}/import/", {"parts": parts, **body}, format="json")
    case.assertEqual(r.status_code, 202, r.data)
    r = case.client.get(f"{base}/runs/{r.data['run']}/")
    case.assertEqual((r.status_code, r.data["state"]), (200, "done"), r.data["error"])
    return r.data["result"]


class TestValidate(ULRMMTestCase):
    def test_cuts_and_drops(self):
        data = validate(
            {
                "clients": [
                    {"name": "  A   b ", "sites": [{"name": "x"}, {"name": "X"}]},
                    {"name": "a b"},
                    {"name": ""},
                    "junk",
                ],
                "devices": [
                    {"ref": "1", "hostname": "h", "plat": "BeOS", "goarch": "amd64"},
                    {"ref": "1", "hostname": "dup"},
                    {"ref": "2"},
                ],
                "scripts": [{"name": "s", "shell": "zsh", "timeout": True}],
                "keystore": [{"name": "k" * 40, "value": 5}],
            }
        )
        self.assertEqual([c["name"] for c in data["clients"]], ["A b"])
        self.assertEqual([s["name"] for s in data["clients"][0]["sites"]], ["x"])
        self.assertEqual(len(data["devices"]), 1)
        self.assertEqual(data["devices"][0]["plat"], "")
        self.assertEqual(data["scripts"][0]["shell"], "powershell")
        self.assertEqual(data["scripts"][0]["timeout"], 90)
        self.assertEqual(
            data["keystore"][0],
            {
                "ref": "",
                "stamp": "",
                "name": "k" * 25,
                "value": "5",
                "too_long": False,
            },
        )

    def test_rejects_non_lists(self):
        with self.assertRaises(SourceError):
            validate({"clients": {"a": 1}})
        with self.assertRaises(SourceError):
            validate("nope")


class TestEngine(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_coresettings()

    def test_plan_then_import_twice(self):
        existing = baker.make("clients.Client", name="ACME")
        baker.make("clients.Site", client=existing, name="hq")
        baker.make(Script, name="Uptime", shell="shell")
        src = _source()

        plan = engine.plan(src)
        self.assertEqual(plan["clients"]["new"], ["Globex"])
        self.assertEqual(plan["sites"]["new"], ["Acme / Branch"])
        self.assertEqual(plan["scripts"]["new"], ["Clean temp"])
        self.assertEqual(plan["devices"]["new_count"], 4)
        self.assertEqual(plan["devices"]["without_site"], 1)

        done = engine.run(src, engine.PARTS)
        self.assertEqual(done["clients"], 1)
        self.assertEqual(done["sites"], 1)
        self.assertEqual(done["custom_fields"], 3)
        self.assertEqual(done["scripts"], 1)
        self.assertEqual(done["snippets"], 1)
        self.assertEqual(done["keystore"], 1)
        self.assertEqual(done["devices"], 4)
        self.assertEqual(Client.objects.count(), 2)
        self.assertEqual(Site.objects.filter(client=existing).count(), 2)
        self.assertEqual(GlobalKVStore.objects.get(name="LICENSE").value, "abc-123")
        self.assertTrue(ScriptSnippet.objects.filter(name="Helpers").exists())
        field = CustomField.objects.get(model="client", name="Contract")
        self.assertEqual(field.get_or_create_field_value(existing).value, "gold")
        lost = ImportedDevice.objects.get(ref="d4")
        self.assertIsNone(lost.site)

        again = engine.run(src, engine.PARTS)
        self.assertEqual(again.pop("completed"), {"policies": 0})
        self.assertEqual(
            {k: v for k, v in again.items() if v}, {}, "a second run adds nothing"
        )
        self.assertEqual(Script.objects.count(), 2)

    def test_existing_values_and_secrets_stay(self):
        GlobalKVStore.objects.create(name="LICENSE", value="mine")
        src = _source()
        engine.run(src, ["keystore", "custom_fields", "clients"])
        self.assertEqual(GlobalKVStore.objects.get(name="LICENSE").value, "mine")
        acme = Client.objects.get(name="Acme")
        field = CustomField.objects.get(model="client", name="Contract")
        row = field.get_or_create_field_value(acme)
        row.save_to_field("silver")
        engine.run(src, ["clients"])
        self.assertEqual(field.get_or_create_field_value(acme).value, "silver")


class TestLink(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_coresettings()
        self.src = _source()
        engine.run(self.src, engine.PARTS)
        self.hq = Site.objects.get(name="HQ")

    def test_enroll_links_same_site_only(self):
        other = Site.objects.get(name="Branch")
        stranger = baker.make("agents.Agent", site=other, hostname="WS01")
        link.on_enroll(stranger)
        self.assertIsNone(ImportedDevice.objects.get(ref="d1").agent)

        agent = baker.make("agents.Agent", site=self.hq, hostname="WS01")
        link.on_enroll(agent)
        device = ImportedDevice.objects.get(ref="d1")
        self.assertEqual(device.agent, agent)
        self.assertEqual(device.migrate_state, MigrateState.LINKED)
        agent.refresh_from_db()
        self.assertEqual(agent.description, "front desk")
        self.assertEqual(
            list(Note.objects.filter(agent=agent).values_list("note", flat=True)),
            ["new disk 2026"],
        )
        owner = AgentCustomField.objects.get(agent=agent, field__name="Owner")
        self.assertEqual(owner.value, "Bob")
        managed = AgentCustomField.objects.get(agent=agent, field__name="Managed")
        self.assertIs(managed.value, True)

    def test_link_run_takes_unique_matches(self):
        baker.make("agents.Agent", site=self.hq, hostname="srv01")
        # two lost01 elsewhere and no site on the device: told apart by serial
        a = baker.make(
            "agents.Agent",
            hostname="lost01",
            plat="linux",
            wmi_detail={"serialnumber": "SN10001"},
        )
        baker.make(
            "agents.Agent",
            hostname="lost01",
            plat="linux",
            wmi_detail={"serialnumber": "SN10002"},
        )
        ImportedDevice.objects.filter(ref="d4").update(serial="sn10001")
        self.assertEqual(link.link_source(self.src), 2)
        self.assertEqual(ImportedDevice.objects.get(ref="d4").agent, a)
        self.assertEqual(link.link_source(self.src), 0)

    def test_serial_that_is_no_text(self):
        # two of the same name in the site: told apart by serial, which the
        # inventory can hold as null or as a number
        baker.make(
            "agents.Agent",
            site=self.hq,
            hostname="srv01",
            plat="linux",
            wmi_detail={"serialnumber": None},
        )
        b = baker.make(
            "agents.Agent",
            site=self.hq,
            hostname="SRV01",
            plat="linux",
            wmi_detail={"serialnumber": 20260001},
        )
        ImportedDevice.objects.filter(ref="d2").update(serial="20260001")
        self.assertEqual(link.link_source(self.src), 1)
        self.assertEqual(ImportedDevice.objects.get(ref="d2").agent, b)

    def test_host_names_matched_before_loading(self):
        names = ("WS01.acme.local", "ws01", "Ws01 ", "ws011", "xws01", "BÜRO01.acme")
        for name in names:
            baker.make("agents.Agent", site=self.hq, hostname=name)
        found = link._agents(["ws01.other.example", "büro01"])
        self.assertEqual(
            sorted(a.hostname for a in found),
            ["BÜRO01.acme", "WS01.acme.local", "Ws01 ", "ws01"],
        )
        # the device has a domain, the agent none
        pks = link._short_named(ImportedDevice.objects.all(), {"ws01"})
        self.assertEqual(
            [d.ref for d in ImportedDevice.objects.filter(pk__in=pks)], ["d1"]
        )


@patch("importers.migrate.signing.api_url", return_value="https://api.example.com")
@patch("importers.migrate.for_source")
class TestMigrate(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_coresettings()
        self.src = _source()
        engine.run(self.src, engine.PARTS)
        FakeSource.pushed = []

    def test_sends_per_site_deployment(self, for_source, _):
        for_source.return_value = FakeSource("https://x", True, {}, {})
        ids = list(ImportedDevice.objects.values_list("pk", flat=True))
        result = migrate.send(self.src, ids)
        # d3 is macOS (no push), d4 has no site
        self.assertEqual(result, {"sent": 2, "failed": 2, "skipped": 0})
        win = next(p for p in FakeSource.pushed if p[0] == "d1")
        uid = win[3].split("/clients/")[1].split("/")[0]
        dep = Deployment.objects.get(uid=uid)
        self.assertEqual(
            (dep.mon_type, dep.site.name, dep.max_enrollments), ("workstation", "HQ", 1)
        )
        self.assertEqual(
            win[3], f"https://api.example.com/clients/{uid}/deploy/?fmt=ps1&arch=amd64"
        )
        self.assertTrue(win[2].startswith("Start-Process -WindowStyle Hidden"))
        encoded = win[2].split("'-EncodedCommand','")[1].rstrip("'")
        self.assertIn(win[3], base64.b64decode(encoded).decode("utf-16-le"))
        lin = next(p for p in FakeSource.pushed if p[0] == "d2")
        self.assertTrue(lin[3].endswith("?fmt=sh"))
        script = base64.b64decode(lin[2].split("echo ")[1].split(" ")[0]).decode()
        self.assertIn(
            "curl -fsSL --proto '=https' --proto-redir '=https' "
            f"-o \"$d/install.sh\" '{lin[3]}'",
            script,
        )
        self.assertTrue(script.startswith('rm -f "$0"\nd=$(mktemp -d) && trap'))
        for command in (lin[2], script):
            self.assertIn("mktemp -d", command)
            self.assertNotIn("/tmp/ulrmm-", command)
        mac = ImportedDevice.objects.get(ref="d3")
        self.assertEqual(mac.migrate_state, MigrateState.FAILED)
        lost = ImportedDevice.objects.get(ref="d4")
        self.assertEqual(
            (lost.migrate_state, lost.migrate_error),
            (MigrateState.FAILED, "no site, assign one first"),
        )
        self.assertEqual(
            ImportedDevice.objects.get(ref="d1").migrate_state, MigrateState.SENT
        )

    def test_push_error_is_kept(self, for_source, _):
        for_source.return_value = FakeSource("https://x", True, {}, {})
        ImportedDevice.objects.filter(ref="d2").update(ref="d2-fail")
        d = ImportedDevice.objects.get(ref="d2-fail")
        self.assertEqual(migrate.send(self.src, [d.pk])["failed"], 1)
        d.refresh_from_db()
        self.assertEqual(d.migrate_error, "agent offline")
        self.assertFalse(Deployment.objects.exists(), "an unused link is deleted")

    def test_push_crash_keeps_only_the_type(self, for_source, _):
        for_source.return_value = FakeSource("https://x", True, {}, {})
        d = ImportedDevice.objects.get(ref="d2")
        error = UnicodeEncodeError("latin-1", "k3y-\u201cpasted", 4, 5, "not in range")
        with patch.object(FakeSource, "push", side_effect=error):
            self.assertEqual(migrate.send(self.src, [d.pk])["failed"], 1)
        d.refresh_from_db()
        self.assertEqual(d.migrate_error, "unexpected error: UnicodeEncodeError")

    def test_linked_devices_are_skipped(self, for_source, _):
        for_source.return_value = FakeSource("https://x", True, {}, {})
        d = ImportedDevice.objects.get(ref="d1")
        d.agent = baker.make("agents.Agent")
        d.save()
        self.assertEqual(
            migrate.send(self.src, [d.pk]), {"sent": 0, "failed": 0, "skipped": 1}
        )
        self.assertFalse(Deployment.objects.exists())


@override_settings(CACHES=LOCMEM_CACHE)
class TestViews(ULRMMTestCase):
    def setUp(self):
        cache.clear()
        self.authenticate()
        self.setup_coresettings()

    def test_superuser_only(self):
        user = self.create_user_with_roles(["can_manage_integrations"])
        self.client.force_authenticate(user=user)
        for method, url in (
            ("get", f"{BASE}/"),
            ("post", f"{BASE}/"),
            ("post", f"{BASE}/1/migrate/"),
        ):
            self.check_not_authorized(method, url)
        self.check_not_authenticated("get", f"{BASE}/")

    def test_secrets_write_only_and_url_change(self):
        # space and "!" are not in base64, the token cannot hold it by chance
        key = "K1 secret!"
        r = self.client.post(
            f"{BASE}/",
            {
                "kind": "upstream",
                "name": "old",
                "url": "https://old.example.com",
                "secrets": {"api_key": key},
            },
            format="json",
        )
        self.assertEqual(r.status_code, 201, r.data)
        self.assertNotIn("secrets", r.data)
        self.assertEqual(r.data["secrets_set"], ["api_key"])
        src = ImportSource.objects.get()
        self.assertEqual(json.loads(src.secret), {"api_key": key})
        with connection.cursor() as cur:
            cur.execute("SELECT secret FROM importers_importsource")
            self.assertNotIn(key, cur.fetchone()[0])

        url = f"{BASE}/{src.pk}/"
        r = self.client.put(url, {"url": "https://evil.example.com"}, format="json")
        self.assertEqual(r.status_code, 400)
        r = self.client.put(
            url, {"name": "renamed", "secrets": {"api_key": ""}}, format="json"
        )
        self.assertEqual(r.status_code, 200)
        src.refresh_from_db()
        self.assertEqual(json.loads(src.secret), {"api_key": key})
        r = self.client.put(url, {"kind": "ninjaone"}, format="json")
        self.assertEqual(r.status_code, 400)
        r = self.client.post(
            f"{BASE}/",
            {"kind": "upstream", "name": "x", "url": "http://plain"},
            format="json",
        )
        self.assertEqual(r.status_code, 400)

    def test_flow(self):
        src = baker.make(ImportSource, kind="upstream", name="old", url="https://old")
        with patch(
            "importers.tasks.for_source",
            return_value=FakeSource("https://x", True, {}, {}),
        ):
            fetch(src)
        src.refresh_from_db()
        self.assertTrue(src.last_fetch)
        r = self.client.get(f"{BASE}/{src.pk}/plan/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data["clients"]["new_count"], 2)
        r = self.client.post(
            f"{BASE}/{src.pk}/import/", {"parts": ["bogus"]}, format="json"
        )
        self.assertEqual(r.status_code, 400)
        for path in ("import", "migrate"):
            r = self.client.post(f"{BASE}/{src.pk}/{path}/", ["x"], format="json")
            self.assertEqual(r.status_code, 400)
        self.assertEqual(import_now(self, src, engine.PARTS)["devices"], 4)
        r = self.client.get(f"{BASE}/{src.pk}/devices/")
        self.assertEqual(len(r.data), 4)
        with patch("importers.views.migrate_task.delay") as delay:
            r = self.client.post(
                f"{BASE}/{src.pk}/migrate/",
                {"devices": [r.data[0]["id"], 999999]},
                format="json",
            )
        self.assertEqual(r.status_code, 202)
        delay.assert_called_once()
        self.assertEqual(len(delay.call_args.args[1]), 1)

    def test_fetch_error_is_stored(self):
        src = baker.make(ImportSource, kind="upstream", name="old", url="https://old")

        class Broken(FakeSource):
            def fetch(self):
                raise SourceError("/clients/ answered 500")

        with patch(
            "importers.tasks.for_source", return_value=Broken("https://x", True, {}, {})
        ):
            fetch(src)
        src.refresh_from_db()
        self.assertEqual(src.last_error, "/clients/ answered 500")
        self.assertIsNone(src.last_fetch)

    def test_fetch_clears_the_old_error_and_has_a_deadline(self):
        src = _source(last_error="old")
        seen = []

        class Watch(FakeSource):
            def fetch(self):
                seen.append(ImportSource.objects.get(pk=src.pk).last_error)
                seen.append(self.deadline)
                return SNAPSHOT

        with patch(
            "importers.tasks.for_source", return_value=Watch("https://x", True, {}, {})
        ):
            fetch(src)
        self.assertEqual(seen[0], "", "cleared before the source is read")
        self.assertGreater(seen[1], 0)

    def test_old_snapshot_is_read_again(self):
        src = _source()
        ImportSource.objects.filter(pk=src.pk).update(snapshot={"clients": []})
        base = f"{BASE}/{src.pk}"
        r = self.client.get(f"{base}/plan/")
        self.assertEqual((r.status_code, r.data), (400, OLD_SNAPSHOT))
        r = self.client.post(f"{base}/import/", {"parts": ["roles"]}, format="json")
        self.assertEqual((r.status_code, r.data), (400, OLD_SNAPSHOT))
        self.assertEqual(validate({})["version"], SNAPSHOT_VERSION)
        # values were cut at 10,000 characters before version 5
        ImportSource.objects.filter(pk=src.pk).update(snapshot={"version": 4})
        r = self.client.get(f"{base}/plan/")
        self.assertEqual((r.status_code, r.data), (400, OLD_SNAPSHOT))

    def test_tasks_tell_when_busy(self):
        src = _source()
        cache.add(lock_id(src.pk), "someone")
        self.assertEqual(fetch_task(src.pk), "busy")
        self.assertEqual(ImportSource.objects.get(pk=src.pk).last_error, BUSY)
        ImportSource.objects.filter(pk=src.pk).update(last_error="")
        self.assertEqual(migrate_task(src.pk, []), "busy")
        self.assertEqual(ImportSource.objects.get(pk=src.pk).last_error, BUSY)

    def test_edit_waits_and_a_new_address_forgets(self):
        src = _source(secret=json.dumps({"api_key": "K"}), created={"roles": [1]})
        url = f"{BASE}/{src.pk}/"
        cache.add(lock_id(src.pk), "someone")
        r = self.client.put(url, {"name": "renamed"}, format="json")
        self.assertEqual((r.status_code, r.data), (409, BUSY))
        cache.delete(lock_id(src.pk))
        r = self.client.put(url, {"name": "renamed"}, format="json")
        self.assertEqual(r.status_code, 200)
        src.refresh_from_db()
        self.assertEqual(src.created, {"roles": [1]}, "same address keeps it")
        self.assertTrue(src.snapshot)
        body = {"url": "https://new.example.com", "secrets": {"api_key": "N"}}
        r = self.client.put(url, body, format="json")
        self.assertEqual(r.status_code, 200)
        src.refresh_from_db()
        self.assertEqual((src.created, src.snapshot, src.last_fetch), ({}, {}, None))

    def test_source_with_devices_keeps_its_address(self):
        for kind, old in (
            ("upstream", "https://old.example.com"),
            ("ninjaone", "https://eu.ninjarmm.com"),
        ):
            with self.subTest(kind):
                src = baker.make(ImportSource, kind=kind, name=kind, url=old)
                ImportedDevice.objects.create(source=src, ref="1", hostname="ws01")
                url = f"{BASE}/{src.pk}/"
                body = {"url": "https://new.example.com", "secrets": {}}
                r = self.client.put(url, body, format="json")
                self.assertEqual(r.status_code, 400)
                self.assertIn("add a new source", str(r.data["url"]))
                r = self.client.put(url, {"name": "renamed", "url": old}, format="json")
                self.assertEqual(r.status_code, 200, r.data)
                src.refresh_from_db()
                self.assertEqual((src.url, src.name), (old, "renamed"))

    def test_busy_source_and_old_errors(self):
        src = _source(last_error="old")
        base = f"{BASE}/{src.pk}"
        cache.add(lock_id(src.pk), "someone")
        with patch("importers.views.fetch_task.delay") as delay:
            r = self.client.post(f"{base}/fetch/")
            self.assertEqual(r.status_code, 409)
            r = self.client.post(
                f"{base}/import/", {"parts": ["clients"]}, format="json"
            )
            self.assertEqual(r.status_code, 409)
            self.assertFalse(Client.objects.exists())
            delay.assert_not_called()
            cache.delete(lock_id(src.pk))
            r = self.client.post(f"{base}/fetch/")
            self.assertEqual(r.status_code, 202)
            delay.assert_called_once()
        self.assertEqual(ImportSource.objects.get(pk=src.pk).last_error, "")
        import_now(self, src, ["clients"])
        self.assertIsNone(cache.get(lock_id(src.pk)), "the lock is released")

        engine.run(src, ["custom_fields", "clients", "devices"])
        ImportSource.objects.filter(pk=src.pk).update(last_error="old")
        ids = list(src.devices.values_list("pk", flat=True))
        with patch("importers.views.migrate_task.delay"):
            r = self.client.post(f"{base}/migrate/", {"devices": ids}, format="json")
        self.assertEqual(r.status_code, 202)
        self.assertEqual(ImportSource.objects.get(pk=src.pk).last_error, "")

    def test_delete_and_link_wait_for_the_source(self):
        src = _source()
        base = f"{BASE}/{src.pk}"
        cache.add(lock_id(src.pk), "someone")
        with patch("importers.link.link_source") as link_source:
            r = self.client.delete(f"{base}/")
            self.assertEqual((r.status_code, r.data), (409, BUSY))
            r = self.client.post(f"{base}/link/")
            self.assertEqual((r.status_code, r.data), (409, BUSY))
            link_source.assert_not_called()
        self.assertTrue(ImportSource.objects.filter(pk=src.pk).exists())
        cache.delete(lock_id(src.pk))
        held = []
        with patch(
            "importers.link.link_source",
            side_effect=lambda s: held.append(cache.get(lock_id(s.pk))) or 3,
        ):
            r = self.client.post(f"{base}/link/")
        self.assertEqual((r.status_code, r.data, held), (200, {"linked": 3}, ["link"]))
        r = self.client.delete(f"{base}/")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(ImportSource.objects.filter(pk=src.pk).exists())
        self.assertIsNone(cache.get(lock_id(src.pk)), "the lock is released")


class TestFetchLimits(ULRMMTestCase):
    def test_device_detail_is_trimmed(self):
        from .sources.base import AGENT_SETTINGS
        from .sources.upstream import Upstream
        from .test_sources import Recorded

        rec = Recorded("upstream")
        with patch.object(Source, "call", lambda s, *a, **k: rec(s, *a, **k)):
            raw = Upstream("https://old", True, {}, {"api_key": "K"}).fetch()
        settings = [d["settings"] for d in raw["devices"] if "settings" in d]
        self.assertTrue(any(settings))
        for row in settings:
            self.assertLessEqual(set(row), set(AGENT_SETTINGS))

    def test_deadline_ends_the_fetch(self):
        import time

        src = Source("https://old", True, {}, {})
        src.deadline = time.monotonic() - 1
        with patch.object(src.session, "request") as request:
            with self.assertRaisesMessage(SourceError, "longer than 90 minutes"):
                src.call("GET", "/clients/")
        request.assert_not_called()


def _recorded(edit=None) -> dict:
    """The recorded fetch; edit(answers) changes the raw answers first."""
    from .sources.upstream import Upstream
    from .test_sources import Recorded

    rec = Recorded("upstream")
    if edit:
        edit(rec.answers)
    with patch.object(Source, "call", lambda s, *a, **k: rec(s, *a, **k)):
        return validate(Upstream("https://old", True, {}, {"api_key": "K"}).fetch())


MORE = ("url_actions", "alert_templates", "policies", "roles", "users", "reports")
# the template whose actions over there are not in the source's lists
LIBRARY_LOST = [
    {
        "name": "Library paging: failure action",
        "reason": "its script is not in the source's list, set one here",
    },
    {
        "name": "Library paging: resolved action",
        "reason": "its URL action is not in the source's list, set one here",
    },
]


# a recorded script sets a variable no script gets from here
ENV_DROPPED = [
    {"name": "Show Temp Dir: PYTHONUNBUFFERED", "reason": engine.ENV_DROPPED}
]


def _filled(*slots) -> list:
    text = engine.SLOT_FILLED
    return [
        {"name": n, "reason": text.format(v, "once you switch it on")} for n, v in slots
    ]


class TestMoreParts(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_coresettings()
        self.snap = _recorded()

    def source(self, snap=None) -> ImportSource:
        return baker.make(
            ImportSource,
            kind="upstream",
            name="old",
            url="https://old.example.com",
            snapshot=snap or self.snap,
            last_fetch=djangotime.now(),
        )

    def test_plan_import_twice(self):
        src = self.source()
        plan = engine.plan(src)
        self.assertEqual(plan["url_actions"]["new_count"], 2)
        self.assertEqual(plan["alert_templates"]["new_count"], 4)
        self.assertEqual(plan["alert_templates"]["existing_count"], 0)
        self.assertEqual(plan["policies"]["new_count"], 3)
        self.assertEqual(plan["roles"]["new_count"], 2)
        self.assertEqual(plan["roles"]["unknown_permissions"], 2)
        self.assertEqual(plan["users"]["new_count"], 3)
        self.assertIn("inactive", plan["users"]["note"])
        self.assertEqual(
            sorted(plan["reports"]["new"]),
            [
                "Data query: Offline agents",
                "HTML template: Corporate frame",
                "Report: Inventory summary",
            ],
        )
        # two devices have no detail recorded and no exclusions
        self.assertEqual(plan["devices"]["with_device_data"], 4)
        for part in MORE:
            want = LIBRARY_LOST if part == "alert_templates" else []
            self.assertEqual(plan[part]["skipped"], want, part)

        done = engine.run(src, engine.PARTS)
        self.assertEqual(
            done["skipped"], {"scripts": ENV_DROPPED, "alert_templates": LIBRARY_LOST}
        )
        # each slot the import filled is listed, apart from what it left out
        self.assertEqual(
            done["filled"],
            {
                "alert_templates": _filled(
                    ("Contoso GmbH: alert template", "Contoso Servers"),
                    ("Fabrikam AG: alert template", "Strict paging"),
                    ("Fabrikam AG / Main Office: alert template", "Quiet nights"),
                    ("default alert template", "Quiet nights"),
                ),
                "policies": _filled(
                    ("Contoso GmbH: server policy", "Contoso Server Baseline"),
                    (
                        "Contoso GmbH / Hamburg Branch: workstation policy",
                        "Workstations baseline",
                    ),
                    ("Fabrikam AG: server policy", "Servers baseline"),
                    ("Fabrikam AG: workstation policy", "Workstations baseline"),
                ),
            },
        )
        self.assertEqual(done["filled_total"], {"alert_templates": 4, "policies": 4})
        entry = AuditLog.objects.filter(object_type="bulk").latest("pk")
        self.assertEqual(entry.after_value["left_out"]["policies"], 0)
        self.assertEqual(
            entry.after_value["filled"], {"alert_templates": 4, "policies": 4}
        )
        self.assertEqual(
            {p: done[p] for p in MORE},
            {
                "url_actions": 2,
                "alert_templates": 4,
                "policies": 3,
                "roles": 2,
                "users": 3,
                "reports": 3,
            },
        )

        hook = URLAction.objects.get(name="Notify chat hook")
        self.assertIn("Bearer MASKED", hook.rest_headers)
        with connection.cursor() as cur:
            cur.execute(
                "SELECT rest_headers FROM core_urlaction WHERE id=%s", [hook.pk]
            )
            self.assertNotIn("Bearer", cur.fetchone()[0])

        strict = AlertTemplate.objects.get(name="Strict paging")
        self.assertEqual(strict.action.name, "Disk Usage Report")
        self.assertEqual([s.name for s in strict.excluded_sites.all()], ["Berlin HQ"])
        self.assertEqual(strict.text_recipients, ["+4915112345678"])
        library = AlertTemplate.objects.get(name="Library paging")
        self.assertEqual((library.action, library.resolved_action_rest), (None, None))
        core = CoreSettings.objects.first()
        self.assertEqual(core.alert_template.name, "Quiet nights")

        fab = Client.objects.get(name="Fabrikam AG")
        self.assertEqual(
            (fab.server_policy.name, fab.workstation_policy.name, fab.alert_template),
            ("Servers baseline", "Workstations baseline", strict),
        )
        servers = Policy.objects.get(name="Servers baseline")
        self.assertEqual(servers.policychecks.count(), 5)
        self.assertEqual(servers.autotasks.count(), 2)
        self.assertEqual(servers.winupdatepolicy.get().critical, "approve")
        ws = Policy.objects.get(name="Workstations baseline")
        self.assertTrue(ws.enforced)
        script_check = ws.policychecks.get(check_type="script")
        self.assertEqual(script_check.script.name, "Disk Usage Report")
        weekly = servers.autotasks.get(name="Weekly cleanup")
        script = Script.objects.get(name="Disk Usage Report")
        self.assertEqual(weekly.actions[0]["script"], script.pk)

        helpdesk = Role.objects.get(name="Helpdesk")
        self.assertTrue(helpdesk.can_list_agents)
        self.assertFalse(helpdesk.is_superuser)
        self.assertEqual(
            sorted(s.name for s in helpdesk.can_view_sites.all()),
            ["Berlin HQ", "Hamburg Branch"],
        )
        for name in ("admin", "helen.help", "olaf.audit"):
            user = User.objects.get(username=name)
            self.assertFalse(user.is_active, name)
            self.assertFalse(user.has_usable_password(), name)
            self.assertFalse(user.is_superuser, name)
        self.assertEqual(User.objects.get(username="olaf.audit").role.name, "Auditor")

        report = ReportTemplate.objects.get(name="Inventory summary")
        self.assertEqual(report.template_html.name, "Corporate frame")

        again = engine.run(src, engine.PARTS)
        self.assertEqual(again.pop("completed"), {"policies": 0})
        self.assertEqual({k: v for k, v in again.items() if v}, {})
        self.assertEqual(engine.plan(src)["policies"]["new_count"], 0)
        self.assertEqual(engine.plan(src)["alert_templates"]["skipped"], [])

    def test_what_exists_stays(self):
        mine = baker.make(Policy, name="servers BASELINE")
        other = baker.make(Policy, name="Mine")
        template = baker.make(AlertTemplate, name="Here")
        core = CoreSettings.objects.first()
        core.alert_template = template
        core.save()
        engine.run(self.source(), ["clients"])
        fab = Client.objects.get(name="Fabrikam AG")
        fab.server_policy = other
        fab.save()
        baker.make(User, username="helen.help", is_active=True)

        done = engine.run(self.source(), ["alert_templates", "policies", "users"])
        self.assertEqual(done["policies"], 2)
        self.assertFalse(mine.policychecks.exists(), "a matched policy is not filled")
        fab.refresh_from_db()
        self.assertEqual(fab.server_policy, other)
        self.assertEqual(fab.workstation_policy.name, "Workstations baseline")
        core.refresh_from_db()
        self.assertEqual(core.alert_template, template)
        self.assertTrue(User.objects.get(username="helen.help").is_active)

    def test_unresolved_references(self):
        snap = copy.deepcopy(self.snap)
        snap["scripts"] = [
            s for s in snap["scripts"] if s["name"] != "Disk Usage Report"
        ]
        helpdesk = next(r for r in snap["roles"] if r["name"] == "Helpdesk")
        helpdesk["clients"] = ["Nobody Inc"]
        auditor = next(r for r in snap["roles"] if r["name"] == "Auditor")
        auditor["superuser"] = True
        ws = next(p for p in snap["policies"] if p["name"] == "Workstations baseline")
        failing = ws["checks"][0]
        ws["tasks"].append(
            {
                "ref": "99",
                "name": "On failure",
                "fields": {"name": "On failure", "task_type": "checkfailure"},
                "actions": [
                    {"type": "cmd", "command": "echo", "shell": "cmd", "timeout": 30}
                ],
                "assigned_check": failing["ref"],
                "custom_field": "",
            }
        )
        src = self.source(snap)

        plan = engine.plan(src)
        self.assertIn(
            {"name": "Strict paging", "reason": "script Disk Usage Report is not here"},
            plan["alert_templates"]["skipped"],
        )
        reasons = {s["name"]: s["reason"] for s in plan["policies"]["skipped"]}
        self.assertEqual(
            reasons["Workstations baseline: " + failing["desc"]],
            "script Disk Usage Report is not here",
        )
        self.assertEqual(
            reasons["Workstations baseline: On failure"], "its check was not imported"
        )
        self.assertEqual(
            reasons["Servers baseline: Daily inventory"],
            "script Disk Usage Report is not here",
        )
        roles = {s["name"]: s["reason"] for s in plan["roles"]["skipped"]}
        self.assertEqual(roles["Helpdesk"], "client Nobody Inc is not here")
        self.assertIn("superuser", roles["Auditor"])
        self.assertIn(
            {
                "name": "CONTOSO-WS014: Local manual script",
                "reason": "script Disk Usage Report is not here",
            },
            plan["devices"]["skipped"],
        )
        users = {s["name"]: s["reason"] for s in plan["users"]["skipped"]}
        self.assertEqual(
            users,
            {
                "helen.help: role Helpdesk": engine.NO_ROLE,
                "olaf.audit: role Auditor": engine.NO_ROLE,
            },
        )
        self.assertEqual(plan["users"]["new_count"], 3)

        done = engine.run(src, engine.PARTS)
        self.assertEqual(done["alert_templates"], 3)
        self.assertEqual(done["policies"], 3, "a left out check never stops its policy")
        self.assertEqual(
            {s["name"] for s in done["skipped"]["alert_templates"]},
            {"Strict paging"} | {s["name"] for s in LIBRARY_LOST},
        )
        names = {s["name"] for s in done["skipped"]["policies"]}
        self.assertIn("Workstations baseline: On failure", names)
        self.assertIn("Workstations baseline: alert template Strict paging", names)
        self.assertFalse(
            Policy.objects.get(name="Workstations baseline").alert_template
        )
        self.assertEqual(done["roles"], 0)
        # imported without a role, which grants nothing, and listed
        self.assertEqual(done["users"], 3)
        self.assertEqual(
            {s["name"] for s in done["skipped"]["users"]},
            {"helen.help: role Helpdesk", "olaf.audit: role Auditor"},
        )
        for name in ("helen.help", "olaf.audit"):
            user = User.objects.get(username=name)
            self.assertEqual((user.role, user.is_active), (None, False), name)
        self.assertFalse(Role.objects.exists())
        self.assertEqual(
            done["skipped_total"],
            {p: len(v) for p, v in done["skipped"].items()},
        )
        self.assertEqual(done["skipped_total"]["users"], 2)

    def test_plan_counts_left_out(self):
        snap = copy.deepcopy(self.snap)
        snap["scripts"] = [
            s for s in snap["scripts"] if s["name"] != "Disk Usage Report"
        ]
        next(r for r in snap["roles"] if r["name"] == "Auditor")["superuser"] = True
        report = next(
            r for r in snap["report_templates"] if r["name"] == "Inventory summary"
        )
        report["template_html"] = "Gone frame"
        baker.make(Role, name="Helpdesk")
        baker.make(User, username="admin")
        plan = engine.plan(self.source(snap))

        def counts(part):
            p = plan[part]
            return (p["total"], p["new_count"], p["existing_count"], p["skipped_count"])

        # left out as a whole: neither new nor existing
        self.assertEqual(counts("roles"), (2, 0, 1, 1))
        # the library template comes without its actions, listed twice
        self.assertEqual(counts("alert_templates"), (4, 3, 0, 3))
        self.assertEqual(counts("reports"), (3, 2, 0, 1))
        # a user without its role and a policy without a check are still added;
        # the Helpdesk role here did not come from the source, so it is not given
        self.assertEqual(counts("users"), (3, 2, 1, 2))
        self.assertEqual(counts("policies")[:3], (3, 3, 0))
        self.assertGreater(counts("policies")[3], 0)

    def test_invalid_rows_are_left_out(self):
        snap = copy.deepcopy(self.snap)
        snap["url_actions"][0]["action_type"] = "web"
        snap["url_actions"][0]["pattern"] = ""
        snap["users"][1]["username"] = "bad name!"
        src = self.source(snap)
        done = engine.run(src, ["url_actions", "roles", "users"])
        self.assertEqual(done["url_actions"], 1)
        self.assertEqual(done["users"], 2)
        self.assertEqual([s["name"] for s in done["skipped"]["users"]], ["bad name!"])
        self.assertTrue(done["skipped"]["url_actions"][0]["reason"])

    def test_users_only_get_roles_of_this_source(self):
        snap = copy.deepcopy(self.snap)
        next(r for r in snap["roles"] if r["name"] == "Helpdesk")["name"] = "Admin"
        next(u for u in snap["users"] if u["username"] == "helen.help")[
            "role"
        ] = "Admin"
        baker.make(Role, name="Admin", is_superuser=True)
        src = self.source(snap)
        foreign = {"name": "helen.help: role Admin", "reason": engine.FOREIGN_ROLE}
        self.assertEqual(engine.plan(src)["users"]["skipped"], [foreign])
        engine.run(src, [p for p in engine.PARTS if p != "users"])
        src.refresh_from_db()
        auditor = Role.objects.get(name="Auditor")
        self.assertEqual(src.created["roles"], [auditor.pk])
        self.assertEqual(engine.plan(src)["users"]["skipped"], [foreign])
        done = engine.run(src, ["users"])
        self.assertEqual(done["skipped"]["users"], [foreign])
        self.assertIsNone(User.objects.get(username="helen.help").role)
        # a role this source created in an earlier run is given
        self.assertEqual(User.objects.get(username="olaf.audit").role, auditor)

    def test_lost_limits_and_exclusions(self):
        snap = copy.deepcopy(self.snap)
        next(r for r in snap["roles"] if r["name"] == "Helpdesk")["lost"] = ["sites"]
        servers = next(p for p in snap["policies"] if p["name"] == "Servers baseline")
        servers["lost"] = ["excluded_clients"]
        strict = next(
            t for t in snap["alert_templates"] if t["name"] == "Strict paging"
        )
        strict["lost"].append("excluded_sites")
        src = self.source(snap)
        plan = engine.plan(src)
        self.assertIn(
            {"name": "Helpdesk", "reason": engine.LIMIT_LOST}, plan["roles"]["skipped"]
        )
        for part, name in (
            ("policies", "Servers baseline"),
            ("alert_templates", "Strict paging"),
        ):
            row = {
                "name": f"{name}: clients and sites",
                "reason": engine.EXCLUSION_LOST,
            }
            self.assertIn(row, plan[part]["skipped"])
        done = engine.run(src, engine.PARTS)
        self.assertFalse(Role.objects.filter(name="Helpdesk").exists())
        self.assertIn(
            {"name": "Helpdesk", "reason": engine.LIMIT_LOST}, done["skipped"]["roles"]
        )
        self.assertIn(
            "Servers baseline: clients and sites",
            {s["name"] for s in done["skipped"]["policies"]},
        )
        self.assertTrue(Policy.objects.filter(name="Servers baseline").exists())
        self.assertTrue(AlertTemplate.objects.filter(name="Strict paging").exists())
        fab = Client.objects.get(name="Fabrikam AG")
        self.assertIsNone(fab.server_policy)
        self.assertIsNone(fab.alert_template)
        self.assertEqual(fab.workstation_policy.name, "Workstations baseline")
        # nor through a policy, new or completed later
        given = {
            "name": "Workstations baseline: alert template Strict paging",
            "reason": engine.EXCLUSION_LOST,
        }
        self.assertIn(given, plan["policies"]["skipped"])
        self.assertIn(given, done["skipped"]["policies"])
        ws = Policy.objects.get(name="Workstations baseline")
        self.assertIsNone(ws.alert_template)
        self.assertIn(given, engine.plan(src)["policies"]["skipped"])
        self.assertNotIn(
            "Workstations baseline", engine.plan(src)["policies"]["to_complete"]
        )
        again = engine.run(src, ["policies"])
        self.assertIn(given, again["skipped"]["policies"])
        self.assertIsNone(Policy.objects.get(pk=ws.pk).alert_template)

    def test_fetch_marks_ids_it_cannot_resolve(self):
        from .sources.upstream import Upstream
        from .test_sources import DATA, Recorded

        answers = json.loads((DATA / "upstream.json").read_text())
        roles, policies = answers["/accounts/roles/"], answers["/automation/policies/"]
        limited = next(r for r in roles if r["can_view_sites"])
        limited["can_view_sites"].append(999)
        policies[0]["excluded_clients"] = [999]
        rec = Recorded("upstream", **answers)
        with patch.object(Source, "call", lambda s, *a, **k: rec(s, *a, **k)):
            data = validate(Upstream("https://old", True, {}, {"api_key": "K"}).fetch())
        role = next(r for r in data["roles"] if r["name"] == limited["name"])
        self.assertEqual(role["lost"], ["sites"])
        policy = next(p for p in data["policies"] if p["name"] == policies[0]["name"])
        self.assertEqual(policy["lost"], ["excluded_clients"])
        self.assertTrue(all(r["lost"] == [] for r in data["roles"] if r is not role))

    def test_own_policies_are_completed(self):
        src = self.source()
        engine.run(src, ["custom_fields", "clients", "policies"])
        expected = {p["name"]: p for p in self.snap["policies"]}

        def counts():
            return {
                name: (
                    Policy.objects.get(name=name).policychecks.count(),
                    Policy.objects.get(name=name).autotasks.count(),
                )
                for name in expected
            }

        before = counts()
        # the plan counts on the source's scripts, as for new policies
        plan = engine.plan(src)
        self.assertGreater(plan["policies"]["to_complete_count"], 0)
        self.assertIn("Servers baseline", plan["policies"]["to_complete"])
        named = next(p for p in self.snap["policies"] if p["alert_template"])
        self.assertIsNone(Policy.objects.get(name=named["name"]).alert_template)
        engine.run(src, ["scripts", "alert_templates"])
        self.assertIn(named["name"], engine.plan(src)["policies"]["to_complete"])
        with patch("alerts.tasks.cache_agents_alert_template.delay"):
            done = engine.run(src, ["policies"])
        full = {n: (len(p["checks"]), len(p["tasks"])) for n, p in expected.items()}
        self.assertNotEqual(before, full)
        self.assertEqual(counts(), full)
        completed = {n for n, c in before.items() if c != full[n] or n == named["name"]}
        self.assertEqual(done["completed"], {"policies": len(completed)})
        entry = AuditLog.objects.filter(object_type="bulk").latest("pk")
        self.assertEqual(entry.after_value["completed"], done["completed"])
        policy = Policy.objects.get(name=named["name"])
        self.assertEqual(policy.alert_template.name, named["alert_template"])
        self.assertEqual(engine.plan(src)["policies"]["to_complete"], [])
        # a template set here is never replaced
        mine = baker.make(AlertTemplate, name="Mine")
        Policy.objects.filter(pk=policy.pk).update(alert_template=mine)
        done = engine.run(src, ["policies"])
        self.assertEqual(counts(), full, "nothing twice")
        self.assertEqual(done["completed"], {"policies": 0})
        self.assertEqual(Policy.objects.get(pk=policy.pk).alert_template, mine)

    def test_twin_checks_by_order(self):
        snap = copy.deepcopy(self.snap)
        ws = next(p for p in snap["policies"] if p["name"] == "Workstations baseline")
        first = next(c for c in ws["checks"] if c["fields"]["check_type"] == "script")
        first["fields"]["script_args"] = ["-A"]
        twin = copy.deepcopy(first)
        twin["ref"], twin["fields"]["script_args"] = "tw2", ["-B"]
        ws["checks"].append(twin)
        ws["tasks"].append(
            {
                "ref": "t9",
                "name": "On twin",
                "fields": {"name": "On twin", "task_type": "checkfailure"},
                "actions": [
                    {"type": "cmd", "command": "echo", "shell": "cmd", "timeout": 30}
                ],
                "assigned_check": "tw2",
                "custom_field": "",
            }
        )
        src = self.source(snap)
        engine.run(src, engine.PARTS)
        policy = Policy.objects.get(name="Workstations baseline")
        scripts = policy.policychecks.filter(check_type="script")
        self.assertEqual(sorted(c.script_args for c in scripts), [["-A"], ["-B"]])
        # the second twin failed over here once, so it was never recorded
        policy.autotasks.filter(name="On twin").delete()
        scripts.get(script_args=["-B"]).delete()
        mine = src.created[f"policy {policy.pk}"]
        for row in (twin, ws["tasks"][-1]):
            mine.remove(engine._child(row))
        src.save(update_fields=["created"])
        engine.run(src, ["policies"])
        self.assertEqual(sorted(c.script_args for c in scripts.all()), [["-A"], ["-B"]])
        task = policy.autotasks.get(name="On twin")
        self.assertEqual(task.assigned_check.script_args, ["-B"])
        done = engine.run(src, ["policies"])
        self.assertEqual(done["completed"], {"policies": 0})
        self.assertEqual(scripts.count(), 2)
        self.assertEqual(policy.autotasks.filter(name="On twin").count(), 1)

    def test_twin_left_out_first_comes_later(self):
        snap = copy.deepcopy(self.snap)
        ws = next(p for p in snap["policies"] if p["name"] == "Workstations baseline")
        b = next(c for c in ws["checks"] if c["fields"]["check_type"] == "script")
        b["fields"]["script_args"] = ["-B"]
        a = copy.deepcopy(b)
        a["ref"], a["fields"]["script_args"] = "twA", ["-A"]
        # the same script name in another shell, not here on the first run
        a["script"] = {**a["script"], "shell": "python"}
        ws["checks"].insert(ws["checks"].index(b), a)
        src = self.source(snap)
        engine.run(src, engine.PARTS)
        scripts = Policy.objects.get(name="Workstations baseline").policychecks.filter(
            check_type="script"
        )
        self.assertEqual([c.script_args for c in scripts], [["-B"]])
        baker.make(Script, name=a["script"]["name"], shell="python")
        engine.run(src, ["policies"])
        self.assertEqual(sorted(c.script_args for c in scripts.all()), [["-A"], ["-B"]])
        done = engine.run(src, ["policies"])
        self.assertEqual(done["completed"], {"policies": 0})
        self.assertEqual(scripts.all().count(), 2)

    def test_twin_with_spaces_is_matched(self):
        snap = copy.deepcopy(self.snap)
        ws = next(p for p in snap["policies"] if p["name"] == "Workstations baseline")
        b = next(c for c in ws["checks"] if c["fields"]["check_type"] == "script")
        a = copy.deepcopy(b)
        a["ref"], a["fields"]["script_args"] = "twA", ["-A"]
        # stored trimmed by the check serializer
        b["fields"].update(script_args=["-B "], event_message="x\n")
        ws["checks"].append(a)
        snap["policies"] = validate({"policies": snap["policies"]})["policies"]
        src = self.source(snap)
        engine.run(src, engine.PARTS)
        policy = Policy.objects.get(name="Workstations baseline")
        for _ in range(2):
            done = engine.run(src, ["policies"])
            self.assertEqual(done["completed"], {"policies": 0})
            scripts = policy.policychecks.filter(check_type="script")
            self.assertEqual(sorted(c.script_args for c in scripts), [["-A"], ["-B"]])

    def test_twins_without_ref_are_counted(self):
        snap = copy.deepcopy(self.snap)
        ws = next(p for p in snap["policies"] if p["name"] == "Workstations baseline")
        a = next(c for c in ws["checks"] if c["fields"]["check_type"] == "script")
        a["ref"], a["fields"]["script_args"] = "", ["-A"]
        b = copy.deepcopy(a)
        b["fields"]["script_args"] = ["-B"]
        # the same script name in another shell, not here on the first run
        b["script"] = {**b["script"], "shell": "python"}
        ws["checks"].append(b)
        src = self.source(snap)
        engine.run(src, engine.PARTS)
        policy = Policy.objects.get(name=ws["name"])
        scripts = policy.policychecks.filter(check_type="script")
        self.assertEqual([c.script_args for c in scripts], [["-A"]])
        baker.make(Script, name=b["script"]["name"], shell="python")
        self.assertIn(ws["name"], engine.plan(src)["policies"]["to_complete"])
        engine.run(src, ["policies"])
        self.assertEqual(sorted(c.script_args for c in scripts.all()), [["-A"], ["-B"]])
        # both were created: one deleted here does not come back
        scripts.get(script_args=["-A"]).delete()
        self.assertNotIn(ws["name"], engine.plan(src)["policies"]["to_complete"])
        done = engine.run(src, ["policies"])
        self.assertEqual(done["completed"], {"policies": 0})
        self.assertEqual([c.script_args for c in scripts.all()], [["-B"]])

    def test_policy_template_is_set_once(self):
        src = self.source()
        # the alert templates are not here yet
        engine.run(src, ["custom_fields", "clients", "scripts", "policies"])
        policy = Policy.objects.get(name="Contoso Server Baseline")
        self.assertIsNone(policy.alert_template)
        engine.run(src, ["alert_templates"])
        self.assertIn(policy.name, engine.plan(src)["policies"]["to_complete"])
        with patch("alerts.tasks.cache_agents_alert_template.delay"):
            done = engine.run(src, ["policies"])
        self.assertGreater(done["completed"]["policies"], 0)
        policy.refresh_from_db()
        self.assertEqual(policy.alert_template.name, "Contoso Servers")
        # cleared here on purpose
        Policy.objects.filter(pk=policy.pk).update(alert_template=None)
        self.assertNotIn(policy.name, engine.plan(src)["policies"]["to_complete"])
        done = engine.run(src, ["policies"])
        self.assertEqual(done["completed"], {"policies": 0})
        self.assertIsNone(Policy.objects.get(pk=policy.pk).alert_template)

    def test_slots_take_only_what_the_run_created(self):
        baker.make(Policy, name="Servers baseline")
        src = self.source()
        done = engine.run(src, engine.PARTS)
        fab = Client.objects.get(name="Fabrikam AG")
        # the policy of that name here is not the one over there
        self.assertIsNone(fab.server_policy)
        self.assertEqual(fab.workstation_policy.name, "Workstations baseline")
        self.assertIn(
            _filled(("Fabrikam AG: workstation policy", "Workstations baseline"))[0],
            done["filled"]["policies"],
        )
        self.assertNotIn("Fabrikam AG: server policy", str(done["filled"]))
        # emptied here on purpose
        Client.objects.filter(pk=fab.pk).update(workstation_policy=None)
        CoreSettings.objects.update(alert_template=None)
        again = engine.run(src, engine.PARTS)
        fab.refresh_from_db()
        self.assertIsNone(fab.workstation_policy)
        self.assertIsNone(CoreSettings.objects.first().alert_template)
        self.assertEqual((again["skipped"], again["filled"]), ({}, {}))

    def test_completion_adds_only_what_was_never_created(self):
        src = self.source()
        # without the scripts: the checks and tasks that need one are left out
        engine.run(src, ["custom_fields", "clients", "policies"])
        ws = Policy.objects.get(name="Workstations baseline")
        servers = Policy.objects.get(name="Servers baseline")
        self.assertFalse(ws.policychecks.filter(check_type="script").exists())
        self.assertFalse(servers.autotasks.exists())
        ws.policychecks.filter(check_type="diskspace").delete()
        ws.autotasks.filter(name="Monthly reboot window").delete()
        ws.autotasks.filter(name="Third Friday patch").update(name="Patch Friday")
        # imported before this was recorded: never completed
        src.created.pop(f"policy {servers.pk}")
        src.save(update_fields=["created"])
        engine.run(src, ["scripts"])
        self.assertNotIn(
            "Servers baseline", engine.plan(src)["policies"]["to_complete"]
        )

        done = engine.run(src, ["policies"])
        self.assertTrue(ws.policychecks.filter(check_type="script").exists())
        self.assertFalse(ws.policychecks.filter(check_type="diskspace").exists())
        row = next(p for p in self.snap["policies"] if p["name"] == ws.name)
        want = {t["name"] for t in row["tasks"]} - {
            "Monthly reboot window",
            "Third Friday patch",
        }
        self.assertEqual(
            set(ws.autotasks.values_list("name", flat=True)), want | {"Patch Friday"}
        )
        self.assertFalse(servers.autotasks.exists())
        self.assertGreater(done["completed"]["policies"], 0)
        again = engine.run(src, ["policies"])
        self.assertEqual(again["completed"], {"policies": 0})

    def test_audit_written_when_a_part_fails(self):
        src = self.source()
        with patch.object(engine, "_import_roles", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                engine.run(src, ["clients", "roles"], "john")
        self.assertTrue(Client.objects.exists())
        entry = AuditLog.objects.filter(object_type="bulk").latest("pk")
        self.assertEqual(entry.after_value["parts"], ["clients"])
        self.assertEqual(entry.after_value["failed"], "roles")
        self.assertEqual(entry.after_value["added"]["clients"], 2)
        with patch("importers.link.link_source", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                engine.run(src, ["custom_fields", "clients", "devices"], "john")
        entry = AuditLog.objects.filter(object_type="bulk").latest("pk")
        self.assertIn("devices", entry.after_value["parts"])
        self.assertEqual(entry.after_value["failed"], "linking")


@patch("autotasks.tasks.create_win_task_schedule.delay")
class TestLinkDeviceData(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_coresettings()
        self.src = baker.make(
            ImportSource,
            kind="upstream",
            name="old",
            url="https://old.example.com",
            snapshot=_recorded(),
            last_fetch=djangotime.now(),
        )
        engine.run(self.src, engine.PARTS, activate=True)
        self.hq = Site.objects.get(name="Berlin HQ")

    def enroll(self, hostname, site, patch_policy=None, plat="windows", **kw):
        agent = baker.make(
            "agents.Agent", site=site, hostname=hostname, plat=plat, **kw
        )
        WinUpdatePolicy.objects.create(agent=agent, **(patch_policy or {}))
        with self.captureOnCommitCallbacks(execute=True):
            link.on_enroll(agent)
        agent.refresh_from_db()
        return agent

    def test_defaults_take_the_device_data(self, delay):
        device = ImportedDevice.objects.get(hostname="CONTOSO-DC01")
        device.data["patch_policy"]["critical"] = "approve"
        device.save()
        agent = self.enroll("CONTOSO-DC01", self.hq, monitoring_type="server")
        self.assertEqual(
            (
                agent.time_zone,
                agent.check_interval,
                agent.offline_time,
                agent.maintenance_mode,
                agent.block_policy_inheritance,
                agent.overdue_email_alert,
            ),
            ("Europe/Berlin", 45, 7, True, True, True),
        )
        self.assertEqual(
            list(agent.agentchecks.values_list("check_type", flat=True)), ["diskspace"]
        )
        task = agent.autotasks.get()
        self.assertEqual(task.name, "Local nightly job")
        delay.assert_called_once_with(pk=task.pk)
        self.assertEqual(agent.winupdatepolicy.get().critical, "approve")
        device = ImportedDevice.objects.get(agent=agent)
        self.assertEqual(device.data["link_skipped"], [])

        self.assertEqual(link.link_source(self.src), 0)
        self.assertEqual(agent.agentchecks.count(), 1, "linking stays idempotent")

    def test_operator_values_stay(self, delay):
        mine = baker.make(Policy, name="Mine")
        device = ImportedDevice.objects.get(hostname="CONTOSO-WS014")
        device.data["patch_policy"]["critical"] = "approve"
        device.save()
        agent = self.enroll(
            "CONTOSO-WS014",
            self.hq,
            patch_policy={"critical": "manual"},
            monitoring_type="workstation",
            check_interval=300,
            policy=mine,
        )
        self.assertEqual(agent.check_interval, 300)
        self.assertEqual(agent.policy, mine)
        self.assertEqual(agent.winupdatepolicy.get().critical, "manual")
        self.assertEqual(agent.time_zone, "America/New_York")

        other = self.enroll("CONTOSO-WS014", self.hq, monitoring_type="workstation")
        self.assertIsNone(other.policy, "a device links once")

    def test_policy_and_exclusions(self, delay):
        hamburg = Site.objects.get(name="Hamburg Branch")
        device = ImportedDevice.objects.get(hostname="contoso-web01")
        service = {"check_type": "winsvc", "svc_name": "Spooler"}
        device.data["checks"] = [
            {"ref": "1", "desc": "Spooler", "script": None, "fields": service}
        ]
        device.save()
        web = self.enroll(
            "contoso-web01", hamburg, plat="linux", monitoring_type="server"
        )
        servers = Policy.objects.get(name="Servers baseline")
        self.assertIn(web, servers.excluded_agents.all())
        device.refresh_from_db()
        self.assertEqual(
            device.data["link_skipped"],
            [
                {
                    "name": "Spooler",
                    "reason": "winsvc checks are only supported on Windows agents",
                }
            ],
        )
        ws = self.enroll("CONTOSO-WS014", self.hq, monitoring_type="workstation")
        self.assertEqual(ws.policy.name, "Workstations baseline")

    def test_only_policies_of_this_source(self, delay):
        # a policy of that name here the source did not create
        for name in ("Workstations baseline", "Servers baseline"):
            self.src.created["policies"].remove(Policy.objects.get(name=name).pk)
        self.src.save(update_fields=["created"])
        ws = self.enroll("CONTOSO-WS014", self.hq, monitoring_type="workstation")
        self.assertIsNone(ws.policy)
        web = self.enroll(
            "contoso-web01",
            Site.objects.get(name="Hamburg Branch"),
            plat="linux",
            monitoring_type="server",
        )
        servers = Policy.objects.get(name="Servers baseline")
        self.assertNotIn(web, servers.excluded_agents.all())
        for agent, name in (
            (ws, "policy Workstations baseline"),
            (web, "exclusion from policy Servers baseline"),
        ):
            device = ImportedDevice.objects.get(agent=agent)
            self.assertIn(
                {"name": name, "reason": link.FOREIGN_POLICY},
                device.data["link_skipped"],
            )

    def test_left_out_is_kept(self, delay):
        Policy.objects.filter(name="Workstations baseline").delete()
        agent = self.enroll("CONTOSO-WS014", self.hq, monitoring_type="workstation")
        device = ImportedDevice.objects.get(agent=agent)
        self.assertIn(
            {"name": "policy Workstations baseline", "reason": "it is not here"},
            device.data["link_skipped"],
        )
        r = self.client.get(f"{BASE}/{self.src.pk}/devices/")
        row = next(d for d in r.data if d["id"] == device.pk)
        self.assertEqual(row["link_skipped"], device.data["link_skipped"])
        # a new import keeps what the link step reported
        engine.run(self.src, ["devices"])
        device.refresh_from_db()
        self.assertTrue(device.data["link_skipped"])


@override_settings(CACHES=LOCMEM_CACHE)
class TestMoreViews(ULRMMTestCase):
    def setUp(self):
        cache.clear()
        self.authenticate()
        self.setup_coresettings()

    def test_parts_per_source_and_import(self):
        src = baker.make(
            ImportSource,
            kind="upstream",
            name="old",
            url="https://old",
            snapshot=_recorded(),
            last_fetch=djangotime.now(),
        )
        ninja = baker.make(ImportSource, kind="ninjaone", name="n", url="https://n")
        r = self.client.get(f"{BASE}/")
        parts = {s["kind"]: s["parts"] for s in r.data}
        self.assertEqual(set(parts["upstream"]), set(engine.PARTS))
        self.assertNotIn("policies", parts["ninjaone"])
        del ninja

        r = self.client.get(f"{BASE}/{src.pk}/plan/")
        self.assertEqual(r.data["users"]["new_count"], 3)
        self.assertNotIn("MASKED", json.dumps(r.data))
        done = import_now(self, src, ["url_actions"])
        self.assertEqual(done["url_actions"], 2)
        self.assertNotIn("MASKED", json.dumps(done))
        self.assertTrue(
            AuditLog.objects.filter(object_type="urlaction", action="add").exists()
        )

        # one entry for the run, next to the entries per object
        import_now(self, src, ["roles", "url_actions", "clients"])
        entry = AuditLog.objects.filter(object_type="bulk").latest("pk")
        self.assertEqual(entry.username, "john")
        self.assertIn("john imported from old", entry.message)
        self.assertEqual(
            entry.after_value,
            {
                "source": "old",
                "parts": ["clients", "url_actions", "roles"],
                "switched_on": False,
                "added": {"clients": 2, "url_actions": 0, "roles": 2, "sites": 3},
                "left_out": {"clients": 0, "url_actions": 0, "roles": 0},
                "completed": {"policies": 0},
                "filled": {},
            },
        )


class TestEncryptedData(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_coresettings()

    def raw(self, table, column, pk):
        with connection.cursor() as cur:
            cur.execute(f"SELECT {column}::text FROM {table} WHERE id=%s", [pk])
            return cur.fetchone()[0]

    def device_with_secret(self, src):
        check = {"check_type": "script", "env_vars": ["TOKEN=s3cret-env"]}
        return ImportedDevice.objects.create(
            source=src,
            ref="d9",
            hostname="h9",
            data={"checks": [{"ref": "1", "desc": "x", "fields": check}]},
        )

    def test_stored_encrypted_read_as_dict(self):
        src = _source()
        device = self.device_with_secret(src)
        self.assertNotIn(
            "abc-123", self.raw("importers_importsource", "snapshot", src.pk)
        )
        self.assertNotIn(
            "s3cret-env", self.raw("importers_importeddevice", "data", device.pk)
        )
        src.refresh_from_db()
        self.assertEqual(src.snapshot["keystore"][0]["value"], "abc-123")
        device.refresh_from_db()
        self.assertEqual(
            device.data["checks"][0]["fields"]["env_vars"], ["TOKEN=s3cret-env"]
        )
        ImportSource.objects.filter(pk=src.pk).update(snapshot={"keystore": []})
        self.assertEqual(ImportSource.objects.get(pk=src.pk).snapshot, {"keystore": []})

    def test_migration_back_and_forth(self):
        from django.db.migrations.executor import MigrationExecutor

        src = _source()
        device = self.device_with_secret(src)
        with connection.cursor() as cur:
            # rows written in this test would block the ALTER TABLE otherwise
            cur.execute("SET CONSTRAINTS ALL IMMEDIATE")

        def migrate(target):
            executor = MigrationExecutor(connection)
            executor.migrate([("importers", target)])

        migrate("0003_old_agent_removal")
        snapshot = self.raw("importers_importsource", "snapshot", src.pk)
        self.assertEqual(json.loads(snapshot)["keystore"][0]["value"], "abc-123")
        self.assertIn(
            "s3cret-env", self.raw("importers_importeddevice", "data", device.pk)
        )
        migrate("0004_encrypt_snapshot")
        self.assertNotIn(
            "abc-123", self.raw("importers_importsource", "snapshot", src.pk)
        )
        self.assertNotIn(
            "s3cret-env", self.raw("importers_importeddevice", "data", device.pk)
        )
        migrate("0006_source_from_file")
        src.refresh_from_db()
        self.assertEqual(src.snapshot["keystore"][0]["value"], "abc-123")


def _wmi(serial, ips) -> dict:
    return {
        "bios": [[{"SerialNumber": serial}]],
        "network_config": [[{"IPAddress": [ip, "fe80::1"]}] for ip in ips],
    }


class FakeRemote:
    """The other server's live device view and removal call."""

    def __init__(self, detail):
        self.detail = detail
        self.removed = []
        self.answer_error = None
        self.detail_error = None

    def device(self, ref):
        if self.detail_error:
            raise self.detail_error
        return self.detail

    def remove(self, ref, hostname):
        self.removed.append((ref, hostname))
        if self.answer_error:
            raise self.answer_error


@patch("importers.tasks.recover_task.delay")
class TestRemoval(ULRMMTestCase):
    def setUp(self):
        from . import removal

        self.removal = removal
        self.authenticate()
        self.setup_coresettings()
        self.src = baker.make(
            ImportSource, kind="upstream", name="old", url="https://o"
        )
        now = djangotime.now()
        self.agent = baker.make(
            "agents.Agent",
            hostname="WS01",
            plat="windows",
            last_seen=now,
            public_ip="203.0.113.10",
            wmi_detail=_wmi("CZC1234XYZ", ["172.17.9.121", "172.17.9.6"]),
        )
        self.device = ImportedDevice.objects.create(
            source=self.src,
            ref="AGENT1",
            hostname="ws01.acme.local",
            serial="CZC1234XYZ",
            plat="windows",
            agent=self.agent,
            sent_at=now - djangotime.timedelta(hours=1),
        )
        self.removal.request(self.src, [self.device.pk], "john")
        self.remote = FakeRemote(
            {
                "hostname": "WS01",
                "plat": "windows",
                "status": "online",
                "public_ip": "203.0.113.10",
                "local_ips": "172.17.9.121, 172.17.9.6",
                "wmi_detail": _wmi("CZC1234XYZ", ["172.17.9.121", "172.17.9.6"]),
            }
        )

    def step(self):
        device = ImportedDevice.objects.select_related("source").get(pk=self.device.pk)
        return self.removal.step(device, self.remote), device

    def state(self):
        d = ImportedDevice.objects.get(pk=self.device.pk)
        return d.remove_state, d.remove_reason

    def test_removed_once_with_recovery_pending(self, later):
        self.assertEqual(self.step()[0], "removed")
        self.assertEqual(self.remote.removed, [("AGENT1", "WS01")])
        d = ImportedDevice.objects.get(pk=self.device.pk)
        self.assertEqual((d.remove_state, d.recovery), ("removed", "pending"))
        self.assertTrue(d.remove_at)
        # the sweep sends it once RECOVERY_DELAY has passed
        later.assert_not_called()
        self.assertTrue(
            AuditLog.objects.filter(message__contains="asked to remove").exists()
        )
        self.assertTrue(
            AuditLog.objects.filter(message__contains="sent the removal").exists()
        )
        # never a second call, not even after a new request
        self.assertEqual(self.step()[0], "")
        self.assertEqual(self.removal.request(self.src, [d.pk], "john"), 0)
        from .tasks import remove_task

        self.assertEqual(remove_task(), "idle")
        self.assertEqual(len(self.remote.removed), 1)

    def test_each_condition_blocks(self, later):
        now = djangotime.now()
        hour = djangotime.timedelta(hours=1)
        cases = [
            ("not linked", {"agent": None}, {}, {}, "waiting_here"),
            (
                "installed by hand",
                {"sent_at": None},
                {"last_seen": now - 2 * hour},
                {},
                "waiting_here",
            ),
            ("no check-in", {}, {"last_seen": now - 2 * hour}, {}, "waiting_here"),
            (
                "offline here",
                {"sent_at": now - 3 * hour},
                {"last_seen": now - 2 * hour},
                {},
                "waiting_here",
            ),
            ("offline there", {}, {}, {"status": "offline"}, "waiting_there"),
            ("other host", {}, {}, {"hostname": "WS02"}, "waiting_there"),
            ("other platform", {}, {}, {"plat": "linux"}, "waiting_there"),
        ]
        good = dict(self.remote.detail)
        for name, device, agent, detail, state in cases:
            with self.subTest(name):
                ImportedDevice.objects.filter(pk=self.device.pk).update(
                    **{
                        "agent": self.agent,
                        "sent_at": now - hour,
                        "remove_state": "waiting_here",
                        **device,
                    }
                )
                type(self.agent).objects.filter(pk=self.agent.pk).update(
                    **{"last_seen": now, **agent}
                )
                self.remote.detail = {**good, **detail}
                self.assertEqual(self.step()[0], state)
                self.assertTrue(self.state()[1])
                self.assertEqual(self.remote.removed, [])
        later.assert_not_called()

    def test_errors_over_there_keep_waiting(self, later):
        self.remote.detail_error = SourceError("/agents/AGENT1/ answered 500")
        self.assertEqual(self.step()[0], "waiting_there")
        self.assertEqual(self.state()[1], "/agents/AGENT1/ answered 500")
        from .sources.base import NotFound

        # gone over there before any call: nothing to wait for
        self.remote.detail_error = NotFound("404")
        self.assertEqual(self.step()[0], "not_removed")
        self.assertEqual(self.state()[1], self.removal.GONE)
        ImportedDevice.objects.filter(pk=self.device.pk).update(
            remove_state="waiting_there"
        )
        self.remote.detail_error = ValueError("odd")
        self.assertEqual(self.step()[0], "waiting_there")
        self.assertEqual(self.state()[1], "unexpected error: ValueError")
        self.remote.detail_error = None
        self.remote.answer_error = SourceError("the removal got an unexpected answer")
        self.assertEqual(self.step()[0], "waiting_there")
        self.assertEqual(self.state()[1], "the removal got an unexpected answer")
        later.assert_not_called()
        # retried on the next round
        self.remote.answer_error = None
        self.assertEqual(self.step()[0], "removed")
        self.assertEqual(len(self.remote.removed), 2)

    def test_same_machine_proof(self, later):
        same = self.removal.same_machine
        device = ImportedDevice.objects.get(pk=self.device.pk)
        detail = self.remote.detail
        self.assertEqual(same(detail, self.agent, device), "")
        # one common address is not enough: bridges repeat across hosts
        unserialed = {**detail, "wmi_detail": {}}
        bridge = {**unserialed, "local_ips": "172.17.9.121, 172.17.0.1"}
        self.assertIn("not proven", same(bridge, self.agent, device))
        self.assertEqual(same(unserialed, self.agent, device), "")
        no_ip = {**detail, "public_ip": "198.51.100.1"}
        self.assertEqual(same(no_ip, self.agent, device), "", "the serial alone")
        # a cloned machine here: the serial proves nothing, the addresses do
        baker.make("agents.Agent", plat="windows", wmi_detail=_wmi(" czc1234xyz ", []))
        self.assertEqual(same(detail, self.agent, device), "")
        self.assertIn("not proven", same(no_ip, self.agent, device))
        other_lan = {**detail, "local_ips": "10.0.0.5", "wmi_detail": {}}
        self.assertIn("not proven", same(other_lan, self.agent, device))
        Agent = type(self.agent)
        Agent.objects.exclude(pk=self.agent.pk).delete()
        self.assertEqual(same(no_ip, self.agent, device), "")
        # or another device of the source has it
        ImportedDevice.objects.create(
            source=self.src, ref="AGENT2", hostname="ws99", serial="CZC1234XYZ"
        )
        self.assertIn("not proven", same(no_ip, self.agent, device))
        self.assertIn(
            "not proven", same({**no_ip, "wmi_detail": {}}, self.agent, device)
        )

    def test_unproven_machine_waits_then_ends(self, later):
        self.remote.detail = {**self.remote.detail, "wmi_detail": {}, "public_ip": ""}
        self.assertEqual(self.step()[0], "waiting_there")
        reason = self.state()[1]
        self.assertIn("not proven", reason)
        ImportedDevice.objects.filter(pk=self.device.pk).update(
            remove_requested_at=djangotime.now() - djangotime.timedelta(days=8)
        )
        self.assertEqual(self.step()[0], "not_removed")
        self.assertEqual(self.state(), ("not_removed", reason))
        self.assertEqual(self.remote.removed, [])

    def removed_ago(self, **delta):
        ImportedDevice.objects.filter(pk=self.device.pk).update(
            remove_at=djangotime.now() - djangotime.timedelta(**delta)
        )

    def recovery(self):
        d = ImportedDevice.objects.get(pk=self.device.pk)
        return d.recovery, d.recovery_at

    def test_linux_gets_recovery_too(self, later):
        from .tasks import remove_task

        type(self.agent).objects.filter(pk=self.agent.pk).update(
            plat="linux", wmi_detail={"serialnumber": "VMW-1", "local_ips": []}
        )
        self.remote.detail = {
            **self.remote.detail,
            "plat": "linux",
            "wmi_detail": {"serialnumber": "VMW-1"},
        }
        self.assertEqual(self.step()[0], "removed")
        self.assertEqual(self.recovery(), ("pending", None))
        self.assertEqual(remove_task(), "idle")
        later.assert_not_called()
        self.removed_ago(seconds=301)
        remove_task()
        later.assert_called_once_with(self.device.pk)

    def test_recovery_claimed_once_retried_then_done(self, later):
        from .tasks import recover_task, remove_task

        self.step()
        self.removed_ago(seconds=301)
        remove_task()
        self.assertTrue(self.recovery()[1], "claimed")
        # never a second command while the first is out
        remove_task()
        later.assert_called_once_with(self.device.pk)
        nats = "agents.models.Agent.nats_cmd"
        with patch(nats, return_value="timeout") as cmd:
            self.assertEqual(recover_task(self.device.pk), "failed: timeout")
        self.assertEqual(cmd.call_args.kwargs["timeout"], 1000)
        self.assertEqual(self.recovery()[0], "failed: timeout")
        # a failed attempt waits for its retry, each one can be a full reinstall
        remove_task()
        later.assert_called_once()
        self.claimed_ago(minutes=61)
        remove_task()
        self.assertEqual(later.call_count, 2, "a failure is retried")
        with patch(nats, return_value="repair failed: exit status 1"):
            recover_task(self.device.pk)
        self.assertEqual(self.recovery()[0], "failed: repair failed: exit status 1")
        self.claimed_ago(minutes=61)
        remove_task()
        with patch(nats, return_value="ok"):
            self.assertEqual(recover_task(self.device.pk), "ok")
        remove_task()
        self.assertEqual(later.call_count, 3, "done after ok")
        self.assertEqual(self.recovery()[0], "ok")

    def claimed_ago(self, **delta):
        ImportedDevice.objects.filter(pk=self.device.pk).update(
            recovery_at=djangotime.now() - djangotime.timedelta(**delta)
        )

    def test_missing_mesh_agent_ends_the_recovery(self, later):
        from .tasks import recover_task, remove_task

        self.step()
        self.removed_ago(seconds=301)
        remove_task()
        reply = "mesh agent not installed: no meshagent.service"
        with patch("agents.models.Agent.nats_cmd", return_value=reply):
            recover_task(self.device.pk)
        self.assertEqual(self.recovery(), (f"given up: {reply}", None))
        self.claimed_ago(hours=2)
        remove_task()
        later.assert_called_once()

    def test_recovery_waits_for_the_agent_online_here(self, later):
        from .tasks import recover_task, remove_task

        self.step()
        self.removed_ago(seconds=301)
        remove_task()
        type(self.agent).objects.filter(pk=self.agent.pk).update(
            last_seen=djangotime.now() - djangotime.timedelta(hours=2)
        )
        with patch("agents.models.Agent.nats_cmd") as cmd:
            self.assertEqual(recover_task(self.device.pk), "offline")
        cmd.assert_not_called()
        self.assertEqual(self.recovery(), ("pending", None), "claim released")
        remove_task()
        self.assertEqual(later.call_count, 2, "looked at again on the next sweep")

    def test_recovery_stale_claim_and_given_up(self, later):
        from .tasks import remove_task

        self.step()
        self.removed_ago(seconds=301)
        ImportedDevice.objects.filter(pk=self.device.pk).update(
            recovery="failed: timeout",
            recovery_at=djangotime.now() - djangotime.timedelta(hours=2),
        )
        remove_task()
        later.assert_called_once()
        later.side_effect = RuntimeError("broker down")
        ImportedDevice.objects.filter(pk=self.device.pk).update(recovery_at=None)
        remove_task()
        self.assertEqual(self.recovery(), ("failed: timeout", None), "released")
        self.removed_ago(days=8)
        remove_task()
        self.assertEqual(self.recovery(), ("given up: timeout", None))
        later.side_effect = None
        remove_task()
        self.assertEqual(later.call_count, 2)

    def test_two_workers_send_once(self, later):
        # the second worker read the row while it was still waiting
        device = ImportedDevice.objects.select_related("source").get(pk=self.device.pk)
        self.assertEqual(self.step()[0], "removed")
        self.assertEqual(self.removal.step(device, self.remote), "")
        ImportedDevice.objects.filter(pk=self.device.pk).update(remove_state="sending")
        self.assertEqual(self.removal.step(device, self.remote), "")
        self.assertEqual(len(self.remote.removed), 1)

    def test_withdraw_and_stale_claim(self, later):
        removal = self.removal
        self.assertEqual(
            removal.withdraw(self.src, [self.device.pk], "alice"),
            {"withdrawn": 1, "in_flight": 0},
        )
        d = ImportedDevice.objects.get(pk=self.device.pk)
        self.assertEqual((d.remove_state, d.remove_requested_at), ("", None))
        self.assertEqual(self.step()[0], "")
        self.assertTrue(AuditLog.objects.filter(message__contains="withdrew").exists())
        removal.request(self.src, [d.pk], "john")
        ImportedDevice.objects.filter(pk=d.pk).update(
            remove_state="sending",
            remove_at=djangotime.now() - djangotime.timedelta(hours=2),
        )
        # too late: the removal is being sent
        self.assertEqual(
            removal.withdraw(self.src, [d.pk], "alice"),
            {"withdrawn": 0, "in_flight": 1},
        )
        self.assertEqual(removal.end_stale_claims(), 1)
        self.assertEqual(self.state(), ("waiting_there", "the removal was interrupted"))
        # still listed over there: the first call never took effect
        self.assertEqual(self.step()[0], "removed")
        self.assertEqual(len(self.remote.removed), 1)

    def test_stale_claim_then_gone(self, later):
        ImportedDevice.objects.filter(pk=self.device.pk).update(
            remove_state="sending",
            remove_at=djangotime.now() - djangotime.timedelta(hours=2),
            remove_tried_at=djangotime.now() - djangotime.timedelta(hours=2),
        )
        self.removal.end_stale_claims()
        from .sources.base import NotFound

        self.remote.detail_error = NotFound("404")
        self.assertEqual(self.step()[0], "removed")
        self.assertIn("its answer was lost", self.state()[1])
        self.assertEqual(self.remote.removed, [])
        self.assertEqual(
            ImportedDevice.objects.get(pk=self.device.pk).recovery, "pending"
        )

    def test_lost_answer(self, later):
        from .sources.base import NotFound

        from .sources.base import NoAnswer

        self.remote.answer_error = NoAnswer("/agents/AGENT1/: ReadTimeout")
        self.assertEqual(self.step()[0], "waiting_there")
        self.assertTrue(ImportedDevice.objects.get(pk=self.device.pk).remove_tried_at)
        self.remote.detail_error = NotFound("404")
        self.assertEqual(self.step()[0], "removed")
        self.assertEqual(
            self.state(),
            ("removed", f"{self.removal.GONE}, its answer was lost or unclear"),
        )
        self.assertEqual(
            ImportedDevice.objects.get(pk=self.device.pk).recovery, "pending"
        )
        self.assertEqual(len(self.remote.removed), 1)

    def test_lost_answer_linux_and_late(self, later):
        from .sources.base import NotFound

        type(self.agent).objects.filter(pk=self.agent.pk).update(
            plat="linux", wmi_detail={"serialnumber": "VMW-1", "local_ips": []}
        )
        self.remote.detail = {
            **self.remote.detail,
            "plat": "linux",
            "wmi_detail": {"serialnumber": "VMW-1"},
        }
        # the call went through, recording it failed
        with patch.object(self.removal, "_audit", side_effect=RuntimeError):
            self.assertEqual(self.step()[0], "waiting_there")
        self.assertEqual(len(self.remote.removed), 1)
        # past the 7 days a tried device is still asked about
        ImportedDevice.objects.filter(pk=self.device.pk).update(
            remove_requested_at=djangotime.now() - djangotime.timedelta(days=8)
        )
        self.remote.detail_error = NotFound("404")
        self.assertEqual(self.step()[0], "removed")
        self.assertEqual(
            ImportedDevice.objects.get(pk=self.device.pk).recovery, "pending"
        )
        self.assertEqual(len(self.remote.removed), 1)

    def test_filler_serials_prove_nothing(self, later):
        Agent = type(self.agent)
        device = ImportedDevice.objects.get(pk=self.device.pk)
        for serial in (
            "1234",
            "AAAAAAAA",
            "To Be Filled By O.E.M.",
            " Default string ",
            "0123456789",
            "Not Defined",
            "Not Provided",
            "System Product Name",
            "1234567890",
            "0000-0000-0000",
        ):
            with self.subTest(serial):
                Agent.objects.filter(pk=self.agent.pk).update(
                    wmi_detail=_wmi(serial, ["172.17.9.121", "172.17.9.6"])
                )
                agent = Agent.objects.get(pk=self.agent.pk)
                detail = {
                    **self.remote.detail,
                    "wmi_detail": _wmi(serial, []),
                    "public_ip": "198.51.100.1",
                }
                self.assertIn(
                    "not proven", self.removal.same_machine(detail, agent, device)
                )
                # the addresses still can
                detail["public_ip"] = "203.0.113.10"
                self.assertEqual(self.removal.same_machine(detail, agent, device), "")

    def test_hand_installed_device(self, later):
        ImportedDevice.objects.filter(pk=self.device.pk).update(sent_at=None)
        self.assertEqual(self.step()[0], "waiting_here")
        self.assertEqual(
            self.state()[1], "no check-in here since the removal was requested"
        )
        type(self.agent).objects.filter(pk=self.agent.pk).update(
            last_seen=djangotime.now()
        )
        self.assertEqual(self.step()[0], "removed")

    def test_recovery_outcome(self, later):
        from .tasks import recover_task

        with patch("agents.models.Agent.nats_cmd", return_value="ok") as cmd:
            # a task queued by an older release holds no claim: nothing is sent
            self.assertEqual(recover_task(self.device.pk), "unclaimed")
            cmd.assert_not_called()
            ImportedDevice.objects.filter(pk=self.device.pk).update(recovery="pending")
            self.claimed_ago(seconds=1)
            self.assertEqual(recover_task(self.device.pk), "ok")
        self.assertEqual(
            cmd.call_args.args[0], {"func": "recover", "payload": {"mode": "mesh"}}
        )
        self.claimed_ago(seconds=1)
        with patch("agents.models.Agent.nats_cmd", return_value="timeout"):
            recover_task(self.device.pk)
        self.assertEqual(
            ImportedDevice.objects.get(pk=self.device.pk).recovery, "failed: timeout"
        )

    def test_task_and_new_import_keep_the_state(self, later):
        from ulrmm.celery import app

        beat = {v["task"] for v in app.conf.beat_schedule.values()}
        self.assertIn("importers.tasks.remove_task", beat)
        with patch("importers.tasks.for_source", return_value=self.remote):
            from .tasks import remove_task

            self.assertEqual(remove_task(), "ok")
        self.assertEqual(self.state()[0], "removed")
        # the other server dropped the device; a new import keeps the row
        self.src.snapshot = validate({"devices": []})
        self.src.save()
        engine.run(self.src, ["devices"])
        self.assertEqual(self.state()[0], "removed")

    def test_error_after_the_days_ends_a_tried_device(self, later):
        now = djangotime.now()
        ImportedDevice.objects.filter(pk=self.device.pk).update(
            remove_state="waiting_there",
            remove_requested_at=now - djangotime.timedelta(days=8),
            remove_tried_at=now - djangotime.timedelta(days=1),
        )
        self.remote.detail_error = ValueError("odd")
        self.assertEqual(self.step()[0], "not_removed")
        self.assertEqual(self.state()[1], "unexpected error: ValueError")

    def test_an_error_answer_is_no_try(self, later):
        from .sources.base import NotFound

        self.remote.answer_error = SourceError("/agents/AGENT1/ answered 400")
        self.assertEqual(self.step()[0], "waiting_there")
        self.assertIsNone(ImportedDevice.objects.get(pk=self.device.pk).remove_tried_at)
        self.removal.withdraw(self.src, [self.device.pk], "alice")
        # deleted over there by hand, then asked again
        self.remote.detail_error = NotFound("404")
        self.removal.request(self.src, [self.device.pk], "john")
        self.assertEqual(self.step()[0], "not_removed")
        self.assertEqual(self.state()[1], self.removal.GONE)

    def test_a_lost_answer_survives_withdraw_and_request(self, later):
        from .sources.base import NoAnswer, NotFound

        self.remote.answer_error = NoAnswer("/agents/AGENT1/: ReadTimeout")
        self.assertEqual(self.step()[0], "waiting_there")
        self.removal.withdraw(self.src, [self.device.pk], "alice")
        self.removal.request(self.src, [self.device.pk], "john")
        self.remote.detail_error = NotFound("404")
        self.assertEqual(self.step()[0], "removed")
        self.assertEqual(self.recovery()[0], "pending")

    def test_addresses_spare_the_serial_scan(self, later):
        device = ImportedDevice.objects.get(pk=self.device.pk)
        with patch.object(self.removal, "_serial_unique") as unique:
            self.assertEqual(
                self.removal.same_machine(self.remote.detail, self.agent, device), ""
            )
        unique.assert_not_called()

    def test_one_failing_device_keeps_the_round(self, later):
        from .tasks import remove_task

        ImportedDevice.objects.create(
            source=self.src,
            ref="AGENT2",
            hostname="ws02",
            remove_state="waiting_here",
            remove_requested_at=djangotime.now(),
        )
        with patch("importers.tasks.for_source", return_value=self.remote):
            with patch.object(
                self.removal, "step", side_effect=[RuntimeError("x"), "removed"]
            ) as step:
                self.assertEqual(remove_task(), "ok")
        self.assertEqual(step.call_count, 2)


@override_settings(CACHES=LOCMEM_CACHE)
class TestRemovalViews(ULRMMTestCase):
    def setUp(self):
        cache.clear()
        self.authenticate()
        self.setup_coresettings()
        self.john.totp_key = pyotp.random_base32()
        self.john.save(update_fields=["totp_key"])
        self.totp = pyotp.TOTP(self.john.totp_key)
        self.src = _source()
        engine.run(self.src, ["custom_fields", "clients", "devices"])
        self.ids = list(ImportedDevice.objects.values_list("pk", flat=True))

    def requested(self) -> int:
        return ImportedDevice.objects.exclude(remove_requested_at=None).count()

    def test_switch_rows_and_withdraw(self):
        url = f"{BASE}/{self.src.pk}"
        with patch("importers.views.migrate_task.delay") as delay:
            r = self.client.post(
                f"{url}/migrate/", {"devices": self.ids}, format="json"
            )
            self.assertEqual(r.data["remove_requested"], 0, "off by default")
            r = self.client.post(
                f"{url}/migrate/",
                {"devices": self.ids, "remove_old": "yes"},
                format="json",
            )
            self.assertEqual(r.status_code, 400)
            for bad in ({}, {"totp_code": wrong_code(self.totp)}):
                body = {"devices": self.ids, "remove_old": True, **bad}
                r = self.client.post(f"{url}/migrate/", body, format="json")
                self.assertEqual((r.status_code, r.data), (400, DELETE_NEEDS_TOTP))
            self.assertEqual(delay.call_count, 1, "no installer without the code")
            self.assertEqual(self.requested(), 0)
            code = self.totp.now()
            r = self.client.post(
                f"{url}/migrate/",
                {"devices": self.ids, "remove_old": True, "totp_code": code},
                format="json",
            )
            self.assertEqual(r.status_code, 202)
            again = self.client.post(
                f"{url}/migrate/",
                {"devices": self.ids, "remove_old": True, "totp_code": code},
                format="json",
            )
            self.assertEqual(again.status_code, 400, "a code works once")
        self.assertEqual(r.data["remove_requested"], 4)
        self.assertEqual(delay.call_count, 2)
        entry = AuditLog.objects.get(message__contains="asked to remove")
        self.assertEqual(
            (entry.username, len(entry.after_value["devices"])), ("john", 4)
        )
        r = self.client.get(f"{url}/devices/")
        row = r.data[0]
        self.assertEqual(row["remove_state"], "waiting_here")
        for key in ("remove_requested_at", "remove_at", "remove_reason", "recovery"):
            self.assertIn(key, row)
        r = self.client.get(f"{BASE}/")
        self.assertTrue(r.data[0]["removes_agent"])

        r = self.client.post(
            f"{url}/withdraw/", {"devices": self.ids[:1]}, format="json"
        )
        self.assertEqual(r.data, {"withdrawn": 1, "in_flight": 0})
        r = self.client.post(f"{url}/withdraw/", {"devices": "x"}, format="json")
        self.assertEqual(r.status_code, 400)

    @patch("importers.views.migrate_task.delay")
    def test_busy_source_refuses_before_the_code(self, delay):
        url = f"{BASE}/{self.src.pk}/migrate/"
        code = self.totp.now()
        body = {"devices": self.ids, "remove_old": True, "totp_code": code}
        cache.add(lock_id(self.src.pk), "someone")
        r = self.client.post(url, body, format="json")
        self.assertEqual(r.status_code, 409)
        self.assertEqual(self.requested(), 0)
        delay.assert_not_called()
        cache.delete(lock_id(self.src.pk))
        r = self.client.post(url, body, format="json")
        self.assertEqual(r.status_code, 202, "the code was not used up")
        self.assertEqual(self.requested(), 4)

    @patch("importers.views.migrate_task.delay")
    def test_remove_without_installer(self, delay):
        url = f"{BASE}/{self.src.pk}/remove/"
        ninja = baker.make(ImportSource, kind="ninjaone", name="n", url="https://n")
        code = self.totp.now()
        r = self.client.post(
            f"{BASE}/{ninja.pk}/remove/",
            {"devices": self.ids, "totp_code": code},
            format="json",
        )
        self.assertEqual(r.status_code, 400)
        r = self.client.post(url, {"devices": "x", "totp_code": code}, format="json")
        self.assertEqual(r.status_code, 400)
        for bad in ({}, {"totp_code": wrong_code(self.totp)}):
            r = self.client.post(url, {"devices": self.ids, **bad}, format="json")
            self.assertEqual((r.status_code, r.data), (400, DELETE_NEEDS_TOTP))
        self.assertEqual(self.requested(), 0)

        # the refusals before did not use up the code
        r = self.client.post(
            url, {"devices": self.ids[:2], "totp_code": code}, format="json"
        )
        self.assertEqual(r.data, {"remove_requested": 2})
        delay.assert_not_called()
        self.assertEqual(self.requested(), 2)
        entry = AuditLog.objects.get(message__contains="asked to remove")
        self.assertEqual(
            (entry.username, len(entry.after_value["devices"])), ("john", 2)
        )
        self.assertEqual(
            set(
                ImportedDevice.objects.filter(pk__in=self.ids[:2]).values_list(
                    "remove_state", flat=True
                )
            ),
            {"waiting_here"},
        )

    def test_superusers_only_and_other_sources(self):
        ninja = baker.make(ImportSource, kind="ninjaone", name="n", url="https://n")
        r = self.client.post(
            f"{BASE}/{ninja.pk}/migrate/",
            {"devices": [1], "remove_old": True, "totp_code": self.totp.now()},
            format="json",
        )
        self.assertEqual(r.status_code, 400)
        user = self.create_user_with_roles(["can_uninstall_agents"])
        self.client.force_authenticate(user=user)
        for path in ("migrate", "remove", "withdraw"):
            self.check_not_authorized(
                "post", f"{BASE}/{self.src.pk}/{path}/", {"devices": self.ids}
            )
        self.assertFalse(ImportedDevice.objects.exclude(remove_state="").exists())
