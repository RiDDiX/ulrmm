# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import datetime as dt
import importlib
import re
from unittest.mock import patch

from django.apps import apps
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone as djangotime
from model_bakery import baker

from imaging.models import DeviceBackupState, Image, Profile, RestoreTest
from laps.models import LapsState
from reporting import evidence
from reporting.models import ReportHistory, ReportTemplate
from reporting.utils import (
    generate_html,
    prep_variables_for_template,
    run_report,
    run_scheduled_report,
)
from ulrmm.test import ULRMMTestCase
from winupdate.posix import parse_packages_output
from winupdate.tasks import _import_updates

NAME = "Client evidence report"
OWN_SECTIONS = ("encryption", "laps", "backups")
FLAGS = [evidence.SECTIONS[key] for key in OWN_SECTIONS]
WINDOWS_HEALTH = {
    "v": 1,
    "av": [{"name": "ESET", "enabled": True, "up_to_date": True, "src": "wsc"}],
    "defender": {"mode": "Not running"},
    "firewall": {"enabled": True},
}


def ago(**kwargs) -> dt.datetime:
    return djangotime.now() - dt.timedelta(**kwargs)


class EvidenceTestCase(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_coresettings()
        self.coresettings.default_time_zone = "UTC"
        self.coresettings.save()
        self.setup_base_instance()
        self.template = ReportTemplate.objects.get(name=NAME)

    def agent(self, site=None, health=None, **kwargs):
        kwargs.setdefault("last_seen", djangotime.now())
        kwargs.setdefault("plat", "windows")
        kwargs.setdefault("needs_reboot", False)
        ts = int(djangotime.now().timestamp())
        wmi = {"health": {**WINDOWS_HEALTH, "ts": ts, **(health or {})}}
        wmi.update(kwargs.pop("wmi", {}))
        return baker.make(
            "agents.Agent", site=site or self.site1, wmi_detail=wmi, **kwargs
        )

    def scanned(self, agent, at=None):
        baker.make("patches.PatchHostState", agent=agent, scanned_at=at or ago(hours=1))

    def update(self, agent, **kwargs):
        kwargs = {"severity": "", "action": "nothing", **kwargs}
        kwargs.setdefault("guid", "{x}")
        return baker.make("winupdate.WinUpdate", agent=agent, **kwargs)

    def encrypted(self, agent, *volumes, **kwargs):
        kwargs.setdefault("collected_at", ago(hours=2))
        baker.make(
            "encryption.EncryptionState", agent=agent, volumes=list(volumes), **kwargs
        )

    def point(self, agent, **kwargs):
        created = kwargs.pop("created_at", None)
        kwargs = {
            "status": "verified",
            "client": agent.site.client,
            "snapshot_at": ago(days=1),
            "verified_at": ago(hours=20),
            **kwargs,
        }
        image = baker.make(Image, agent=agent, **kwargs)
        if created:
            Image.objects.filter(pk=image.pk).update(created_at=created)
        return image

    def boot(self, agent, result, **finished):
        at = ago(**finished)
        return baker.make(
            RestoreTest,
            agent=agent,
            client=agent.site.client,
            result=result,
            started_at=at,
            finished_at=at,
            point_at=at,
        )

    def data(self, user=None, client=None, **options):
        return evidence.client_evidence(
            options, client or self.company1, user or self.john
        )

    def facts(self, agent, section, **kwargs):
        name = agent.display_name or agent.hostname
        devices = self.data(**kwargs)["devices"]
        return next(d for d in devices if d["name"] == name)[section]

    def check(self, agent, section, status, *codes, **kwargs):
        facts = self.facts(agent, section, **kwargs)
        self.assertEqual((facts["status"], facts["codes"]), (status, list(codes)))
        return facts

    def user(self, *flags, clients=(), sites=()):
        user = self.create_user_with_roles(["can_view_reports", *flags])
        user.role.can_view_clients.set(clients)
        user.role.can_view_sites.set(sites)
        return user

    def render(self, user=None, client=None, format="html"):
        client = client or self.company1
        return run_report(
            self.template, {"client": client.pk}, format, user or self.john
        )


class TestSource(EvidenceTestCase):
    def variables(self, text, dependencies=None):
        return prep_variables_for_template(
            f"data_sources:\n  a: {text}", dependencies, user=self.john
        )

    def test_refused_queries(self):
        client = {"client": self.company1.pk}
        for text, dependencies, message in (
            ("{builtin: client_evidence}", {}, "Select a client"),
            ("{builtin: other}", client, "Unknown built-in data source"),
            ("{builtin: client_evidence, model: agent}", client, "either model or"),
            ("{builtin: client_evidence, csv: true}", client, "no option csv"),
            ("{builtin: client_evidence, stale_days: 0}", client, "whole number"),
            ("{builtin: client_evidence, stale_days: true}", client, "whole number"),
            ("{builtin: client_evidence, stale_days: 3651}", client, "whole number"),
            ("{builtin: client_evidence, backup_days: '7'}", client, "whole number"),
            ("{builtin: client_evidence, timezone: Mars/Base}", client, "time zone"),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(Exception, message):
                self.variables(text, dependencies)

    def test_timezone_changes_times(self):
        agent = self.agent()
        at = dt.datetime.now(dt.timezone.utc).replace(hour=0, minute=30)
        self.scanned(agent, at - dt.timedelta(days=1))
        utc = self.facts(agent, "patches")["at"]
        tokyo = self.facts(agent, "patches", timezone="Asia/Tokyo")["at"]
        self.assertTrue(utc.endswith("00:30"))
        self.assertTrue(tokyo.endswith("09:30"))
        self.assertEqual(self.data(timezone="Asia/Tokyo")["timezone"], "Asia/Tokyo")

    @override_settings(REPORTING_MAX_ROWS=2)
    def test_too_many_devices_is_an_error(self):
        for _ in range(2):
            self.agent()
        self.assertEqual(self.data()["total"], 2)
        self.agent()
        with self.assertRaisesRegex(ValueError, "more than 2 devices"):
            self.data()

    def test_query_count_is_constant(self):
        def fill(count):
            for _ in range(count):
                agent = self.agent()
                self.scanned(agent)
                self.update(agent, severity="Critical")
                self.encrypted(agent)
                self.point(agent)
                baker.make(Profile, agent=agent, effective={"restore_test_days": 7})
                self.boot(agent, "passed", days=1)
            user = self.user(*FLAGS, sites=[self.site1])
            with CaptureQueriesContext(connection) as queries:
                self.data(user)
            return len(queries)

        few = fill(3)
        self.assertEqual(fill(57), few)
        self.assertLessEqual(few, 20)


class TestScope(EvidenceTestCase):
    def names(self, data):
        return {device["name"] for device in data["devices"]}

    def test_other_clients_devices_never_appear(self):
        self.agent(hostname="ours")
        self.agent(self.site3, hostname="theirs")
        data = self.data()
        self.assertEqual(self.names(data), {"ours"})
        self.assertEqual(data["total"], 1)
        html, error, _ = self.render()
        self.assertIsNone(error)
        self.assertNotIn("theirs", html)
        self.assertNotIn(self.company2.name, html)

    def test_role_scope(self):
        self.agent(hostname="one")
        self.agent(self.site2, hostname="two")
        everything = self.data(self.user())
        self.assertFalse(everything["limited"])
        self.assertEqual(self.names(everything), {"one", "two"})

        by_client = self.data(self.user(clients=[self.company1]))
        self.assertFalse(by_client["limited"])
        self.assertEqual(self.names(by_client), {"one", "two"})

        user = self.user(sites=[self.site2])
        by_site = self.data(user)
        self.assertTrue(by_site["limited"])
        self.assertEqual(self.names(by_site), {"two"})
        self.assertEqual([s["name"] for s in by_site["sites"]], [self.site2.name])
        html, _, _ = self.render(user)
        self.assertIn("covers only the sites", html)
        self.assertNotIn(self.site1.name, html)

    def test_client_outside_the_role_is_not_found(self):
        self.agent(hostname="ours")
        output, error, history = self.render(self.user(clients=[self.company2]))
        self.assertIsNone(output)
        self.assertIn("does not exist", error)
        self.assertEqual(history.report_data, "")

    def test_user_without_a_role_sees_nothing(self):
        self.agent()
        user = baker.make("accounts.User", is_active=True)
        self.assertEqual(self.data(user)["total"], 0)
        self.assertIn("does not exist", self.render(user)[1])

    def test_section_without_permission_has_no_numbers(self):
        agent = self.agent()
        self.encrypted(agent)
        self.point(agent, suspicious_at=ago(days=1))
        baker.make("laps.LapsPolicy", site=None, enabled=True)
        for key in OWN_SECTIONS:
            others = [flag for flag in FLAGS if flag != evidence.SECTIONS[key]]
            data = self.data(self.user(*others))
            with self.subTest(section=key):
                section = next(s for s in data["sections"] if s["key"] == key)
                self.assertEqual(section["permitted"], False)
                self.assertEqual(section["counts"], {})
                self.assertEqual(section["exceptions"], [])
                self.assertEqual(
                    data["devices"][0][key],
                    {"status": "not_permitted", "codes": [], "at": "", "detail": ""},
                )
                for other in OWN_SECTIONS:
                    if other != key:
                        self.assertNotEqual(
                            data["devices"][0][other]["status"], "not_permitted"
                        )
        html, _, _ = self.render(self.user())
        # five sections: three times in the summary and in their own part
        self.assertEqual(html.count("Not included:"), 6)


class TestSchedule(EvidenceTestCase):
    def setUp(self):
        super().setUp()
        self.agent(hostname="one")
        self.agent(self.site2, hostname="two")
        self.owner = self.user("can_manage_reports", sites=[self.site2])
        self.schedule = baker.make(
            "reporting.ReportSchedule",
            report_template=self.template,
            format="html",
            dependencies={"client": self.company1.pk},
            email_recipients=["a@example.com"],
            owner=self.owner,
        )
        self.mail = patch("reporting.tasks.email_report.delay").start()
        self.addCleanup(patch.stopall)

    def assertOwnersView(self, history):
        self.assertIn(">two<", history.report_data)
        self.assertNotIn(">one<", history.report_data)
        self.assertEqual(history.report_data.count("Not included:"), 6)

    def test_uses_the_owners_scope(self):
        history, error = run_scheduled_report(self.schedule)
        self.assertIsNone(error)
        self.assertOwnersView(history)
        self.assertEqual(history.schedule, self.schedule)
        self.mail.assert_called_once()

    def test_a_schedule_without_an_owner_fails_and_sends_nothing(self):
        self.owner.delete()
        self.schedule.refresh_from_db()
        history, error = run_scheduled_report(self.schedule)
        self.assertIn("no owner", error)
        self.assertEqual(history.report_data, "")
        self.mail.assert_not_called()

    def test_a_disabled_owner_sends_nothing(self):
        self.owner.is_active = False
        self.owner.save()
        history, error = run_scheduled_report(self.schedule)
        self.assertIn("disabled", error)
        self.assertEqual(history.report_data, "")
        self.mail.assert_not_called()

    def test_run_now_by_a_superuser_equals_the_planned_run(self):
        r = self.client.post(f"/reporting/schedules/{self.schedule.pk}/run/")
        self.assertEqual(r.status_code, 200)
        history = ReportHistory.objects.get()
        self.assertOwnersView(history)
        self.assertEqual(history.schedule, self.schedule)
        self.assertEqual((history.run_by, history.user), ("john", self.john))

    def test_run_now_by_another_role_stays_out_of_the_owners_history(self):
        other = self.user("can_manage_reports", *FLAGS)
        self.client.force_authenticate(other)
        r = self.client.post(f"/reporting/schedules/{self.schedule.pk}/run/")
        self.assertEqual(r.status_code, 200)
        history = ReportHistory.objects.get()
        self.assertIn(">one<", history.report_data)
        self.assertIsNone(history.schedule)
        self.assertEqual(history.user, other)

        self.client.force_authenticate(self.owner)
        self.assertEqual(self.client.get("/reporting/history/").data, [])

        r = self.client.post(f"/reporting/schedules/{self.schedule.pk}/run/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(ReportHistory.objects.last().schedule, self.schedule)


class TestFacts(EvidenceTestCase):
    def setUp(self):
        super().setUp()
        self.laps = baker.make(
            "laps.LapsPolicy", site=None, enabled=True, account="adm", rotate_days=30
        )

    def test_a_device_that_never_reported_is_unknown_everywhere(self):
        agent = self.agent(last_seen=None)
        self.scanned(agent)
        self.point(agent)
        data = self.data()
        self.assertEqual(data["never_reported"], 1)
        for section in data["sections"]:
            self.assertEqual(section["counts"]["unknown"], 1)
            self.assertEqual(section["exceptions"][0]["codes"], ["never_reported"])

    def test_no_recent_contact_is_unknown_everywhere(self):
        agent = self.agent(last_seen=ago(days=15))
        self.scanned(agent)
        self.point(agent)
        for section in evidence.SECTIONS:
            self.check(agent, section, "unknown", "outdated")
        self.check(agent, "patches", "ok", stale_days=16)

    def test_outdated_facts_are_unknown(self):
        old = ago(days=15)
        agent = self.agent(health={"ts": int(old.timestamp())})
        self.scanned(agent, old)
        self.encrypted(agent, collected_at=old)
        for section in ("patches", "encryption", "protection"):
            facts = self.check(agent, section, "unknown", "outdated")
            self.assertEqual(facts["at"], old.strftime("%Y-%m-%d %H:%M"))

    def test_broken_health_reports_are_not_ok(self):
        tomorrow = int(ago(days=-2).timestamp())
        for ts in (tomorrow, 0, -5, True, "1", 1.5, None, 10**30):
            with self.subTest(ts=ts):
                agent = self.agent(health={"ts": ts})
                self.check(agent, "protection", "unknown", "no_data")
        for wmi in ({"health": "x"}, {"health": None}, {"health": []}):
            with self.subTest(wmi=wmi):
                agent = self.agent(wmi=wmi)
                self.check(agent, "protection", "unknown", "no_data")
        agent = self.agent(health={"av": 5})
        self.check(agent, "protection", "unknown", "not_confirmed")
        agent = self.agent()
        type(agent).objects.filter(pk=agent.pk).update(wmi_detail=None)
        self.check(agent, "protection", "unknown", "no_data")

    def test_counts_add_up(self):
        for i in range(4):
            agent = self.agent(plat=("windows", "linux", "darwin", "freebsd")[i])
            if i % 2:
                self.scanned(agent)
                self.point(agent)
        data = self.data()
        for section in data["sections"]:
            self.assertEqual(sum(section["counts"].values()), data["total"])
            self.assertEqual(
                len(section["exceptions"]),
                section["counts"]["problem"] + section["counts"]["unknown"],
            )

    # patches

    def test_patches(self):
        agent = self.agent()
        self.check(agent, "patches", "unknown", "no_data")
        self.scanned(agent)
        self.check(agent, "patches", "ok")

        self.update(agent, severity="Critical", action="ignore")
        self.update(agent, severity="Critical", is_driver=True)
        self.update(agent, severity="Critical", installed=True)
        self.update(agent, severity="Moderate", categories=["Security Updates"])
        self.update(agent, severity=None, categories=["Update Rollups"])
        facts = self.check(agent, "patches", "ok")
        self.assertEqual((facts["other"], facts["ignored"]), (2, 1))

        self.update(agent, severity="Critical")
        self.update(agent, severity="Important", result="failed")
        facts = self.check(
            agent, "patches", "problem", "open_updates", "failed_updates"
        )
        self.assertEqual((facts["critical"], facts["important"]), (1, 1))
        self.assertEqual((facts["other"], facts["failed"]), (2, 1))

    def test_pending_restart(self):
        agent = self.agent(needs_reboot=True)
        self.scanned(agent)
        self.check(agent, "patches", "problem", "restart_pending")

    def test_security_update_without_a_severity(self):
        for severity in ("", None, "Unspecified"):
            with self.subTest(severity=severity):
                agent = self.agent()
                self.scanned(agent)
                self.update(
                    agent, severity=severity, categories=["Tools", "Security Updates"]
                )
                facts = self.check(agent, "patches", "problem", "open_updates")
                self.assertEqual((facts["security"], facts["other"]), (1, 0))

    def test_managers_without_a_rating(self):
        for manager in ("pacman", "apk", "snap", "flatpak", "brew", "brew-cask", "pkg"):
            with self.subTest(manager=manager):
                agent = self.agent(plat="linux")
                self.scanned(agent)
                self.update(agent, guid=f"{manager}:linux:x86_64:7.1")
                facts = self.check(agent, "patches", "unknown", "not_rated")
                self.assertEqual(facts["other"], 1)
        agent = self.agent(plat="linux")
        self.scanned(agent)
        self.update(agent, guid="apt:vim:amd64:9")
        self.check(agent, "patches", "ok")

    def test_dnf_repository_without_advisories(self):
        for manager in ("dnf", "yum"):
            for category, advisory, status, codes in (
                ([], [], "unknown", ["not_rated"]),
                (["bugfix"], ["RHBA-1"], "ok", []),
                # an advisory of the type newpackage
                ([], ["FEDORA-1"], "ok", []),
            ):
                with self.subTest(manager=manager, category=category):
                    agent = self.agent(plat="linux")
                    self.scanned(agent)
                    guid = f"{manager}:kernel:x86_64:5.14"
                    self.update(
                        agent, guid=guid, categories=category, kb_article_ids=advisory
                    )
                    self.check(agent, "patches", status, *codes)

    def test_security_advisory_without_a_severity(self):
        for severity, category, status, security, other in (
            ("Low", "security-unrated", "problem", 1, 0),
            ("Moderate", "security-unrated", "problem", 1, 0),
            ("Important", "security-unrated", "problem", 0, 0),
            ("Low", "security", "ok", 0, 1),
        ):
            with self.subTest(severity=severity, category=category):
                line = (
                    f"U\tdnf\tfoo\tx86_64\t1\t2-1\t{severity}\t{category}\tFEDORA-1\t"
                )
                parsed = parse_packages_output(f"{line}\nR\t0\n")
                agent = self.agent(plat="linux")
                _import_updates(agent, parsed)
                codes = ["open_updates"] if status == "problem" else []
                facts = self.check(agent, "patches", status, *codes)
                self.assertEqual((facts["security"], facts["other"]), (security, other))

    def test_truenas_is_managed_elsewhere(self):
        agent = self.agent(plat="linux", wmi={"appliance": {"name": "TrueNAS"}})
        self.scanned(agent)
        self.check(agent, "patches", "unknown", "managed_elsewhere")
        for odd in ("TrueNAS", {"name": ["x"]}, {}):
            agent = self.agent(plat="linux", wmi={"appliance": odd})
            self.scanned(agent)
            self.check(agent, "patches", "ok")

    # encryption

    def volume(self, volume="C:", protection="on", percent=100, kind="bitlocker", **kw):
        return {
            "volume": volume,
            "kind": kind,
            "protection": protection,
            "percent": percent,
            **kw,
        }

    def test_bitlocker(self):
        on, off = self.volume(), self.volume("D:", "off", 0)
        half = self.volume("E:", percent=57)
        suspended = self.volume("F:", "off", 100)
        for volumes, status, codes, detail in (
            ([on], "ok", [], ""),
            ([on, off], "problem", ["not_encrypted"], "D:"),
            ([on, half], "unknown", ["not_confirmed"], "E:"),
            ([on, self.volume("G:", "unknown")], "unknown", ["not_confirmed"], "G:"),
            ([on, suspended], "problem", ["protection_suspended"], "F:"),
            ([half, off], "problem", ["not_confirmed", "not_encrypted"], "E:, D:"),
            ([], "unknown", ["not_confirmed"], ""),
        ):
            with self.subTest(volumes=volumes):
                agent = self.agent()
                self.encrypted(agent, *volumes)
                facts = self.check(agent, "encryption", status, *codes)
                self.assertEqual(facts["detail"], detail)

    def test_encryption_never_or_not_read(self):
        agent = self.agent()
        self.check(agent, "encryption", "unknown", "no_data")
        self.encrypted(agent, collected_at=None, error="BitLocker is not available")
        facts = self.check(agent, "encryption", "unknown", "read_failed")
        self.assertEqual(facts["detail"], "")
        self.check(self.agent(plat="freebsd"), "encryption", "unknown", "not_supported")

    def test_key_stored(self):
        agent = self.agent()
        self.encrypted(agent, self.volume(), self.volume("D:"))
        key = {"agent": agent, "kind": "bitlocker"}
        baker.make("encryption.RecoveryKey", volume="C:", protector_id="1", **key)
        old = baker.make(
            "encryption.RecoveryKey",
            volume="D:",
            protector_id="2",
            status="stale",
            **key,
        )
        self.assertIs(self.check(agent, "encryption", "ok")["key_stored"], False)
        old.status = "active"
        old.save()
        self.assertIs(self.check(agent, "encryption", "ok")["key_stored"], True)

    def test_filevault(self):
        for on, status, codes in (
            (True, "ok", []),
            (False, "problem", ["not_encrypted"]),
        ):
            with self.subTest(on=on):
                # from the health report, then from a fresh reading
                agent = self.agent(
                    plat="darwin", health={"platform": {"filevault": on}}
                )
                facts = self.check(agent, "encryption", status, *codes)
                self.assertNotEqual(facts["at"], "")
                self.encrypted(agent, self.volume("/", kind="filevault"))
                self.check(agent, "encryption", "ok")
        agent = self.agent(plat="darwin", health={"platform": {"filevault": "yes"}})
        self.check(agent, "encryption", "unknown", "no_data")
        agent = self.agent(
            plat="darwin",
            health={
                "platform": {"filevault": True},
                "ts": int(ago(days=20).timestamp()),
            },
        )
        self.check(agent, "encryption", "unknown", "no_data")

    def test_luks(self):
        def luks(mount):
            return self.volume("/dev/sda3", percent=None, kind="luks", mount=mount)

        for volumes, status, codes in (
            ([luks("/home"), luks("/")], "ok", []),
            ([luks("[SWAP]")], "unknown", ["root_not_confirmed"]),
            ([], "problem", ["not_encrypted"]),
        ):
            with self.subTest(volumes=volumes):
                agent = self.agent(plat="linux")
                self.encrypted(agent, *volumes)
                facts = self.check(agent, "encryption", status, *codes)
                self.assertIsNone(facts["key_stored"])

    # antivirus and firewall

    def test_protection(self):
        defender = {"mode": "Normal", "av": True, "rtp": True, "sig_age_days": 9}
        for health, status, codes, text in (
            ({}, "ok", [], "antivirus ESET"),
            ({"firewall": {"enabled": False}}, "problem", ["protection"], "firewall"),
            (
                {"av": [], "defender": defender},
                "problem",
                ["protection"],
                "Defender signatures 9 days old",
            ),
            (
                {"av": [], "defender": None},
                "unknown",
                ["not_confirmed"],
                "no Security Center",
            ),
            (
                {"av": [], "defender": {**defender, "sig_age_days": None}},
                "unknown",
                ["not_confirmed"],
                "Defender signature age unknown",
            ),
            ({"firewall": {}}, "unknown", ["not_confirmed"], "firewall state unknown"),
            (
                {"firewall": {"enabled": False}, "errors": ["security center"]},
                "problem",
                ["protection", "not_confirmed"],
                "firewall off; not read: security center",
            ),
        ):
            with self.subTest(health=health):
                agent = self.agent(health=health)
                facts = self.check(agent, "protection", status, *codes)
                self.assertIn(text, facts["detail"])
        agent = self.agent(health={"av": [], "defender": defender})
        self.check(agent, "protection", "ok", signature_days=9)

    def test_linux_is_not_assessed(self):
        for plat in ("linux", "freebsd"):
            agent = self.agent(plat=plat)
            facts = self.check(agent, "protection", "unknown", "not_assessed")
            self.assertIn("not alerted", facts["detail"])

    # local administrator password

    def rotated(self, agent, **kwargs):
        kwargs = {
            "account": "adm",
            "last_rotation": ago(days=3),
            "credential": baker.make("vault.Credential", client=self.company1),
            **kwargs,
        }
        return baker.make(LapsState, agent=agent, **kwargs)

    def test_laps(self):
        for state, status, codes in (
            ({}, "ok", []),
            ({"last_rotation": ago(days=36)}, "ok", []),
            ({"last_rotation": ago(days=38)}, "problem", ["rotation_overdue"]),
            ({"credential": None}, "problem", ["not_escrowed"]),
            ({"account": "old"}, "problem", ["account_changed"]),
            ({"last_error": "secret text"}, "problem", ["rotation_failed"]),
            (
                {"last_rotation": None, "last_error": "x"},
                "problem",
                ["never_rotated", "rotation_failed"],
            ),
        ):
            with self.subTest(state=state):
                agent = self.agent()
                self.rotated(agent, **state)
                facts = self.check(agent, "laps", status, *codes)
                self.assertEqual(facts["detail"], "")
        self.check(self.agent(), "laps", "problem", "never_rotated")
        self.check(self.agent(plat="freebsd"), "laps", "unknown", "not_supported")

    def test_laps_site_policy_wins(self):
        agent = self.agent()
        site = baker.make("laps.LapsPolicy", site=self.site1, enabled=False)
        self.check(agent, "laps", "not_used", "not_set_up")
        site.enabled = True
        site.save()
        self.laps.enabled = False
        self.laps.save()
        self.check(agent, "laps", "problem", "never_rotated")
        self.check(self.agent(self.site2), "laps", "not_used", "not_set_up")

    # backups

    def test_backups(self):
        agent = self.agent()
        self.check(agent, "backups", "not_used", "not_set_up")
        profile = baker.make(
            Profile, agent=agent, effective={"schedule": {"kind": "none"}}
        )
        self.check(agent, "backups", "not_used", "not_set_up")
        profile.effective = {"schedule": {"kind": "daily"}}
        profile.save()
        self.check(agent, "backups", "problem", "no_verified_backup")

        self.point(agent, status="failed")
        self.point(agent, delete_after=ago(days=-1))
        self.check(agent, "backups", "problem", "no_verified_backup")

        self.point(agent, snapshot_at=ago(days=8))
        self.check(agent, "backups", "problem", "backup_old")
        self.point(agent, locked_until=ago(days=-20))
        facts = self.check(agent, "backups", "ok")
        self.assertEqual(facts["points"], 2)
        self.assertNotEqual(facts["verified_at"], "")
        self.assertNotEqual(facts["locked_until"], "")
        self.assertEqual(facts["boot"], "not_scheduled")

        state = baker.make(DeviceBackupState, agent=agent, consecutive_failures=1)
        self.check(agent, "backups", "problem", "last_run_failed")
        state.consecutive_failures = 0
        state.save()
        self.point(agent, snapshot_at=ago(hours=2), suspicious_at=ago(hours=1))
        self.check(agent, "backups", "problem", "unusual_size")
        Image.objects.update(acknowledged_at=djangotime.now())
        self.check(agent, "backups", "ok")

    def test_a_snapshot_time_in_the_future_does_not_count(self):
        agent = self.agent()
        self.point(agent, snapshot_at=ago(days=-300), created_at=ago(days=20))
        self.check(agent, "backups", "problem", "backup_old")

    def test_missing_volumes(self):
        agent = self.agent()
        self.point(agent, native={"missing": []})
        self.check(agent, "backups", "ok")
        self.point(agent, snapshot_at=ago(hours=1), native={"missing": ["D:", "/x"]})
        facts = self.check(agent, "backups", "problem", "volumes_missing")
        self.assertEqual(facts["detail"], "D:, /x")

    def test_points_and_restore_tests_of_a_previous_client(self):
        agent = self.agent()
        baker.make(
            Profile,
            agent=agent,
            effective={"schedule": {"kind": "daily"}, "restore_test_days": 7},
        )
        self.point(agent, client=self.company2)
        self.check(agent, "backups", "problem", "no_verified_backup")
        # points from before the client was stored
        self.point(agent, client=None)
        test = self.boot(agent, "passed", days=1)
        RestoreTest.objects.filter(pk=test.pk).update(client=self.company2)
        facts = self.check(agent, "backups", "unknown", "boot_test_due")
        self.assertEqual((facts["boot"], facts["boot_at"]), ("never", ""))

    def test_restore_tests(self):
        agent = self.agent()
        self.point(agent)
        profile = baker.make(Profile, agent=agent, effective={"restore_test_days": 7})

        def check(boot, status, *codes, **kwargs):
            facts = self.check(agent, "backups", status, *codes, **kwargs)
            self.assertEqual(facts["boot"], boot)

        check("never", "unknown", "boot_test_due")
        self.boot(agent, "not_possible", days=50)
        check("no_result", "unknown", "boot_test_due")
        self.boot(agent, "passed", days=40)
        check("passed", "unknown", "boot_test_due")
        check("passed", "ok", boot_test_days=41)
        self.boot(agent, "failed", days=20)
        check("failed", "problem", "boot_failed", boot_test_days=41)
        # an unclear result does not take a failure back
        self.boot(agent, "inconclusive", days=10)
        check("failed", "problem", "boot_failed")
        self.boot(agent, "passed", days=2)
        check("passed", "ok")

        self.boot(agent, "failed", days=1)
        profile.effective = {"restore_test_days": 0}
        profile.save()
        check("not_scheduled", "ok")


class TestTemplate(EvidenceTestCase):
    def test_every_code_has_a_text(self):
        source = self.template.template_md
        for name, keys in (
            ("reasons", evidence.CODES),
            ("titles", evidence.SECTIONS),
            ("sources", evidence.SECTIONS),
            ("status", {"ok", "problem", "unknown", "not_used", "not_permitted"}),
        ):
            block = re.search(rf"set {name} = {{(.*?)\n}} %}}", source, re.S)[1]
            self.assertEqual(set(re.findall(r'^  "(\w+)":', block, re.M)), set(keys))
        for text in (source, self.template.template_variables):
            self.assertNotIn("compliant", text.lower())

    def test_renders_every_section(self):
        for _ in range(2):
            self.point(self.agent(), native={"missing": ["D:"]})
        user = self.user(*FLAGS)
        html, error, history = self.render(user)
        self.assertIsNone(error)
        self.assertEqual(history.user, user)
        self.assertIn("Selected volumes are missing in the backup", html)
        self.assertIn("evidence for a review", html)
        self.assertNotIn("Not included", html)
        self.assertNotIn("Undefined", html)

        pdf, error, _ = self.render(format="pdf")
        self.assertIsNone(error)
        self.assertTrue(pdf.startswith(b"%PDF"))

        baker.make("clients.Site", client=self.company2)
        html, error, _ = self.render(client=self.company2)
        self.assertIsNone(error)
        self.assertEqual(html.count("No devices."), 6)

    def test_no_secrets(self):
        agent = self.agent()
        baker.make("laps.LapsPolicy", site=None, enabled=True, account="hidden-adm")
        credential = baker.make(
            "vault.Credential",
            client=self.company1,
            username="hidden-user",
            secret="hidden-secret",
        )
        baker.make(
            LapsState,
            agent=agent,
            account="hidden-old",
            last_rotation=ago(days=1),
            last_error="hidden-error",
            credential=credential,
            pending_secret="hidden-pending",
            pending_account="hidden-next",
        )
        self.encrypted(
            agent,
            {"volume": "C:", "kind": "bitlocker", "protection": "on", "percent": 100},
            error="hidden-read-error",
        )
        baker.make(
            "encryption.RecoveryKey",
            agent=agent,
            kind="bitlocker",
            volume="C:",
            protector_id="hidden-id",
            key="hidden-key",
        )
        html, _, history = self.render()
        template = self.template
        _, variables = generate_html(
            template=template.template_md,
            template_type="html",
            variables=template.template_variables,
            dependencies={"client": self.company1.pk},
            user=self.john,
        )
        for text in (html, history.report_data, str(variables["data_sources"])):
            self.assertNotIn("hidden", text)

    def test_device_text_is_escaped(self):
        bad = "<script>alert(1)</script>"
        self.site1.name = bad
        self.site1.save()
        self.agent(
            hostname="<img src=x>",
            health={"av": [{"name": bad, "enabled": True, "src": "wsc"}]},
        )
        self.agent(
            display_name=bad,
            health={"firewall": {}, "errors": [f"security center{bad}"]},
        )
        volume = {"kind": "bitlocker", "protection": "off", "percent": 0}
        self.encrypted(self.agent(plat="windows"), {"volume": "<b>C:</b>", **volume})
        html, error, _ = self.render()
        self.assertIsNone(error)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;b&gt;C:", html)
        for tag in ("<script", "<img", "<b>"):
            self.assertNotIn(tag, html)

    def test_migration_leaves_existing_rows_alone(self):
        migration = importlib.import_module(
            "reporting.migrations.0005_client_evidence_template"
        )
        self.assertEqual(self.template.type, "html")
        self.assertEqual(self.template.depends_on, ["client"])
        self.template.template_md = "edited"
        self.template.save()
        migration.add_client_evidence(apps, None)
        self.assertEqual(ReportTemplate.objects.get(name=NAME).template_md, "edited")
