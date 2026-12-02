# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import asyncio
from unittest.mock import AsyncMock, patch

from django.db import connection
from django.test import SimpleTestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone as djangotime
from model_bakery import baker

from alerts.models import Alert
from integrations.models import OpnsenseFirewall, UniFiController
from ulrmm.constants import AlertSeverity, AlertType
from ulrmm.test import LOCMEM_CACHE, ULRMMTestCase

from . import probe
from .models import Vlan
from .tasks import check_agent_vlans, poll_network_devices
from .tests import NICS
from .vlans import (
    SiteVlans,
    agent_check,
    device_check,
    import_plan,
    ipv4s,
    overlap,
)

URL = "/netmon/vlans"

CLIENTS = {
    "vid": 20,
    "name": "Clients",
    "subnets": ["10.0.20.0/24"],
    "allowed_kinds": ["workstation"],
}
PRINTERS = {
    "vid": 30,
    "name": "Printers",
    "subnets": ["10.0.30.0/24", "10.1.30.0/24"],
    "allowed_kinds": ["printer"],
}
SERVERS = {
    "vid": 40,
    "name": "Servers",
    "subnets": ["10.0.0.0/16"],
    "allowed_kinds": [],
}


class TestVlanLogic(SimpleTestCase):
    def test_vlan_of(self):
        site = SiteVlans([SERVERS, CLIENTS, PRINTERS])
        # the longest prefix wins over the /16 around it
        self.assertEqual(site.vlan_of("10.0.20.5"), CLIENTS)
        self.assertEqual(site.vlan_of("10.1.30.9"), PRINTERS)
        self.assertEqual(site.vlan_of("10.0.99.1"), SERVERS)
        host = {**CLIENTS, "vid": 21, "subnets": ["10.0.20.7/32"]}
        site = SiteVlans([CLIENTS, PRINTERS, host, {**SERVERS, "subnets": []}])
        self.assertEqual(site.vlan_of("10.0.20.7"), host)
        self.assertEqual(site.vlan_of("10.0.20.8"), CLIENTS)
        for ip in ("192.168.1.1", "fe80::1", "", None, "10.0.20.5/24"):
            with self.subTest(ip=ip):
                self.assertIsNone(site.vlan_of(ip))
        self.assertIsNone(SiteVlans().vlan_of("10.0.20.5"))

    def test_device(self):
        vlans = SiteVlans([CLIENTS, PRINTERS])
        self.assertEqual(
            device_check("printer", "10.0.30.5", vlans),
            {"vlan": {"vid": 30, "name": "Printers"}, "status": "ok", "message": ""},
        )
        self.assertEqual(
            device_check("printer", "10.0.20.5", vlans),
            {
                "vlan": {"vid": 20, "name": "Clients"},
                "status": "warning",
                "message": "printer in VLAN 20 Clients, allowed: 30 Printers",
            },
        )
        self.assertEqual(
            device_check("printer", "192.168.1.5", vlans)["message"],
            "printer is in no known VLAN, allowed: 30 Printers",
        )
        # no VLAN allows switches: not checked, the VLAN is still found
        self.assertEqual(
            device_check("switch", "10.0.20.2", vlans),
            {"vlan": {"vid": 20, "name": "Clients"}, "status": "none", "message": ""},
        )
        self.assertEqual(
            device_check("printer", "10.0.30.5", SiteVlans())["status"], "none"
        )

    def test_agent(self):
        vlans = SiteVlans([CLIENTS, PRINTERS])
        # addresses outside the site's VLANs never count
        ips = ipv4s("10.0.20.5/24, 172.17.0.1/16, fe80::1/64, 192.168.1.20")
        self.assertEqual(ips, ["10.0.20.5", "172.17.0.1", "192.168.1.20"])
        self.assertEqual(
            agent_check("workstation", ips, vlans),
            {"vlan": {"vid": 20, "name": "Clients"}, "status": "ok", "message": ""},
        )
        self.assertEqual(
            agent_check("workstation", ["192.168.1.20", "10.8.0.2"], vlans),
            {"vlan": None, "status": "none", "message": ""},
        )
        # no VLAN allows servers
        self.assertEqual(
            agent_check("server", ["10.0.30.7"], vlans),
            {"vlan": {"vid": 30, "name": "Printers"}, "status": "none", "message": ""},
        )
        self.assertEqual(
            agent_check("workstation", ["10.0.20.5", "10.0.30.9"], vlans),
            {
                "vlan": {"vid": 30, "name": "Printers"},
                "status": "warning",
                "message": "workstation in VLAN 30 Printers, allowed: 20 Clients",
            },
        )
        self.assertEqual(ipv4s("error getting local ips"), [])
        self.assertEqual(ipv4s(None), [])
        # a container host: the address in the VLAN comes after many others
        docker = [f"172.17.{i}.1" for i in range(40)] + ["10.0.20.50"]
        self.assertEqual(ipv4s(", ".join(docker)), docker)
        self.assertEqual(
            agent_check("workstation", docker, vlans),
            {"vlan": {"vid": 20, "name": "Clients"}, "status": "ok", "message": ""},
        )

    def test_address_parsing_is_bounded(self):
        many = [f"10.{i // 250}.{i % 250}.1/24" for i in range(300)]
        self.assertEqual(len(ipv4s(", ".join(many))), 256)
        # parsed once each, the order kept
        self.assertEqual(
            ipv4s("10.0.0.2, 10.0.0.1/24, 10.0.0.2/8, 10.0.0.1"),
            ["10.0.0.2", "10.0.0.1"],
        )
        self.assertEqual(ipv4s(", ".join(["10.0.0.1/24"] * 500000)), ["10.0.0.1"])

    def test_message_is_cleaned(self):
        vlan = {**PRINTERS, "name": "Print\x1b[31mers" + "x" * 400}
        check = device_check("printer", "10.0.20.5", SiteVlans([CLIENTS, vlan]))
        self.assertNotIn("\x1b", check["message"])
        self.assertEqual(len(check["message"]), 300)

    def test_overlap(self):
        self.assertEqual(overlap(["10.0.30.128/25"], [CLIENTS, PRINTERS])[1], PRINTERS)
        self.assertIsNone(overlap(["10.0.31.0/24"], [CLIENTS, PRINTERS]))
        self.assertEqual(overlap(["10.0.0.0/8"], [CLIENTS])[1], CLIENTS)

    def test_import_plan(self):
        entries = [
            {"vlan_id": 10, "name": "Office", "subnet": "10.0.10.0/24"},
            {"vlan_id": 10, "name": "Office", "subnet": "10.0.10.0/24"},
            {"vlan_id": 10, "name": "", "subnet": "10.0.11.0/24"},
            {"vlan_id": 30, "name": "Printers", "subnet": "10.0.30.0/24"},
            {"vlan_id": 50, "name": "", "subnet": "10.0.30.128/25"},
            {"vlan_id": 60, "name": "Bad", "subnet": "not a subnet"},
            {"vlan_id": 0, "name": "Zero", "subnet": "10.9.0.0/24"},
            {"vlan_id": None, "name": "None", "subnet": "10.9.1.0/24"},
            {"vlan_id": True, "name": "Bool", "subnet": "10.9.2.0/24"},
            {"vlan_id": 70, "name": "Also 10", "subnet": "10.0.10.0/24"},
        ]
        new, skipped = import_plan(entries, [PRINTERS])
        self.assertEqual(
            new,
            [
                {
                    "vid": 10,
                    "name": "Office",
                    "subnets": ["10.0.10.0/24", "10.0.11.0/24"],
                },
                {"vid": 50, "name": "VLAN 50", "subnets": []},
                {"vid": 60, "name": "Bad", "subnets": []},
                {"vid": 70, "name": "Also 10", "subnets": []},
            ],
        )
        self.assertEqual(
            skipped,
            [
                {"vid": 30, "reason": "exists at this site"},
                {"vid": 50, "reason": "10.0.30.128/25 overlaps VLAN 30 Printers"},
                {"vid": 70, "reason": "10.0.10.0/24 overlaps VLAN 10 Office"},
            ],
        )
        new, skipped = import_plan(entries, [PRINTERS], limit=2)
        self.assertEqual([v["vid"] for v in new], [10])
        self.assertIn({"vid": 50, "reason": "the site has 2 VLANs"}, skipped)


class TestVlanStatus(SimpleTestCase):
    def target(self, check, **kwargs):
        return {
            "host": "10.0.20.9",
            "ping": True,
            "tcp_ports": [],
            "snmp": None,
            "vlan": check,
            **kwargs,
        }

    @patch("netmon.probe.tcp_open", new_callable=AsyncMock, return_value=False)
    @patch("netmon.probe.ping", new_callable=AsyncMock, return_value=(True, 0.4))
    def test_probe(self, ping, _):
        wrong = device_check("printer", "10.0.20.9", SiteVlans([CLIENTS, PRINTERS]))
        r = asyncio.run(probe.probe(self.target(wrong)))
        self.assertEqual(r["vlan"], wrong)
        self.assertEqual(
            r["monitors"],
            [
                {
                    "type": "vlan",
                    "label": "VLAN",
                    "status": "warning",
                    "message": "printer in VLAN 20 Clients, allowed: 30 Printers",
                }
            ],
        )
        self.assertEqual(r["status"], "degraded")

        none = device_check("switch", "10.0.20.9", SiteVlans([CLIENTS, PRINTERS]))
        r = asyncio.run(probe.probe(self.target(none)))
        self.assertEqual((r["status"], r["monitors"]), ("up", []))
        self.assertEqual(r["vlan"]["status"], "none")

        # the VLAN entry is no answer: closed ports without ping stay down
        r = asyncio.run(probe.probe(self.target(wrong, ping=False, tcp_ports=[80])))
        self.assertEqual(r["status"], "down")


def make_vlan(site, **kwargs):
    return baker.make("netmon.Vlan", site=site, **kwargs)


class TestVlanViews(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_coresettings()
        self.site = baker.make("clients.Site", name="HQ")
        self.other = baker.make("clients.Site", name="Branch")

    def post(self, **data):
        return self.client.post(
            f"{URL}/", {"site": self.site.pk, **data}, format="json"
        )

    def test_create_and_validation(self):
        r = self.post(
            vid=30,
            name=" Printers\x07 ",
            subnets=["10.0.30.1/24", "10.1.30.0/24"],
            allowed_kinds=["printer", "workstation"],
        )
        self.assertEqual(r.status_code, 200, r.data)
        vlan = Vlan.objects.get()
        self.assertEqual(
            (vlan.name, vlan.subnets, vlan.allowed_kinds),
            ("Printers", ["10.0.30.0/24", "10.1.30.0/24"], ["printer", "workstation"]),
        )
        self.assertEqual(vlan.created_by, "john")

        for data, field in (
            ({"vid": 31, "subnets": ["10.0.30.128/25"]}, "subnets"),
            ({"vid": 30}, "vid"),
            ({"vid": 0}, "vid"),
            ({"vid": 4095}, "vid"),
            ({"vid": 31, "name": "   "}, "name"),
            ({"vid": 31, "subnets": ["10.0.0.0/7"]}, "subnets"),
            ({"vid": 31, "subnets": ["fd00::/64"]}, "subnets"),
            ({"vid": 31, "subnets": ["10.2.0.0/24", "10.2.0.1/24"]}, "subnets"),
            ({"vid": 31, "subnets": [f"10.3.{i}.0/24" for i in range(17)]}, "subnets"),
            ({"vid": 31, "allowed_kinds": ["printer", "printer"]}, "allowed_kinds"),
            ({"vid": 31, "allowed_kinds": ["toaster"]}, "allowed_kinds"),
        ):
            with self.subTest(data=data):
                r = self.post(**{"name": "x", **data})
                self.assertEqual(r.status_code, 400)
                self.assertIn(field, r.data)
        r = self.post(vid=31, name="x", subnets=["10.0.30.128/25"])
        self.assertEqual(
            str(r.data["subnets"][0]), "10.0.30.128/25 overlaps VLAN 30 Printers."
        )

        # other sites have their own address plan
        r = self.post(site=self.other.pk, vid=30, name="P", subnets=["10.0.30.0/24"])
        self.assertEqual(r.status_code, 200, r.data)
        for site in ("x", "", None, "1.5", "²"):
            with self.subTest(site=site):
                self.assertEqual(self.post(site=site, vid=5, name="x").status_code, 400)
        self.assertEqual(self.post(site=99999, vid=5, name="x").status_code, 404)
        r = self.client.post(f"{URL}/import/", {"site": 99999}, format="json")
        self.assertEqual(r.status_code, 404)

        with patch("netmon.serializers.MAX_VLANS", 1):
            r = self.post(vid=32, name="x")
            self.assertEqual(r.status_code, 400)
            self.assertIn("at most 1 VLANs", str(r.data))

    def test_update_and_delete(self):
        mine = make_vlan(self.site, vid=20, name="Clients", subnets=["10.0.20.0/24"])
        make_vlan(self.site, vid=30, name="Printers", subnets=["10.0.30.0/24"])
        r = self.client.put(
            f"{URL}/{mine.pk}/",
            {"site": self.other.pk, "subnets": ["10.0.30.0/23"]},
            format="json",
        )
        self.assertEqual(r.status_code, 400)
        self.assertIn("VLAN 30 Printers", str(r.data))
        r = self.client.put(
            f"{URL}/{mine.pk}/",
            {"site": self.other.pk, "name": "Staff", "allowed_kinds": ["workstation"]},
            format="json",
        )
        self.assertEqual(r.status_code, 200, r.data)
        mine.refresh_from_db()
        # the site stays
        self.assertEqual(
            (mine.site, mine.name, mine.subnets, mine.allowed_kinds),
            (self.site, "Staff", ["10.0.20.0/24"], ["workstation"]),
        )
        r = self.client.put(f"{URL}/{mine.pk}/", {"vid": 30}, format="json")
        self.assertEqual(r.status_code, 400)

        self.assertEqual(self.client.delete(f"{URL}/{mine.pk}/").status_code, 200)
        self.assertFalse(Vlan.objects.filter(pk=mine.pk).exists())

    def test_permissions(self):
        mine = make_vlan(self.site, vid=20, name="Clients")
        theirs = make_vlan(self.other, vid=30, name="Printers")

        user = self.create_user_with_roles([])
        self.client.force_authenticate(user=user)
        self.check_not_authorized("get", f"{URL}/")
        self.check_not_authorized("get", f"{URL}/check/?site={self.site.pk}")

        user.role.can_list_network_devices = True
        user.role.save()
        r = self.check_authorized("get", f"{URL}/")
        self.assertEqual([v["id"] for v in r.data], [mine.pk, theirs.pk])
        self.assertEqual(
            r.data[0],
            {
                "id": mine.pk,
                "site": self.site.pk,
                "vid": 20,
                "name": "Clients",
                "subnets": [],
                "allowed_kinds": [],
            },
        )
        # listing is not managing
        self.check_not_authorized(
            "post", f"{URL}/", {"site": self.site.pk, "vid": 5, "name": "x"}
        )
        self.check_not_authorized("put", f"{URL}/{mine.pk}/", {"name": "x"})
        self.check_not_authorized("delete", f"{URL}/{mine.pk}/")
        self.check_not_authorized("post", f"{URL}/import/", {"site": self.site.pk})

        user.role.can_manage_network_devices = True
        user.role.save()
        user.role.can_view_sites.set([self.site])
        r = self.client.get(f"{URL}/")
        self.assertEqual([v["id"] for v in r.data], [mine.pk])
        r = self.client.get(f"{URL}/?site={self.site.pk}")
        self.assertEqual([v["id"] for v in r.data], [mine.pk])
        self.assertEqual(self.client.get(f"{URL}/?site=x").status_code, 400)
        for method, url, data in (
            ("get", f"{URL}/?site={self.other.pk}", None),
            ("get", f"{URL}/check/?site={self.other.pk}", None),
            ("post", f"{URL}/", {"site": self.other.pk, "vid": 5, "name": "x"}),
            # foreign subnets stay unknown: 403 before any validation
            ("post", f"{URL}/", {"site": self.other.pk, "vid": 30, "name": "x"}),
            ("put", f"{URL}/{theirs.pk}/", {"name": "x"}),
            ("delete", f"{URL}/{theirs.pk}/", None),
        ):
            with self.subTest(method=method, url=url):
                self.check_not_authorized(method, url, data)
        self.assertTrue(Vlan.objects.filter(pk=theirs.pk, name="Printers").exists())
        r = self.client.post(
            f"{URL}/", {"site": self.site.pk, "vid": 5, "name": "x"}, format="json"
        )
        self.assertEqual(r.status_code, 200)

        self.check_authorized_superuser("get", f"{URL}/")

    def setup_integrations(self):
        UniFiController.get()
        OpnsenseFirewall.get()
        UniFiController.objects.update(
            enabled=True,
            vlans=[
                {"vlan_id": 10, "name": "Office", "subnet": "10.0.10.0/24"},
                {"vlan_id": 20, "name": "Clients", "subnet": "10.0.20.0/24"},
                {"vlan_id": 30, "name": "Printers", "subnet": "10.0.30.0/24"},
            ],
        )
        OpnsenseFirewall.objects.update(
            enabled=True,
            vlans=[
                {"vlan_id": 20, "name": "Clients", "subnet": "10.0.20.0/24"},
                {"vlan_id": 40, "name": "Guests", "subnet": "10.0.30.128/25"},
                "not a network",
            ],
        )

    def test_import(self):
        self.setup_integrations()
        make_vlan(self.site, vid=30, name="Printers", subnets=["10.0.30.0/24"])
        preview = f"{URL}/import/?site={self.site.pk}"
        self.assertEqual(self.client.get(preview).data, {"available": 3})
        r = self.client.post(f"{URL}/import/", {"site": self.site.pk}, format="json")
        self.assertEqual(r.status_code, 200, r.data)
        self.assertEqual(
            r.data,
            {
                "created": 3,
                "skipped": [
                    {"vid": 30, "reason": "exists at this site"},
                    {"vid": 40, "reason": "10.0.30.128/25 overlaps VLAN 30 Printers"},
                ],
            },
        )
        self.assertEqual(
            list(
                Vlan.objects.filter(site=self.site)
                .order_by("vid")
                .values_list("vid", "name", "subnets", "allowed_kinds")
            ),
            [
                (10, "Office", ["10.0.10.0/24"], []),
                (20, "Clients", ["10.0.20.0/24"], []),
                (30, "Printers", ["10.0.30.0/24"], []),
                (40, "Guests", [], []),
            ],
        )
        self.assertEqual(self.client.get(preview).data, {"available": 0})
        self.assertEqual(self.client.get(f"{URL}/import/?site=x").status_code, 400)
        # nothing new the second time; a switched off integration is left out
        OpnsenseFirewall.objects.update(enabled=False)
        r = self.client.post(f"{URL}/import/", {"site": self.other.pk}, format="json")
        self.assertEqual(r.data["created"], 3)
        self.assertFalse(Vlan.objects.filter(site=self.other, vid=40).exists())
        r = self.client.post(f"{URL}/import/", {"site": self.other.pk}, format="json")
        self.assertEqual(r.data["created"], 0)

    def test_import_race(self):
        self.setup_integrations()

        def plan(entries, existing):
            # another request adds VLAN 20 after the existing ones were read
            make_vlan(self.site, vid=20, name="Elsewhere")
            return import_plan(entries, existing)

        with patch("netmon.views.import_plan", side_effect=plan):
            r = self.client.post(
                f"{URL}/import/", {"site": self.site.pk}, format="json"
            )
        self.assertEqual(r.status_code, 200, r.data)
        self.assertEqual(r.data["created"], 3)
        self.assertIn(
            {"vid": 20, "reason": "created elsewhere at the same time"},
            r.data["skipped"],
        )
        vlans = Vlan.objects.filter(site=self.site).order_by("vid")
        self.assertEqual(
            list(vlans.values_list("vid", "name")),
            [(10, "Office"), (20, "Elsewhere"), (30, "Printers"), (40, "Guests")],
        )

    def test_import_permissions(self):
        self.setup_integrations()
        flags = ["can_list_network_devices", "can_manage_network_devices"]
        user = self.create_user_with_roles(flags)
        self.client.force_authenticate(user=user)
        data = {"site": self.site.pk}
        preview = f"{URL}/import/?site={self.site.pk}"
        # the integrations' networks are what GET /integrations/vlans/ shows
        self.check_not_authorized("post", f"{URL}/import/", data)
        self.check_not_authorized("get", preview)
        user.role.can_list_agents = True
        user.role.save()
        # global data: a role limited to some sites gets none of it
        user.role.can_view_sites.set([self.site])
        self.check_not_authorized("post", f"{URL}/import/", data)
        self.check_not_authorized("get", preview)
        self.assertFalse(Vlan.objects.exists())
        user.role.can_view_sites.clear()
        # the preview is part of the import, listing is not enough
        user.role.can_manage_network_devices = False
        user.role.save()
        self.check_not_authorized("get", preview)
        user.role.can_manage_network_devices = True
        user.role.save()
        self.assertEqual(self.client.get(preview).data, {"available": 4})
        r = self.client.post(f"{URL}/import/", data, format="json")
        self.assertEqual(r.data["created"], 4)

    def test_writes_lock_the_site(self):
        self.setup_integrations()

        def locked(send):
            with CaptureQueriesContext(connection) as queries:
                r = send()
            self.assertLess(r.status_code, 300, r.data)
            return any(
                '"clients_site"' in q["sql"] and "FOR UPDATE" in q["sql"]
                for q in queries
            )

        self.assertTrue(locked(lambda: self.post(vid=5, name="x")))
        vlan = Vlan.objects.get(vid=5)
        url = f"{URL}/{vlan.pk}/"
        self.assertTrue(
            locked(lambda: self.client.put(url, {"name": "y"}, format="json"))
        )
        self.assertTrue(
            locked(
                lambda: self.client.post(
                    f"{URL}/import/", {"site": self.site.pk}, format="json"
                )
            )
        )
        self.assertTrue(locked(lambda: self.client.delete(url)))
        # gone: an update finds nothing to save again
        r = self.client.put(url, {"name": "z"}, format="json")
        self.assertEqual(r.status_code, 404)
        self.assertFalse(Vlan.objects.filter(vid=5).exists())

    def test_check(self):
        for vlan in (CLIENTS, PRINTERS):
            make_vlan(self.site, **vlan)
        devices = [
            baker.make("netmon.NetworkDevice", site=self.site, name=n, kind=k, host=h)
            for n, k, h in (
                ("a-printer", "printer", "10.0.30.5"),
                ("b-printer", "printer", "10.0.20.9"),
                ("c-switch", "switch", "10.0.20.2"),
            )
        ]
        baker.make("netmon.NetworkDevice", site=self.other, host="10.0.20.3")
        now = djangotime.now()
        ws = baker.make(
            "agents.Agent",
            site=self.site,
            hostname="ws1",
            plat="linux",
            monitoring_type="workstation",
            wmi_detail={"local_ips": ["10.0.20.5/24", "172.17.0.1/16"]},
            last_seen=now,
        )
        srv = baker.make(
            "agents.Agent",
            site=self.site,
            hostname="srv1",
            plat="windows",
            monitoring_type="server",
            wmi_detail={"network_config": [[{"IPAddress": ["10.0.30.7", "fe80::1"]}]]},
        )
        baker.make("agents.Agent", site=self.other, hostname="elsewhere")
        bridges = [f"172.17.{i}.1/16" for i in range(20)]
        baker.make(
            "agents.Agent",
            site=self.site,
            hostname="docker1",
            plat="linux",
            monitoring_type="workstation",
            wmi_detail={"local_ips": [*bridges, "10.0.20.50/24"]},
        )

        r = self.client.get(f"{URL}/check/?site={self.site.pk}")
        self.assertEqual(r.status_code, 200)
        rows = {row["name"]: row for row in r.data}
        self.assertEqual(
            list(rows),
            ["a-printer", "b-printer", "c-switch", "docker1", "srv1", "ws1"],
        )
        # the address that counts comes first, after 20 container bridges
        docker = rows["docker1"]
        self.assertEqual((docker["status"], docker["vlan"]["vid"]), ("ok", 20))
        self.assertEqual(docker["ips"][:2], ["10.0.20.50", "172.17.0.1"])
        self.assertEqual(len(docker["ips"]), 16)
        self.assertEqual(
            rows["b-printer"],
            {
                "type": "device",
                "id": devices[1].pk,
                "name": "b-printer",
                "kind": "printer",
                "ips": ["10.0.20.9"],
                "vlan": {"vid": 20, "name": "Clients"},
                "status": "warning",
                "message": "printer in VLAN 20 Clients, allowed: 30 Printers",
            },
        )
        self.assertEqual(rows["a-printer"]["status"], "ok")
        self.assertEqual(rows["c-switch"]["status"], "none")
        self.assertEqual(
            rows["ws1"],
            {
                "type": "agent",
                "id": ws.agent_id,
                "name": "ws1",
                "kind": "workstation",
                "ips": ["10.0.20.5", "172.17.0.1"],
                "vlan": {"vid": 20, "name": "Clients"},
                "status": "ok",
                "message": "",
            },
        )
        self.assertEqual(
            (rows["srv1"]["ips"], rows["srv1"]["vlan"], rows["srv1"]["status"]),
            (["10.0.30.7"], {"vid": 30, "name": "Printers"}, "none"),
        )
        self.assertEqual(srv.agent_id, rows["srv1"]["id"])
        self.assertEqual(self.client.get(f"{URL}/check/").status_code, 400)

        # agent rows are agent data
        user = self.create_user_with_roles(["can_list_network_devices"])
        self.client.force_authenticate(user=user)
        r = self.client.get(f"{URL}/check/?site={self.site.pk}")
        self.assertEqual({row["type"] for row in r.data}, {"device"})
        user.role.can_list_agents = True
        user.role.save()
        r = self.client.get(f"{URL}/check/?site={self.site.pk}")
        self.assertEqual(len(r.data), 6)

    def test_agent_ips_leave_the_agent_alone(self):
        from agents.models import Agent

        from .models import agent_ips, with_local_ips

        agent = baker.make(
            "agents.Agent",
            plat="windows",
            wmi_detail={
                "network_config": [[{"IPAddress": ["10.0.20.7", "fe80::1"]}]],
                "os": [[{"Caption": "Windows 11"}]],
            },
        )
        loaded = with_local_ips(Agent.objects.only("pk", "plat")).get(pk=agent.pk)
        self.assertEqual(agent_ips(loaded), ["10.0.20.7"])
        # still deferred: a later save cannot write the two keys over the rest
        self.assertIn("wmi_detail", loaded.get_deferred_fields())

    def test_agent_ips_cap_each_adapter(self):
        from agents.models import Agent

        from .models import agent_ips, with_local_ips
        from .vlans import MAX_ADAPTER_IPS

        flood = [f"10.1.{i // 256}.{i % 256}" for i in range(5000)]
        agent = baker.make(
            "agents.Agent",
            plat="windows",
            wmi_detail={
                "network_config": [
                    [{"IPAddress": flood}],
                    [{"Description": "LAN"}, {"IPAddress": ["10.0.20.7"]}],
                ]
            },
        )
        loaded = with_local_ips(Agent.objects.only("pk", "plat")).get(pk=agent.pk)
        self.assertEqual(agent_ips(loaded), flood[:MAX_ADAPTER_IPS] + ["10.0.20.7"])

    def test_agent_endpoint(self):
        make_vlan(self.site, **CLIENTS)
        agent = baker.make(
            "agents.Agent",
            site=self.site,
            plat="linux",
            monitoring_type="workstation",
            wmi_detail={"local_ips": ["10.0.20.5/24"]},
        )
        url = f"{URL}/agent/{agent.agent_id}/"
        r = self.client.get(url)
        self.assertEqual(
            r.data,
            {"vlan": {"vid": 20, "name": "Clients"}, "status": "ok", "message": ""},
        )
        self.assertEqual(self.client.get(f"{URL}/agent/nope/").status_code, 404)

        user = self.create_user_with_roles(["can_list_network_devices"])
        self.client.force_authenticate(user=user)
        self.check_not_authorized("get", url)
        user.role.can_list_network_devices = False
        user.role.can_list_agents = True
        user.role.save()
        self.check_not_authorized("get", url)
        user.role.can_list_network_devices = True
        user.role.save()
        user.role.can_view_sites.set([self.other])
        self.check_not_authorized("get", url)
        user.role.can_view_sites.set([self.site])
        self.assertEqual(self.client.get(url).data["status"], "ok")


@patch("psutil.net_if_addrs", return_value=NICS)
@patch("netmon.probe.ping", new_callable=AsyncMock, return_value=(True, 0.3))
class TestVlanPoll(ULRMMTestCase):
    def setUp(self):
        self.setup_coresettings()
        self.site = baker.make("clients.Site", name="HQ", client__name="Acme")
        for vid, name, subnet, kinds in (
            (20, "Clients", "192.168.178.0/25", ["workstation"]),
            (30, "Printers", "192.168.178.128/25", ["printer"]),
        ):
            make_vlan(
                self.site, vid=vid, name=name, subnets=[subnet], allowed_kinds=kinds
            )

    def device(self, host):
        return baker.make(
            "netmon.NetworkDevice",
            site=self.site,
            name="printer",
            kind="printer",
            host=host,
            dashboard_alert=True,
            fails_b4_alert=1,
        )

    def test_wrong_vlan_is_degraded(self, *_):
        wrong = self.device("192.168.178.9")
        right = self.device("192.168.178.200")
        poll_network_devices()
        wrong.refresh_from_db()
        right.refresh_from_db()
        self.assertEqual(wrong.status, "degraded")
        self.assertEqual(wrong.last_result["vlan"]["status"], "warning")
        self.assertEqual(right.status, "up")
        self.assertEqual(right.last_result["monitors"], [])
        alert = Alert.objects.get()
        self.assertEqual(
            (alert.network_device, alert.alert_type, alert.severity),
            (wrong, AlertType.NETWORK, AlertSeverity.WARNING),
        )
        self.assertIn(
            "VLAN: printer in VLAN 20 Clients, allowed: 30 Printers", wrong.summary()
        )

        # moved into its VLAN, the alert resolves
        Vlan.objects.filter(vid=30).update(subnets=["192.168.178.0/28"])
        Vlan.objects.filter(vid=20).update(subnets=[])
        wrong.last_checked = None
        wrong.save()
        poll_network_devices()
        wrong.refresh_from_db()
        self.assertEqual(wrong.status, "up")
        self.assertTrue(Alert.objects.get().resolved)

    def test_device_answers(self, *_):
        self.authenticate()
        wrong = self.device("192.168.178.9")
        self.device("192.168.178.200")
        other = baker.make("clients.Site")
        make_vlan(other, vid=20, name="Elsewhere", subnets=["192.168.178.0/24"])
        baker.make("netmon.NetworkDevice", site=other, host="192.168.178.10")

        with CaptureQueriesContext(connection) as queries:
            r = self.client.get("/netmon/devices/")
        # the VLANs of all sites in one query
        vlan_queries = [q for q in queries if '"netmon_vlan"' in q["sql"]]
        self.assertEqual(len(vlan_queries), 1)
        rows = {(d["site"], d["host"]): d for d in r.data}
        row = rows[(self.site.pk, "192.168.178.9")]
        self.assertEqual(row["kind"], "printer")
        self.assertEqual(row["vlan"], {"vid": 20, "name": "Clients"})
        self.assertEqual(
            row["vlan_check"],
            {
                "status": "warning",
                "message": "printer in VLAN 20 Clients, allowed: 30 Printers",
            },
        )
        self.assertEqual(
            rows[(self.site.pk, "192.168.178.200")]["vlan_check"]["status"], "ok"
        )
        self.assertEqual(
            rows[(other.pk, "192.168.178.10")]["vlan"],
            {"vid": 20, "name": "Elsewhere"},
        )
        r = self.client.get(f"/netmon/devices/{wrong.pk}/")
        self.assertEqual(r.data["vlan_check"]["status"], "warning")

        with override_settings(CACHES=LOCMEM_CACHE):
            r = self.client.post(f"/netmon/devices/{wrong.pk}/test/")
        self.assertEqual(r.data["vlan"]["status"], "warning")
        self.assertEqual(r.data["status"], "degraded")

    def test_kind_is_saved_and_audited(self, *_):
        from logs.models import AuditLog

        self.authenticate()
        data = {"site": self.site.pk, "name": "p", "host": "192.168.178.9"}
        r = self.client.post("/netmon/devices/", data, format="json")
        self.assertEqual(r.status_code, 200, r.data)
        device = self.site.network_devices.get()
        self.assertEqual(device.kind, "other")
        r = self.client.put(
            f"/netmon/devices/{device.pk}/", {"kind": "printer"}, format="json"
        )
        self.assertEqual(r.status_code, 200, r.data)
        device.refresh_from_db()
        self.assertEqual(device.kind, "printer")
        log = AuditLog.objects.filter(object_type="networkdevice").last()
        self.assertEqual(
            (log.before_value["kind"], log.after_value["kind"]), ("other", "printer")
        )
        r = self.client.put(
            f"/netmon/devices/{device.pk}/", {"kind": "toaster"}, format="json"
        )
        self.assertEqual(r.status_code, 400)


@patch("notify.tasks.send_notifications_task.delay")
class TestAgentVlanTask(ULRMMTestCase):
    def setUp(self):
        self.setup_coresettings()
        self.site = baker.make("clients.Site", name="HQ", client__name="Acme")
        make_vlan(self.site, **CLIENTS)
        make_vlan(self.site, **PRINTERS)
        channel = baker.make(
            "notify.Channel", name="n", kind="ntfy", config={"topic": "rmm"}
        )
        baker.make("notify.Route", name="r", sources=["vlan"]).channels.set([channel])

    def agent(self, ip, **kwargs):
        fields = {
            "site": self.site,
            "hostname": "ws1",
            "plat": "linux",
            "monitoring_type": "workstation",
            "wmi_detail": {"local_ips": [f"{ip}/24"]},
            "last_seen": djangotime.now(),
        }
        return baker.make("agents.Agent", **{**fields, **kwargs})

    def test_raise_and_resolve(self, _):
        from notify.models import Notification

        agent = self.agent("10.0.30.9")
        self.assertEqual(check_agent_vlans(), "1 raised, 0 resolved")
        alert = Alert.objects.get()
        self.assertEqual(
            (alert.agent, alert.alert_type, alert.severity, alert.resolved),
            (agent, AlertType.VLAN, AlertSeverity.WARNING, False),
        )
        self.assertEqual(
            alert.message, "workstation in VLAN 30 Printers, allowed: 20 Clients"
        )
        row = Notification.objects.get()
        self.assertEqual(
            (row.source, row.severity, row.alert), ("vlan", "warning", alert)
        )
        self.assertEqual(
            row.title, "ws1: workstation in VLAN 30 Printers, allowed: 20 Clients"
        )
        self.assertIn("Acme, HQ, addresses 10.0.30.9", row.body)

        # still wrong: no second alert
        self.assertEqual(check_agent_vlans(), "0 raised, 0 resolved")
        self.assertEqual(Alert.objects.count(), 1)

        agent.wmi_detail = {"local_ips": ["10.0.20.9/24"]}
        agent.save()
        self.assertEqual(check_agent_vlans(), "0 raised, 1 resolved")
        alert.refresh_from_db()
        self.assertTrue(alert.resolved)
        self.assertEqual(
            Notification.objects.exclude(pk=row.pk).get().title,
            "Resolved: workstation in VLAN 30 Printers, allowed: 20 Clients",
        )

    def test_beat(self, _):
        from ulrmm.celery import app

        beat = {v["task"]: v["schedule"] for v in app.conf.beat_schedule.values()}
        when = beat["netmon.tasks.check_agent_vlans"]
        self.assertEqual(when.minute, {0, 15, 30, 45})

    def test_no_address_data_keeps_the_alert(self, _):
        agent = self.agent("10.0.30.9")
        check_agent_vlans()
        agent.wmi_detail = {}
        agent.save()
        self.assertEqual(check_agent_vlans(), "0 raised, 0 resolved")
        self.assertFalse(Alert.objects.get().resolved)
        # without rules for agents it is resolved all the same
        Vlan.objects.update(allowed_kinds=["printer"])
        self.assertEqual(check_agent_vlans(), "0 raised, 1 resolved")

    def test_rules_gone_resolve(self, _):
        self.agent("10.0.30.9")
        check_agent_vlans()
        # no VLAN allows agents any more: not checked, so nothing is wrong
        Vlan.objects.update(allowed_kinds=["printer"])
        self.assertEqual(check_agent_vlans(), "0 raised, 1 resolved")
        self.assertTrue(Alert.objects.get().resolved)

    def test_skipped_agents(self, _):
        offline = self.agent(
            "10.0.30.9", last_seen=djangotime.now() - djangotime.timedelta(hours=1)
        )
        self.agent("10.0.30.10", maintenance_mode=True)
        # a server is not checked where only workstations have rules
        self.agent("10.0.30.11", monitoring_type="server")
        # a home network is no VLAN of the site
        self.agent("192.168.1.20")
        self.assertEqual(check_agent_vlans(), "0 raised, 0 resolved")
        self.assertFalse(Alert.objects.exists())

        # an open alert of an offline agent stays until it is back
        alert = baker.make(
            "alerts.Alert",
            agent=offline,
            alert_type=AlertType.VLAN,
            severity=AlertSeverity.WARNING,
        )
        Vlan.objects.all().delete()
        check_agent_vlans()
        alert.refresh_from_db()
        self.assertFalse(alert.resolved)
