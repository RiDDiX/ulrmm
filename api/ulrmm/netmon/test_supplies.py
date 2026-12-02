# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import datetime as dt

from django.test import SimpleTestCase
from django.utils import timezone as djangotime
from model_bakery import baker

from ulrmm.test import ULRMMTestCase

from .models import SupplyReading
from .supplies import days_left, pages_per_day, replaced, report
from .tasks import record

DAY = dt.date(2026, 11, 1)


def series(*percents, start=DAY):
    return [(start + dt.timedelta(days=i), p) for i, p in enumerate(percents)]


class TestSupplyMath(SimpleTestCase):
    def test_steady(self):
        # 2 points a day, 30 days from 60
        history = series(*range(80, 58, -2))
        self.assertIsNone(replaced(history))
        self.assertEqual(days_left(history), 30)

    def test_refill(self):
        history = series(30, 25, 20, 95, 93, 91, 89, 87, 85, 83, 81, 79)
        self.assertEqual(replaced(history), DAY + dt.timedelta(days=3))
        # only the new cartridge counts: 2 points a day from 79
        self.assertEqual(days_left(history), 40)
        # a small rise is noise, not a new cartridge
        self.assertIsNone(replaced(series(50, 49, 60, 58)))

    def test_flat_and_noisy(self):
        self.assertIsNone(days_left(series(70, 71, 70, 69, 70, 70, 71, 70)))
        # rising is no forecast either
        self.assertIsNone(days_left(series(60, 61, 62, 64, 65, 66, 67, 68)))
        noisy = series(80, 81, 76, 78, 73, 75, 70, 72, 67, 69, 64)
        # slope -170/110 per day from 64
        self.assertEqual(days_left(noisy), 42)

    def test_too_short(self):
        self.assertIsNone(days_left(series(90, 80, 70, 60, 50, 40, 30)))
        self.assertIsNone(days_left(series(50)))
        self.assertIsNone(days_left([]))
        gap = [(DAY, 90), (DAY + dt.timedelta(days=10), 60)]
        self.assertEqual(days_left(gap), 20)

    def test_pages_per_day(self):
        self.assertEqual(pages_per_day(series(1000, None, 1100, start=DAY)), None)
        points = [(DAY, 1000), (DAY + dt.timedelta(days=3), 1100)]
        self.assertIsNone(pages_per_day(points))
        points.append((DAY + dt.timedelta(days=8), 1400))
        self.assertEqual(pages_per_day(points), 50.0)
        # a reset counter has no rate
        points.append((DAY + dt.timedelta(days=9), 3))
        self.assertIsNone(pages_per_day(points))
        # the rate counts from the last reset, which needs 7 days too
        reset = [(DAY + dt.timedelta(days=d), p) for d, p in ((0, 1000), (5, 2000))]
        reset.append((DAY + dt.timedelta(days=8), 0))
        self.assertIsNone(pages_per_day(reset + [(DAY + dt.timedelta(days=13), 1500)]))
        self.assertEqual(
            pages_per_day(reset + [(DAY + dt.timedelta(days=15), 1400)]), 200.0
        )

    def test_report(self):
        today = DAY + dt.timedelta(days=120)
        printer = {
            "supplies": [
                {"key": "1.1", "name": "Black", "color": "black", "percent": 79},
                {"key": "1.2", "name": "Cyan", "percent": None, "state": "some"},
            ],
            "pages": 5000,
        }
        start = today - dt.timedelta(days=11)
        readings = [
            # past the 90 days
            {"day": DAY, "key": "1.1", "percent": 3, "pages": 10},
            *(
                {"day": d, "key": "1.1", "percent": p, "pages": 4000 + 100 * i}
                for i, (d, p) in enumerate(
                    series(30, 25, 20, 95, 93, 91, 89, 87, 85, 83, 81, 79, start=start)
                )
            ),
            {"day": today, "key": "1.2", "percent": None, "pages": 5100},
        ]
        r = report(printer, readings, today)
        self.assertIs(r["printer"], printer)
        # 5100 - 4000 pages over 11 days
        self.assertEqual(r["pages_per_day"], 100.0)
        black, cyan = r["supplies"]
        self.assertEqual(black["state"], "ok")
        self.assertEqual(black["replaced"], (start + dt.timedelta(days=3)).isoformat())
        self.assertEqual(black["days_left"], 40)
        self.assertEqual(len(black["history"]), 12)
        self.assertEqual(black["history"][0], [start.isoformat(), 30])
        self.assertEqual(
            cyan,
            {
                "key": "1.2",
                "name": "Cyan",
                "color": "",
                "percent": None,
                "state": "some",
                "low": False,
                "history": [],
                "replaced": None,
                "days_left": None,
            },
        )
        self.assertEqual(
            report(None, [], today),
            {"printer": None, "pages_per_day": None, "supplies": []},
        )

    def test_report_without_a_current_level(self):
        today = DAY + dt.timedelta(days=20)
        readings = [
            {
                "day": d,
                "key": "1.1",
                "name": "Black",
                "color": "black",
                "percent": p,
                "pages": None,
            }
            for d, p in series(60, 58, 56, 54, 52, 50, 48, 46, 44, 42, start=DAY)
        ]
        readings.append(
            {
                "day": DAY + dt.timedelta(days=9),
                "key": "1.10",
                "name": "Waste",
                "color": "",
                "percent": None,
                "pages": None,
            }
        )
        # read only on an older day: the tray is gone
        readings.insert(
            0,
            {
                "day": DAY,
                "key": "1.9",
                "name": "Old tray",
                "color": "",
                "percent": 80,
                "pages": None,
            },
        )
        # "some left" now: no forecast from the old readings
        printer = {"supplies": [{"key": "1.1", "name": "Black", "percent": None}]}
        black = report(printer, readings, today)["supplies"][0]
        self.assertEqual((black["state"], black["days_left"]), ("unknown", None))
        self.assertEqual(len(black["history"]), 10)

        # the last poll read nothing: the newest day's readings stand in
        r = report(None, readings, today)
        self.assertIsNone(r["printer"])
        self.assertEqual(
            [(s["key"], s["name"], s["percent"], s["state"]) for s in r["supplies"]],
            [("1.1", "Black", 42, "ok"), ("1.10", "Waste", None, "unknown")],
        )
        # those readings are 11 days old: no forecast from them
        self.assertIsNone(r["supplies"][0]["days_left"])
        self.assertEqual(r["supplies"][0]["color"], "black")
        # read earlier today: the forecast holds
        r = report(None, readings, DAY + dt.timedelta(days=9))
        self.assertEqual(r["supplies"][0]["days_left"], 21)
        # low comes from the printer monitor's threshold
        self.assertFalse(r["supplies"][0]["low"])
        r = report(None, readings, DAY + dt.timedelta(days=9), threshold=50)
        self.assertEqual([s["low"] for s in r["supplies"]], [True, False])

        # polling stopped: the last block stays, its readings get old
        printer = {"supplies": [{"key": "1.1", "name": "Black", "percent": 42}]}
        black = report(printer, readings, today)["supplies"][0]
        self.assertEqual((black["percent"], black["days_left"]), (42, None))
        black = report(printer, readings, DAY + dt.timedelta(days=9))["supplies"][0]
        self.assertEqual(black["days_left"], 21)


class TestSupplyReadings(ULRMMTestCase):
    def setUp(self):
        self.setup_coresettings()
        self.site = baker.make("clients.Site")
        self.device = baker.make(
            "netmon.NetworkDevice", site=self.site, host="192.168.178.9"
        )

    def result(self, black, pages):
        supplies = [
            {"key": "1.1", "name": "Black", "color": "black", "percent": black},
            {"key": "1.2", "name": "Waste", "color": "", "percent": None},
        ]
        printer = {"supplies": supplies, "pages": pages}
        return {"status": "up", "ports": {}, "printer": printer, "monitors": []}

    def test_record(self):
        now = djangotime.now()
        record(self.device, self.result(50, 100), now)
        # the last reading of a day wins
        record(self.device, self.result(48, 130), now)
        record(self.device, self.result(45, 160), now + dt.timedelta(days=1))
        rows = SupplyReading.objects.order_by("day", "key").values_list(
            "key", "name", "color", "percent", "pages"
        )
        self.assertEqual(
            list(rows),
            [
                ("1.1", "Black", "black", 48, 130),
                ("1.2", "Waste", "", None, 130),
                ("1.1", "Black", "black", 45, 160),
                ("1.2", "Waste", "", None, 160),
            ],
        )
        today = djangotime.localdate(now, djangotime.get_default_timezone())
        self.assertEqual(SupplyReading.objects.order_by("day").first().day, today)
        # no printer block, no rows
        record(self.device, {"status": "up", "ports": {}}, now)
        self.assertEqual(SupplyReading.objects.count(), 4)

    def test_record_after_a_delete(self):
        from alerts.models import Alert

        from .models import NetworkDevice

        device = self.device
        device.dashboard_alert, device.fail_count = True, 5
        NetworkDevice.objects.filter(pk=device.pk).delete()
        down = {**self.result(10, 100), "status": "down"}
        # deleted during the poll: nothing is written, the round goes on
        record(device, down, djangotime.now())
        self.assertFalse(SupplyReading.objects.exists())
        self.assertFalse(Alert.objects.exists())

    def test_prune(self):
        from discovery.tasks import prune_discovery_task

        today = djangotime.localdate()
        for age in (0, 399, 401):
            baker.make(
                "netmon.SupplyReading",
                device=self.device,
                day=today - dt.timedelta(days=age),
                key="1.1",
            )
        prune_discovery_task()
        self.assertEqual(
            sorted((today - r.day).days for r in SupplyReading.objects.all()), [0, 399]
        )

    def test_endpoint(self):
        self.authenticate()
        today = djangotime.localdate()
        for i in range(10):
            baker.make(
                "netmon.SupplyReading",
                device=self.device,
                day=today - dt.timedelta(days=9 - i),
                key="1.1",
                percent=60 - 2 * i,
                pages=1000 + 50 * i,
            )
        printer = self.result(42, 1450)["printer"]
        printer["supplies"][0].update(state="ok", low=False)
        self.device.last_result = {"status": "up", "printer": printer}
        self.device.save()
        url = f"/netmon/devices/{self.device.pk}/supplies/"
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data["printer"], printer)
        self.assertEqual(r.data["pages_per_day"], 50.0)
        black = r.data["supplies"][0]
        self.assertEqual(black["history"][-1], [today.isoformat(), 42])
        self.assertEqual(black["days_left"], 21)
        self.assertEqual(r.data["supplies"][1]["state"], "unknown")

        # one failed poll: no printer block, the history stays
        self.device.last_result = {"status": "degraded", "printer": None}
        self.device.monitors = [{"type": "printer", "threshold": 50}]
        self.device.save()
        r = self.client.get(url)
        self.assertIsNone(r.data["printer"])
        black = r.data["supplies"][0]
        self.assertEqual(
            (black["key"], black["percent"], black["days_left"]), ("1.1", 42, 21)
        )
        self.assertEqual(len(black["history"]), 10)
        self.assertIs(black["low"], True)

        user = self.create_user_with_roles(["can_list_network_devices"])
        self.client.force_authenticate(user=user)
        self.check_authorized("get", url)
        user.role.can_view_sites.set([baker.make("clients.Site")])
        self.check_not_authorized("get", url)
        user.role.can_list_network_devices = False
        user.role.can_view_sites.clear()
        user.role.save()
        self.check_not_authorized("get", url)
