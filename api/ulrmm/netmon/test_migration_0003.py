# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase
from model_bakery import baker

BEFORE = ("netmon", "0002_networkdevice_monitors")
AFTER = ("netmon", "0003_networkdevice_kind_supplyreading_vlan")


def migrate(target):
    executor = MigrationExecutor(connection)
    executor.migrate([target])
    return executor.loader.project_state(target).apps


class TestDeviceKind(TestCase):
    """0003 adds the device type; devices with a printer monitor become
    printers. The DDL runs inside the test transaction."""

    def test_forward_and_backward(self):
        old = migrate(BEFORE)
        site = baker.make("clients.Site")
        Device = old.get_model("netmon", "NetworkDevice")
        printer = Device.objects.create(
            site_id=site.pk,
            name="printer",
            host="192.168.178.9",
            monitors=[
                {"type": "http", "port": 80},
                {"type": "printer", "threshold": 15},
            ],
        )
        nas = Device.objects.create(
            site_id=site.pk,
            name="nas",
            host="192.168.178.8",
            monitors=[{"type": "http", "port": 443}],
        )
        plain = Device.objects.create(site_id=site.pk, name="fw", host="192.168.178.1")
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")

        new = migrate(AFTER)
        kinds = dict(
            new.get_model("netmon", "NetworkDevice").objects.values_list("pk", "kind")
        )
        self.assertEqual(
            kinds, {printer.pk: "printer", nas.pk: "other", plain.pk: "other"}
        )
        # rows of code that does not know the column get the database default
        late = Device.objects.create(site_id=site.pk, name="x", host="192.168.178.7")
        self.assertEqual(
            new.get_model("netmon", "NetworkDevice").objects.get(pk=late.pk).kind,
            "other",
        )

        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
        migrate(BEFORE)
        self.assertEqual(Device.objects.count(), 4)
        migrate(AFTER)
