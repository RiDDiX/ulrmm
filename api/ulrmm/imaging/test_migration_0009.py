# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase
from django.utils import timezone
from model_bakery import baker

BEFORE = ("imaging", "0008_backuprun_claimed_hooks")
AFTER = ("imaging", "0009_store_sparse_codec")


def migrate(target):
    executor = MigrationExecutor(connection)
    executor.migrate([target])
    return executor.loader.project_state(target).apps


def columns(table):
    with connection.cursor() as cursor:
        return {
            c.name
            for c in connection.introspection.get_table_description(cursor, table)
        }


class TestStoreSparseCodec(TestCase):
    """0009 adds three columns and rewrites no row; the DDL runs inside the
    test transaction and is rolled back with it."""

    def test_forward_and_backward(self):
        old = migrate(BEFORE)
        self.assertNotIn("codec", columns("imaging_imageblock"))
        self.assertNotIn("sealed_parts", columns("imaging_image"))
        self.assertNotIn("volume", columns("imaging_transfer"))
        agent = baker.make("agents.Agent", plat="windows", time_zone="UTC")
        image = old.get_model("imaging", "Image").objects.create(
            agent_id=agent.pk,
            destination="images",
            network_mode="internet",
            compression="gzip",
            compression_level=6,
        )
        old.get_model("imaging", "ImageBlock").objects.create(
            namespace="n", destination="images", digest="a" * 64, size=1, stored_size=1
        )
        old.get_model("imaging", "Transfer").objects.create(
            image_id=image.pk,
            direction="capture",
            token_digest="x",
            expires_at=timezone.now(),
        )
        # the rows' deferred checks run now, so the tables can be altered
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
        new = migrate(AFTER)
        self.assertEqual(new.get_model("imaging", "ImageBlock").objects.get().codec, "")
        self.assertIsNone(new.get_model("imaging", "Image").objects.get().sealed_parts)
        self.assertEqual(new.get_model("imaging", "Transfer").objects.get().volume, "")
        # rows of code that does not know the columns get the database default
        old.get_model("imaging", "ImageBlock").objects.create(
            namespace="n", destination="images", digest="b" * 64, size=1, stored_size=1
        )
        self.assertEqual(
            new.get_model("imaging", "ImageBlock").objects.get(digest="b" * 64).codec,
            "",
        )
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
        migrate(BEFORE)
        self.assertNotIn("codec", columns("imaging_imageblock"))
        self.assertNotIn("volume", columns("imaging_transfer"))
        self.assertEqual(old.get_model("imaging", "ImageBlock").objects.count(), 2)
        migrate(AFTER)
        self.assertIn("sealed_parts", columns("imaging_image"))
