# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import hashlib
import importlib
from types import SimpleNamespace

from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase
from model_bakery import baker

from .blocks import _namespace

BEFORE = ("imaging", "0009_store_sparse_codec")
AFTER = ("imaging", "0010_block_namespace_without_codec")
forward = importlib.import_module(
    "imaging.migrations.0010_block_namespace_without_codec"
).forward


def migrate(target):
    executor = MigrationExecutor(connection)
    executor.migrate([target])
    return executor.loader.project_state(target).apps


def old_namespace(agent, compression, level, destination="images", mode="internet"):
    scope = (agent.pk, destination, mode, compression, level)
    return hashlib.sha256(repr(scope).encode()).hexdigest()


class TestBlockNamespaceWithoutCodec(TestCase):
    def test_blocks_move_to_the_namespace_without_compression(self):
        old = migrate(BEFORE)
        Image = old.get_model("imaging", "Image")
        Block = old.get_model("imaging", "ImageBlock")
        agent = baker.make("agents.Agent", plat="windows", time_zone="UTC")
        other = baker.make("agents.Agent", plat="linux", time_zone="UTC")
        for compression, level in (("gzip", 6), ("zstd", 3)):
            Image.objects.create(
                agent_id=agent.pk,
                destination="images",
                network_mode="internet",
                compression=compression,
                compression_level=level,
                status="failed",
            )
        # the other device's profile alone still names its namespace
        old.get_model("imaging", "Profile").objects.create(
            agent_id=other.pk,
            destination="images",
            network_mode="internet",
            compression="none",
            compression_level=0,
        )
        gzip_ns = old_namespace(agent, "gzip", 6)
        zstd_ns = old_namespace(agent, "zstd", 3)

        def block(namespace, digest, codec=""):
            return Block.objects.create(
                namespace=namespace,
                destination="images",
                digest=digest * 64,
                size=1,
                stored_size=1,
                codec=codec,
            ).pk

        before_codec = block(gzip_ns, "a")
        shared_gzip = block(gzip_ns, "b")
        shared_zstd = block(zstd_ns, "b", "zstd")
        only_zstd = block(zstd_ns, "c", "zstd")
        theirs = block(old_namespace(other, "none", 0), "a")
        unknown = block("f" * 64, "d")
        corrupt = block("corrupt/x", "a", "gzip")
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")

        new = migrate(AFTER)
        rows = {
            b.pk: (b.namespace, b.codec)
            for b in new.get_model("imaging", "ImageBlock").objects.all()
        }
        scope = dict(destination="images", network_mode="internet")
        mine = _namespace(SimpleNamespace(agent_id=agent.pk, **scope))
        others = _namespace(SimpleNamespace(agent_id=other.pk, **scope))
        # the codec of a row from before 0009 is the compression its namespace stood for
        self.assertEqual(rows[before_codec], (mine, "gzip"))
        # one of two rows with the same digest moves, the other keeps serving
        # the points that use it in its old namespace
        moved = [pk for pk in (shared_gzip, shared_zstd) if rows[pk][0] == mine]
        self.assertEqual(len(moved), 1)
        kept = ({shared_gzip, shared_zstd} - set(moved)).pop()
        self.assertIn(rows[kept][0], (gzip_ns, zstd_ns))
        self.assertEqual(rows[only_zstd], (mine, "zstd"))
        self.assertEqual(rows[theirs], (others, "none"))
        self.assertEqual(rows[unknown], ("f" * 64, ""))
        self.assertEqual(rows[corrupt], ("corrupt/x", "gzip"))

        # a second run changes nothing
        forward(new, None)
        again = {
            b.pk: (b.namespace, b.codec)
            for b in new.get_model("imaging", "ImageBlock").objects.all()
        }
        self.assertEqual(again, rows)

        # backwards is a no-op, forwards again too
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
        migrate(BEFORE)
        migrate(AFTER)
        self.assertEqual(
            {
                b.pk: (b.namespace, b.codec)
                for b in new.get_model("imaging", "ImageBlock").objects.all()
            },
            rows,
        )
