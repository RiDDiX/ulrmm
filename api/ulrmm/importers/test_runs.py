# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""The import in the background: runs.py, tasks.import_task and their views."""

import json
import multiprocessing
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import timedelta
from threading import Barrier, Event
from unittest.mock import patch

from django.conf import settings
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection, connections, transaction
from django.test import TransactionTestCase, override_settings
from django.utils import timezone as djangotime
from model_bakery import baker
from rest_framework.test import APIClient

from accounts.models import User
from clients.models import Client
from core.models import CoreSettings, GlobalKVStore
from logs.models import AuditLog, DebugLog
from scripts.models import Script
from ulrmm.middleware import request_local
from ulrmm.test import LOCMEM_CACHE, TEST_CACHE, TEST_MESH_KEY, ULRMMTestCase

from . import engine, runs
from .models import ImportedDevice, ImportRun, ImportSource
from .runs import OLD_SNAPSHOT, lock_id
from .sources import validate
from .tasks import BUSY, fetch_task, import_task, migrate_task
from .tests import BASE, SNAPSHOT, _recorded, _source, import_now

SECRET = "abc-123"
FIELDS = {
    "id",
    "username",
    "parts",
    "activate",
    "state",
    "created_at",
    "started_at",
    "finished_at",
    "error",
    "added",
    "left_out",
}
# in the order they are imported
FIRST = ["custom_fields", "clients", "scripts", "keystore"]


def _wait(done, seconds: int = 20) -> None:
    until = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < until, "waited too long"
        time.sleep(0.05)


class Requests:
    def ask(self, src, parts=("clients",), **body):
        """The answer of the request, whose task nobody takes."""
        with patch("importers.views.import_task.delay") as self.delay:
            return self.client.post(
                f"{BASE}/{src.pk}/import/", {"parts": parts, **body}, format="json"
            )

    def queued(self, src, parts=("clients",)) -> int:
        r = self.ask(src, parts)
        self.assertEqual(r.status_code, 202, r.data)
        return r.data["run"]

    def read(self, src, run: int) -> dict:
        r = self.client.get(f"{BASE}/{src.pk}/runs/{run}/")
        self.assertEqual(r.status_code, 200)
        return r.data

    def shown(self, src):
        """The run the source points a reloaded page to."""
        return self.client.get(f"{BASE}/{src.pk}/").data["run"]


@override_settings(CACHES=LOCMEM_CACHE)
class TestRuns(Requests, ULRMMTestCase):
    def setUp(self):
        cache.clear()
        self.authenticate()
        self.setup_coresettings()
        self.src = _source()

    def test_the_report_is_what_the_engine_returns(self):
        returned, real = [], engine.run

        def run(source, *args):
            self.assertEqual(args[:3], (list(engine.PARTS), "john", True))
            returned.append(real(source, *args))
            return returned[0]

        r = self.ask(self.src, engine.PARTS, activate=True)
        self.assertEqual((r.status_code, set(r.data)), (202, {"run"}))
        row = ImportRun.objects.get()
        self.assertEqual(r.data["run"], row.pk)
        self.delay.assert_called_once_with(row.pk)
        self.assertEqual(self.shown(self.src), row.pk)
        waiting = self.read(self.src, row.pk)
        self.assertEqual(set(waiting), FIELDS | {"progress", "result"})
        self.assertEqual(
            (waiting["state"], waiting["progress"], waiting["result"]),
            ("queued", None, None),
        )
        self.assertFalse(Client.objects.exists(), "nothing in the request")
        entry = AuditLog.objects.get(object_type="bulk")
        self.assertEqual(entry.message, "john started an import from old")

        with patch("importers.tasks.engine.run", run):
            self.assertEqual(import_task(row.pk), "ok")
        self.assertIsNone(self.shown(self.src))
        ended = self.read(self.src, row.pk)
        self.assertEqual(ended["result"], returned[0])
        self.assertEqual(ended["result"]["devices"], 4)
        self.assertEqual(
            (ended["state"], ended["username"], ended["activate"], ended["error"]),
            ("done", "john", True, ""),
        )
        self.assertEqual(ended["parts"], list(engine.PARTS))
        self.assertIsNone(ended["progress"])
        self.assertTrue(ended["created_at"] <= ended["started_at"])
        self.assertTrue(ended["started_at"] <= ended["finished_at"])
        with connection.cursor() as cur:
            cur.execute("SELECT result FROM importers_importrun")
            self.assertNotIn("skipped", cur.fetchone()[0], "stored encrypted")

        listed = self.client.get(f"{BASE}/{self.src.pk}/runs/").data
        self.assertEqual([set(row) for row in listed], [FIELDS])
        done = ended["result"]
        self.assertEqual(listed[0]["left_out"], sum(done["skipped_total"].values()))
        self.assertEqual(
            listed[0]["added"],
            sum(
                done[k]
                for k in ("sites", "report_templates", *engine.PARTS)
                if k in done
            ),
        )

    def test_refusals_queue_nothing(self):
        for body, answer in (
            ({"parts": []}, "parts: a list of"),
            ({"parts": "clients"}, "parts: a list of"),
            ({"parts": ["clients", "bogus"]}, "parts: a list of"),
            ({"parts": ["clients"], "activate": "yes"}, "activate: true or false"),
        ):
            with self.subTest(body):
                r = self.ask(self.src, **body)
                self.assertEqual(r.status_code, 400)
                self.assertIn(answer, r.data)
                self.delay.assert_not_called()
        for change, answer in (
            ({"snapshot": {"version": 1}}, OLD_SNAPSHOT),
            ({"last_fetch": None}, "Read the source first."),
        ):
            with self.subTest(answer):
                ImportSource.objects.filter(pk=self.src.pk).update(**change)
                r = self.ask(self.src)
                self.assertEqual((r.status_code, r.data), (400, answer))
                self.delay.assert_not_called()
        self.assertFalse(ImportRun.objects.exists())

    def test_the_parts_are_stored_once_and_in_order(self):
        run = self.queued(self.src, ["devices", "clients", "devices"])
        self.assertEqual(self.read(self.src, run)["parts"], ["clients", "devices"])

    def writers(self, src):
        """(name, request) of everything that writes to a source."""
        base, row = f"{BASE}/{src.pk}", {"devices": [1]}
        send = lambda what, body=None: (  # noqa: E731
            what,
            lambda: self.client.post(f"{base}/{what}/", body or {}, format="json"),
        )
        return [
            ("import", lambda: self.ask(src)),
            send("link"),
            send("release", row),
            send("fetch"),
            send("migrate", row),
            ("put", lambda: self.client.put(f"{base}/", {"name": "x"}, format="json")),
            ("delete", lambda: self.client.delete(f"{base}/")),
        ]

    def test_nothing_else_writes_while_an_import_waits_or_runs(self):
        from_file = _source(from_file=True)

        def upload():
            body = {"file": SimpleUploadedFile("x.bin", b"x"), "key": "k"}
            return self.client.post(
                f"{BASE}/{from_file.pk}/upload/", body, format="multipart"
            )

        pks = [self.queued(self.src), self.queued(from_file)]
        writers = [*self.writers(self.src), ("upload", upload)]
        with (
            patch("importers.views.fetch_task.delay") as fetch,
            patch("importers.views.migrate_task.delay") as migrate,
        ):
            for state in ("queued", "running"):
                if state == "running":
                    ImportRun.objects.filter(pk__in=pks).update(state=state)
                    for src, pk in zip((self.src, from_file), pks):
                        cache.set(lock_id(src.pk), f"import-{pk}", 60)
                for name, send in writers:
                    with self.subTest(f"{name} while {state}"):
                        r = send()
                        self.assertEqual((r.status_code, r.data), (409, BUSY))
                self.assertEqual(fetch_task(self.src.pk), "busy")
                self.assertEqual(migrate_task(self.src.pk, []), "busy")
            fetch.assert_not_called()
            migrate.assert_not_called()
            self.assertEqual(ImportRun.objects.filter(state="running").count(), 2)

            ImportRun.objects.update(state="done")
            cache.clear()
            for name, send in writers:
                if name == "import":
                    continue
                with self.subTest(f"{name} afterwards"):
                    self.assertNotEqual(send().status_code, 409)

    def test_the_next_writer_ends_a_run_whose_worker_is_gone(self):
        run = self.queued(self.src)
        ImportRun.objects.update(state="running")
        # its own lock is no sign of life of the import
        r = self.client.post(f"{BASE}/{self.src.pk}/link/")
        self.assertEqual((r.status_code, r.data), (200, {"linked": 0}))
        self.assertEqual(ImportRun.objects.get(pk=run).state, "cut_off")

    def test_delivered_again_it_runs_once(self):
        run = self.queued(self.src)
        with patch("importers.tasks.engine.run", wraps=engine.run) as work:
            self.assertEqual(import_task(run), "ok")
            before = self.read(self.src, run)
            self.assertEqual(import_task(run), "not queued")
            self.assertEqual(work.call_count, 1)
        self.assertEqual(self.read(self.src, run), before)
        self.assertEqual(import_task(run + 1), "not queued", "gone")

    def test_a_source_that_changed_since_the_preview_is_refused(self):
        run = self.queued(self.src)
        ImportSource.objects.update(last_fetch=djangotime.now())
        self.assertEqual(import_task(run), "refused")
        ended = self.read(self.src, run)
        self.assertEqual((ended["state"], ended["error"]), ("failed", runs.CHANGED))
        self.assertIsNone(ended["result"])

        run = self.queued(self.src)
        ImportSource.objects.update(snapshot={"version": 1})
        self.assertEqual(import_task(run), "refused")
        self.assertEqual(self.read(self.src, run)["error"], OLD_SNAPSHOT)
        self.assertFalse(Client.objects.exists())
        self.assertIsNone(self.shown(self.src))

    def test_who_may_not_import_any_more_is_refused(self):
        john = User.objects.filter(username="john")
        for change in ({"is_superuser": False}, {"is_active": False}):
            with self.subTest(change):
                run = self.queued(self.src)
                john.update(**change)
                self.assertEqual(import_task(run), "refused")
                john.update(is_superuser=True, is_active=True)
                ended = self.read(self.src, run)
                self.assertEqual(
                    (ended["state"], ended["error"]), ("failed", runs.NOT_ALLOWED)
                )
        run = self.queued(self.src)
        john.update(username="jane")
        self.assertEqual(import_task(run), "refused", "gone")
        self.assertFalse(Client.objects.exists())

    def test_the_source_is_read_once_the_lock_is_held(self):
        """What a link or an edit wrote meanwhile is not written back."""
        run, real = self.queued(self.src), runs.held

        @contextmanager
        def late(row):
            with real(row) as acquired:
                ImportSource.objects.update(created={"roles": [7]})
                yield acquired

        with patch("importers.runs.held", late):
            self.assertEqual(import_task(run), "ok")
        created = ImportSource.objects.get(pk=self.src.pk).created
        self.assertEqual(created["roles"], [7])

    def test_waits_for_the_lock_for_a_while(self):
        cache.set(lock_id(self.src.pk), "link", 60)
        run = ImportRun.objects.create(
            source=self.src,
            username="john",
            parts=["clients"],
            snapshot_at=self.src.last_fetch,
        ).pk
        with patch("importers.runs.LOCK_WAIT", 1):
            self.assertEqual(import_task(run), "busy")
        ended = self.read(self.src, run)
        self.assertEqual((ended["state"], ended["error"]), ("failed", BUSY))
        self.assertEqual(cache.get(lock_id(self.src.pk)), "link")

        ImportRun.objects.update(state="queued")
        cache.set(lock_id(self.src.pk), "link", 1)
        self.assertEqual(import_task(run), "ok")

    def test_a_second_delivery_never_fails_the_first(self):
        run = self.queued(self.src)
        cache.set(lock_id(self.src.pk), f"import-{run}", 60)
        with (
            patch("importers.runs.LOCK_WAIT", 0.2),
            patch(
                "importers.runs.time.sleep",
                side_effect=lambda s: ImportRun.objects.update(state="running"),
            ) as slept,
        ):
            self.assertEqual(import_task(run), "busy")
        slept.assert_called()
        self.assertEqual(self.read(self.src, run)["state"], "running")

    def test_an_exception_keeps_the_report_of_the_finished_parts(self):
        fields = [{"model": "client", "name": "Contract", "type": "checkbox"}]
        src = _source()
        src.snapshot = validate({**SNAPSHOT, "custom_fields": fields})
        src.save()
        baker.make("core.CustomField", model="client", name="Contract", type="number")
        run = self.queued(src, FIRST)
        with patch.object(engine, "_env_dropped", side_effect=ValueError(SECRET)):
            self.assertEqual(import_task(run), "failed")
        ended = self.read(src, run)
        self.assertEqual(
            (ended["state"], ended["error"]), ("failed", "unexpected error: ValueError")
        )
        self.assertTrue(ended["finished_at"])
        self.assertEqual(
            ended["progress"],
            {"part": "scripts", "done": 0, "total": 2, "finished": FIRST[:2]},
        )
        result = ended["result"]
        self.assertEqual((result["clients"], result["scripts"]), (2, 0))
        self.assertEqual(result["skipped_total"], {"custom_fields": 1})
        self.assertFalse(Script.objects.exists())
        logged = " ".join(DebugLog.objects.values_list("message", flat=True))
        self.assertIn("ValueError, finished before it: custom_fields, clients", logged)
        self.assertNotIn(SECRET, logged)
        self.assertIsNone(cache.get(lock_id(src.pk)), "the lock is released")

        self.assertEqual(import_now(self, src, FIRST)["clients"], 0)
        self.assertEqual(Script.objects.count(), 2)
        self.assertTrue(GlobalKVStore.objects.exists())

    def test_lists_of_parts_that_did_not_finish_are_not_in_the_report(self):
        # known before any part starts
        baker.make("core.CustomField", model="agent", name="Owner", type="number")
        run = self.queued(self.src, ["clients", "devices"])
        with patch.object(engine, "_released", side_effect=ValueError):
            import_task(run)
        self.assertNotIn("devices", self.read(self.src, run)["result"]["skipped"])
        done = import_now(self, self.src, ["clients", "devices"])
        self.assertIn("devices", done["skipped"])

    def test_works_under_the_name_of_who_asked(self):
        seen = []
        real = engine.run

        def run(*args):
            seen.append(dict(vars(request_local)))
            return real(*args)

        with patch("importers.tasks.engine.run", run):
            for error in (None, ValueError):
                with (
                    self.subTest(error),
                    patch.object(engine, "_size", side_effect=error, return_value=1),
                ):
                    run = self.queued(self.src)
                    # what an earlier task of the worker left behind
                    request_local.debug_info = {"url": "/other"}
                    import_task(run)
                    self.assertEqual(seen.pop(), {"username": "john"})
                    self.assertEqual(vars(request_local), {})
        client = Client.objects.get(name="Acme")
        self.assertEqual((client.created_by, client.modified_by), ("john", "john"))
        entries = AuditLog.objects.filter(object_type="client", action="add")
        self.assertEqual(set(entries.values_list("username", flat=True)), {"john"})
        self.assertEqual(entries.count(), 2)

    def test_a_cache_that_fails_never_ends_the_import(self):
        real = cache.set

        def broken(key, *args, **kwargs):
            if "progress" in key:
                raise ConnectionError
            return real(key, *args, **kwargs)

        run = self.queued(self.src, engine.PARTS)
        with patch("importers.runs.cache.set", side_effect=broken) as tried:
            self.assertEqual(import_task(run), "ok")
        tried.assert_called()
        ImportRun.objects.update(state="failed")
        self.assertEqual(
            self.read(self.src, run)["progress"],
            {
                "part": "",
                "done": 0,
                "total": 0,
                "finished": ["custom_fields", "clients", *engine.PARTS[2:]],
            },
        )

    def test_progress_is_told_about_once_a_second(self):
        told, clock = [], [100.0]
        watch = runs.Watch(ImportRun(pk=1))

        def keep(key, value, ttl):
            told.append((value["part"], value["done"], value["total"]))

        with (
            patch("importers.runs.cache.set", side_effect=keep),
            patch("importers.runs.time.monotonic", side_effect=lambda: clock[0]),
        ):
            for part in ("clients", "scripts"):
                for done in range(5):
                    watch.at(part, done, 4)
                    clock[0] += 0.4
        self.assertEqual(
            told,
            [
                *(("clients", n, 4) for n in (0, 3)),
                *(("scripts", n, 4) for n in (0, 3)),
            ],
        )

    @override_settings(CACHES=TEST_CACHE)
    def test_every_part_counts_all_its_rows(self):
        src = _source()
        src.snapshot = _recorded()
        src.save()
        told = {}

        def at(watch, part, done, total):
            told.setdefault(part, []).append((done, total))

        with patch.object(runs.Watch, "at", at):
            import_now(self, src, engine.PARTS)
        self.assertEqual(told.pop("linking"), [(0, 0)])
        self.assertEqual(set(told), set(engine.PARTS))
        for part, calls in told.items():
            with self.subTest(part):
                # named before its rows are looked up, that can take a while
                self.assertEqual(calls[0], (0, 0))
                total = calls[-1][1]
                self.assertTrue(total)
                self.assertEqual(calls[1:], [(n, total) for n in range(total + 1)])

    def test_the_newest_20_stay(self):
        other = _source()
        kept = self.queued(other)
        for _ in range(22):
            import_task(self.queued(self.src))
        rows = self.client.get(f"{BASE}/{self.src.pk}/runs/").data
        pks = [row["id"] for row in rows]
        self.assertEqual(len(pks), 20)
        newest = self.src.runs.latest("pk").pk
        self.assertEqual(pks, sorted(pks, reverse=True))
        self.assertEqual((pks[0], newest - pks[-1]), (newest, 19))
        self.assertTrue(ImportRun.objects.filter(pk=kept).exists())

    def test_lists_are_complete(self):
        devices = [
            {**SNAPSHOT["devices"][1], "ref": f"r{i}", "hostname": f"pc{i}"}
            for i in range(250)
        ]
        self.src.snapshot = validate({**SNAPSHOT, "devices": devices})
        self.src.save()
        done = import_now(self, self.src, ["devices"])
        self.assertEqual(len(done["skipped"]["devices"]), 250)
        self.assertEqual(done["skipped_total"], {"devices": 250})
        plan = self.client.get(f"{BASE}/{self.src.pk}/plan/").data
        self.assertEqual(len(plan["devices"]["existing"]), 200)

    def test_superusers_only(self):
        run = self.queued(self.src)
        urls = [f"{BASE}/{self.src.pk}/{end}/" for end in ("runs", f"runs/{run}")]
        self.client.force_authenticate(
            user=self.create_user_with_roles(["can_manage_integrations"])
        )
        for url in urls:
            self.check_not_authorized("get", url)
        for url in urls:
            self.check_not_authenticated("get", url)

    def test_a_run_belongs_to_its_source(self):
        run, other = self.queued(self.src), _source()
        for url in (
            f"{BASE}/{other.pk}/runs/{run}/",
            f"{BASE}/{self.src.pk}/runs/{run + 1}/",
            f"{BASE}/{other.pk + 1}/runs/",
        ):
            self.assertEqual(self.client.get(url).status_code, 404)
        self.assertEqual(self.client.get(f"{BASE}/{other.pk}/runs/").data, [])
        self.assertIsNone(self.shown(other))

    def test_a_run_nobody_starts_ends_after_10_minutes(self):
        run = self.queued(self.src)
        ages = djangotime.now() - timedelta(minutes=9), djangotime.now() - timedelta(
            minutes=11
        )
        ImportRun.objects.update(created_at=ages[0])
        self.assertEqual(self.ask(self.src).status_code, 409)
        self.assertEqual(self.shown(self.src), run)

        ImportRun.objects.update(created_at=ages[1])
        self.assertEqual(import_task(run), "not queued", "too late")
        self.assertFalse(Client.objects.exists())
        old = self.read(self.src, run)
        self.assertEqual((old["state"], old["error"]), ("cut_off", runs.NOT_STARTED))
        self.assertIsNone(old["finished_at"])
        self.assertIsNone(self.shown(self.src))

        ImportRun.objects.update(state="queued")
        new = self.queued(self.src)
        self.assertEqual(import_task(run), "not queued", "replaced")
        self.assertEqual(self.read(self.src, run)["state"], "cut_off")
        self.assertEqual(import_task(new), "ok")

    def test_secrets_stay_out_of_what_is_shown_and_logged(self):
        error = ValueError(f"cannot store {SECRET}")
        for target in (None, "_import_keystore", "_import_snippets"):
            run = self.queued(self.src, engine.PARTS)
            with (
                patch.object(engine, target, side_effect=error)
                if target
                else patch.object(engine, "SHOWN", 200)
            ):
                import_task(run)
        seen = [
            self.client.get(f"{BASE}/{self.src.pk}/runs/").data,
            [self.read(self.src, run.pk) for run in self.src.runs.all()],
            list(DebugLog.objects.values_list("message", flat=True)),
            list(
                AuditLog.objects.values_list("message", "before_value", "after_value")
            ),
        ]
        self.assertEqual({r["state"] for r in seen[0]}, {"done", "failed"})
        text = json.dumps(seen, default=str)
        self.assertNotIn(SECRET, text)
        self.assertNotIn("Remove-Item", json.dumps(seen[:3], default=str))

    def test_the_lock_is_given_back_by_its_owner_only(self):
        run, key = ImportRun(pk=5, source=self.src), lock_id(self.src.pk)
        with patch("importers.runs.LOCK_SECONDS", 2):
            with runs.held(run) as acquired:
                self.assertTrue(acquired)
                self.assertEqual(cache.get(key), "import-5")
                # lost, for example to a restart of redis
                cache.set(key, "another", 1)
                time.sleep(0.7)
                self.assertEqual(cache.get(key), "another", "not taken away")
                _wait(lambda: cache.get(key) != "another", 3)
                _wait(lambda: cache.get(key) == "import-5", 3)
                cache.set(key, "another", 60)
            self.assertEqual(cache.get(key), "another")


@override_settings(
    CACHES={
        "default": {
            **settings.CACHES["default"],
            # other test runs use the same redis
            "KEY_PREFIX": f"runs-{uuid.uuid4().hex}",
        }
    },
    MESH_TOKEN_KEY=TEST_MESH_KEY,
)
class TestWorkers(Requests, TransactionTestCase):
    """Workers and requests with connections of their own, and a real redis."""

    def setUp(self):
        CoreSettings.objects.create()
        self.user = baker.make(User, is_superuser=True, username="john")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.src = _source()

    def work(self, job):
        try:
            return job()
        finally:
            connections.close_all()

    def both(self, job) -> list:
        barrier = Barrier(2)

        def run():
            barrier.wait(timeout=10)
            return job()

        with ThreadPoolExecutor(max_workers=2) as pool:
            waiting = [pool.submit(self.work, run) for _ in range(2)]
            return [f.result(timeout=60) for f in waiting]

    def test_two_deliveries_at_once_import_once(self):
        run = self.queued(self.src, FIRST)
        with patch("importers.tasks.engine.run", wraps=engine.run) as work:
            answers = self.both(lambda: import_task(run))
        self.assertEqual(sorted(answers), ["not queued", "ok"])
        self.assertEqual(work.call_count, 1)
        self.assertEqual(self.read(self.src, run)["state"], "done")
        self.assertEqual(Client.objects.count(), 2)

    def test_two_requests_at_once_queue_one(self):
        with patch("importers.views.import_task.delay") as delay:

            def ask():
                client = APIClient()
                client.force_authenticate(user=self.user)
                return client.post(
                    f"{BASE}/{self.src.pk}/import/",
                    {"parts": ["clients"]},
                    format="json",
                ).status_code

            self.assertEqual(sorted(self.both(ask)), [202, 409])
        delay.assert_called_once()
        self.assertEqual(ImportRun.objects.count(), 1)

    def test_a_long_part_shows_its_progress_and_keeps_the_lock(self):
        at_second, go = Event(), Event()

        def slow(script):
            if script["name"] == "Clean temp":
                time.sleep(1.1)
                return []
            at_second.set()
            go.wait(timeout=30)
            return []

        run, key = self.queued(self.src, FIRST), lock_id(self.src.pk)
        with (
            patch("importers.runs.LOCK_SECONDS", 1),
            patch.object(engine, "_env_dropped", side_effect=slow),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            worker = pool.submit(self.work, lambda: import_task(run))
            try:
                self.assertTrue(at_second.wait(timeout=20))
                # longer than the lock lives without the renewal
                time.sleep(2.5)
                shown = self.read(self.src, run)
                self.assertEqual(
                    (shown["state"], shown["result"], shown["progress"]),
                    (
                        "running",
                        None,
                        {
                            "part": "scripts",
                            "done": 1,
                            "total": 2,
                            "finished": FIRST[:2],
                        },
                    ),
                )
                self.assertEqual(Client.objects.count(), 2)
                self.assertFalse(Script.objects.exists(), "not committed yet")
                self.assertEqual(self.shown(self.src), run)
                self.assertEqual(self.ask(self.src).status_code, 409)
            finally:
                go.set()
            self.assertEqual(worker.result(timeout=30), "ok")
        self.assertIsNone(cache.get(key))
        self.assertEqual(self.read(self.src, run)["result"]["scripts"], 2)

    def test_a_killed_worker_leaves_a_report_and_the_next_import_the_rest(self):
        run = self.queued(self.src, engine.PARTS)
        with (
            patch("importers.runs.LOCK_SECONDS", 2),
            patch.object(engine, "_env_dropped", side_effect=lambda s: time.sleep(60)),
        ):
            # the child must not end the session of this process
            connections.close_all()
            worker = multiprocessing.get_context("fork").Process(
                target=import_task, args=(run,), daemon=True
            )
            worker.start()
            try:
                _wait(
                    lambda: (self.read(self.src, run)["progress"] or {}).get("part")
                    == "scripts"
                )
            finally:
                worker.kill()
                worker.join(timeout=10)
        self.assertEqual(self.read(self.src, run)["state"], "running", "still locked")
        _wait(lambda: self.read(self.src, run)["state"] != "running", 5)
        ended = self.read(self.src, run)
        self.assertEqual((ended["state"], ended["error"]), ("cut_off", runs.CUT))
        self.assertIsNone(ended["finished_at"])
        self.assertEqual(ended["progress"]["finished"], FIRST[:2])
        result = ended["result"]
        self.assertEqual(
            (result["clients"], result["custom_fields"], result["devices"]), (2, 3, 0)
        )
        self.assertEqual(ImportRun.objects.get().state, "cut_off", "stored")
        self.assertFalse(Script.objects.exists())

        done = import_now(self, self.src, engine.PARTS)
        self.assertEqual((done["clients"], done["scripts"]), (0, 2))
        self.assertEqual((Client.objects.count(), Script.objects.count()), (2, 2))
        self.assertEqual(ImportedDevice.objects.count(), 4)

    def test_a_worker_that_was_given_up_undoes_its_part(self):
        inside, go = Event(), Event()

        def slow(script):
            inside.set()
            go.wait(timeout=30)
            return []

        run, key = self.queued(self.src, FIRST), lock_id(self.src.pk)
        with (
            patch.object(engine, "_env_dropped", side_effect=slow),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            worker = pool.submit(self.work, lambda: import_task(run))
            try:
                self.assertTrue(inside.wait(timeout=20))
                # as after a restart of redis or a pause of the machine
                cache.delete(key)
                self.assertEqual(self.read(self.src, run)["state"], "cut_off")
                cache.set(key, "link", 60)
            finally:
                go.set()
            self.assertEqual(worker.result(timeout=30), "failed")
        self.assertFalse(Script.objects.exists())
        self.assertFalse(GlobalKVStore.objects.exists())
        self.assertEqual(
            DebugLog.objects.get().message,
            "import from old: CutOff, finished before it: custom_fields, clients",
        )
        ended = self.read(self.src, run)
        self.assertEqual((ended["state"], ended["error"]), ("cut_off", runs.CUT))
        self.assertEqual(ended["result"]["clients"], 2)
        self.assertEqual(cache.get(key), "link", "the lock of another stays")
        cache.delete(key)

    def test_given_up_after_the_last_part_it_links_nothing(self):
        run, real = self.queued(self.src, ["devices"]), runs.Watch.finish

        def finish(watch, part, report):
            real(watch, part, report)
            # given up between the last part and what follows it
            transaction.on_commit(
                lambda: ImportRun.objects.filter(pk=run).update(state="cut_off")
            )

        with (
            patch.object(runs.Watch, "finish", finish),
            patch("importers.engine.link.link_source") as linked,
        ):
            self.assertEqual(import_task(run), "failed")
        linked.assert_not_called()
        self.assertIsNone(ImportSource.objects.get(pk=self.src.pk).last_import)
        self.assertEqual(ImportedDevice.objects.count(), 4)
        self.assertEqual(self.read(self.src, run)["state"], "cut_off")
        entry = AuditLog.objects.get(message="john imported from old: devices")
        self.assertNotIn("failed", entry.after_value)
