# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import datetime as dt
import hashlib
import os
import socket
import tempfile
from types import SimpleNamespace
from unittest import mock

from django.core.cache import cache
from django.test import SimpleTestCase
from django.test.utils import override_settings
from django.utils import timezone as djangotime
from knox.models import AuthToken
from model_bakery import baker

from accounts.utils import grant_console_stepup
from deploy import (
    checksums,
    iso,
    iso_layout,
    iso_views,
    matrix,
    signing,
    tasks,
    windows,
)
from deploy.models import BaseIso
from logs.models import AuditLog
from ulrmm.test import LOCMEM_CACHE, ULRMMTestCase

INFO = {
    "label": "WIN11",
    "size": 4096,
    "bios": True,
    "efi": True,
    "udf": True,
    "os": "windows",
}


def layout(label="ULRMM"):
    return SimpleNamespace(
        label=label,
        files=[("autounattend.xml", b"<x/>"), ("a.exe", b"MZ" * 8)],
        edits={},
        notes=["a note"],
    )


class IsoTestCase(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.setup_base_instance()
        self.deployment = baker.make(
            "clients.Deployment",
            site=self.site1,
            mon_type="workstation",
            goarch="amd64",
            expiry=djangotime.now() + dt.timedelta(days=2),
            install_flags={"power": True, "ping": False, "rdp": False},
        )
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        over = override_settings(ISO_DIR=self.dir, CACHES=LOCMEM_CACHE)
        over.enable()
        self.addCleanup(over.disable)
        for p in (
            mock.patch.object(windows, "_agent_install_ps1", return_value="# a\n"),
            mock.patch.object(signing, "dist_pubkey_ok", return_value=True),
            mock.patch.object(tasks.inspect_base_iso, "delay"),
            mock.patch.object(tasks.download_base_iso, "delay"),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.body = {"deployment": self.deployment.pk, "target": "win11-pro"}

    def put(self, name, data=b"iso"):
        with open(os.path.join(self.dir, name), "wb") as f:
            f.write(data)

    def ready(self, **kw):
        kw = {"filename": "w.iso", "os": "windows", "status": "ready", **kw}
        return baker.make("deploy.BaseIso", name="w", **kw)


class TestLibrary(IsoTestCase):
    def test_register_rejects_bad_names(self):
        self.put("ok.iso")
        for name in ("../x.iso", "/etc/passwd", "a/b.iso", "gone.iso", "ok.txt", 5):
            r = self.client.post("/deploy/iso/library/", {"filename": name})
            self.assertEqual(r.status_code, 400, name)
        self.assertEqual(BaseIso.objects.count(), 0)

    def test_register_rejects_non_https_url(self):
        for url in (
            "http://x.test/a.iso",
            "ftp://x.test/a.iso",
            "https:///a.iso",
            # urllib3 would connect to internal.lan, urlparse sees example.com
            "https://internal.lan\\@example.com/x.iso",
        ):
            r = self.client.post("/deploy/iso/library/", {"url": url})
            self.assertEqual(r.status_code, 400, url)

    def test_register_file_and_duplicate(self):
        self.put("ok.iso")
        r = self.client.post("/deploy/iso/library/", {"filename": "ok.iso"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data["filename"], "ok.iso")
        self.assertEqual(r.data["status"], "inspecting")
        tasks.inspect_base_iso.delay.assert_called_once_with(r.data["id"])
        again = self.client.post("/deploy/iso/library/", {"filename": "ok.iso"})
        self.assertEqual(again.status_code, 400)

    def test_register_race_is_an_error_not_a_500(self):
        self.put("ok.iso")
        baker.make("deploy.BaseIso", name="ok", filename="ok.iso")
        with mock.patch.object(iso_views, "_known_file", return_value=None):
            r = self.client.post("/deploy/iso/library/", {"filename": "ok.iso"})
        self.assertEqual(r.status_code, 400)
        with mock.patch.object(iso_views, "_url_filename", return_value="ok.iso"):
            r = self.client.post("/deploy/iso/library/", {"url": "https://x.test/a"})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(BaseIso.objects.count(), 1)

    def test_register_url_names_the_file(self):
        r = self.client.post(
            "/deploy/iso/library/", {"url": "https://x.test/p/debian%20x.iso?a=1"}
        )
        self.assertEqual(r.data["filename"], "debian-x.iso")
        self.assertEqual(r.data["status"], "downloading")
        tasks.download_base_iso.delay.assert_called_once_with(r.data["id"])
        r = self.client.post("/deploy/iso/library/", {"url": "https://x.test/get"})
        self.assertRegex(r.data["filename"], r"^download-\d+\.iso$")

    def test_url_dedup_and_error_reuse(self):
        url = "https://x.test/d.iso"
        a = self.client.post("/deploy/iso/library/", {"url": url})
        b = self.client.post("/deploy/iso/library/", {"url": url})
        self.assertEqual(a.data["id"], b.data["id"])
        self.assertEqual(BaseIso.objects.count(), 1)
        BaseIso.objects.update(status="error", error="boom")
        c = self.client.post("/deploy/iso/library/", {"url": url})
        self.assertEqual(c.data["id"], a.data["id"])
        self.assertEqual((c.data["status"], c.data["error"]), ("downloading", ""))

    def test_second_post_with_another_sha256(self):
        url = "https://x.test/d.iso"

        def post(sha):
            return self.client.post("/deploy/iso/library/", {"url": url, "sha256": sha})

        a = self.client.post("/deploy/iso/library/", {"url": url})
        b = post("AB" * 32)
        self.assertEqual((b.status_code, b.data["id"]), (200, a.data["id"]))
        self.assertEqual(BaseIso.objects.get().expected_sha256, "ab" * 32)
        self.assertEqual(post("ab" * 32).status_code, 200)
        self.assertEqual(post("cd" * 32).status_code, 400)
        BaseIso.objects.update(status="ready", expected_sha256="", sha256="ef" * 32)
        self.assertEqual(post("cd" * 32).status_code, 400)
        self.assertEqual(post("EF" * 32).status_code, 200)
        BaseIso.objects.update(status="verifying", sha256="")
        self.assertEqual(post("cd" * 32).status_code, 400)
        self.assertEqual(BaseIso.objects.get().expected_sha256, "")
        self.assertEqual(BaseIso.objects.count(), 1)

    def test_sha256_stored_lowercase_and_validated(self):
        url = "https://x.test/d.iso"
        bad = self.client.post("/deploy/iso/library/", {"url": url, "sha256": "zz"})
        self.assertEqual(bad.status_code, 400)
        r = self.client.post(
            "/deploy/iso/library/", {"url": url, "sha256": "AB" * 32, "target": "t1"}
        )
        self.assertEqual(r.data["expected_sha256"], "ab" * 32)
        self.assertEqual(r.data["target"], "t1")

    def test_sha256_url_parsing(self):
        resp = mock.MagicMock()
        resp.__enter__.return_value = resp
        resp.iter_content.return_value = [f"{'cd' * 32}  d.iso\n".encode()]
        with (
            mock.patch.object(tasks, "_check_host", return_value="93.184.216.34"),
            mock.patch.object(tasks, "_fetch", return_value=resp),
        ):
            r = self.client.post(
                "/deploy/iso/library/",
                {"url": "https://x.test/d.iso", "sha256_url": "https://x.test/SUMS"},
            )
            self.assertEqual(r.data["expected_sha256"], "cd" * 32)
            bad = self.client.post(
                "/deploy/iso/library/",
                {"url": "https://x.test/e.iso", "sha256_url": "https://x.test/SUMS"},
            )
        self.assertEqual(bad.status_code, 400)

    def test_catalogue_link_moves_to_the_next_point_release(self):
        target = next(t for t in matrix.all_targets() if t.get("downloads"))
        d = target["downloads"][0]
        new = d["url"].rpartition("/")[0] + "/newer.iso"
        with mock.patch.object(
            checksums, "current", return_value=(new, "ab" * 32)
        ) as current:
            r = self.client.post(
                "/deploy/iso/library/",
                {
                    "url": d["url"],
                    "sha256_url": d["sha256_url"],
                    "target": target["id"],
                },
                format="json",
            )
        self.assertEqual(r.status_code, 200, r.data)
        current.assert_called_once_with(d["url"], d["sha256_url"])
        self.assertEqual(
            (r.data["source_url"], r.data["filename"], r.data["expected_sha256"]),
            (new, "newer.iso", "ab" * 32),
        )
        # someone else's link keeps the exact file they asked for
        with mock.patch.object(
            checksums, "expected_sha256", return_value="cd" * 32
        ) as exact:
            r = self.client.post(
                "/deploy/iso/library/",
                {"url": "https://x.test/o.iso", "sha256_url": "https://x.test/S"},
                format="json",
            )
        self.assertEqual(r.status_code, 200, r.data)
        exact.assert_called_once()
        self.assertEqual(r.data["source_url"], "https://x.test/o.iso")

    def test_progress_endpoint(self):
        row = baker.make(
            "deploy.BaseIso", name="d", filename="d.iso", status="downloading"
        )
        idle = self.client.get("/deploy/iso/library/progress/")
        self.assertEqual(idle.data[0]["progressPercent"], 0)
        tasks.dl_set(row.pk, status="downloading", progressPercent=42.0)
        r = self.client.get("/deploy/iso/library/progress/")
        self.assertEqual(r.data[0]["id"], row.pk)
        self.assertEqual(r.data[0]["progressPercent"], 42.0)
        self.assertEqual(r.data[0]["filename"], "d.iso")

    def test_long_signed_link_is_stored(self):
        url = "https://x.test/w.iso?sig=" + "a" * 400
        r = self.client.post("/deploy/iso/library/", {"url": url}, format="json")
        self.assertEqual((r.status_code, r.data["source_url"]), (200, url))
        url += "a" * 2000
        r = self.client.post("/deploy/iso/library/", {"url": url}, format="json")
        self.assertEqual(r.status_code, 400)

    def test_progress_hides_images_of_other_sites(self):
        self.ready(filename="b.iso", kind="built", status="error")
        user = self.create_user_with_roles(["can_list_deployments"])
        self.client.force_authenticate(user=user)
        self.assertEqual(self.client.get("/deploy/iso/library/progress/").data, [])

    def test_cancel_ends_a_dead_download_and_retry_forgets_it(self):
        row = baker.make(
            "deploy.BaseIso",
            name="d",
            filename="d.iso",
            status="downloading",
            source_url="https://x.test/d.iso",
        )
        url = f"/deploy/iso/library/{row.pk}"
        # a task that still reports stops by itself
        tasks.dl_set(row.pk, status="downloading")
        r = self.client.post(f"{url}/cancel/")
        self.assertEqual(r.data["status"], "downloading")
        cache.set(f"iso:dl:lock:{row.pk}", 1, 60)
        cache.set(tasks.dl_key(row.pk), {"at": 1}, 60)
        r = self.client.post(f"{url}/cancel/")
        self.assertEqual((r.data["status"], r.data["error"]), ("error", "cancelled"))
        # its message may still be in the queue
        self.assertEqual(tasks.download_base_iso(row.pk), "cancelled")
        self.assertEqual(self.client.post(f"{url}/retry/").status_code, 200)
        self.assertIsNone(cache.get(f"iso:dl:cancel:{row.pk}"))
        self.assertIsNone(cache.get(f"iso:dl:lock:{row.pk}"))

    def test_cancel_and_retry(self):
        row = baker.make(
            "deploy.BaseIso",
            name="d",
            filename="d.iso",
            status="downloading",
            source_url="https://x.test/d.iso",
        )
        with mock.patch.object(tasks, "dl_cancel") as cancel:
            r = self.client.post(f"/deploy/iso/library/{row.pk}/cancel/")
        self.assertEqual(r.status_code, 200)
        cancel.assert_called_once_with(row.pk)
        self.assertEqual(
            self.client.post(f"/deploy/iso/library/{row.pk}/retry/").status_code, 400
        )
        row.status, row.error = "error", "x"
        row.save()
        self.assertEqual(
            self.client.post(f"/deploy/iso/library/{row.pk}/cancel/").status_code, 400
        )
        r = self.client.post(f"/deploy/iso/library/{row.pk}/retry/")
        self.assertEqual((r.data["status"], r.data["error"]), ("downloading", ""))
        tasks.download_base_iso.delay.assert_called_with(row.pk)

    def test_retry_of_an_upload_inspects_its_file(self):
        row = baker.make(
            "deploy.BaseIso",
            name="u",
            filename="u.iso",
            status="error",
            error="interrupted",
        )
        url = f"/deploy/iso/library/{row.pk}/retry/"
        self.assertEqual(self.client.post(url).status_code, 400)
        self.put("u.iso")
        r = self.client.post(url)
        self.assertEqual((r.data["status"], r.data["error"]), ("inspecting", ""))
        tasks.inspect_base_iso.delay.assert_called_once_with(row.pk)
        tasks.download_base_iso.delay.assert_not_called()

    def test_scan_verify_list_delete(self):
        self.put("a.iso")
        self.put("b.iso")
        self.put("notes.txt")
        r = self.client.post("/deploy/iso/library/scan/")
        self.assertEqual([x["filename"] for x in r.data], ["a.iso", "b.iso"])
        self.assertEqual(self.client.post("/deploy/iso/library/scan/").data, [])
        row = BaseIso.objects.get(filename="a.iso")
        BaseIso.objects.filter(pk=row.pk).update(status="error", error="bad")
        r = self.client.post(f"/deploy/iso/library/{row.pk}/verify/")
        self.assertEqual(r.data["status"], "inspecting")
        self.assertEqual(r.data["error"], "")
        self.assertEqual(len(self.client.get("/deploy/iso/library/").data), 2)
        r = self.client.post(f"/deploy/iso/library/{row.pk}/verify/")
        self.assertEqual(r.status_code, 400)
        r = self.client.delete(f"/deploy/iso/library/{row.pk}/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("deleted image a", AuditLog.objects.latest("id").message)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "a.iso")))
        self.assertFalse(BaseIso.objects.filter(pk=row.pk).exists())
        self.assertEqual(
            self.client.delete("/deploy/iso/library/9999/").status_code, 404
        )

    def test_needs_the_manage_flag(self):
        user = self.create_user_with_roles(["can_list_deployments"])
        self.client.force_authenticate(user=user)
        self.assertEqual(self.client.get("/deploy/iso/library/").status_code, 200)
        for url in ("library/", "library/scan/", "plan/", "seed/", "build/"):
            r = self.client.post(f"/deploy/iso/{url}", self.body, format="json")
            self.assertEqual(r.status_code, 403, url)
        self.assertEqual(self.client.delete("/deploy/iso/library/1/").status_code, 403)


class TestLibraryTasks(IsoTestCase):
    def test_inspect_fills_the_row(self):
        self.put("w.iso")
        row = baker.make("deploy.BaseIso", name="w", filename="w.iso")
        with (
            mock.patch.object(iso, "sha256_of", return_value="ab" * 32),
            mock.patch.object(iso, "inspect", return_value=INFO),
        ):
            self.assertEqual(tasks.inspect_base_iso(row.pk), "ready")
        row.refresh_from_db()
        self.assertEqual((row.status, row.os, row.label), ("ready", "windows", "WIN11"))
        self.assertEqual((row.sha256, row.size), ("ab" * 32, 4096))
        self.assertTrue(row.bios and row.efi and row.udf)

    def test_row_deleted_during_inspect_leaves_no_file(self):
        self.put("w.iso")
        row = baker.make("deploy.BaseIso", name="w", filename="w.iso")

        def deleted(path):
            BaseIso.objects.filter(pk=row.pk).delete()
            return INFO

        with (
            mock.patch.object(iso, "sha256_of", return_value="ab" * 32),
            mock.patch.object(iso, "inspect", side_effect=deleted),
        ):
            self.assertEqual(tasks.inspect_base_iso(row.pk), "gone")
        self.assertFalse(BaseIso.objects.filter(pk=row.pk).exists())
        self.assertEqual(os.listdir(self.dir), [])

    def test_check_reports_a_changed_file(self):
        self.put("w.iso", b"changed")
        row = self.ready(sha256=hashlib.sha256(b"first").hexdigest())
        with mock.patch.object(iso, "inspect", return_value=INFO):
            tasks.inspect_base_iso(row.pk)
            row.refresh_from_db()
            self.assertEqual(row.status, "error")
            self.assertIn("changed on the disk", row.error)
            self.assertEqual(row.sha256, hashlib.sha256(b"first").hexdigest())
            # the owner accepts the replaced file with Retry
            r = self.client.post(f"/deploy/iso/library/{row.pk}/retry/")
            self.assertEqual(r.status_code, 200)
            tasks.inspect_base_iso(row.pk)
        row.refresh_from_db()
        self.assertEqual(row.status, "ready")
        self.assertEqual(row.sha256, hashlib.sha256(b"changed").hexdigest())

    def test_download_needs_free_space(self):
        row = baker.make(
            "deploy.BaseIso",
            name="d",
            filename="d.iso",
            source_url="https://x.test/d.iso",
            status="downloading",
        )
        resp = mock.MagicMock(headers={"Content-Length": str(3 << 30)}, history=[])
        resp.__enter__.return_value = resp
        with (
            mock.patch.object(tasks, "_check_host"),
            mock.patch.object(tasks, "_fetch", return_value=resp),
            mock.patch.object(
                tasks.shutil, "disk_usage", return_value=SimpleNamespace(free=2 << 30)
            ),
        ):
            tasks.download_base_iso(row.pk)
        resp.iter_content.assert_not_called()
        row.refresh_from_db()
        self.assertEqual(row.status, "error")
        self.assertIn("Not enough free space", row.error)

    def test_inspect_error_is_kept(self):
        row = baker.make("deploy.BaseIso", name="w", filename="w.iso")
        with mock.patch.object(iso, "sha256_of", side_effect=iso.IsoError("not iso")):
            tasks.inspect_base_iso(row.pk)
        row.refresh_from_db()
        self.assertEqual((row.status, row.error), ("error", "not iso"))

    def test_download_streams_and_inspects(self):
        row = baker.make(
            "deploy.BaseIso",
            name="d",
            filename="d.iso",
            source_url="https://x.test/d.iso",
            status="downloading",
        )
        resp = mock.MagicMock(headers={}, history=[], url="https://x.test/d.iso")
        resp.__enter__.return_value = resp
        resp.iter_content.return_value = [b"ab", b"cd"]
        with (
            mock.patch.object(tasks, "_check_host"),
            mock.patch.object(tasks, "_fetch", return_value=resp),
            mock.patch.object(iso, "sha256_of", return_value="cd" * 32),
            mock.patch.object(iso, "inspect", return_value=INFO),
        ):
            self.assertEqual(tasks.download_base_iso(row.pk), "ready")
        with open(os.path.join(self.dir, "d.iso"), "rb") as f:
            self.assertEqual(f.read(), b"abcd")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "d.iso.part")))

    def test_download_deleted_during_inspect_leaves_no_file(self):
        row = baker.make(
            "deploy.BaseIso",
            name="d",
            filename="d.iso",
            source_url="https://x.test/d.iso",
            status="downloading",
        )
        resp = mock.MagicMock(headers={}, history=[], url="https://x.test/d.iso")
        resp.__enter__.return_value = resp
        resp.iter_content.return_value = [b"abcd"]

        def deleted(path):
            BaseIso.objects.filter(pk=row.pk).delete()
            return INFO

        with (
            mock.patch.object(tasks, "_check_host"),
            mock.patch.object(tasks, "_fetch", return_value=resp),
            mock.patch.object(iso, "sha256_of", return_value="cd" * 32),
            mock.patch.object(iso, "inspect", side_effect=deleted),
        ):
            self.assertEqual(tasks.download_base_iso(row.pk), "gone")
        self.assertFalse(BaseIso.objects.filter(pk=row.pk).exists())
        self.assertEqual(os.listdir(self.dir), [])

    def test_download_deleted_during_verify_leaves_no_file(self):
        row = baker.make(
            "deploy.BaseIso",
            name="d",
            filename="d.iso",
            source_url="https://x.test/d.iso",
            status="downloading",
        )
        resp = mock.MagicMock(headers={}, history=[], url="https://x.test/d.iso")
        resp.__enter__.return_value = resp
        resp.iter_content.return_value = [b"abcd"]

        def deleted(path, progress=None):
            BaseIso.objects.filter(pk=row.pk).delete()
            return "cd" * 32

        with (
            mock.patch.object(tasks, "_check_host"),
            mock.patch.object(tasks, "_fetch", return_value=resp),
            mock.patch.object(iso, "sha256_of", side_effect=deleted),
        ):
            self.assertEqual(tasks.download_base_iso(row.pk), "gone")
        self.assertFalse(BaseIso.objects.filter(pk=row.pk).exists())
        self.assertEqual(os.listdir(self.dir), [])

    def test_api_delete_during_verify_is_gone(self):
        row = baker.make(
            "deploy.BaseIso",
            name="d",
            filename="d.iso",
            source_url="https://x.test/d.iso",
            status="downloading",
        )
        resp = mock.MagicMock(headers={}, history=[], url="https://x.test/d.iso")
        resp.__enter__.return_value = resp
        resp.iter_content.return_value = [b"abcd"]

        def deleted(path, progress=None):
            r = self.client.delete(f"/deploy/iso/library/{row.pk}/")
            self.assertEqual(r.status_code, 200)
            return "cd" * 32

        with (
            mock.patch.object(tasks, "_check_host"),
            mock.patch.object(tasks, "_fetch", return_value=resp),
            mock.patch.object(iso, "sha256_of", side_effect=deleted),
        ):
            self.assertEqual(tasks.download_base_iso(row.pk), "gone")
        self.assertFalse(BaseIso.objects.filter(pk=row.pk).exists())
        self.assertEqual(os.listdir(self.dir), [])

    def test_reregistered_file_is_kept(self):
        self.put("w.iso")
        row = baker.make("deploy.BaseIso", name="w", filename="w.iso")

        def replaced(path):
            BaseIso.objects.filter(pk=row.pk).delete()
            baker.make("deploy.BaseIso", name="w2", filename="w.iso")
            return INFO

        with (
            mock.patch.object(iso, "sha256_of", return_value="ab" * 32),
            mock.patch.object(iso, "inspect", side_effect=replaced),
        ):
            self.assertEqual(tasks.inspect_base_iso(row.pk), "gone")
        self.assertTrue(os.path.isfile(os.path.join(self.dir, "w.iso")))
        self.assertTrue(BaseIso.objects.filter(filename="w.iso").exists())

    def test_download_over_the_cap_removes_the_part_file(self):
        row = baker.make(
            "deploy.BaseIso",
            name="d",
            filename="d.iso",
            source_url="https://x.test/d.iso",
            status="downloading",
        )
        resp = mock.MagicMock(headers={}, history=[], url="https://x.test/d.iso")
        resp.__enter__.return_value = resp
        resp.iter_content.return_value = [b"abcd"]
        with (
            mock.patch.object(tasks, "_check_host"),
            mock.patch.object(tasks, "_fetch", return_value=resp),
            mock.patch.object(tasks, "MAX_DOWNLOAD", 3),
        ):
            self.assertEqual(tasks.download_base_iso(row.pk), "error")
        row.refresh_from_db()
        self.assertEqual(row.status, "error")
        self.assertEqual(os.listdir(self.dir), [])

    def test_prune_removes_old_jobs_only(self):
        jobs = os.path.join(self.dir, "jobs")
        os.makedirs(jobs)
        for name in ("old.iso", "new.iso"):
            open(os.path.join(jobs, name), "wb").close()
        old = os.path.join(jobs, "old.iso")
        os.utime(old, (1, 1))
        stale = os.path.join(tasks.iso_uploads_dir(), "a" * 32 + ".part")
        open(stale, "wb").close()
        os.utime(stale, (1, 1))
        self.assertEqual(tasks.prune_iso_jobs(), 2)
        self.assertEqual(os.listdir(jobs), ["new.iso"])
        self.assertFalse(os.path.exists(stale))


class TestIsoUploads(IsoTestCase):
    def setUp(self):
        super().setUp()
        token, _ = AuthToken.objects.create(user=self.john)
        self.client.force_authenticate(user=self.john, token=token)
        grant_console_stepup(self.john)

    def start(self, filename="new.iso", size=6):
        body = {"filename": filename, "size": size}
        return self.client.post("/deploy/iso/uploads/", body, format="json")

    def chunk(self, uid, data, start=0):
        return self.client.put(
            f"/deploy/iso/uploads/{uid}/",
            data,
            content_type="application/octet-stream",
            HTTP_CONTENT_RANGE=f"bytes {start}-{start + len(data) - 1}/6",
        )

    def finish(self, uid):
        return self.client.post(f"/deploy/iso/uploads/{uid}/finish/")

    def test_flow_registers_and_inspects(self):
        r = self.start()
        self.assertEqual(r.status_code, 201, r.data)
        uid = r.data["id"]
        self.assertEqual(self.chunk(uid, b"abc").data, {"received": 3})
        self.assertEqual(self.chunk(uid, b"abc").status_code, 409)
        self.assertEqual(
            self.client.get(f"/deploy/iso/uploads/{uid}/").data["received"], 3
        )
        self.assertEqual(self.chunk(uid, b"def", 3).data, {"received": 6})
        r = self.finish(uid)
        self.assertEqual(r.status_code, 200, r.data)
        self.assertEqual((r.data["filename"], r.data["kind"]), ("new.iso", "base"))
        tasks.inspect_base_iso.delay.assert_called_once_with(r.data["id"])
        with open(os.path.join(self.dir, "new.iso"), "rb") as f:
            self.assertEqual(f.read(), b"abcdef")
        self.assertEqual(os.listdir(tasks.iso_uploads_dir()), [])
        self.assertIn(
            "uploaded base image new.iso", AuditLog.objects.latest("id").message
        )

    def test_refusals(self):
        for name in ("../x.iso", "a/b.iso", ".x.iso", "x.img", 5):
            self.assertEqual(self.start(name).status_code, 400, name)
        self.put("taken.iso")
        self.assertEqual(self.start("taken.iso").status_code, 400)
        self.assertEqual(self.start(size=tasks.MAX_DOWNLOAD + 1).status_code, 400)
        uid = self.start().data["id"]
        self.chunk(uid, b"abc")
        r = self.finish(uid)
        self.assertEqual(r.status_code, 400)
        self.assertIn("not complete", r.data)
        self.chunk(uid, b"def", 3)
        self.put("new.iso")
        self.assertEqual(self.finish(uid).status_code, 400)
        self.assertEqual(BaseIso.objects.count(), 0)
        self.assertEqual(
            self.client.delete(f"/deploy/iso/uploads/{uid}/").status_code, 200
        )
        self.assertEqual(os.listdir(tasks.iso_uploads_dir()), [])

    def test_finish_race_and_failed_move_keep_the_staged_file(self):
        uid = self.start().data["id"]
        self.chunk(uid, b"abcdef")
        other = baker.make("deploy.BaseIso", name="new", filename="new.iso")
        with mock.patch.object(iso_views, "_taken", return_value=False):
            r = self.finish(uid)
        self.assertEqual(r.status_code, 400)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "new.iso")))
        other.delete()
        with mock.patch.object(iso_views.os, "replace", side_effect=OSError("io")):
            with self.assertRaises(OSError):
                self.finish(uid)
        self.assertEqual(BaseIso.objects.count(), 0)
        self.assertEqual(self.finish(uid).status_code, 200)
        with open(os.path.join(self.dir, "new.iso"), "rb") as f:
            self.assertEqual(f.read(), b"abcdef")

    def test_needs_stepup(self):
        self.client.force_authenticate(user=self.john)
        r = self.start()
        self.assertEqual((r.status_code, r.data["stepup"]), (403, True))


class TestIsoDownload(IsoTestCase):
    def link(self, row):
        return self.client.post(f"/deploy/iso/library/{row.pk}/link/")

    def test_link_and_download(self):
        self.put("w.iso", b"IMAGE")
        row = self.ready(sha256="ab" * 32)
        r = self.link(row)
        self.assertEqual(r.status_code, 200)
        token = r.data["url"].rstrip("/").rsplit("/", 1)[1]
        self.assertIn("downloaded image w", AuditLog.objects.latest("id").message)
        self.client.force_authenticate(user=None)
        url = f"/deploy/iso/download/{token}/"
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r["X-Accel-Redirect"], "/private/iso/w.iso")
        self.assertEqual(r["Content-Disposition"], 'attachment; filename="w.iso"')
        self.assertEqual((r["X-Sha256"], r["Cache-Control"]), ("ab" * 32, "no-store"))
        with override_settings(DEBUG=True):
            r = self.client.get(url)
            self.assertEqual(b"".join(r.streaming_content), b"IMAGE")
        self.assertEqual(self.client.get(url[:-2] + "x/").status_code, 404)
        BaseIso.objects.filter(pk=row.pk).update(status="inspecting")
        self.assertEqual(self.client.get(url).status_code, 404)

    def test_built_link_needs_stepup(self):
        self.put("b.iso")
        r = self.link(self.ready(filename="b.iso", kind="built"))
        self.assertEqual((r.status_code, r.data["stepup"]), (403, True))

    def test_link_needs_a_ready_row(self):
        self.put("w.iso")
        row = self.ready(status="inspecting")
        self.assertEqual(self.link(row).status_code, 400)

    def test_built_rows_stay_in_the_site_scope(self):
        other = baker.make("clients.Deployment", site=self.site3)
        for name in ("a.iso", "b.iso", "c.iso", "w.iso"):
            self.put(name)
        mine = self.ready(filename="a.iso", kind="built", deployment=self.deployment)
        theirs = self.ready(filename="b.iso", kind="built", deployment=other)
        # built before rows knew their deployment
        old = self.ready(filename="c.iso", kind="built")
        base = self.ready()
        user = self.create_user_with_roles(
            ["can_list_deployments", "can_manage_deployments"]
        )
        user.role.can_view_sites.set([self.site1])
        self.client.force_authenticate(user=user)

        r = self.client.get("/deploy/iso/library/")
        self.assertEqual({x["id"] for x in r.data}, {mine.pk, base.pk})
        for row in (theirs, old):
            self.assertEqual(self.link(row).status_code, 404)
            r = self.client.delete(f"/deploy/iso/library/{row.pk}/")
            self.assertEqual(r.status_code, 404)
            self.assertTrue(BaseIso.objects.filter(pk=row.pk).exists())
        r = self.link(mine)
        self.assertEqual((r.status_code, r.data["stepup"]), (403, True))
        r = self.client.delete(f"/deploy/iso/library/{mine.pk}/")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(BaseIso.objects.filter(pk=mine.pk).exists())

        self.client.force_authenticate(user=self.john)
        r = self.client.get("/deploy/iso/library/")
        self.assertEqual({x["id"] for x in r.data}, {theirs.pk, old.pk, base.pk})


class TestIsoBuilds(IsoTestCase):
    def mocks(self):
        for p in (
            mock.patch.object(
                iso_layout, "agent_payload", return_value=("a.exe", b"M")
            ),
            mock.patch.object(iso_layout, "seed", return_value=layout()),
            mock.patch.object(iso_layout, "full", return_value=layout("WIN11")),
        ):
            p.start()
            self.addCleanup(p.stop)

    def job(self, char):
        job = char * 32
        tasks.iso_job_new(job, user="john", state="queued", pct=0)
        self.addCleanup(cache.delete, f"iso:job:{job}")
        return job

    def test_plan_seed_and_full(self):
        self.mocks()
        r = self.client.post("/deploy/iso/plan/", self.body, format="json")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data["label"], "ULRMM")
        self.assertEqual(r.data["files"], ["autounattend.xml", "a.exe"])
        self.assertEqual(r.data["notes"], ["a note"])
        self.assertEqual(r.data["agent"], "a.exe")
        # an agent the layout leaves out is not announced
        with mock.patch.object(
            iso_layout, "agent_payload", return_value=("b.exe", b"")
        ):
            r = self.client.post("/deploy/iso/plan/", self.body, format="json")
        self.assertIsNone(r.data["agent"])
        self.assertEqual(r.data["size_hint"], 4 + 16)
        body = {**self.body, "mode": "full", "base": None}
        self.assertEqual(
            self.client.post("/deploy/iso/plan/", body, format="json").status_code, 400
        )
        base = self.ready()
        body["base"] = base.pk
        r = self.client.post("/deploy/iso/plan/", body, format="json")
        self.assertEqual(r.data["label"], "WIN11")
        self.assertEqual(iso_layout.full.call_args.args[4]["os"], "windows")

    def test_seed_streams_the_bytes_with_headers_and_audit(self):
        self.mocks()
        blob = bytes(range(256)) * 1000
        before = AuditLog.objects.count()
        with mock.patch.object(iso, "seed_iso", return_value=blob) as seed:
            r = self.client.post("/deploy/iso/seed/", self.body, format="json")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(seed.call_args.args[0], "ULRMM")
        self.assertEqual(r["Content-Type"], "application/x-iso9660-image")
        self.assertEqual(r["Content-Length"], str(len(blob)))
        self.assertEqual(r["X-Volume-Label"], "ULRMM")
        self.assertIn("-seed.iso", r["Content-Disposition"])
        self.assertTrue(r["Content-Disposition"].startswith("attachment"))
        got = b"".join(r.streaming_content)
        self.assertEqual(got, blob)
        self.assertEqual(r["X-Sha256"], hashlib.sha256(got).hexdigest())
        self.assertEqual(AuditLog.objects.count(), before + 1)
        self.assertIn(
            "built a win11-pro seed ISO", AuditLog.objects.latest("id").message
        )

    def test_build_checks_the_base(self):
        self.mocks()
        for base in (None, 999):
            body = {**self.body, "base": base}
            r = self.client.post("/deploy/iso/build/", body, format="json")
            self.assertEqual(r.status_code, 400)
        linux = self.ready(filename="l.iso", os="debian")
        body = {**self.body, "base": linux.pk}
        r = self.client.post("/deploy/iso/build/", body, format="json")
        self.assertEqual(r.status_code, 400)
        busy = self.ready(filename="b.iso", status="inspecting")
        body = {**self.body, "base": busy.pk}
        r = self.client.post("/deploy/iso/build/", body, format="json")
        self.assertEqual(r.status_code, 400)
        built = self.ready(filename="x.iso", kind="built")
        body = {**self.body, "base": built.pk}
        r = self.client.post("/deploy/iso/build/", body, format="json")
        self.assertEqual(r.status_code, 400)

    def test_build_job_lifecycle(self):
        self.mocks()
        base = self.ready()
        self.put("w.iso", b"base")
        before = AuditLog.objects.count()
        body = {**self.body, "profile": {}, "base": base.pk}
        with mock.patch.object(tasks.build_iso_task, "delay") as delay:
            r = self.client.post("/deploy/iso/build/", body, format="json")
        self.assertEqual(r.status_code, 200)
        job = r.data["job"]
        self.addCleanup(cache.delete, f"iso:job:{job}")
        self.assertRegex(job, r"^[0-9a-f]{32}$")
        self.assertEqual(delay.call_args.args[0], job)
        self.assertEqual(delay.call_args.args[2], "john")
        self.assertIn(
            "started a win11-pro ISO build", AuditLog.objects.latest("id").message
        )
        self.assertEqual(AuditLog.objects.count(), before + 1)
        status = self.client.get(f"/deploy/iso/jobs/{job}/")
        self.assertEqual((status.data["state"], status.data["iso"]), ("queued", None))

        def inject(src, out, files, *, edits=None, progress=None):
            progress(5, 10)
            out.write(b"IMAGE")
            return {"sha256": hashlib.sha256(b"IMAGE").hexdigest(), "size": 5}

        with (
            mock.patch.object(iso, "inspect", return_value=INFO),
            mock.patch.object(iso, "inject", side_effect=inject),
        ):
            self.assertEqual(
                tasks.build_iso_task(job, delay.call_args.args[1], "john"), "done"
            )
        self.assertEqual(iso_layout.full.call_args.kwargs["base"], INFO)
        status = self.client.get(f"/deploy/iso/jobs/{job}/")
        self.assertEqual(status.data["state"], "done")
        self.assertEqual(status.data["pct"], 100)
        self.assertEqual(status.data["notes"], ["a note"])
        self.assertEqual(status.data["label"], "WIN11")
        self.assertNotIn("path", status.data)
        self.assertNotIn("user", status.data)
        self.assertRegex(status.data["name"], r"^win11-pro-.+\.iso$")
        # the image moved into the library as a built row
        row = BaseIso.objects.get(pk=status.data["iso"])
        self.assertEqual((row.filename, row.status), (status.data["name"], "ready"))
        self.assertEqual(
            (row.kind, row.built_by, row.target, row.deployment),
            ("built", "john", "win11-pro", self.deployment),
        )
        self.assertEqual(row.sha256, hashlib.sha256(b"IMAGE").hexdigest())
        self.assertEqual(row.provenance["base"], "w.iso")
        self.assertEqual(
            row.provenance["agent_sha256"], hashlib.sha256(b"M").hexdigest()
        )
        path = os.path.join(self.dir, row.filename)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"IMAGE")
        self.assertEqual(os.listdir(os.path.join(self.dir, "jobs")), [])
        listed = {x["id"]: x for x in self.client.get("/deploy/iso/library/").data}
        self.assertEqual(listed[row.pk]["kind"], "built")
        self.assertEqual(listed[base.pk]["kind"], "base")
        # another user may not read it
        other = self.create_user_with_roles(["can_list_deployments"])
        self.client.force_authenticate(user=other)
        self.assertEqual(self.client.get(f"/deploy/iso/jobs/{job}/").status_code, 403)
        # a superuser role may
        self.client.force_authenticate(
            user=self.create_user_with_roles(["is_superuser"])
        )
        self.assertEqual(self.client.get(f"/deploy/iso/jobs/{job}/").status_code, 200)
        self.client.force_authenticate(user=self.john)
        self.assertEqual(
            self.client.delete(f"/deploy/iso/jobs/{job}/").status_code, 200
        )
        self.assertFalse(os.path.exists(path))
        self.assertFalse(BaseIso.objects.filter(pk=row.pk).exists())
        self.assertEqual(self.client.get(f"/deploy/iso/jobs/{job}/").status_code, 404)

    def test_build_failure_is_recorded(self):
        self.mocks()
        base = self.ready()
        self.put("w.iso")
        job = self.job("a")
        body = {**self.body, "base": base.pk}
        with (
            mock.patch.object(iso, "inspect", return_value=INFO),
            mock.patch.object(iso, "inject", side_effect=iso.IsoError("no space")),
        ):
            self.assertEqual(tasks.build_iso_task(job, body, "john"), "error")
        rec = cache.get(f"iso:job:{job}")
        self.assertEqual((rec["state"], rec["error"]), ("error", "no space"))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "jobs", f"{job}.iso")))

    def test_build_move_failure_leaves_no_row(self):
        self.mocks()
        base = self.ready()
        self.put("w.iso")
        job = self.job("b")
        body = {**self.body, "base": base.pk}

        def inject(src, out, files, *, edits=None, progress=None):
            out.write(b"IMAGE")
            return {"sha256": "ab" * 32, "size": 5}

        with (
            mock.patch.object(iso, "inspect", return_value=INFO),
            mock.patch.object(iso, "inject", side_effect=inject),
            mock.patch.object(tasks.os, "replace", side_effect=OSError("disk full")),
        ):
            self.assertEqual(tasks.build_iso_task(job, body, "john"), "error")
        self.assertFalse(BaseIso.objects.filter(kind="built").exists())
        self.assertFalse(os.path.exists(os.path.join(self.dir, "jobs", f"{job}.iso")))

    def test_discard_stops_a_running_build(self):
        self.mocks()
        base = self.ready()
        self.put("w.iso")
        job = self.job("d")
        body = {**self.body, "base": base.pk}

        def inject(src, out, files, *, edits=None, progress=None):
            progress(1, 10)
            r = self.client.delete(f"/deploy/iso/jobs/{job}/")
            self.assertEqual(r.status_code, 200)
            progress(5, 10)
            raise AssertionError("the build went on")

        with (
            mock.patch.object(iso, "inspect", return_value=INFO),
            mock.patch.object(iso, "inject", side_effect=inject),
        ):
            self.assertEqual(tasks.build_iso_task(job, body, "john"), "discarded")
        self.assertIsNone(cache.get(f"iso:job:{job}"))
        self.assertFalse(BaseIso.objects.filter(kind="built").exists())
        self.assertEqual(os.listdir(os.path.join(self.dir, "jobs")), [])

    def test_build_needs_free_space(self):
        self.mocks()
        base = self.ready(size=5 << 30)
        self.put("w.iso")
        body = {**self.body, "base": base.pk}
        with mock.patch.object(
            tasks.shutil, "disk_usage", return_value=SimpleNamespace(free=2 << 30)
        ):
            r = self.client.post("/deploy/iso/build/", body, format="json")
            self.assertEqual(r.status_code, 400)
            self.assertIn("Not enough free space", str(r.data))
            job = self.job("e")
            with mock.patch.object(iso, "inspect", return_value=INFO):
                self.assertEqual(tasks.build_iso_task(job, body, "john"), "error")
        self.assertIn("Not enough free space", cache.get(f"iso:job:{job}")["error"])
        self.assertEqual(os.listdir(os.path.join(self.dir, "jobs")), [])

    def test_worker_start_ends_the_builds_of_a_killed_worker(self):
        old, new = self.job("1"), self.job("2")
        os.makedirs(os.path.join(self.dir, "jobs"))
        for job in (old, new):
            self.put(f"jobs/{job}.iso")
        os.utime(os.path.join(self.dir, "jobs", f"{old}.iso"), (1, 1))
        later = tasks._STARTED + 5
        os.utime(os.path.join(self.dir, "jobs", f"{new}.iso"), (later, later))
        tasks.interrupted_isos()
        self.assertEqual(os.listdir(os.path.join(self.dir, "jobs")), [f"{new}.iso"])
        rec = cache.get(f"iso:job:{old}")
        self.assertEqual((rec["state"], rec["error"]), ("error", "interrupted"))
        self.assertEqual(cache.get(f"iso:job:{new}")["state"], "queued")

    def test_expired_deployment_builds_nothing(self):
        self.mocks()
        base = self.ready()
        row = self.ready(filename="b.iso", kind="built", deployment=self.deployment)
        body = {**self.body, "base": base.pk}
        rows = self.client.get("/deploy/iso/library/").data
        self.assertTrue(all(r["enrolls"] for r in rows))
        self.deployment.expiry = djangotime.now() - dt.timedelta(minutes=1)
        self.deployment.save()
        r = self.client.post("/deploy/iso/build/", body, format="json")
        self.assertEqual(r.status_code, 400)
        self.assertIn("expired", str(r.data))
        # it can also expire while the build waits
        job = self.job("f")
        self.assertEqual(tasks.build_iso_task(job, body, "john"), "error")
        self.assertIn("expired", cache.get(f"iso:job:{job}")["error"])
        rows = {r["id"]: r for r in self.client.get("/deploy/iso/library/").data}
        self.assertEqual(
            (rows[base.pk]["enrolls"], rows[row.pk]["enrolls"]), (True, False)
        )

    def test_build_without_a_known_boot_menu_fails(self):
        self.mocks()
        base = self.ready()
        self.put("w.iso")
        job = self.job("3")
        lay = layout()
        lay.edits = {"/boot/grub/grub.cfg": bytes}
        report = {"edited": [], "sha256": "ab" * 32, "size": 5}
        with (
            mock.patch.object(iso_layout, "full", return_value=lay),
            mock.patch.object(iso, "inspect", return_value=INFO),
            mock.patch.object(iso, "inject", return_value=report),
        ):
            body = {**self.body, "base": base.pk}
            self.assertEqual(tasks.build_iso_task(job, body, "john"), "error")
        self.assertIn("boot menu", cache.get(f"iso:job:{job}")["error"])
        self.assertFalse(BaseIso.objects.filter(kind="built").exists())

    def test_bad_job_ids_are_404(self):
        for job in ("../etc", "A" * 32, "b" * 31, "c" * 32):
            self.assertEqual(
                self.client.get(f"/deploy/iso/jobs/{job}/").status_code, 404
            )


class TestPinnedFetch(SimpleTestCase):
    def test_redirect_to_a_private_address_is_refused(self):
        addrs = {"cdn.test": "93.184.216.34", "evil.test": "10.0.0.5"}

        def gai(host, port):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addrs[host], port))]

        hop = mock.MagicMock(
            status_code=302, headers={"Location": "https://evil.test/x.iso"}
        )
        with (
            mock.patch.object(tasks.socket, "getaddrinfo", side_effect=gai),
            mock.patch.object(tasks, "_fetch", return_value=hop) as fetch,
        ):
            with self.assertRaisesRegex(ValueError, "private"):
                tasks._open("https://cdn.test/x.iso", 0)
        fetch.assert_called_once_with("https://cdn.test/x.iso", "93.184.216.34", {})

    def test_fetch_connects_to_the_checked_address(self):
        with mock.patch.object(tasks.requests.Session, "get", autospec=True) as get:
            tasks._fetch("https://cdn.test:8443/x.iso", "2001:db8::1", {"A": "b"})
        session, url = get.call_args.args
        self.assertEqual(url, "https://[2001:db8::1]:8443/x.iso")
        kw = get.call_args.kwargs
        self.assertEqual(kw["headers"], {"A": "b", "Host": "cdn.test:8443"})
        self.assertFalse(kw["allow_redirects"])
        adapter = session.get_adapter("https://x/")
        pool = adapter.poolmanager.connection_from_url("https://93.184.216.34/")
        self.assertEqual(pool.assert_hostname, "cdn.test")
        self.assertEqual(pool.conn_kw["server_hostname"], "cdn.test")
