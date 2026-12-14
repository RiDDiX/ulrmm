# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import os
import uuid
from datetime import timedelta
from unittest.mock import patch

from django.core.cache import cache
from django.test import override_settings
from django.utils import timezone

from ulrmm.test import LOCMEM_CACHE

from .blocks import BLOCK, CorruptBlock, load_block, read_range
from .integrity import (
    BLOCK_FILE_MAX,
    SCRUB_LOCK,
    _behind,
    scrub,
    status,
    sweep_files,
)
from .models import Image, ImageBlock, ImagePart, ImageStatus, Transfer
from .storage import (
    MARKER,
    OTHER_STORE,
    StoreUnavailable,
    UnconfirmedStorage,
    fanned,
)
from .tasks import sweep_blocks
from .test_sparse import LOCS, SparseCase, block, seal_digest


class Killed(BaseException):
    """A process killed at this point: no handler of the code under test runs."""


def later(days=3):
    return timezone.now() + timedelta(days=days)


def stored_file(folder, relative, size=10, days=5):
    """A private file below the store folder, `days` old."""
    path = folder / relative
    parent = folder
    for part in path.relative_to(folder).parts[:-1]:
        parent = parent / part
        parent.mkdir(mode=0o700, exist_ok=True)
        parent.chmod(0o700)
    path.write_bytes(b"x" * size)
    path.chmod(0o600)
    old = (timezone.now() - timedelta(days=days)).timestamp()
    os.utime(path, (old, old))
    return path


@override_settings(CACHES=LOCMEM_CACHE)
class IntegrityCase(SparseCase):
    def setUp(self):
        super().setUp()
        cache.clear()
        self.addCleanup(cache.clear)

    def point(self, *indices):
        """A verified sparse point of full blocks at `indices`."""
        image = self.sealed({i: block(i) for i in indices}, (max(indices) + 1) * BLOCK)
        self.assertEqual(image.status, ImageStatus.VERIFIED, image.reason)
        return image

    def blocks(self, image):
        return list(
            ImageBlock.objects.filter(imagepart__image=image).order_by(
                "imagepart__index"
            )
        )

    def path(self, row):
        return self.root / row.destination / fanned(str(row.pk))


class TestScrub(IntegrityCase):
    def test_seal_sets_checked_and_a_run_reads_what_is_due(self):
        image = self.point(0, 1, 2)
        rows = self.blocks(image)
        self.assertTrue(all(b.checked_at for b in rows))
        # all read at the seal: nothing due, the cycle is complete
        self.assertEqual(scrub()["blocks"], 0)
        self.assertIsNotNone(status()["cycle_completed_at"])
        ImageBlock.objects.update(checked_at=None)
        self.assertEqual(status()["never_checked"], 3)
        result = scrub()
        self.assertEqual((result["blocks"], result["corrupt"]), (3, 0))
        self.assertFalse(result["exhausted"])
        shown = status()
        self.assertEqual(
            (shown["blocks_total"], shown["checked_30d"], shown["never_checked"]),
            (3, 3, 0),
        )
        self.assertEqual(shown["bytes_verified_24h"], sum(b.stored_size for b in rows))

    def test_bad_block_takes_the_corrupt_path(self):
        image = self.point(0, 1)
        bad = self.blocks(image)[1]
        data = self.path(bad).read_bytes()
        self.path(bad).write_bytes(bytes(len(data)))
        ImageBlock.objects.update(checked_at=None)
        with (
            patch("imaging.tasks._notice") as notice,
            self.captureOnCommitCallbacks(execute=True),
        ):
            result = scrub()
        self.assertEqual((result["blocks"], result["corrupt"]), (1, 1))
        bad.refresh_from_db()
        self.assertTrue(bad.namespace.startswith("corrupt/"))
        image.refresh_from_db()
        self.assertEqual(image.status, ImageStatus.FAILED)
        self.assertEqual(notice.call_args.args[0], f"backup:scrub:{bad.pk}")
        self.assertEqual(status()["corrupt"], 1)
        # a missing file as well
        other = self.point(5)
        gone = self.blocks(other)[0]
        os.unlink(self.path(gone))
        ImageBlock.objects.filter(pk=gone.pk).update(checked_at=None)
        with patch("imaging.tasks._notice"):
            self.assertEqual(scrub()["corrupt"], 1)

    def test_budget_order_and_resume(self):
        image = self.point(0, 1, 2)
        first, second, third = self.blocks(image)
        now = timezone.now()
        ImageBlock.objects.filter(pk=first.pk).update(
            checked_at=now - timedelta(days=40)
        )
        ImageBlock.objects.filter(pk=second.pk).update(checked_at=None)
        ImageBlock.objects.filter(pk=third.pk).update(
            checked_at=now - timedelta(days=35)
        )
        order = []
        with override_settings(ULRMM_IMAGING_SCRUB_BYTES=1):
            for run in range(3):
                before = set(
                    ImageBlock.objects.filter(checked_at__gt=now).values_list(
                        "pk", flat=True
                    )
                )
                result = scrub()
                # the last run reads the last due block and finds nothing more
                self.assertEqual((result["blocks"], result["exhausted"]), (1, run < 2))
                self.assertEqual(status()["cycle_completed_at"] is None, run < 2)
                done = set(
                    ImageBlock.objects.filter(checked_at__gt=now).values_list(
                        "pk", flat=True
                    )
                )
                order += list(done - before)
            # never read first, then the oldest read
            self.assertEqual(order, [second.pk, first.pk, third.pk])
            self.assertEqual(scrub()["blocks"], 0)
        self.assertIsNotNone(status()["cycle_completed_at"])

    def test_time_budget_and_behind_alert(self):
        self.point(0)
        ImageBlock.objects.update(checked_at=None)
        with (
            override_settings(ULRMM_IMAGING_SCRUB_SECONDS=0),
            patch("imaging.tasks._notice") as notice,
        ):
            result = scrub()
        self.assertEqual((result["blocks"], result["exhausted"]), (0, True))
        self.assertTrue(status()["behind"])
        self.assertEqual(notice.call_args.args[0], "backup:scrub:behind")
        # an hourly read of one block covers one block for 30 days
        size = ImageBlock.objects.get().stored_size
        self.assertFalse(_behind(size))
        self.assertTrue(_behind(size // (24 * 30 + 1)))

    def test_store_errors_mark_nothing(self):
        image = self.point(0, 1)
        ImageBlock.objects.update(checked_at=None)
        with patch("imaging.blocks.load_block", side_effect=StoreUnavailable("x")):
            result = scrub()
        self.assertTrue(result["stopped"])
        self.assertEqual(ImageBlock.objects.filter(checked_at=None).count(), 2)
        self.assertFalse(
            ImageBlock.objects.filter(namespace__startswith="corrupt/").exists()
        )
        # an internal point waiting for its confirmed disk is skipped, not damaged
        with patch("imaging.blocks.load_block", side_effect=UnconfirmedStorage("y")):
            result = scrub()
        self.assertEqual((result["blocks"], result["corrupt"]), (0, 0))
        image.refresh_from_db()
        self.assertEqual(image.status, ImageStatus.VERIFIED)

    def test_a_second_read_decides(self):
        image = self.point(0)
        ImageBlock.objects.update(checked_at=None)
        reads = []

        def flaky(point, row):
            reads.append(row.pk)
            if len(reads) == 1:
                raise CorruptBlock
            return load_block(point, row)

        with patch("imaging.blocks.load_block", side_effect=flaky):
            result = scrub()
        self.assertEqual((result["blocks"], result["corrupt"]), (1, 0))
        self.assertEqual(len(reads), 2)
        image.refresh_from_db()
        self.assertEqual(image.status, ImageStatus.VERIFIED)

    def test_a_lost_sub_mount_is_no_damage(self):
        image = self.point(0, 1, 2)
        ImageBlock.objects.update(checked_at=None)
        # the destination folder is a mount that went away: an empty folder
        folder = self.root / image.destination
        folder.rename(self.root / "lost")
        folder.mkdir(mode=0o700)
        with patch("imaging.tasks._notice") as notice:
            result = scrub()
        self.assertTrue(result["stopped"])
        self.assertEqual((result["blocks"], result["corrupt"]), (0, 0))
        notice.assert_not_called()
        self.assertFalse(
            ImageBlock.objects.filter(namespace__startswith="corrupt/").exists()
        )
        image.refresh_from_db()
        self.assertEqual(image.status, ImageStatus.VERIFIED)
        # mounted again, every block reads back
        folder.rmdir()
        (self.root / "lost").rename(folder)
        self.assertEqual(scrub()["blocks"], 3)

    def test_a_run_stops_after_the_retire_limit(self):
        image = self.point(0, 1, 2)
        rows = self.blocks(image)
        for row in rows:
            self.path(row).write_bytes(bytes(row.stored_size))
        ImageBlock.objects.update(checked_at=None)
        with (
            override_settings(ULRMM_IMAGING_SCRUB_RETIRE_MAX=2),
            patch("imaging.tasks._notice") as notice,
            self.assertLogs("imaging.integrity", "ERROR"),
        ):
            result = scrub()
        self.assertEqual(result["corrupt"], 2)
        self.assertTrue(result["stopped"])
        self.assertIn(
            "backup:scrub:retired", [c.args[0] for c in notice.call_args_list]
        )
        self.assertEqual(
            ImageBlock.objects.filter(namespace__startswith="corrupt/").count(), 2
        )

    def test_one_run_at_a_time(self):
        cache.set(SCRUB_LOCK, 1)
        self.assertIsNone(scrub())

    def test_status_endpoint(self):
        self.point(0)
        r = self.client.get("/imaging/scrub/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r["Cache-Control"], "no-store")
        self.assertEqual(r.data["blocks_total"], 1)
        self.assertEqual(r.data["checked_30d"], 1)
        self.client.force_authenticate(self.create_user_with_roles(["can_view_images"]))
        self.assertEqual(self.client.get("/imaging/scrub/").status_code, 403)


class TestSweeps(IntegrityCase):
    def test_row_goes_first_and_a_kill_leaves_only_a_file(self):
        kept = self.point(0, 1)
        dropped = self.point(0, 2)
        orphan = next(
            b for b in self.blocks(dropped) if b.digest != self.blocks(kept)[0].digest
        )
        Image.objects.filter(pk=dropped.pk).delete()
        ImageBlock.objects.update(created_at=timezone.now() - timedelta(days=2))
        with (
            patch("imaging.tasks.remove_image_file", side_effect=Killed),
            self.assertRaises(Killed),
        ):
            sweep_blocks(timezone.now())
        self.assertFalse(ImageBlock.objects.filter(pk=orphan.pk).exists())
        self.assertTrue(self.path(orphan).exists())
        # the shared block stays with its point
        self.assertEqual(len(self.blocks(kept)), 2)
        self.assertEqual(sweep_files(later()), (1, 0))
        self.assertFalse(self.path(orphan).exists())
        self.assertEqual(sweep_files(later()), (0, 0))
        sweep_blocks(timezone.now())
        self.assertEqual(
            ImageBlock.objects.count(),
            ImagePart.objects.values("block").distinct().count(),
        )
        self.assertEqual(self.verify(kept, recheck=True).status, ImageStatus.VERIFIED)

    def test_row_sweep_unlinks_after_the_commit(self):
        image = self.point(3)
        row = self.blocks(image)[0]
        Image.objects.filter(pk=image.pk).delete()
        ImageBlock.objects.update(created_at=timezone.now() - timedelta(days=2))
        sweep_blocks(timezone.now())
        self.assertFalse(ImageBlock.objects.exists())
        self.assertFalse(self.path(row).exists())

    def test_python_writer_killed_before_the_row(self):
        image = self.image()
        client, path, _ = self.grant(image)
        with (
            patch("imaging.models.ImageBlock.save", side_effect=Killed),
            self.assertRaises(Killed),
        ):
            self.put(client, path, block(7), 0)
        self.assertFalse(ImageBlock.objects.exists())
        files = list((self.root / image.destination).glob("??/??/*"))
        self.assertEqual(len(files), 1)
        # too young: an upload may still be writing it
        self.assertEqual(sweep_files(), (0, 0))
        self.assertEqual(sweep_files(later()), (1, 0))
        self.assertFalse(files[0].exists())

    def test_classification(self):
        image = self.point(0)
        row = self.blocks(image)[0]
        folder = self.root / image.destination
        # Go writer killed before its row: a fan-out file without a row
        go_file = stored_file(folder, fanned(str(uuid.uuid4())))
        flat_block = stored_file(folder, str(uuid.uuid4()))
        # a legacy image file with its row, a big flat file without one
        legacy = self.image(size=4 * BLOCK)
        Image.objects.filter(pk=legacy.pk).update(
            native=None, status=ImageStatus.FAILED
        )
        image_file = stored_file(folder, str(legacy.pk), BLOCK_FILE_MAX + 1)
        big = stored_file(folder, str(uuid.uuid4()), BLOCK_FILE_MAX + 1)
        notes = stored_file(folder, "notes.txt")
        wrong = stored_file(folder, "ab/cd/00000000-0000-4000-8000-000000000001")
        link = stored_file(folder, fanned(str(uuid.uuid4())))
        link.unlink()
        os.symlink(self.path(row), link)
        marker = stored_file(self.root, MARKER)
        removed, unknown = sweep_files()
        self.assertEqual(removed, 2)
        # the big flat file, notes.txt, the misplaced file and the link
        self.assertEqual(unknown, 4)
        self.assertFalse(go_file.exists() or flat_block.exists())
        for path in (image_file, big, notes, wrong, marker, self.path(row)):
            self.assertTrue(path.exists(), path)
        self.assertTrue(os.path.islink(link))
        self.assertEqual(status()["file_sweep"]["unclassified"], 4)
        self.assertEqual(self.verify(image, recheck=True).status, ImageStatus.VERIFIED)

    def test_killed_during_the_sweep(self):
        folder = self.root / self.point(0).destination
        orphans = [stored_file(folder, fanned(str(uuid.uuid4()))) for _ in range(3)]
        real = os.unlink
        calls = []

        def unlink(*args, **kw):
            calls.append(args)
            if len(calls) == 2:
                raise Killed
            return real(*args, **kw)

        with patch("imaging.integrity.os.unlink", side_effect=unlink):
            with self.assertRaises(Killed):
                sweep_files()
        self.assertEqual(sum(p.exists() for p in orphans), 2)
        self.assertEqual(sweep_files(), (2, 0))
        self.assertEqual(sweep_files(), (0, 0))
        self.assertFalse(any(p.exists() for p in orphans))
        self.assertEqual(ImageBlock.objects.count(), 1)

    def test_store_unavailable(self):
        with patch("imaging.integrity.directory", side_effect=StoreUnavailable("x")):
            self.assertIsNone(sweep_files())


class TestLostSubMount(IntegrityCase):
    """A destination folder that was a mount and went away is empty: no path
    retires a block or fails a point for it. A file missing from a store that
    still holds the other blocks is retired as before."""

    def unmount(self, image):
        folder = self.root / image.destination
        folder.rename(self.root / "lost")
        folder.mkdir(mode=0o700)
        return folder

    def remount(self, folder):
        folder.rmdir()
        (self.root / "lost").rename(folder)

    def nothing_retired(self, *images):
        self.assertFalse(
            ImageBlock.objects.filter(namespace__startswith="corrupt/").exists()
        )
        for image in images:
            image.refresh_from_db()
            self.assertEqual(image.status, ImageStatus.VERIFIED)

    def retired(self, row):
        row.refresh_from_db()
        self.assertTrue(row.namespace.startswith("corrupt/"))

    def test_seal_check(self):
        old = self.point(0, 1, 2)
        parts = {0: block(0), 4: block(4)}
        image, client, path = self.upload(parts)
        body = {
            "size": 5 * BLOCK,
            "parts": 2,
            "sha256": seal_digest(5 * BLOCK, sorted(parts.items())),
            **LOCS,
        }
        self.assertEqual(self.seal(client, path, body).status_code, 202)
        folder = self.unmount(old)
        image = self.verify(image)
        self.assertEqual(
            (image.status, image.reason),
            (
                ImageStatus.VERIFYING,
                "Waiting for imaging storage before retrying verification.",
            ),
        )
        self.verify(old, recheck=True)
        self.nothing_retired(old)
        self.remount(folder)
        self.assertEqual(self.verify(image).status, ImageStatus.VERIFIED)
        gone = self.blocks(old)[1]
        self.path(gone).unlink()
        self.assertEqual(self.verify(old, recheck=True).status, ImageStatus.FAILED)
        self.retired(gone)

    def test_attach(self):
        old = self.point(0, 1)
        image = self.image()
        client, path, _ = self.grant(image)
        folder = self.unmount(old)
        self.assertEqual(self.put(client, path, block(0), 0).status_code, 503)
        self.assertEqual(self.parts(client, path, [(0, block(0))]).status_code, 503)
        image.refresh_from_db()
        self.assertEqual(image.reason, OTHER_STORE)
        self.nothing_retired(old)
        self.remount(folder)
        first, second = self.blocks(old)
        self.path(first).unlink()
        response = self.parts(client, path, [(0, block(0))])
        self.assertEqual(response.data["unknown"], [0])
        self.retired(first)
        self.assertEqual(self.put(client, path, block(0), 0).status_code, 204)
        self.path(second).unlink()
        self.assertEqual(self.put(client, path, block(1), 1).status_code, 204)
        self.retired(second)

    def test_restore_reads(self):
        old = self.point(0, 1, 2)
        client, path, _ = self.grant(old, Transfer.Direction.RESTORE)
        folder = self.unmount(old)
        self.assertEqual(self.get(client, path, "data/", offset=BLOCK).status_code, 503)
        with self.assertRaises(StoreUnavailable):
            read_range(old, BLOCK, 3)
        self.nothing_retired(old)
        self.remount(folder)
        self.assertEqual(read_range(old, BLOCK, 3), block(1)[:3])
        _, second, third = self.blocks(old)
        self.path(second).unlink()
        self.assertEqual(self.get(client, path, "data/", offset=BLOCK).status_code, 409)
        self.retired(second)
        self.path(third).unlink()
        with self.assertRaises(CorruptBlock):
            read_range(old, 2 * BLOCK, 3)
        self.retired(third)
