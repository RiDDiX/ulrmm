# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import hashlib
import json
import secrets
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import zstandard
from django.db.models import Sum
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from model_bakery import baker
from rest_framework.test import APIClient

from ulrmm.test import ULRMMTestCase

from .blocks import BATCH_GAP, BLOCK, LOCATIONS, SHORT_END, seal_start
from .models import (
    ACTIVE_STATUSES,
    LINUX_FILES_METHOD,
    LINUX_OFFLINE_METHOD,
    MACOS_METHOD,
    WINDOWS_METHOD,
    WINDOWS_VSS_METHOD,
    Image,
    ImageStatus,
    Transfer,
)
from .service import backup_rows
from .tasks import verify_image
from .views import _token_digest

DENSE = (WINDOWS_METHOD, LINUX_OFFLINE_METHOD, LINUX_FILES_METHOD, MACOS_METHOD)
VECTORS = Path(__file__).parent / "testdata"
LOCS = {
    "layout": {"offset": 0, "size": 100},
    "filecheck": {"offset": 100, "size": 100},
    "report": {"offset": 200, "size": 100},
}
GAP_FAILED = "A required backup block is missing or corrupt."
FAILED = "Image size or SHA-256 verification failed."


def seal_digest(raw_size, parts):
    """The seal digest v2 of (index, raw block) pairs, written out on its own."""
    data = (
        b"ulrmm-seal-2\n" + raw_size.to_bytes(8, "big") + len(parts).to_bytes(8, "big")
    )
    for index, raw in parts:
        data += index.to_bytes(8, "big") + hashlib.sha256(raw).digest()
    return hashlib.sha256(data).hexdigest()


def block(n, size=BLOCK):
    return bytes([n % 251 + 1]) * size


class SparseCase(ULRMMTestCase):
    """A Windows device whose points are written and read through the transfer endpoints."""

    def setUp(self):
        self.authenticate()
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(
            override_settings(
                ULRMM_IMAGING_ROOT=str(self.root),
                ULRMM_IMAGING_PUBLIC_ORIGIN="https://api.example.com",
                ULRMM_IMAGING_RESERVE_BYTES=0,
                ALLOWED_HOSTS=["api.example.com", "testserver"],
            )
        )
        self.agent = baker.make(
            "agents.Agent",
            agent_id="sparse-agent",
            plat="windows",
            goarch="amd64",
            time_zone="UTC",
        )
        self.profile, _ = backup_rows(self.agent)
        self.transport = {"secure": True, "HTTP_HOST": "api.example.com"}

    def image(self, method=WINDOWS_VSS_METHOD, size=64 * BLOCK, **native):
        # one open point per device: the previous one is done with
        Image.objects.filter(agent=self.agent, status__in=ACTIVE_STATUSES).update(
            status=ImageStatus.FAILED
        )
        codec = ("zstd", 3) if method == WINDOWS_VSS_METHOD else ("none", 0)
        return Image.objects.create(
            agent=self.agent,
            native={"method": method, "size": size, "sector_size": 512, **native},
            status=ImageStatus.UPLOADING,
            operator=self.john,
            destination=self.profile.destination,
            target=self.profile.target,
            network_mode="internet",
            compression=codec[0],
            compression_level=codec[1],
        )

    def grant(self, image, direction=Transfer.Direction.CAPTURE, **fields):
        secret = secrets.token_urlsafe(32)
        grant = Transfer.objects.create(
            image=image,
            direction=direction,
            target=self.agent,
            user=self.john,
            token_digest=_token_digest(secret),
            expires_at=timezone.now() + timedelta(hours=1),
            renew_until=timezone.now() + timedelta(days=7),
            **fields,
        )
        client = APIClient(HTTP_AUTHORIZATION="Bearer " + secret)
        return client, reverse("imaging-transfer", args=[grant.id]), grant

    def put(self, client, path, data, index):
        image = Transfer.objects.get(pk=path.split("/")[-2]).image
        body = data
        if image.compression == "zstd":
            body = zstandard.ZstdCompressor(level=3).compress(data)
        digest = hashlib.sha256(data).hexdigest()
        return client.put(
            path + f"part/?i={index}&size={len(data)}&sha256={digest}",
            body,
            content_type="application/octet-stream",
            **self.transport,
        )

    def parts(self, client, path, entries):
        body = {
            "parts": [
                {"i": i, "size": len(d), "id": hashlib.sha256(d).hexdigest()}
                for i, d in entries
            ]
        }
        return client.post(path + "parts/", body, format="json", **self.transport)

    def seal(self, client, path, body):
        return client.post(path + "seal/", body, format="json", **self.transport)

    def get(self, client, path, op, **params):
        return client.get(path + op, params, **self.transport)

    def upload(self, blocks, image=None):
        image = image or self.image()
        client, path, _ = self.grant(image)
        for index, data in sorted(blocks.items()):
            self.assertEqual(self.put(client, path, data, index).status_code, 204)
        return image, client, path

    def verify(self, image, recheck=False):
        with patch("imaging.windows.check_point", return_value=(True, None)):
            verify_image(str(image.pk), recheck=recheck)
        image.refresh_from_db()
        return image

    def sealed(self, blocks, raw_size, locations=LOCS):
        """A sparse point holding `blocks` ({index: raw}), sealed and verified."""
        image, client, path = self.upload(blocks)
        body = {
            "size": raw_size,
            "parts": len(blocks),
            "sha256": seal_digest(raw_size, sorted(blocks.items())),
            **locations,
        }
        response = self.seal(client, path, body)
        self.assertEqual(response.status_code, 202, response.data)
        return self.verify(image)

    def reseal(self, image, raw_size):
        """Seal the stored rows as they are, so only the layout rules decide."""
        rows = image.parts.select_related("block").order_by("index")
        hasher = hashlib.sha256(seal_start(raw_size, rows.count()))
        for p in rows:
            hasher.update(p.index.to_bytes(8, "big") + bytes.fromhex(p.block.digest))
        Image.objects.filter(pk=image.pk).update(
            status=ImageStatus.VERIFYING,
            raw_size=raw_size,
            sealed_parts=rows.count(),
            raw_sha256=hasher.hexdigest(),
            size=rows.aggregate(total=Sum("block__stored_size"))["total"],
        )
        image.refresh_from_db()
        return image


class TestSparse(SparseCase):
    def test_parts_with_gaps_attach(self):
        blocks = {0: block(0), 3: block(3), 4: block(4, 100)}
        first = self.sealed(blocks, 4 * BLOCK + 100)
        self.assertEqual(first.status, ImageStatus.VERIFIED, first.reason)
        image = self.image()
        client, path, _ = self.grant(image)
        response = self.parts(client, path, sorted(blocks.items()))
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(
            response.data,
            {"attached": 3, "missing": [], "offset": 4 * BLOCK + 100, "unknown": []},
        )
        image.refresh_from_db()
        self.assertEqual(sorted(image.parts.values_list("index", flat=True)), [0, 3, 4])
        self.assertEqual(image.size, first.size)
        # an unknown block stops the batch; the cursor stays behind the last attached one
        client, path, _ = self.grant(self.image())
        response = self.parts(
            client, path, [(0, block(0)), (2, block(9)), (3, block(3))]
        )
        self.assertEqual(
            response.data,
            {"attached": 1, "missing": [2, 3], "offset": BLOCK, "unknown": [2]},
        )

    def test_parts_indices_must_rise(self):
        client, path, _ = self.grant(self.image())
        for indices in ((2, 1), (1, 1)):
            response = self.parts(client, path, [(i, block(i)) for i in indices])
            self.assertEqual(response.status_code, 400)
            self.assertIn("Batch indices must rise.", str(response.data))

    def test_parts_before_cursor_409(self):
        image, client, path = self.upload({3: block(3)})
        response = self.parts(client, path, [(2, block(2)), (5, block(5))])
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.data, {"detail": BATCH_GAP, "offset": 4 * BLOCK})
        self.assertEqual(self.put(client, path, block(2), 2).status_code, 409)
        self.assertEqual(self.put(client, path, block(5), 5).status_code, 204)

    def test_no_part_after_short_block(self):
        image, client, path = self.upload({1: block(1, 10)})
        image.refresh_from_db()
        self.assertEqual(image.offset, BLOCK + 10)
        response = self.parts(client, path, [(4, block(4))])
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.data, {"detail": SHORT_END, "offset": BLOCK + 10})
        response = self.put(client, path, block(4), 4)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.data["detail"], "Block offset differs from the active capture."
        )
        # within one batch a short block ends the attach as well
        tiny = {k: {"offset": 0, "size": 10} for k in LOCS}
        self.sealed({0: block(0, 10)}, 10, tiny)
        self.sealed({2: block(2)}, 3 * BLOCK)
        client, path, _ = self.grant(self.image())
        response = self.parts(client, path, [(0, block(0, 10)), (2, block(2))])
        self.assertEqual(
            response.data,
            {"attached": 1, "missing": [2], "offset": 10, "unknown": []},
        )

    def test_single_part_gap_allowed_for_sparse_only(self):
        image, client, path = self.upload({2: block(2)})
        image.refresh_from_db()
        self.assertEqual((image.offset, image.parts.get().index), (3 * BLOCK, 2))
        client, path, _ = self.grant(self.image(LINUX_FILES_METHOD))
        self.assertEqual(self.put(client, path, block(2), 2).status_code, 409)

    def test_dense_methods_still_refuse_gaps(self):
        for method in DENSE:
            with self.subTest(method=method):
                image, client, path = self.upload({0: block(0)}, self.image(method))
                response = self.parts(client, path, [(1, block(1)), (3, block(3))])
                self.assertEqual(response.status_code, 400)
                self.assertIn(BATCH_GAP, str(response.data))
                response = self.parts(client, path, [(2, block(2))])
                self.assertEqual(response.status_code, 409)
                self.assertEqual(response.data["detail"], BATCH_GAP)
                self.assertEqual(self.put(client, path, block(2), 2).status_code, 409)
                body = {"size": 3 * BLOCK, "sha256": "a" * 64, "parts": 1, **LOCS}
                response = self.seal(client, path, body)
                self.assertEqual(response.status_code, 400)
                self.assertIn("Final length or SHA-256 is invalid.", str(response.data))
                # a gap in the stored rows never verifies, even with a part count
                image.parts.create(index=2, block=image.parts.get().block)
                self.reseal(image, 3 * BLOCK)
                verify_image(str(image.pk))
                image.refresh_from_db()
                self.assertEqual(image.status, ImageStatus.FAILED)
                Image.objects.filter(pk=image.pk).update(status=ImageStatus.VERIFIED)
                client, path, _ = self.grant(image, Transfer.Direction.RESTORE)
                response = self.get(client, path, "data/", offset=BLOCK)
                self.assertEqual(response.status_code, 409)
                image.refresh_from_db()
                self.assertEqual((image.status, image.reason), ("failed", GAP_FAILED))

    def test_seal_v2_body_rules(self):
        image, client, path = self.upload({1: block(1, 4096)})
        size = BLOCK + 4096
        base = {
            "size": size,
            "parts": 1,
            "sha256": seal_digest(size, [(1, block(1, 4096))]),
            **LOCS,
        }
        invalid = "Final length or SHA-256 is invalid."
        count = "The part count differs from the stored parts."
        for change, text in (
            ({"size": "4"}, invalid),
            ({"size": True}, invalid),
            ({"size": BLOCK}, invalid),
            ({"size": size + 1}, invalid),
            ({"sha256": "A" * 64}, invalid),
            ({"sha256": None}, invalid),
            ({"parts": 2}, count),
            ({"parts": True}, count),
            ({"parts": None}, count),
            ({"layout": None}, LOCATIONS),
            ({"layout": {"offset": -1, "size": 10}}, LOCATIONS),
            ({"filecheck": {"offset": 0, "size": 0}}, LOCATIONS),
            ({"report": {"offset": size - 10, "size": 11}}, LOCATIONS),
            ({"report": {"offset": 0, "size": 256 * 1024 + 1}}, LOCATIONS),
            ({"layout": {"offset": 0, "size": 1024**2 + 1}}, LOCATIONS),
            ({"filecheck": {"offset": 0, "size": 1024**2 + 1}}, LOCATIONS),
            ({"layout": {"offset": 0, "size": 10, "x": 1}}, LOCATIONS),
            ({"filecheck": {"offset": 0.0, "size": 10}}, LOCATIONS),
        ):
            response = self.seal(client, path, {**base, **change})
            self.assertEqual(response.status_code, 400, change)
            self.assertIn(text, str(response.data))
        with override_settings(ULRMM_IMAGING_MAX_BYTES=size - 1):
            self.assertEqual(self.seal(client, path, base).status_code, 400)
        self.assertEqual(self.seal(client, path, base).status_code, 202)
        image.refresh_from_db()
        self.assertEqual(
            (image.raw_size, image.sealed_parts, image.raw_sha256, image.sha256),
            (size, 1, base["sha256"], base["sha256"]),
        )
        self.assertEqual(image.native["members"], LOCS)
        self.assertEqual(image.status, ImageStatus.VERIFYING)
        # after a full block the point may end with gaps
        image, client, path = self.upload({0: block(0)})
        body = {
            "size": 5 * BLOCK,
            "parts": 1,
            "sha256": seal_digest(5 * BLOCK, [(0, block(0))]),
            **LOCS,
        }
        self.assertEqual(self.seal(client, path, body).status_code, 202)
        self.assertEqual(self.verify(image).status, ImageStatus.VERIFIED)

    def test_seal_vectors_file(self):
        vectors = json.loads((VECTORS / "seal_vectors.json").read_text())
        shapes = set()
        for v in vectors:
            hasher = hashlib.sha256(seal_start(v["raw_size"], len(v["parts"])))
            for index, ident in v["parts"]:
                hasher.update(index.to_bytes(8, "big") + bytes.fromhex(ident))
            self.assertEqual(hasher.hexdigest(), v["sha256"])
            indices = [i for i, _ in v["parts"]]
            blocks = -(-v["raw_size"] // BLOCK)
            if not indices:
                shapes.add("empty")
            elif indices == list(range(blocks)):
                shapes.add("dense")
            else:
                shapes.add("gaps")
            if indices and indices[-1] < blocks - 1:
                shapes.add("trailing")
            if v["raw_size"] % BLOCK:
                shapes.add("short")
        self.assertEqual(shapes, {"empty", "dense", "gaps", "trailing", "short"})
        # the verification recomputes the digest in the vector form
        image = self.sealed(
            {0: block(0), 2: block(2), 5: block(5, 4096)}, 5 * BLOCK + 4096
        )
        self.assertEqual(image.status, ImageStatus.VERIFIED, image.reason)

    def test_verify_walks_gaps(self):
        image = self.sealed(
            {0: block(0), 2: block(2), 5: block(5, 4096)}, 5 * BLOCK + 4096
        )
        self.assertEqual(image.status, ImageStatus.VERIFIED, image.reason)
        short = image.parts.get(index=5).block
        # a short block before the end; a block past the sealed length, twice
        for change, raw_size in (
            (lambda p: p.filter(index=0).update(block=short), 5 * BLOCK + 4096),
            (lambda p: p.filter(index=2).update(index=9), 5 * BLOCK + 4096),
            (lambda p: None, 5 * BLOCK),
        ):
            image, _, _ = self.upload({0: block(0), 2: block(2), 5: block(5, 4096)})
            change(image.parts)
            self.reseal(image, raw_size)
            self.assertEqual(self.verify(image).status, ImageStatus.FAILED)
        image, _, _ = self.upload({0: block(0), 2: block(2)})
        self.reseal(image, 3 * BLOCK)
        self.assertEqual(self.verify(image).status, ImageStatus.VERIFIED)
        # no stored part at all is no point
        image = self.image()
        self.reseal(image, 3 * BLOCK)
        self.assertEqual(self.verify(image).status, ImageStatus.FAILED)

    def test_deleted_row_fails_verify(self):
        image = self.sealed({0: block(0), 2: block(2), 3: block(3)}, 4 * BLOCK)
        self.assertEqual(image.status, ImageStatus.VERIFIED)
        image.parts.filter(index=2).delete()
        image = self.verify(image, recheck=True)
        self.assertEqual((image.status, image.reason), (ImageStatus.FAILED, FAILED))

    def test_deleted_row_data_409_and_point_failed(self):
        image = self.sealed({0: block(0), 2: block(2), 3: block(3)}, 4 * BLOCK)
        image.parts.filter(index=2).delete()
        client, path, _ = self.grant(image, Transfer.Direction.RESTORE)
        # even a true gap is refused once a sealed part is missing
        response = self.get(client, path, "data/", offset=BLOCK)
        self.assertEqual(response.status_code, 409)
        image.refresh_from_db()
        self.assertEqual((image.status, image.reason), ("failed", GAP_FAILED))

    def test_trailing_gap_count_mismatch_detected(self):
        image = self.sealed({0: block(0), 1: block(1)}, 5 * BLOCK)
        self.assertEqual((image.status, image.sealed_parts), (ImageStatus.VERIFIED, 2))
        # a lost last row looks like one more trailing gap; only the count tells
        image.parts.filter(index=1).delete()
        client, path, _ = self.grant(image, Transfer.Direction.RESTORE)
        listed = self.get(client, path, "parts/list/")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(
            (listed.data["parts_count"], len(listed.data["parts"])), (2, 1)
        )
        image = self.verify(image, recheck=True)
        self.assertEqual((image.status, image.reason), (ImageStatus.FAILED, FAILED))
        Image.objects.filter(pk=image.pk).update(status=ImageStatus.VERIFIED)
        response = self.get(client, path, "data/", offset=4 * BLOCK)
        self.assertEqual(response.status_code, 409)

    def test_data_answers_zeros_for_gap_of_verified_point(self):
        image = self.sealed({0: block(0), 2: block(2)}, 3 * BLOCK)
        client, path, _ = self.grant(image, Transfer.Direction.RESTORE)
        response = self.get(client, path, "data/", offset=BLOCK)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, bytes(BLOCK))
        self.assertEqual(response["Cache-Control"], "no-store")
        response = self.get(client, path, "data/", offset=BLOCK + 100)
        self.assertEqual(response.content, bytes(BLOCK - 100))
        response = self.get(client, path, "data/", offset=2 * BLOCK + 5)
        self.assertEqual(response.content, block(2)[5:])
        image.refresh_from_db()
        self.assertEqual(image.status, ImageStatus.VERIFIED)

    def test_last_short_block_gap_length(self):
        image = self.sealed({0: block(0)}, 2 * BLOCK + 4096)
        self.assertEqual(image.status, ImageStatus.VERIFIED, image.reason)
        client, path, _ = self.grant(image, Transfer.Direction.RESTORE)
        response = self.get(client, path, "data/", offset=2 * BLOCK)
        self.assertEqual(response.content, bytes(4096))
        response = self.get(client, path, "data/", offset=2 * BLOCK + 96)
        self.assertEqual(response.content, bytes(4000))
        response = self.get(client, path, "data/", offset=2 * BLOCK + 4096)
        self.assertEqual(response.status_code, 416)
