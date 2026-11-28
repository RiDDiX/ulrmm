# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import hashlib
from datetime import timedelta

from django.utils import timezone

from .blocks import BLOCK, PARTS_PAGE
from .models import (
    LINUX_FILES_METHOD,
    ImagePart,
    ImageStatus,
    Transfer,
)
from .test_sparse import SparseCase, block

UNAVAILABLE = {"detail": "This operation is unavailable for this transfer."}
RESTORE = Transfer.Direction.RESTORE


class TestPartsList(SparseCase):
    def listed(self, image, **fields):
        client, path, grant = self.grant(image, RESTORE, **fields)
        return client, path, grant

    def test_pages_and_next(self):
        image = self.sealed({0: block(0), 2: block(2)}, 3 * BLOCK)
        one = image.parts.get(index=0).block
        # more rows than one page, all pointing at one stored block
        ImagePart.objects.bulk_create(
            ImagePart(image=image, index=i, block=one)
            for i in range(3, PARTS_PAGE + 10)
        )
        client, path, _ = self.listed(image)
        first = self.get(client, path, "parts/list/")
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first["Cache-Control"], "no-store")
        data = first.data
        self.assertEqual(
            {k: data[k] for k in ("raw_size", "parts_count", "seal", "sparse")},
            {
                "raw_size": 3 * BLOCK,
                "parts_count": 2,
                "seal": image.raw_sha256,
                "sparse": True,
            },
        )
        self.assertEqual(len(data["parts"]), PARTS_PAGE)
        self.assertEqual(
            data["parts"][:2],
            [
                {
                    "i": 0,
                    "id": hashlib.sha256(block(0)).hexdigest(),
                    "size": BLOCK,
                    "stored": one.stored_size,
                },
                {
                    "i": 2,
                    "id": hashlib.sha256(block(2)).hexdigest(),
                    "size": BLOCK,
                    "stored": image.parts.get(index=2).block.stored_size,
                },
            ],
        )
        self.assertEqual(data["next"], data["parts"][-1]["i"])
        second = self.get(client, path, "parts/list/", after=data["next"]).data
        self.assertEqual(
            [p["i"] for p in second["parts"]],
            list(range(data["next"] + 1, PARTS_PAGE + 10)),
        )
        self.assertIsNone(second["next"])
        # a last page that is exactly full is still the last page
        ImagePart.objects.filter(image=image, index__gt=PARTS_PAGE).delete()
        page = self.get(client, path, "parts/list/", after=-1).data
        self.assertEqual((len(page["parts"]), page["next"]), (PARTS_PAGE, None))
        last = self.get(client, path, "parts/list/", after=PARTS_PAGE).data
        self.assertEqual((last["parts"], last["next"]), ([], None))

    def test_after_validation(self):
        image = self.sealed({0: block(0)}, BLOCK)
        client, path, _ = self.listed(image)
        for after in ("", "x", "-2", "1.5", "+1", "12345678901", " 1"):
            response = self.get(client, path, "parts/list/", after=after)
            self.assertEqual(response.status_code, 400, after)
            self.assertEqual(response.data, ["Provide a valid part index."])
        for after, count in (("-1", 1), ("0", 0), ("9999999999", 0)):
            response = self.get(client, path, "parts/list/", after=after)
            self.assertEqual(len(response.data["parts"]), count, after)

    def test_only_restore_grant_on_verified_point(self):
        image = self.sealed({0: block(0)}, BLOCK)
        client, path, _ = self.grant(image)
        response = self.get(client, path, "parts/list/")
        self.assertEqual((response.status_code, response.data), (409, UNAVAILABLE))
        client, path, _ = self.listed(image)
        response = client.post(
            path + "parts/list/", {}, format="json", **self.transport
        )
        self.assertEqual((response.status_code, response.data), (409, UNAVAILABLE))
        for status in (ImageStatus.FAILED, ImageStatus.VERIFYING):
            type(image).objects.filter(pk=image.pk).update(status=status)
            response = self.get(client, path, "parts/list/")
            self.assertEqual((response.status_code, response.data), (409, UNAVAILABLE))

    def test_completed_grant_409(self):
        image = self.sealed({0: block(0)}, BLOCK)
        client, path, _ = self.listed(image, completed_at=timezone.now())
        response = self.get(client, path, "parts/list/")
        self.assertEqual((response.status_code, response.data), (409, UNAVAILABLE))

    def test_renews_grant(self):
        image = self.sealed({0: block(0)}, BLOCK)
        client, path, grant = self.listed(image)
        Transfer.objects.filter(pk=grant.pk).update(
            expires_at=timezone.now() + timedelta(minutes=5)
        )
        self.assertEqual(self.get(client, path, "parts/list/").status_code, 200)
        grant.refresh_from_db()
        self.assertGreater(grant.expires_at, timezone.now() + timedelta(minutes=59))
        self.assertLess(grant.expires_at, timezone.now() + timedelta(minutes=61))

    def test_dense_point_listed(self):
        image, client, path = self.upload(
            {0: block(0), 1: block(1, 7)}, self.image(LINUX_FILES_METHOD)
        )
        type(image).objects.filter(pk=image.pk).update(
            status=ImageStatus.VERIFIED, raw_size=BLOCK + 7
        )
        image.refresh_from_db()
        client, path, _ = self.listed(image)
        data = self.get(client, path, "parts/list/").data
        self.assertEqual((data["parts_count"], data["sparse"]), (2, False))
        self.assertEqual(
            [(p["i"], p["size"]) for p in data["parts"]], [(0, BLOCK), (1, 7)]
        )
        self.assertIsNone(data["next"])
