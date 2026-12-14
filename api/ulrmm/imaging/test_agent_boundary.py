# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""A compromised agent with a valid agent token and a valid capture grant
tries to delete, overwrite, tombstone, unprotect, shorten the lock of or re-open
an older verified point (contract 4.1). Every attempt is refused and leaves
the point's rows and files as they were."""

import hashlib
import secrets
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

from django.test import override_settings
from django.utils import timezone
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from . import resolver
from .blocks import BLOCK, REPORT
from .models import (
    LINUX_FILES_METHOD,
    Image,
    ImageBlock,
    ImagePart,
    ImageStatus,
    Pairing,
    Transfer,
)
from .native import PROTOCOL
from .service import backup_rows
from .storage import fanned
from .tasks import verify_image
from .test_ingest import CI_KEY
from .test_sparse import SparseCase, block
from .views import _token_digest

CAP = dict(
    method="windows-vss-volumes-v1",
    ready=True,
    scope="Critical volumes",
    recovery="WinRE",
    reason="Ready",
    encryption="unencrypted source",
    source_id="gpt-test",
    device_uuid="90cb53c8-01ea-444d-b1f1-23abcd127ace",
    boot_mode="uefi",
    size=64 * BLOCK,
    sector_size=512,
)


class TestCompromisedAgent(SparseCase):
    def setUp(self):
        super().setUp()
        self.enterContext(
            override_settings(
                ENROLL_SIGNING_KEY=CI_KEY,
                ULRMM_IMAGING_INGEST_LISTEN="unix:/rmm/api/ulrmm/ingest.sock",
            )
        )
        self.enterContext(patch("imaging.blocks.ingest_up", return_value=True))
        self.old = self.sealed({0: block(0), 2: block(2)}, 3 * BLOCK)
        self.assertEqual(self.old.status, ImageStatus.VERIFIED)
        Image.objects.filter(pk=self.old.pk).update(
            protected=True, locked_until=timezone.now() + timedelta(days=5)
        )
        # a capture grant of the old point the agent kept, and the current one
        self.old_client, self.old_path, self.old_grant = self.grant(self.old)
        self.current = self.image()
        self.cur_client, self.cur_path, _ = self.grant(self.current)
        user = self._account(
            self.agent.agent_id, secrets.token_hex(16), agent=self.agent
        )
        self.api = APIClient()
        self.api.force_authenticate(user=user, token=Token.objects.create(user=user))
        self.before = self.snapshot()

    def snapshot(self, image=None):
        image = image or self.old
        point = Image.objects.filter(pk=image.pk).values().get()
        parts = list(
            ImagePart.objects.filter(image=image)
            .order_by("index")
            .values_list("index", "block_id")
        )
        rows = list(
            ImageBlock.objects.filter(imagepart__image=image)
            .order_by("pk")
            .values("pk", "namespace", "destination", "digest", "size", "stored_size")
        )
        files = {
            str(r["pk"]): hashlib.sha256(
                (self.root / r["destination"] / fanned(str(r["pk"]))).read_bytes()
            ).hexdigest()
            for r in rows
        }
        if not image.native:
            path = self.root / image.destination / str(image.id)
            files[str(image.id)] = hashlib.sha256(path.read_bytes()).hexdigest()
        return point, parts, rows, files

    def unchanged(self, what, image=None, before=None):
        self.assertEqual(self.snapshot(image), before or self.before, what)

    def attack(self, client, path, data=b"evil" * 100):
        """Every capture and restore operation of a grant, as the agent can send it."""
        digest = hashlib.sha256(data).hexdigest()
        t = self.transport
        return {
            "metadata": client.get(path, **t),
            "begin": client.post(path + "begin/", **t),
            "part": client.put(
                path + f"part/?i=0&size={len(data)}&sha256={digest}",
                data,
                content_type="application/octet-stream",
                **t,
            ),
            "parts": self.parts(client, path, [(0, data)]),
            "parts/list": client.get(path + "parts/list/", **t),
            "seal": self.seal(client, path, {"size": len(data), "sha256": digest}),
            "ingest": client.post(path + "ingest/", format="json", **t),
            "manifest": client.post(
                path + "manifest/",
                {"disk_id": "evil", "raw_size": 1, "sector_size": 512},
                format="json",
                **t,
            ),
            "manifest read": client.get(path + "manifest/", **t),
            "complete": client.post(
                path + "complete/",
                {"size": 1, "sha256": digest, "raw_sha256": digest},
                format="json",
                **t,
            ),
            "data": client.put(
                path + "data/?offset=0",
                data,
                content_type="application/octet-stream",
                **t,
            ),
            "progress": client.patch(
                path + "progress/",
                {"final": {"status": "failed", "reason": "x"}},
                format="json",
                **t,
            ),
        }

    def test_transfer_endpoints_of_the_old_grant(self):
        data = b"evil" * 100
        digest = hashlib.sha256(data).hexdigest()
        c, p = self.old_client, self.old_path
        attempts = {
            "begin": c.post(p + "begin/", **self.transport),
            "part": c.put(
                p + f"part/?i=0&size={len(data)}&sha256={digest}",
                data,
                content_type="application/octet-stream",
                **self.transport,
            ),
            "parts": self.parts(c, p, [(0, data)]),
            "seal": self.seal(c, p, {"size": 3 * BLOCK, "parts": 1, "sha256": digest}),
            "ingest": c.post(p + "ingest/", format="json", **self.transport),
            "complete": c.post(
                p + "complete/",
                {"size": 1, "sha256": digest, "raw_sha256": digest},
                format="json",
                **self.transport,
            ),
            "integrity-failed": c.post(p + "integrity-failed/", **self.transport),
            "data": c.get(p + "data/?offset=0", **self.transport),
            "progress": c.patch(
                p + "progress/",
                {"final": {"status": "failed", "reason": "x"}},
                format="json",
                **self.transport,
            ),
        }
        for name, response in attempts.items():
            self.assertGreaterEqual(response.status_code, 400, name)
            self.unchanged(name)

    def test_current_grant_cannot_reach_the_old_point(self):
        # the same block ids attach to the current point by reference only
        response = self.parts(
            self.cur_client, self.cur_path, [(0, block(0)), (1, block(1))]
        )
        self.assertEqual(response.data["attached"], 1)
        # a body that does not match the id of a stored block is refused
        evil = b"x" * 100
        response = self.cur_client.put(
            self.cur_path
            + f"part/?i=1&size={BLOCK}&sha256={hashlib.sha256(block(2)).hexdigest()}",
            evil,
            content_type="application/octet-stream",
            **self.transport,
        )
        self.assertIn(response.status_code, (204, 400, 409))
        self.unchanged("part with a stored id")
        # a fresh begin drops only the current map
        self.assertEqual(
            self.cur_client.post(
                self.cur_path + "begin/", **self.transport
            ).status_code,
            204,
        )
        self.unchanged("begin of the current point")

    def test_agent_api(self):
        url = f"/api/v3/{self.agent.agent_id}/imaging/"
        attempts = {
            "poll failure": self.api.post(
                url,
                {
                    "capability": CAP,
                    "failure": "upload",
                    "image_id": str(self.old.pk),
                    "claim": str(self.old_grant.pk),
                },
                format="json",
                secure=True,
            ),
            "poll read": self.api.get(url, {"point": str(self.old.pk)}, secure=True),
        }
        self.assertEqual(attempts["poll read"].data, {"status": ImageStatus.VERIFIED})
        for name in attempts:
            self.unchanged(name)
        grant = Transfer.objects.get(pk=self.old_grant.pk)
        self.assertGreater(grant.expires_at, timezone.now())

    def test_dashboard_endpoints_with_the_agent_token(self):
        point = f"/imaging/agents/{self.agent.agent_id}/images/{self.old.pk}/"
        glob = resolver.global_policy()
        attempts = {
            "delete": self.api.delete(point),
            "unprotect": self.api.post(
                point + "protect/", {"protected": False}, format="json"
            ),
            "cancel-delete": self.api.post(point + "cancel-delete/"),
            "acknowledge": self.api.post(point + "acknowledge/"),
            "discard": self.api.post(point + "cancel/"),
            "hold": self.api.put(
                f"/imaging/agents/{self.agent.agent_id}/",
                {"set": {"hold_days": 0, "keep_last": 1}},
                format="json",
            ),
            "policy": self.api.put(
                f"/imaging/policies/{glob.pk}/",
                {
                    "name": glob.name,
                    "scope": "global",
                    "config": {"hold_days": 0, "keep_last": 1},
                },
                format="json",
            ),
            "delay": self.api.put(
                "/imaging/protection/", {"delete_delay_hours": 1}, format="json"
            ),
        }
        for name, response in attempts.items():
            self.assertIn(response.status_code, (401, 403), name)
            self.unchanged(name)
        # even with a two-factor window the agent's user holds no imaging right
        with patch("imaging.views.stepup_denied", return_value=None):
            self.assertIn(self.api.delete(point).status_code, (401, 403))
        self.unchanged("delete with step-up")

    def test_reads_and_writes_of_the_old_grant(self):
        attempts = self.attack(self.old_client, self.old_path)
        # the reads answer, nothing else
        for name, response in attempts.items():
            if name == "metadata":
                self.assertEqual(response.status_code, 200, name)
                self.assertEqual(response.data["status"], ImageStatus.VERIFIED)
            else:
                self.assertGreaterEqual(response.status_code, 400, name)
            self.unchanged(name)

    def test_agent_config_and_acknowledge(self):
        url = f"/api/v3/{self.agent.agent_id}/imaging/"
        _, state = backup_rows(self.agent)
        attempts = {
            "config": self.api.get(url + "config/", secure=True),
            "config post": self.api.post(
                url + "config/", {}, format="json", secure=True
            ),
        }
        for status in ("applied", "error", "none"):
            attempts[f"ack {status}"] = self.api.post(
                url,
                {
                    "protocol": PROTOCOL,
                    "capability": CAP,
                    "capabilities": [CAP],
                    "config": {
                        "version": state.config_version,
                        "hash": state.config_hash,
                        "status": status,
                        "errors": (
                            [{"field": "hold_days", "message": "x"}]
                            if status == "error"
                            else []
                        ),
                    },
                },
                format="json",
                secure=True,
            )
        self.assertIn(attempts["config post"].status_code, (403, 405))
        for name, response in attempts.items():
            self.assertLess(response.status_code, 500, name)
            self.unchanged(name)

    def test_legacy_pairing_poll(self):
        grants = set(
            Transfer.objects.filter(image=self.old).values_list("pk", flat=True)
        )
        # the old grant's secret is no pairing credential
        bearer = self.old_client.defaults["HTTP_AUTHORIZATION"]
        r = APIClient().get(
            f"/imaging/transfers/{self.old_grant.pk}/poll/",
            HTTP_AUTHORIZATION=bearer,
            **self.transport,
        )
        self.assertIn(r.status_code, (401, 403, 404))
        self.unchanged("poll with a grant id")
        # a valid pairing reaches the open point only
        secret = secrets.token_urlsafe(32)
        pairing = Pairing.objects.create(
            agent=self.agent,
            user=self.john,
            network_mode="internet",
            device_uuid=CAP["device_uuid"],
            disk_id="disk-1",
            token_digest=_token_digest(secret),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        r = APIClient().get(
            f"/imaging/transfers/{pairing.pk}/poll/",
            HTTP_AUTHORIZATION="Bearer " + secret,
            **self.transport,
        )
        self.assertLess(r.status_code, 500)
        if r.status_code == 200:
            self.assertNotEqual(r.data.get("image_id"), str(self.old.pk))
        self.unchanged("pairing poll")
        self.assertEqual(
            set(Transfer.objects.filter(image=self.old).values_list("pk", flat=True)),
            grants,
        )

    def test_legacy_point(self):
        """A verified point from before the native methods, one image file."""
        data = b"legacy image" * 1000
        digest = hashlib.sha256(data).hexdigest()
        legacy = Image.objects.create(
            agent=self.agent,
            native=None,
            status=ImageStatus.VERIFIED,
            reason="",
            destination=self.profile.destination,
            target=self.profile.target,
            network_mode="internet",
            compression="none",
            compression_level=0,
            offset=len(data),
            size=len(data),
            raw_size=len(data),
            sha256=digest,
            raw_sha256=digest,
            disk_id="disk-1",
            verified_at=timezone.now(),
            protected=True,
        )
        folder = self.root / legacy.destination
        folder.mkdir(mode=0o700, exist_ok=True)
        path = folder / str(legacy.id)
        path.write_bytes(data)
        path.chmod(0o600)
        before = self.snapshot(legacy)
        client, grant_path, _ = self.grant(legacy)
        attempts = self.attack(client, grant_path)
        # completing again with the stored metadata changes nothing
        attempts["complete same"] = client.post(
            grant_path + "complete/",
            {"size": len(data), "sha256": digest, "raw_sha256": digest},
            format="json",
            **self.transport,
        )
        for name, response in attempts.items():
            if name in ("metadata", "complete same"):
                self.assertIn(response.status_code, (200, 202), name)
            else:
                self.assertGreaterEqual(response.status_code, 400, name)
            self.unchanged(name, legacy, before)
            self.unchanged(name)

    def test_restore_grant(self):
        client, path, grant = self.grant(self.old, Transfer.Direction.RESTORE)
        attempts = self.attack(client, path)
        reads = {"metadata", "parts/list"}
        for name, response in attempts.items():
            if name in reads:
                self.assertEqual(response.status_code, 200, name)
            else:
                self.assertGreaterEqual(response.status_code, 400, name)
            self.unchanged(name)
        self.assertEqual(self.get(client, path, "data/", offset=0).status_code, 200)
        self.unchanged("data read")
        # a reported mismatch ends the grant and reads the point again; an intact
        # point stays verified, only its verification time moves
        queue = SimpleNamespace(delay=lambda pk, **kw: verify_image(pk, **kw))
        with (
            patch("imaging.views.verify_image", queue),
            patch("imaging.windows.check_point", return_value=(True, None)),
            self.captureOnCommitCallbacks(execute=True),
        ):
            r = client.post(path + "integrity-failed/", **self.transport)
        self.assertEqual(r.status_code, 204)
        point, parts, rows, files = self.snapshot()
        self.assertGreater(point["verified_at"], self.before[0]["verified_at"])
        for moved in ("verified_at", "updated_at"):
            point[moved] = self.before[0][moved]
        self.assertEqual((point, parts, rows, files), self.before)
        grant.refresh_from_db()
        self.assertLessEqual(grant.expires_at, timezone.now())
        r = client.post(path + "integrity-failed/", **self.transport)
        self.assertGreaterEqual(r.status_code, 400)

    def test_file_stream_point_beside_the_sparse_point(self):
        blocks = [block(7), block(8, 1000)]
        files = self.image(method=LINUX_FILES_METHOD)
        client, path, _ = self.grant(files)
        for index, data in enumerate(blocks):
            self.assertEqual(self.put(client, path, data, index).status_code, 204)
        size = sum(map(len, blocks))
        body = {
            "size": size,
            "sha256": hashlib.sha256(
                b"".join(hashlib.sha256(b).digest() for b in blocks)
            ).hexdigest(),
            "index": {"offset": 0, "size": size},
            "report": {key: 0 for key in REPORT},
        }
        self.assertEqual(self.seal(client, path, body).status_code, 202)
        files = self.verify(files)
        self.assertEqual(files.status, ImageStatus.VERIFIED, files.reason)
        before = self.snapshot(files)
        # a new open point and its grant, as the agent holds them
        current = self.image()
        cur_client, cur_path, _ = self.grant(current)
        for name, response in self.attack(client, path).items():
            if name == "metadata":
                self.assertEqual(response.status_code, 200, name)
            else:
                self.assertGreaterEqual(response.status_code, 400, name)
            self.unchanged(name, files, before)
            self.unchanged(name)
        # the files point's block ids attach to the open point by reference only
        self.parts(cur_client, cur_path, [(0, blocks[0])])
        self.unchanged("reference", files, before)
        self.unchanged("reference")
