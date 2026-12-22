# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import errno
import hmac
import secrets
import time
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.db import DatabaseError, transaction
from django.utils import timezone
from rest_framework.test import APIClient

from . import blocks, tasks, unlock, vault
from .models import BackupRun, Image, ImageBlock, ImagePart, ImageStatus, StorageKey
from .service import backup_rows
from .storage import image_file
from .test_runs import RunBase


class StorageV2(RunBase):
    def setUp(self):
        super().setUp()
        self.john.is_superuser = True
        self.enterContext(patch("imaging.protection.stepup_denied", return_value=None))
        self.target = backup_rows(self.agent)[0].target
        self.config = f"/imaging/protection/targets/{self.target.pk}/"

    def configure(self, **data):
        return self.client.put(self.config, data, format="json", secure=True)

    def test_requires_global_consent_and_capable_endpoint(self):
        self.assertEqual(self.configure(dedup_scope="global").status_code, 400)
        r = self.configure(dedup_scope="global", accept_global=True)
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("wrapped", r.data)
        image = self.queue()
        self.poll()
        image.refresh_from_db()
        self.assertIn("storage v2", image.reason)

    def test_key_expiry_and_revoke(self):
        password = secrets.token_urlsafe(32)
        result = self.configure(mode="zk", passphrase=password)
        row = StorageKey.objects.get(pk=result.data["key"])
        self.assertNotIn(password, str(row.__dict__))
        url = f"/imaging/keys/{row.pk}/"

        def open_key(passphrase=password, ttl=60):
            return self.client.post(
                url + "unlock/",
                dict(passphrase=passphrase, ttl=ttl),
                format="json",
                secure=True,
            )

        self.assertEqual(open_key(ttl=901).status_code, 400)
        self.assertEqual(open_key(password + "x").status_code, 400)
        self.assertEqual(open_key(ttl=1).status_code, 200)
        self.assertEqual(len(unlock.access(row.pk)), 32)
        time.sleep(1.05)
        with self.assertRaises(unlock.Locked):
            unlock.access(row.pk)
        self.assertEqual(open_key().status_code, 200)
        with patch("imaging.unlock.access", side_effect=unlock.Locked):
            self.assertEqual(
                self.client.post(url + "lock/", secure=True).status_code, 503
            )
        self.assertEqual(self.client.post(url + "lock/", secure=True).status_code, 204)
        with self.assertRaises(unlock.Locked):
            unlock.access(row.pk)

    def claim_v2(self, **options):
        from deploy import envelope

        self.assertEqual(self.configure(**options).status_code, 200)
        self.identity()
        image = self.queue()
        with patch(
            "imaging.native.envelope.seal_response", wraps=envelope.seal_response
        ) as seal:
            res = self.poll(protocol=2, seal=True, storage_v2=True)
        self.assertEqual(res.status_code, 200)
        self.grant = seal.call_args.args[2]
        self.run = BackupRun.objects.get(image=image)
        self.assertEqual(self.op("begin/", method="post").status_code, 204)
        return image

    def stage(self, image, tamper=False, plain=b"backup bytes"):
        storage = self.grant["storage_v2"]
        digest = hmac.digest(bytes.fromhex(storage["dedup"]), plain, "sha256")
        header = vault.HEADER.pack(
            b"ULBK",
            2,
            1,
            0,
            1,
            image.domain_ref.bytes,
            image.storage_key_id.bytes,
            len(plain),
            secrets.token_bytes(12),
        )
        data = header + AESGCM(bytes.fromhex(storage["dek"])).encrypt(
            header[-12:], plain, header + digest
        )
        if tamper:
            data = data[:-1] + bytes([data[-1] ^ 1])
        parts = [dict(i=0, id=digest.hex(), size=len(plain))]
        probe = self.op("probe/", dict(parts=parts), method="post")
        self.assertEqual(probe.data, {"missing": [digest.hex()]})
        uri = (
            urlsplit(self.grant["url"]).path
            + f"part/?sha256={digest.hex()}&size={len(plain)}"
        )
        client = APIClient(HTTP_AUTHORIZATION="Bearer " + self.grant["token"])
        res = client.put(
            uri,
            data,
            content_type="application/octet-stream",
            secure=True,
            HTTP_HOST="api.example.com",
        )
        self.assertEqual(res.status_code, 201, res.data)
        return dict(parts=parts, offset=0)

    def test_stream_policy_and_seal(self):
        import hashlib
        from deploy import envelope

        source = "/dev/test"
        options = dict(mode="partition", source=source, cache_mib=16)
        for override in (dict(cache_mib=4), dict(include=["*"]), dict(source="")):
            self.assertEqual(
                self.configure(capture={**options, **override}).status_code, 400
            )
        self.assertEqual(self.configure(capture=options).status_code, 200)
        self.identity()
        poll = dict(
            protocol=2,
            seal=True,
            storage_v2=True,
            capture_v3=True,
            engine={**self.cap, "method": "native-stream-v3"},
        )
        self.assertEqual(self.poll(**poll).status_code, 204)
        point = self.queue()
        with patch(
            "imaging.native.envelope.seal_response", wraps=envelope.seal_response
        ) as seal:
            result = self.poll(**poll)
        self.assertEqual(result.status_code, 200, result.data)
        self.grant = seal.call_args.args[2]
        self.assertEqual(self.grant["capture"]["cache_mib"], 16)
        self.run = BackupRun.objects.get(image=point)
        self.assertEqual(self.op("begin/", method="post").status_code, 204)
        payload = b"A" * 512
        self.assertEqual(
            self.op(
                "parts/", self.stage(point, plain=payload), method="post"
            ).status_code,
            200,
        )
        body = dict(
            size=512,
            sha256=hashlib.sha256(payload).hexdigest(),
            layout=dict(
                version=1, mode="partition", source=source, size=512, sector_size=512
            ),
            counters=dict(
                snapshot_engine="lvm",
                snapshot_ms=3,
                cbt_mode="bitmap_hash",
                blocks_skipped_unallocated=1,
                app_consistency_status="quiesced",
                cache_peak_bytes=17 << 20,
                vss_writers=[dict(name="SQL", state="stable", included=True)],
            ),
        )
        self.assertEqual(self.op("seal/", body, method="post").status_code, 400)
        body["counters"]["cache_peak_bytes"] = 8 << 20
        body["layout"]["size"] = 1024
        self.assertEqual(self.op("seal/", body, method="post").status_code, 400)
        body["layout"]["size"] = 512
        resp = self.op("seal/", body, method="post")
        self.assertEqual(resp.status_code, 202, resp.data)
        point.refresh_from_db()
        self.run.refresh_from_db()
        self.assertEqual(point.capture_manifest, body["layout"])
        self.assertEqual(self.run.counters["snapshot_engine"], "lvm")
        self.assertEqual(self.run.counters["vss_writers"][0]["name"], "SQL")
        self.assertEqual(blocks.checked_block(point, point.parts.get().block), payload)

    def test_bad_tag_stays_private_and_lease_survives_sweep(self):
        point = self.claim_v2()
        body = self.stage(point, True)
        self.assertEqual(self.op("parts/", body, method="post").status_code, 400)
        self.assertFalse(ImagePart.objects.exists())
        ImageBlock.objects.update(created_at=timezone.now() - timedelta(days=3))
        tasks.sweep_blocks(timezone.now())
        self.assertEqual(ImageBlock.objects.get().namespace, vault.staging(point))
        # the lease ends with the upload
        Image.objects.filter(pk=point.pk).update(status=ImageStatus.FAILED)
        tasks.sweep_blocks(timezone.now())
        self.assertFalse(ImageBlock.objects.exists())

    def test_waiting_device_does_not_hold_its_domain(self):
        point = self.claim_v2()
        # another device of the same site waits offline for its next run
        Image.objects.create(
            status=ImageStatus.WAITING,
            native=point.native,
            destination=point.destination,
            network_mode=point.network_mode,
            compression="none",
            compression_level=0,
            storage_key=point.storage_key,
            domain_ref=point.domain_ref,
        )

        def orphan(data):
            block = ImageBlock(
                namespace=vault.namespace(point.domain_ref),
                destination=point.destination,
                network_mode=point.network_mode,
                digest=secrets.token_hex(32),
                size=len(data),
                stored_size=len(data),
                codec="v2",
            )
            with image_file(block, write=True, incoming=len(data)) as file:
                file.write(data)
            block.save(force_insert=True)
            return block

        old, probed = orphan(b"old"), orphan(b"probed")
        ImageBlock.objects.update(created_at=timezone.now() - timedelta(days=3))
        parts = [dict(i=0, id=probed.digest, size=6)]
        probe = self.op("probe/", dict(parts=parts), method="post")
        self.assertEqual(probe.data, {"missing": []})
        tasks.sweep_blocks(timezone.now())
        self.assertFalse(ImageBlock.objects.filter(pk=old.pk).exists())
        self.assertTrue(ImageBlock.objects.filter(pk=probed.pk).exists())

    def test_durable_offset_and_resume(self):
        point = self.claim_v2(cpu_percent=25)
        payload = self.stage(point)
        self.assertEqual(
            self.op("begin/", method="post").data,
            {"offset": 0, "staged": [payload["parts"][0]["id"]]},
        )
        with patch("imaging.checkpoints.barrier", side_effect=OSError):
            self.assertEqual(self.op("parts/", payload, method="post").status_code, 503)
        self.assertFalse(ImagePart.objects.exists())
        first = self.op("parts/", payload, method="post")
        self.assertEqual(first.status_code, 200, first.data)
        self.assertEqual(self.op("parts/", payload, method="post").status_code, 409)
        self.assertEqual(self.op("begin/", method="post").data["offset"], 12)
        self.assertEqual(
            blocks.checked_block(point, ImagePart.objects.get().block), b"backup bytes"
        )
        res = self.client.post(
            self.uri + f"runs/{self.run.pk}/control/",
            {"paused": True},
            format="json",
            secure=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(self.progress().data["paused"])
        r = self.client.post(
            self.uri + f"runs/{self.run.pk}/control/",
            {
                "paused": False,
                "limits": {
                    "upload_mib": 8,
                    "throttle": {"default_kbps": 1000, "rules": []},
                },
                "retention": {"lock_days": 5, "lock_mode": "compliance"},
            },
            format="json",
            secure=True,
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.progress().data["limits"]["upload_mib"], 8)
        point.refresh_from_db()
        self.assertEqual(point.protection["lock_days"], 5)
        self.assertEqual(
            self.poll(
                protocol=2, seal=True, storage_v2=True, resume_image=str(point.pk)
            ).status_code,
            200,
        )
        self.assertEqual(BackupRun.objects.get(image=point).pk, self.run.pk)

    def test_rotation_and_scope_keep_existing_references(self):
        point = self.claim_v2(dedup_scope="device")
        body = self.stage(point)
        self.assertEqual(self.op("parts/", body, method="post").status_code, 200)
        point.refresh_from_db()
        block = point.parts.get().block
        self.assertEqual(self.configure(rotate=True).status_code, 200)
        self.target.refresh_from_db()
        self.assertNotEqual(point.storage_key_id, self.target.storage_key_id)
        self.assertEqual(blocks.checked_block(point, block), b"backup bytes")
        self.assertEqual(self.op("probe/", body, method="post").data["missing"], [])
        from rest_framework.exceptions import ValidationError

        with self.assertRaises(ValidationError):
            vault.bind(point, point, {**point.protection, "dedup_scope": "site"})

    def test_compliance_lock(self):
        from .protection import retain

        point = self.claim_v2(lock_mode="compliance", lock_days=7)
        body = self.stage(point)
        self.assertEqual(self.op("parts/", body, method="post").status_code, 200)
        point.refresh_from_db()
        point.status = "verified"
        point.save(update_fields=["status"])
        retain(point)
        self.assertEqual(
            self.client.post(
                f"/imaging/locks/{point.pk}/release/", secure=True
            ).status_code,
            409,
        )
        with self.assertRaises(DatabaseError), transaction.atomic():
            Image.objects.filter(pk=point.pk).update(locked_until=None)
        with self.assertRaises(DatabaseError), transaction.atomic():
            ImagePart.objects.filter(image=point).delete()

    def test_a_refused_checkpoint_keeps_its_reason(self):
        from .storage import NO_SPACE, OTHER_STORE, QUOTA_FULL, StoreUnavailable

        point = self.claim_v2()
        body = self.stage(point)

        def commit(status, reason, state="uploading"):
            self.assertEqual(self.op("parts/", body, method="post").status_code, status)
            point.refresh_from_db()
            self.assertEqual((point.status, point.reason), (state, reason))
            # nothing of the staged block was published
            block = ImageBlock.objects.get()
            self.assertEqual(block.namespace, vault.staging(point))

        with patch("imaging.blocks._over_quota", return_value=True):
            commit(507, QUOTA_FULL)
        with patch("imaging.blocks.stored", side_effect=StoreUnavailable("x")):
            commit(503, OTHER_STORE)
        full = OSError(errno.ENOSPC, "full")
        with patch("imaging.checkpoints.barrier", side_effect=full):
            commit(507, NO_SPACE)
        Image.objects.filter(pk=point.pk).update(new_bytes=10**15)
        commit(400, "Upload exceeded the approved source size.", "failed")

    def test_a_full_disk_leaves_no_part_of_a_block(self):
        from .storage import NO_SPACE

        point = self.claim_v2()
        with (
            patch(
                "imaging.checkpoints.sync_file",
                side_effect=OSError(errno.ENOSPC, "full"),
            ),
            self.assertRaisesRegex(AssertionError, "507 != 201"),
        ):
            self.stage(point)
        point.refresh_from_db()
        self.assertEqual((point.status, point.reason), ("uploading", NO_SPACE))
        folder = Path(settings.ULRMM_IMAGING_ROOT) / point.destination
        self.assertEqual([p for p in folder.rglob("*") if p.is_file()], [])

    def test_governance_override_requires_reason(self):
        from .protection import retain

        point = self.claim_v2(lock_days=2)
        retain(point)
        path = f"/imaging/locks/{point.pk}/release/"
        self.assertEqual(self.client.post(path, secure=True).status_code, 400)
        self.assertEqual(
            self.client.post(path, {"reason": "Incident 123"}, secure=True).status_code,
            204,
        )
        point.refresh_from_db()
        self.assertIsNone(point.locked_until)
