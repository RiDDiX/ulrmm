# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import base64
import gzip
import hashlib
import json
import os
import socket
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from django.apps import apps
from django.core.cache import cache
from django.core.management import call_command
from django.test import override_settings
from django.utils import timezone

from deploy.signing import mint, public_key_b64
from ulrmm.test import LOCMEM_CACHE

from .blocks import BLOCK, INGEST_UP, _namespace, ingest_up, load_block, stored
from .models import (
    LINUX_OFFLINE_METHOD,
    WINDOWS_VSS_METHOD,
    ImageBlock,
    ImageStatus,
    Profile,
    StorageTarget,
    Transfer,
)
from .runs import CountersSerializer
from .service import backup_rows
from .storage import QUOTA_FULL, _holds, fanned, remove_image_file
from .test_sparse import SparseCase, block

TESTDATA = Path(__file__).parent / "testdata"
CI_KEY = "dWxybW0tdGVzdC1lbnJvbGwtc2lnbmluZy1rZXktMzI="


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class IngestCase(SparseCase):
    def setUp(self):
        super().setUp()
        self.enterContext(
            override_settings(
                ENROLL_SIGNING_KEY=CI_KEY,
                ULRMM_IMAGING_INGEST_LISTEN="unix:/rmm/api/ulrmm/ingest.sock",
            )
        )
        self.enterContext(patch("imaging.blocks.ingest_up", return_value=True))

    def ingest(self, client, path, **extra):
        return client.post(path + "ingest/", format="json", **self.transport, **extra)


class TestIngestToken(IngestCase):
    def test_answer_and_claims(self):
        image = self.image(LINUX_OFFLINE_METHOD, size=40 * BLOCK)
        client, path, grant = self.grant(image)
        before = int(timezone.now().timestamp())
        response = self.ingest(client, path)
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response["Cache-Control"], "no-store")
        data = response.json()
        self.assertEqual(
            set(data), {"url", "token", "expires", "streams", "window", "lookup"}
        )
        self.assertEqual(
            data["url"], f"https://api.example.com/imaging/ingest/{grant.pk}/"
        )
        self.assertEqual(
            (data["streams"], data["window"], data["lookup"]), (4, 32, 256)
        )
        head, body, sig = data["token"].split(".")
        header, claims = json.loads(unb64(head)), json.loads(unb64(body))
        self.assertEqual(header["alg"], "EdDSA")
        self.assertEqual(header["typ"], "ulrmm-ingest")
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64())).verify(
            unb64(sig), f"{head}.{body}".encode()
        )
        self.assertEqual(
            claims,
            {
                "tid": str(grant.pk),
                "img": str(image.pk),
                "ns": _namespace(image),
                "dst": image.destination,
                "max": 80 * BLOCK,
                "iat": claims["iat"],
                "exp": claims["iat"] + 600,
            },
        )
        self.assertLessEqual(before, claims["iat"])
        self.assertEqual(data["expires"], claims["exp"])
        # a stream method is bounded by its stream limit, as _refused is
        stream = self.image(WINDOWS_VSS_METHOD, size=40 * BLOCK, stream_limit=9 * BLOCK)
        client, path, _ = self.grant(stream)
        token = self.ingest(client, path).json()["token"]
        self.assertEqual(json.loads(unb64(token.split(".")[1]))["max"], 18 * BLOCK)

    def test_python_mints_the_go_vector(self):
        # nats-api's token_test.go verifies this string
        vector = json.loads((TESTDATA / "ingest_token_vectors.json").read_text())
        self.assertEqual(public_key_b64(), vector["pubkey"])
        self.assertEqual(mint(vector["claims"], typ="ulrmm-ingest"), vector["token"])

    def test_limits_are_bounded(self):
        image = self.image()
        client, path, _ = self.grant(image)
        for values, want in (
            # the ingest handler takes at most 8 uploads of a transfer at once
            ((99, 1, 9999), (8, 4, 512)),
            ((16, 32, 256), (8, 32, 256)),
            ((8, 32, 256), (8, 32, 256)),
            ((0, 999, 1), (1, 256, 16)),
        ):
            with override_settings(
                ULRMM_IMAGING_INGEST_STREAMS=values[0],
                ULRMM_IMAGING_INGEST_WINDOW=values[1],
                ULRMM_IMAGING_INGEST_LOOKUP=values[2],
            ):
                data = self.ingest(client, path).json()
            self.assertEqual((data["streams"], data["window"], data["lookup"]), want)

    def test_unavailable_answers_404(self):
        image = self.image()
        client, path, _ = self.grant(image)
        for name, value in (
            ("ULRMM_IMAGING_INGEST_LISTEN", ""),
            ("ENROLL_SIGNING_KEY", ""),
        ):
            with override_settings(**{name: value}):
                self.assertEqual(self.ingest(client, path).status_code, 404, name)
        # a legacy upload does not use blocks
        legacy = self.image()
        legacy.native = None
        legacy.save(update_fields=["native"])
        client, path, _ = self.grant(legacy)
        self.assertEqual(self.ingest(client, path).status_code, 404)

    def test_internal_mode_keeps_the_serial_path(self):
        image = self.image()
        Profile.objects.filter(agent=self.agent).update(network_mode="internal")
        image.network_mode = "internal"
        image.save(update_fields=["network_mode"])
        client, path, _ = self.grant(image)
        with override_settings(
            ULRMM_IMAGING_INTERNAL_ORIGIN="https://imaging.lan",
            ULRMM_IMAGING_INTERNAL_CIDRS=("10.0.0.0/8",),
            ALLOWED_HOSTS=["imaging.lan", "testserver"],
        ), patch("imaging.storage._local_disk"):
            response = client.post(
                path + "ingest/",
                secure=True,
                HTTP_HOST="imaging.lan",
                ULRMM_IMAGING_INTERNAL_PEER="10.1.2.3",
            )
        self.assertEqual(response.status_code, 404)

    def test_runs_the_transfer_checks(self):
        image = self.image()
        client, path, grant = self.grant(image)
        self.assertEqual(
            client.get(path + "ingest/", **self.transport).status_code, 405
        )
        # another origin
        response = client.post(
            path + "ingest/", secure=True, HTTP_HOST="testserver", format="json"
        )
        self.assertEqual(response.status_code, 403)
        # an expired grant
        Transfer.objects.filter(pk=grant.pk).update(expires_at=timezone.now())
        self.assertEqual(self.ingest(client, path).status_code, 403)
        # a wrong bearer
        _, path, _ = self.grant(self.image())
        self.assertIn(self.ingest(client, path).status_code, (401, 403))
        # a restore grant and a point that no longer uploads
        image = self.image()
        client, path, _ = self.grant(image, direction=Transfer.Direction.RESTORE)
        self.assertEqual(self.ingest(client, path).status_code, 409)
        client, path, _ = self.grant(image)
        for status in (ImageStatus.VERIFYING, ImageStatus.WAITING):
            image.status = status
            image.save(update_fields=["status"])
            self.assertEqual(self.ingest(client, path).status_code, 409, status)


@override_settings(CACHES=LOCMEM_CACHE)
class TestIngestProbe(IngestCase):
    """ingest/ hands out tokens only while nats-api takes connections."""

    def setUp(self):
        super().setUp()
        self.tmp = Path(self.enterContext(TemporaryDirectory()))
        cache.clear()
        self.addCleanup(cache.clear)

    def up(self, address, probe=""):
        with override_settings(
            ULRMM_IMAGING_INGEST_LISTEN=address, ULRMM_IMAGING_INGEST_PROBE=probe
        ):
            return ingest_up()

    def listener(self, family, address):
        sock = socket.socket(family)
        self.addCleanup(sock.close)
        sock.bind(address)
        sock.listen(1)
        return sock

    def test_unix_socket_and_cache(self):
        address = f"unix:{self.tmp}/ingest.sock"
        self.assertFalse(self.up(address))
        cache.clear()
        sock = self.listener(socket.AF_UNIX, address[5:])
        self.assertTrue(self.up(address))
        # the answer holds 30 s without another probe
        sock.close()
        with patch("imaging.blocks._listening") as probe:
            self.assertTrue(self.up(address))
        probe.assert_not_called()
        self.assertEqual(cache.get(INGEST_UP + sha(address.encode())[:16]), True)
        cache.clear()
        self.assertFalse(self.up(address))

    def test_tcp_and_the_probe_address(self):
        sock = self.listener(socket.AF_INET, ("127.0.0.1", 0))
        port = sock.getsockname()[1]
        self.assertTrue(self.up(f"127.0.0.1:{port}"))
        # docker: nats-api binds 0.0.0.0, Django reaches it by service name
        self.assertTrue(self.up("0.0.0.0:1", probe=f"127.0.0.1:{port}"))
        self.assertFalse(self.up("127.0.0.1:1"))

    def test_never_raises(self):
        for address in ("nonsense", "unix:", "host:port", "[::1:9"):
            self.assertFalse(self.up(address), address)
        with patch("imaging.blocks.cache.get", side_effect=ConnectionError):
            self.assertFalse(self.up(f"unix:{self.tmp}/x.sock"))

    def test_down_answers_404(self):
        image = self.image()
        client, path, _ = self.grant(image)
        address = f"unix:{self.tmp}/gone.sock"
        with patch("imaging.blocks.ingest_up", ingest_up), override_settings(
            ULRMM_IMAGING_INGEST_LISTEN=address
        ):
            self.assertEqual(self.ingest(client, path).status_code, 404)
            self.listener(socket.AF_UNIX, address[5:])
            cache.clear()
            self.assertEqual(self.ingest(client, path).status_code, 200)


class TestPartsUnknown(IngestCase):
    def test_unknown_lists_the_blocks_to_upload(self):
        self.upload({0: block(0), 1: block(2)})
        image = self.image()
        client, path, _ = self.grant(image)
        batch = [(i, block(i)) for i in range(4)]
        # known, unknown, known, unknown: the second known block is not attached
        response = self.parts(client, path, batch)
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(
            response.data,
            {"attached": 1, "missing": [1, 2, 3], "offset": BLOCK, "unknown": [1, 3]},
        )
        # a block found damaged is unknown as well
        image = self.image()
        client, path, _ = self.grant(image)
        damaged = ImageBlock.objects.get(
            namespace=_namespace(image), digest=sha(block(0))
        )
        remove_image_file(damaged)
        response = self.parts(client, path, batch)
        self.assertEqual(
            response.data,
            {"attached": 0, "missing": [0, 1, 2, 3], "offset": 0, "unknown": [0, 1, 3]},
        )
        damaged.refresh_from_db()
        self.assertTrue(damaged.namespace.startswith("corrupt/"))


class TestNamespaceAndLayout(IngestCase):
    def test_compression_change_keeps_the_dedup(self):
        data = b"kept" * 1000
        first = self.image(LINUX_OFFLINE_METHOD)
        first.compression, first.compression_level = "gzip", 6
        first.save(update_fields=["compression", "compression_level"])
        client, path, _ = self.grant(first)
        response = client.put(
            path + f"part/?i=0&size={len(data)}&sha256={sha(data)}",
            gzip.compress(data),
            content_type="application/octet-stream",
            **self.transport,
        )
        self.assertEqual(response.status_code, 204, response.data)
        second = self.image(WINDOWS_VSS_METHOD)
        self.assertEqual(second.compression, "zstd")
        self.assertEqual(_namespace(first), _namespace(second))
        client, path, _ = self.grant(second)
        response = self.parts(client, path, [(0, data)])
        self.assertEqual(response.data["attached"], 1, response.data)
        block = second.parts.get().block
        self.assertEqual(block.codec, "gzip")
        self.assertEqual(load_block(second, block), data)

    def test_python_writes_the_fan_out_and_reads_both(self):
        data = b"fanned block"
        image, _, _ = self.upload({0: data})
        block = image.parts.get().block
        folder = self.root / image.destination
        name = str(block.pk)
        self.assertTrue((folder / fanned(name)).is_file())
        self.assertFalse((folder / name).exists())
        for part in (folder / name[:2], folder / name[:2] / name[2:4]):
            self.assertEqual(part.stat().st_mode & 0o777, 0o700)
        self.assertTrue(stored(image, block))
        self.assertTrue(
            _holds(
                str(self.root), f"{image.destination}/{name}", block.stored_size, True
            )
        )
        # a block stored before the fan-out lies flat
        os.replace(folder / fanned(name), folder / name)
        self.assertTrue(stored(image, block))
        self.assertEqual(load_block(image, block), data)
        self.assertTrue(
            _holds(
                str(self.root), f"{image.destination}/{name}", block.stored_size, True
            )
        )
        # the fan-out is tried first, as the readers do
        fan = folder / fanned(name)
        fan.parent.mkdir(parents=True, exist_ok=True)
        fan.write_bytes(b"x" * block.stored_size)
        (folder / name).write_bytes(b"x")
        self.assertTrue(_holds(str(folder), name, block.stored_size, True))
        fan.unlink()
        self.assertFalse(_holds(str(folder), name, block.stored_size, True))
        # a name without a folder never leaves path
        with patch("imaging.storage.os.lstat", side_effect=FileNotFoundError) as lstat:
            self.assertFalse(_holds(str(folder), name, 1, False))
        self.assertEqual(
            [c.args[0] for c in lstat.call_args_list],
            [str(folder / fanned(name)), str(folder / name)],
        )
        (folder / name).write_bytes(data)
        remove_image_file(block)
        self.assertFalse((folder / name).exists())
        self.assertFalse(stored(image, block))
        # and the fan-out file goes as well
        other, _, _ = self.upload({0: b"second block"})
        row = other.parts.get().block
        remove_image_file(row)
        self.assertFalse((folder / fanned(str(row.pk))).exists())

    def test_a_link_in_the_fan_out_is_no_block(self):
        image, _, _ = self.upload({0: b"linked"})
        block = image.parts.get().block
        folder = self.root / image.destination
        name = str(block.pk)
        os.replace(folder / fanned(name), folder / name)
        os.symlink(folder / name, folder / fanned(name))
        # as a link at the flat place always was: refused, nothing retired
        with self.assertRaises(OSError):
            stored(image, block)


class TestQuotaAtAttach(IngestCase):
    def setUp(self):
        super().setUp()
        self.target = StorageTarget.objects.create(name="quota", quota_bytes=0)
        Profile.objects.filter(agent=self.agent).update(target=self.target)

    def point(self, new_bytes):
        image = self.image(LINUX_OFFLINE_METHOD)
        image.target, image.new_bytes = self.target, new_bytes
        image.save(update_fields=["target", "new_bytes"])
        return image

    def test_device_quota(self):
        profile, state = backup_rows(self.agent)
        profile.effective = {**profile.effective, "quota_bytes": 1000}
        profile.save(update_fields=["effective"])
        state.usage = {str(self.target.pk): 900}
        state.save(update_fields=["usage"])
        image = self.point(101)
        client, path, _ = self.grant(image)
        data = b"q" * 10
        response = self.parts(client, path, [(0, data)])
        self.assertEqual(response.status_code, 507)
        self.assertEqual(response.data, {"detail": QUOTA_FULL, "reason": "QUOTA"})
        image.refresh_from_db()
        self.assertEqual(
            (image.status, image.reason), (ImageStatus.UPLOADING, QUOTA_FULL)
        )
        response = self.put(client, path, data, 0)
        self.assertEqual(response.status_code, 507)
        # a raised quota lets the same point go on
        profile.effective = {**profile.effective, "quota_bytes": 1001}
        profile.save(update_fields=["effective"])
        self.assertEqual(self.put(client, path, data, 0).status_code, 204)

    def test_target_quota(self):
        StorageTarget.objects.filter(pk=self.target.pk).update(
            quota_bytes=1000, used_bytes=950
        )
        image = self.point(51)
        client, path, _ = self.grant(image)
        response = self.parts(client, path, [(0, b"t" * 10)])
        self.assertEqual(
            (response.status_code, response.data["reason"]), (507, "QUOTA")
        )
        StorageTarget.objects.filter(pk=self.target.pk).update(used_bytes=949)
        self.assertEqual(self.put(client, path, b"t" * 10, 0).status_code, 204)

    def test_no_quota_no_check(self):
        image = self.point(10**8)
        client, path, _ = self.grant(image)
        self.assertEqual(self.put(client, path, b"free", 0).status_code, 204)


class TestIngestColumns(IngestCase):
    def test_go_columns_exist_in_the_models(self):
        """nats-api's natsapi/ingest/db.go writes these with raw SQL; its own test
        compares its list with the same file."""
        shared = json.loads((TESTDATA / "ingest_columns.json").read_text())
        tables = {m._meta.db_table: m for m in apps.get_models()}
        for table, used in shared.items():
            self.assertIn(table, tables)
            have = {f.column for f in tables[table]._meta.concrete_fields}
            self.assertLessEqual(set(used), have, table)
        # ON CONFLICT (namespace, digest) needs this unique constraint
        self.assertIn(
            ("namespace", "digest"),
            [tuple(c.fields) for c in ImageBlock._meta.constraints],
        )


class TestIngestConfig(IngestCase):
    def test_natsapi_conf_carries_the_ingest_fields(self):
        with TemporaryDirectory() as tmp, override_settings(
            ULRMM_CONF_DIR=tmp, ULRMM_IMAGING_ROOT="/rmmimages"
        ):
            call_command("create_natsapi_conf")
            conf = Path(tmp, "nats-api.conf")
            data = json.loads(conf.read_text())
            self.assertEqual(oct(conf.stat().st_mode & 0o777), "0o600")
            self.assertEqual(data["ingest_listen"], "unix:/rmm/api/ulrmm/ingest.sock")
            self.assertEqual(data["ingest_pubkey"], public_key_b64())
            self.assertEqual(data["imaging_root"], "/rmmimages")
            self.assertEqual(data["imaging_reserve"], 0)
            # without a signing key nothing can be checked: no listener
            with override_settings(ENROLL_SIGNING_KEY=""):
                call_command("create_natsapi_conf")
            data = json.loads(conf.read_text())
            self.assertEqual((data["ingest_listen"], data["ingest_pubkey"]), ("", ""))


class TestRunCounters(IngestCase):
    def test_stage_times_are_kept_and_unknown_keys_dropped(self):
        stages = {
            "ms_read": 1,
            "ms_pack": 2,
            "ms_lookup": 3,
            "ms_upload": 4,
            "ms_wait": 5,
            "ms_throttle": 6,
            "streams": 4,
            "workers": 2,
        }
        counters = CountersSerializer(
            data={"bytes_read": 10, **stages, "from_the_future": 1}
        )
        self.assertTrue(counters.is_valid(), counters.errors)
        self.assertEqual(counters.validated_data, {"bytes_read": 10, **stages})
        self.assertFalse(CountersSerializer(data={"ms_read": -1}).is_valid())
        # an older agent sends none of them
        self.assertTrue(CountersSerializer(data={"bytes_read": 1}).is_valid())
