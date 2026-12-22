# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import base64
import gzip
import hashlib
import hmac
import io
import os
import subprocess
import json
import secrets
import shutil
import socket
import stat
import struct
import tarfile
import uuid
import zipfile
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils import timezone
from model_bakery import baker
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from deploy import signing
from deploy.tests.test_envelope import FakeAgent
from logs.models import AuditLog
from . import blocks, browse, file_index, recovery, recovery_jobs, recovery_vm
from . import unlock, vault
from .models import Image, ImageBlock, ImagePart, RecoveryJob, RecoveryProfile
from .storage import image_file


@pytest.fixture
def admin(db, settings, tmp_path, monkeypatch):
    (tmp_path / "data").mkdir(mode=0o700)
    settings.ULRMM_IMAGING_ROOT = str(tmp_path / "data")
    settings.ULRMM_IMAGING_RESERVE_BYTES = 0
    settings.ISO_DIR = str(tmp_path / "iso")
    settings.RECOVERY_MEDIA_DIR = tmp_path
    monkeypatch.setattr(recovery, "stepup_denied", lambda *a: None)
    monkeypatch.setattr(recovery, "origin", lambda *a: "https://restore.invalid")
    # stands in for www-data, which the user running the tests may not be in
    monkeypatch.setattr(recovery_jobs, "web_gid", os.getegid)
    monkeypatch.setattr(recovery_jobs.run_recovery, "delay", lambda *a: None)
    monkeypatch.setattr(file_index.build_index, "delay", lambda *a: None)
    c = APIClient()
    c.force_authenticate(
        baker.make(
            "accounts.User",
            username=uuid.uuid4().hex,
            is_superuser=True,
            is_active=True,
        )
    )
    return c


def stored_point(stream, mode="escrow", agent=None):
    password = secrets.token_urlsafe(27)
    key = vault.create_key(mode, password, "fixture") if mode else None
    if mode == "zk":
        vault.unlock_key(key, password, 120, "fixture")
    p = Image.objects.create(
        destination=uuid.uuid4().hex,
        agent=agent,
        network_mode="internet",
        status="verified",
        compression="none",
        compression_level=0,
        native=dict(method="native-stream-v3"),
        raw_size=0,
        size=0,
        storage_key=key,
        domain_ref=uuid.uuid4() if key else None,
        verified_at=timezone.now(),
    )
    if key:
        dedup, dek = vault.keys(p, "capture")
    seal = hashlib.sha256()
    for idx, raw in enumerate(iter(lambda: stream.read(blocks.BLOCK), b"")):
        seal.update(raw)
        digest = hashlib.sha256(raw).digest()
        data = raw
        if key:
            digest = hmac.digest(dedup, raw, "sha256")
            header = vault.HEADER.pack(
                b"ULBK",
                2,
                1,
                0,
                1,
                p.domain_ref.bytes,
                key.id.bytes,
                len(raw),
                secrets.token_bytes(12),
            )
            data = header + AESGCM(dek).encrypt(header[-12:], raw, header + digest)
        block, created = ImageBlock.objects.get_or_create(
            namespace=blocks._namespace(p),
            network_mode=p.network_mode,
            destination=p.destination,
            digest=digest.hex(),
            size=len(raw),
            stored_size=len(data),
            codec="v2" if key else "none",
        )
        if created:
            with image_file(block, write=True, incoming=len(data)) as file:
                file.write(data)
        ImagePart.objects.create(image=p, index=idx, block=block)
        p.raw_size += len(raw)
        p.size += len(data)
    p.sha256 = p.raw_sha256 = seal.hexdigest()
    p.offset = p.raw_size
    p.save()
    return p, password


def post(c, p, action, **data):
    return c.post(
        f"/imaging/recovery/{p.pk}/{action}/", data, format="json", secure=True
    )


def fetched(c, p, **data):
    """A files job run by the worker: (job, bytes of the finished file)."""
    queued = post(c, p, "download", **data)
    assert queued.status_code == 202, queued.data
    assert (queued.data["action"], queued.data["status"]) == ("files", "queued")
    recovery_jobs.run_recovery.run(str(queued.data["id"]))
    job = RecoveryJob.objects.get(pk=queued.data["id"])
    path = recovery_jobs.artifact(job)
    return job, path.read_bytes() if path.exists() else None


def pax():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tf:
        item = tarfile.TarInfo("folder/test.bin")
        item.size = 4
        item.mode = 0o640
        tf.addfile(item, io.BytesIO(b"data"))
        link = tarfile.TarInfo("escape")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../etc/shadow"
        tf.addfile(link)
    out.seek(0)
    return out


@pytest.mark.parametrize("mode", [None, "escrow", "zk"])
def test_browse_and_lock(admin, mode):
    p, password = stored_point(pax(), mode)
    if mode == "zk":
        unlock.access(p.storage_key_id, revoke=True)
        assert post(admin, p, "list").status_code == 423
        assert recovery_jobs.scrub(p)["status"] == "structure_only"
        vault.unlock_key(p.storage_key, password, 60, "fixture")
    try:
        assert recovery_jobs.scrub(p)["status"] == "verified"
        result = post(admin, p, "list", search="TEST")
        assert result.data["entries"][0]["permissions"] == "-rw-r-----"
        for path in ["../etc", "/root", "folder/..", "folder//x", "folder/\x00"]:
            assert post(admin, p, "download", paths=[path]).status_code == 400
        job, data = fetched(admin, p, paths=["escape"])
        assert job.status == "failed" and data is None
        assert job.result["detail"] == "Missing file or blocked link."
        job, data = fetched(admin, p, paths=["folder/test.bin"])
        assert data == b"data"
        assert job.result == dict(status="ready", name="test.bin", size=4)
        assert AuditLog.objects.filter(message__contains=str(p.pk)).exists()
    finally:
        if mode == "zk":
            unlock.access(p.storage_key_id, revoke=True)
            assert post(admin, p, "download", paths=["folder"]).status_code == 423


def test_push_scope(admin, tmp_path):
    a = baker.make("agents.Agent", agent_id=uuid.uuid4().hex)
    user = baker.make("accounts.User", username=a.agent_id, agent=a, is_active=True)
    agent = APIClient()
    agent.force_authenticate(user, Token.objects.create(user=user))
    p, _ = stored_point(pax(), agent=a)
    queued = post(
        admin,
        p,
        "push",
        target=a.agent_id,
        paths=["folder"],
        conflict="custom_target_dir",
        directory=str(tmp_path),
    )
    assert queued.status_code == 202 and queued.data["status"] == "preparing"
    path = f"/api/v3/{a.agent_id}/imaging/recovery/"
    # the agent sees the job only once the worker built its archive
    assert agent.get(path, secure=True).status_code == 204
    recovery_jobs.run_recovery.run(str(queued.data["id"]))
    job = RecoveryJob.objects.get(pk=queued.data["id"])
    assert job.status == "queued" and job.result["size"] > 0
    assert agent.get(path, secure=True).status_code == 403
    keys = {c["kid"]: base64.b64decode(c["ed"]) for c in signing.command_claim()}
    FakeAgent(a.agent_id, keys, master=secrets.token_bytes(32)).identity(a)
    claimed = agent.get(path, secure=True, HTTP_X_ULRMM_SEAL="1")
    assert claimed["X-ULRMM-Sealed"] == "1"
    assert agent.get(path, secure=True).status_code == 204
    download = agent.get(path, {"job": str(queued.data["id"])}, secure=True)
    assert download["X-Accel-Redirect"] == f"/private/recovery/{job.pk}.export"
    archive = recovery_jobs.artifact(job)
    with tarfile.open(archive) as tf:
        assert tf.extractfile("folder/test.bin").read() == b"data"
    assert (
        agent.post(
            path,
            {"id": queued.data["id"], "ok": True, "files_written": 1},
            format="json",
            secure=True,
        ).status_code
        == 204
    )
    assert post(admin, p, "jobs").data["jobs"][0]["status"] == "restored"
    assert not archive.exists()


def test_redeem_delta_and_expiry(admin, tmp_path):
    raw = bytes(4096) + secrets.token_bytes(4096)
    p, _ = stored_point(io.BytesIO(raw))
    client = APIClient()
    for operation in ("open", "ipxe", "expired"):
        profile = post(admin, p, "profile", pin=secrets.token_hex(32)).data
        path = f"/imaging/recovery/media/{profile['id']}/"
        headers = dict(secure=True, HTTP_X_RECOVERY_TOKEN=profile["token"])
        row = RecoveryProfile.objects.get(pk=profile["id"])
        assert row.digest != profile["token"]
        if operation == "expired":
            row.expires_at = timezone.now() - timedelta(seconds=1)
            row.save()
            assert client.get(path + "ipxe/", **headers).status_code == 403
            continue
        r = client.get(path + operation + "/", **headers)
        assert r.status_code == 200
        assert client.get(path + operation + "/", **headers).status_code == 403
        if operation == "ipxe":
            assert b"#!ipxe" in r.content and profile["token"].encode() not in r.content
            ticket = r.content.split(b"X-Recovery-Session ")[1].splitlines()[0]
            base = secrets.token_bytes(128)
            (tmp_path / "initrd").write_bytes(base)
            initrd = client.get(
                path + "initrd/", secure=True, HTTP_X_RECOVERY_SESSION=ticket.decode()
            )
            payload = b"".join(initrd.streaming_content)
            assert int(initrd["Content-Length"]) == len(payload)
            assert payload.startswith(base)
            assert ticket in gzip.decompress(payload[len(base) :])
            continue
        auth = dict(secure=True, HTTP_X_RECOVERY_SESSION=r.data["ticket"])
        block = path + "block/?index=0"
        assert client.get(block, **auth).content == raw
        assert (
            client.get(
                block, HTTP_X_BLOCK_SHA256=hashlib.sha256(raw).hexdigest(), **auth
            ).status_code
            == 204
        )
        assert post(admin, p, "revoke", profile=row.pk).status_code == 204
        assert client.get(block, **auth).status_code == 403


def test_driver_and_winpe(admin, tmp_path):
    for name in ("../escape.inf", "a\\..\\x.inf", "c:x.inf", "drivers/net.inf"):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            z.writestr(name, secrets.token_bytes(50))
        r = admin.post(
            "/imaging/recovery/drivers/",
            dict(
                name=uuid.uuid4().hex,
                version="1",
                tags="NIC",
                package=SimpleUploadedFile("test.zip", data.getvalue()),
            ),
            secure=True,
        )
        assert r.status_code == (201 if name.startswith("drivers/") else 400)
    (tmp_path / "recovery.exe").write_bytes(b"MZ")
    cfg = secrets.token_bytes(45)

    def bundle():
        return b"".join(recovery.recovery_media.winpe(cfg).streaming_content)

    assert bundle() == bundle()
    with zipfile.ZipFile(io.BytesIO(bundle())) as z:
        assert z.read("overlay/ulrmm/config.json") == cfg
        assert b"wpeinit" in z.read("overlay/Windows/System32/startnet.cmd")
        assert b"/CheckIntegrity" in z.read("build.cmd")


def test_sandbox_contract(admin, monkeypatch):
    p, _ = stored_point(io.BytesIO(bytes(4096)))
    monkeypatch.setattr(recovery_vm.shutil, "which", lambda s: None)
    with browse.Source(p) as src:
        assert recovery_vm.verify_boot(src)["status"] == "unavailable_host_capability"
    monkeypatch.setattr(recovery_vm.shutil, "which", lambda s: s)
    monkeypatch.setattr(recovery_vm, "firmware_path", lambda: "OVMF.fd")
    args = recovery_vm.boot_args("nbd+unix:///", 4096, "uefi", 60)
    assert args[args.index("-nic") + 1] == "none"
    assert "snapshot=on" in " ".join(args) and "readonly=on,file=OVMF.fd" in " ".join(
        args
    )
    assert "-S" in args
    assert "--cpu=60" in args and "--no-new-privs" in args


@pytest.mark.parametrize("compression", ["none", "gzip"])
def test_original_upload(admin, compression):
    raw = pax().getvalue()
    stored = gzip.compress(raw) if compression == "gzip" else raw
    p = Image.objects.create(
        destination=uuid.uuid4().hex,
        network_mode="internet",
        status="verified",
        compression=compression,
        compression_level=0,
        raw_size=len(raw),
        size=len(stored),
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        sha256=hashlib.sha256(stored).hexdigest(),
    )
    with image_file(p, write=True, incoming=len(stored)) as f:
        f.write(stored)
    assert recovery_jobs.scrub(p)["status"] == "verified"
    assert post(admin, p, "list", search="test.bin").data["entries"][0]["size"] == 4
    assert fetched(admin, p, paths=["folder/test.bin"])[1] == b"data"


def test_nbd_read_only():
    data = secrets.token_bytes(4096)
    src = SimpleNamespace(size=len(data), at=lambda off, n: data[off : off + n])
    with recovery_vm.serve(src) as address, socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(address)
        with sock.makefile("rb") as wire:
            assert wire.read(18) == b"NBDMAGICIHAVEOPT\x00\x03"
            sock.sendall(struct.pack("!I8sII", 3, b"IHAVEOPT", 1, 0))
            assert struct.unpack("!QH", wire.read(10)) == (len(data), 3)
            for cmd in (0, 1):
                sock.sendall(struct.pack("!IHHQQI", 0x25609513, 0, cmd, 123, 128, 64))
                magic, errno, handle = struct.unpack("!IIQ", wire.read(16))
                assert (magic, handle) == (0x67446698, 123)
                if cmd:
                    assert errno
                else:
                    assert not errno and wire.read(64) == data[128:192]


def test_export_job_scrub_and_purge(admin):
    raw = bytes(512) + secrets.token_bytes(3584)
    point, _ = stored_point(io.BytesIO(raw))
    result = post(admin, point, "export", format="raw")
    assert result.status_code == 202
    job = RecoveryJob.objects.get(pk=result.data["id"])
    recovery_jobs.run_recovery.run(str(job.id))
    job.refresh_from_db()
    assert job.status == "ready" and "qm importdisk" in job.result["proxmox"]
    served = post(admin, point, "artifact", job=job.pk)
    assert served["X-Accel-Redirect"] == f"/private/recovery/{job.pk}.export"
    assert served["Content-Disposition"] == 'attachment; filename="recovery.raw"'
    assert recovery_jobs.artifact(job).read_bytes() == raw
    job.expires_at = timezone.now() - timedelta(seconds=1)
    job.save()
    recovery_jobs.purge_recovery()
    assert not recovery_jobs.artifact(job).exists()
    block = point.parts.first().block
    with image_file(block, write=True) as f:
        f.seek(-1, 2)
        last = f.read(1)
        f.seek(-1, 2)
        f.write(bytes([last[0] ^ 1]))
    with pytest.raises(blocks.CorruptBlock):
        recovery_jobs.scrub(point)


def test_zk_release_on_stream_lock(admin):
    p, _ = stored_point(pax(), "zk")
    try:
        with browse.Source(p) as src:
            assert src.at(257, 5) == b"ustar"
            assert not hasattr(p, "_chunk_keys")
            unlock.access(p.storage_key_id, revoke=True)
            with pytest.raises(unlock.Locked):
                src.at(257, 5)
    finally:
        unlock.access(p.storage_key_id, revoke=True)


def test_unattended_scope_and_consumed_session(admin):
    p, _ = stored_point(io.BytesIO(bytes(4096)))
    opts = dict(
        unattended=True, device="/dev/vda", pin=secrets.token_hex(32), confirm=str(p.pk)
    )
    assert post(admin, p, "profile", **opts).status_code == 400
    address = secrets.token_hex(6)
    result = post(admin, p, "profile", mac=address, **opts)
    profile = result.data
    c = APIClient()
    path = f"/imaging/recovery/media/{profile['id']}/"
    headers = dict(secure=True, HTTP_X_RECOVERY_TOKEN=profile["token"])
    assert c.get(path + "open/", **headers).status_code == 403
    r = c.get(path + "open/", HTTP_X_RECOVERY_MAC=address, **headers)
    assert r.status_code == 200
    auth = dict(secure=True, HTTP_X_RECOVERY_SESSION=r.data["ticket"])
    assert (
        c.post(
            path + "complete/",
            dict(ok=True, blocks_compared=1, blocks_written=1),
            format="json",
            **auth,
        ).status_code
        == 204
    )
    assert c.get(path + "block/?index=0", **auth).status_code == 404


def export_job(admin, point, fmt="raw"):
    result = post(admin, point, "export", format=fmt)
    assert result.status_code == 202
    job = RecoveryJob.objects.get(pk=result.data["id"])
    recovery_jobs.run_recovery.run(str(job.pk))
    job.refresh_from_db()
    return job


@pytest.mark.parametrize("manual", [True, False])
def test_export_lifetime_and_download_revocation(admin, settings, manual):
    settings.RECOVERY_EXPORT_TTL_SECONDS = 180
    point, _ = stored_point(io.BytesIO(bytes(2 << 20)))
    job = export_job(admin, point)
    assert 179 <= (job.expires_at - job.created_at).total_seconds() <= 180
    path = recovery_jobs.artifact(job)
    assert path.stat().st_mode & 0o777 == 0o600
    response = post(admin, point, "artifact", job=job.pk)
    assert response["X-Accel-Redirect"] == f"/private/recovery/{job.pk}.export"
    # nginx reads through its group, nobody else
    group = recovery_jobs.web_gid()
    assert (path.stat().st_mode & 0o777, path.stat().st_gid) == (0o640, group)
    folder = path.parent.stat()
    assert (folder.st_mode & 0o777, folder.st_gid) == (0o710, group)
    recovery_jobs.purge_recovery()
    assert path.stat().st_mode & 0o777 == 0o640
    if manual:
        other, _ = stored_point(io.BytesIO(bytes(4096)))
        assert post(admin, other, "delete_export", job=job.pk).status_code == 404
        assert path.exists()
        assert post(admin, point, "delete_export", job=job.pk).status_code == 204
    else:
        job.expires_at = timezone.now() - timedelta(seconds=1)
        job.save()
        assert post(admin, point, "artifact", job=job.pk).status_code == 404
        recovery_jobs.purge_recovery()
    assert not path.exists()
    assert post(admin, point, "artifact", job=job.pk).status_code == 404
    assert (
        AuditLog.objects.filter(message__contains=f"export {job.pk} removed").count()
        == 1
    )
    assert recovery_jobs.scrub(point)["status"] == "verified"


@pytest.mark.parametrize("fmt", ["qcow2", "vmdk", "vhdx"])
def test_failed_conversion_leaves_no_plaintext(admin, monkeypatch, fmt, caplog):
    point, _ = stored_point(io.BytesIO(bytes(4096)))
    secret = secrets.token_urlsafe(27)
    monkeypatch.setattr(recovery_vm.shutil, "which", lambda name: name)

    def convert(command, **kwargs):
        assert kwargs["umask"] == 0o077
        assert command[command.index("-O") + 1] == fmt
        with recovery_vm.create_private(command[-1]) as file:
            file.write(b"partial")
        raise subprocess.TimeoutExpired(secret, 1)

    monkeypatch.setattr(recovery_vm.subprocess, "run", convert)
    job = export_job(admin, point, fmt)
    assert job.status == "failed"
    assert [p.name for p in recovery_jobs.directory().iterdir()] == ["builds.lock"]
    assert secret not in caplog.text + str(post(admin, point, "jobs").data)


def test_reap_orphans_preserves_live_files(admin):
    point, _ = stored_point(io.BytesIO(bytes(4096)))
    job = export_job(admin, point)
    path = recovery_jobs.artifact(job)
    path.chmod(0o644)
    old = path.parent / f"{uuid.uuid4()}.partial"
    old.write_bytes(b"partial")
    link = path.parent / f"{uuid.uuid4()}.export"
    link.symlink_to(path)
    recovery_jobs.purge_recovery()
    assert not link.is_symlink() and not old.exists()
    assert path.stat().st_mode & 0o777 == 0o600
    job.status = "running"
    job.save()
    partial = path.with_suffix(".partial")
    path.rename(partial)
    # a live build holds the lock; its partial file stays
    with recovery_jobs.exclusive() as held:
        assert held
        recovery_jobs.purge_recovery()
    assert partial.exists()
    job.refresh_from_db()
    assert job.status == "running"
    # without the lock the build lost its worker
    recovery_jobs.purge_recovery()
    assert not partial.exists()
    job.refresh_from_db()
    assert job.status == "failed" and "worker stopped" in job.result["detail"]


def test_last_serial_line_after_exit(tmp_path):
    proc = SimpleNamespace(poll=lambda: 0)
    point = SimpleNamespace(storage_key_id=None)
    log = tmp_path / "boot.log"
    log.write_bytes(b"secret\nULRMM_BOOT_OKAY\r\n")
    assert recovery_vm.wait_boot(tmp_path, proc, point, 10)["status"] == "boot_failed"
    log.write_bytes(b"secret\nULRMM_BOOT_OK\r\n")
    assert recovery_vm.wait_boot(tmp_path, proc, point, 10) == dict(
        status="boot_verified", log="ULRMM_BOOT_OK"
    )


@pytest.mark.parametrize("op", [b"L", None])
def test_holder_wipes_before_munlock(monkeypatch, op):
    lib = MagicMock()
    lib.prctl.return_value = lib.mlock.return_value = 0
    released = []
    lib.munlock.side_effect = lambda buf, n: released.append(bytes(buf))
    monkeypatch.setattr(unlock.ctypes, "CDLL", lambda *a, **kw: lib)
    monkeypatch.setattr(unlock.resource, "setrlimit", lambda *a: None)

    def fill(_, buffers):
        unlock.ctypes.memset(buffers[0], 42, 32)
        return 32

    monkeypatch.setattr(os, "readv", fill)
    monkeypatch.setattr(os, "write", lambda *a: 1)
    sock = MagicMock()
    server = sock.return_value.__enter__.return_value
    peer = MagicMock()
    if op:
        server.accept.return_value = (peer, None)
        peer.recv.return_value = op
    else:
        server.accept.side_effect = TimeoutError
    monkeypatch.setattr(unlock.socket, "socket", sock)
    monkeypatch.setattr(unlock, "_trusted", lambda _: True)
    unlock._serve(uuid.uuid4(), 1)
    assert released == [bytes(32)]
    if op:
        peer.sendall.assert_called_once_with(b"1")


def test_ephemeral_chunk_buffers_wiped(admin, monkeypatch):
    point, _ = stored_point(io.BytesIO(bytes(4096)), "zk")
    try:
        derived = []
        original = vault.keys

        def observe(*args):
            pair = original(*args)
            derived.extend(pair)
            return pair

        monkeypatch.setattr(vault, "keys", observe)
        block = point.parts.get().block
        assert blocks.checked_block(point, block) == bytes(4096)
        assert derived == [bytes(32), bytes(32)]
        assert not hasattr(point, "_chunk_keys")
        unlock.access(point.storage_key_id, revoke=True)
        with pytest.raises(unlock.Locked):
            blocks.checked_block(point, block)
    finally:
        unlock.access(point.storage_key_id, revoke=True)


def media_path(profile):
    return f"/imaging/recovery/media/{profile['id']}/"


def test_session_outlives_profile_and_slides(admin):
    point, password = stored_point(io.BytesIO(bytes(4096)), "zk")
    try:
        profile = post(admin, point, "profile", pin=secrets.token_hex(32), ttl=60)
        profile = profile.data
        client = APIClient()
        path = media_path(profile)
        token = dict(secure=True, HTTP_X_RECOVERY_TOKEN=profile["token"])
        opened = client.get(path + "open/", **token)
        assert opened.status_code == 200
        job = RecoveryJob.objects.get(pk=opened.data["id"])
        left = job.expires_at - timezone.now()
        assert timedelta(hours=23, minutes=59) < left <= timedelta(hours=24)
        RecoveryProfile.objects.filter(pk=profile["id"]).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        auth = dict(secure=True, HTTP_X_RECOVERY_SESSION=opened.data["ticket"])
        block = path + "block/?index=0"
        assert client.get(block, **auth).status_code == 200
        # the profile still bounds every token operation
        assert client.get(path + "ipxe/", **token).status_code == 403

        def use(**fields):
            RecoveryJob.objects.filter(pk=job.pk).update(
                expires_at=timezone.now() + timedelta(minutes=30), **fields
            )
            status = client.get(block, **auth).status_code
            return status, RecoveryJob.objects.get(pk=job.pk).expires_at

        status, until = use()
        assert status == 200 and until - timezone.now() > timedelta(hours=23)
        # at most one write an hour
        assert client.get(block, **auth).status_code == 200
        assert RecoveryJob.objects.get(pk=job.pk).expires_at == until
        # a client waiting on a locked key keeps its session
        unlock.access(point.storage_key_id, revoke=True)
        status, until = use()
        assert status == 423 and until - timezone.now() > timedelta(hours=23)
        status, until = use(created_at=timezone.now() - timedelta(days=6, hours=12))
        left = until - timezone.now()
        assert status == 423 and timedelta(hours=11) < left <= timedelta(hours=12)
        vault.unlock_key(point.storage_key, password, 60, "fixture")
        assert client.get(block, **auth).status_code == 200
        assert post(admin, point, "revoke", profile=profile["id"]).status_code == 204
        assert client.get(block, **auth).status_code == 403
    finally:
        unlock.access(point.storage_key_id, revoke=True)


def test_refused_open_keeps_the_use(admin, monkeypatch):
    point, password = stored_point(io.BytesIO(bytes(4096)), "zk")
    try:
        profile = post(admin, point, "profile", pin=secrets.token_hex(32)).data
        client = APIClient()
        path = media_path(profile)
        token = dict(secure=True, HTTP_X_RECOVERY_TOKEN=profile["token"])
        unlock.access(point.storage_key_id, revoke=True)
        for operation in ("open/", "ipxe/"):
            assert client.get(path + operation, **token).status_code == 423
        vault.unlock_key(point.storage_key, password, 60, "fixture")
        original = recovery_vm.descriptor

        def refuse(src):
            raise browse.Invalid("Select a raw disk or volume image.")

        monkeypatch.setattr(recovery_vm, "descriptor", refuse)
        for operation in ("open/", "ipxe/"):
            assert client.get(path + operation, **token).status_code == 400
        assert RecoveryProfile.objects.get(pk=profile["id"]).uses == 0
        monkeypatch.setattr(recovery_vm, "descriptor", original)
        assert client.get(path + "open/", **token).status_code == 200
        assert RecoveryProfile.objects.get(pk=profile["id"]).uses == 1
    finally:
        unlock.access(point.storage_key_id, revoke=True)


def test_repeated_complete_report(admin):
    point, _ = stored_point(io.BytesIO(bytes(4096)))
    profile = post(admin, point, "profile", pin=secrets.token_hex(32)).data
    client = APIClient()
    path = media_path(profile)
    opened = client.get(
        path + "open/", secure=True, HTTP_X_RECOVERY_TOKEN=profile["token"]
    )
    auth = dict(secure=True, HTTP_X_RECOVERY_SESSION=opened.data["ticket"])
    body = dict(ok=True, blocks_compared=2, blocks_written=1)

    def complete(data):
        return client.post(path + "complete/", data, format="json", **auth)

    assert complete(body).status_code == 204
    job = RecoveryJob.objects.get(pk=opened.data["id"])
    stored = (job.status, job.result)
    assert complete(body).status_code == 204
    assert complete(dict(body, blocks_written=2)).status_code == 400
    assert complete(dict(body, ok=False)).status_code == 400
    job.refresh_from_db()
    assert (job.status, job.result) == stored == ("restored", stored[1])
    for operation in ("block/?index=0", "manifest/", "kernel/", "initrd/"):
        assert client.get(path + operation, **auth).status_code == 404


def test_unlock_replaces_open_session(admin):
    from rest_framework.exceptions import ValidationError

    password = secrets.token_urlsafe(27)
    key = vault.create_key("zk", password, "fixture")
    try:
        vault.unlock_key(key, password, 60, "fixture")
        assert vault.unlock_key(key, password, 900, "fixture") > timezone.now()
        held = bytes(unlock.access(key.pk))
        with pytest.raises(ValidationError):
            vault.unlock_key(key, password + "x", 60, "fixture")
        with pytest.raises(ValueError):
            vault.unlock_key(key, password, 901, "fixture")
        assert bytes(unlock.access(key.pk)) == held
    finally:
        unlock.access(key.pk, revoke=True)


def many_files(count):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for i in range(count):
            tf.addfile(tarfile.TarInfo(f"secret-{i // 1000:03}/name-{i:06}.txt"))
        item = tarfile.TarInfo("secret-059/payload.bin")
        item.size = 5
        tf.addfile(item, io.BytesIO(b"hello"))
    out.seek(0)
    return out


def test_file_index_scales_and_keeps_names_off_disk(admin, monkeypatch):
    import tracemalloc

    point, _ = stored_point(many_files(60000))
    tracemalloc.start()
    try:
        listed = post(admin, point, "list", path="secret-007")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert listed.status_code == 200, listed.data
    assert len(listed.data["entries"]) == 1000 and not listed.data["truncated"]
    assert peak < 32 << 20
    folder = recovery_jobs.directory()
    raw = (folder / f"{point.pk}.index").read_bytes()
    assert b"secret" not in raw and b"name-0" not in raw and b"payload" not in raw
    assert sorted(p.suffix for p in folder.glob(f"{point.pk}.*")) == [
        ".ilock",
        ".index",
    ]

    def rebuilt(*args):
        raise AssertionError("the cache was built again")

    monkeypatch.setattr(file_index, "build", rebuilt)
    root = post(admin, point, "list").data["entries"]
    assert len(root) == 60 and all(e["directory"] for e in root)
    found = post(admin, point, "list", search="PAYLOAD").data["entries"]
    assert [e["path"] for e in found] == ["secret-059/payload.bin"]
    assert fetched(admin, point, paths=["secret-059/payload.bin"])[1] == b"hello"
    # a damaged cache is refused, removed and built again on the next use
    (folder / f"{point.pk}.index").write_bytes(raw[:-1])
    assert post(admin, point, "list").status_code == 409
    assert not (folder / f"{point.pk}.index").exists()


def archive_of(*members):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, kind, value in members:
            item = tarfile.TarInfo(name)
            item.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                item.linkname = value
                tf.addfile(item)
            else:
                item.size = len(value)
                tf.addfile(item, io.BytesIO(value))
    out.seek(0)
    return stored_point(out)[0]


def test_file_index_rules(admin):
    blocked = archive_of(
        ("a/b", tarfile.REGTYPE, b"below"),
        ("a", tarfile.SYMTYPE, "/etc"),
        ("f", tarfile.REGTYPE, b"abc"),
        ("g", tarfile.LNKTYPE, "f"),
    )
    assert [e["path"] for e in post(admin, blocked, "list").data["entries"]] == [
        "f",
        "g",
    ]
    for path in ("a", "a/b"):
        job, _ = fetched(admin, blocked, paths=[path])
        assert job.result["detail"] == "Missing file or blocked link."
    assert fetched(admin, blocked, paths=["g"])[1] == b"abc"
    for members in (
        [
            ("f", tarfile.REGTYPE, b"1"),
            ("x", tarfile.LNKTYPE, "f"),
            ("x", tarfile.REGTYPE, b"2"),
        ],
        [("p", tarfile.REGTYPE, b"1"), ("p/q", tarfile.REGTYPE, b"2")],
        [("h", tarfile.LNKTYPE, "later"), ("later", tarfile.REGTYPE, b"1")],
        [("d", tarfile.DIRTYPE, b""), ("h", tarfile.LNKTYPE, "d")],
        [("../x", tarfile.REGTYPE, b"1")],
    ):
        response = post(admin, archive_of(*members), "list")
        assert response.status_code == 400, members


def test_file_that_came_again_replaces_its_first_copy(admin):
    """The Linux agent appends a large file again that changed while it was read."""
    point = archive_of(
        ("v/", tarfile.DIRTYPE, b""),
        ("v/a", tarfile.REGTYPE, b"fine"),
        ("v/log", tarfile.REGTYPE, b"torn"),
        ("v/same", tarfile.LNKTYPE, "v/log"),
        ("v/too", tarfile.LNKTYPE, "v/same"),
        ("v/log", tarfile.REGTYPE, b"whole copy"),
    )
    entries = post(admin, point, "list", path="v").data["entries"]
    assert [(e["path"], e["size"]) for e in entries] == [
        ("v/a", 4),
        ("v/same", 10),
        ("v/too", 10),
        ("v/log", 10),
    ]
    for path, data in (
        ("v/a", b"fine"),
        ("v/log", b"whole copy"),
        ("v/same", b"whole copy"),
        ("v/too", b"whole copy"),
    ):
        assert fetched(admin, point, paths=[path])[1] == data
    archive = fetched(admin, point, paths=["v"])[1]
    with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
        assert sorted(tf.getnames()) == ["v", "v/a", "v/log", "v/same", "v/too"]


def test_large_file_point_indexes_in_a_worker(admin, monkeypatch):
    from django.core.cache import cache

    point, _ = stored_point(pax())
    queued = []
    monkeypatch.setattr(file_index, "INLINE", 0)
    monkeypatch.setattr(file_index.build_index, "delay", queued.append)
    cache.delete(file_index.QUEUED + str(point.pk))
    for _ in range(2):
        response = post(admin, point, "list")
        assert response.status_code == 409
        assert response.data["detail"] == (
            "The file index is being built. Try again shortly."
        )
    assert queued == [str(point.pk)]
    file_index.build_index.run(str(point.pk))
    assert post(admin, point, "list").status_code == 200
    # a refused archive reports its reason instead of queueing again
    bad = archive_of(("x", tarfile.REGTYPE, b"1"), ("x/y", tarfile.REGTYPE, b"2"))
    file_index.build_index.run(str(bad.pk))
    assert post(admin, bad, "list").data["detail"] == (
        "Invalid or unsupported backup layout."
    )
    assert Image.objects.get(pk=bad.pk).status == "verified"
    file_index.build_index.run(str(uuid.uuid4()))
    folder = recovery_jobs.directory()
    recovery_jobs.purge_recovery()
    assert (folder / f"{point.pk}.index").exists()
    Image.objects.filter(pk=point.pk).delete()
    recovery_jobs.purge_recovery()
    assert not list(folder.glob(f"{point.pk}.*"))


def test_part_list_of_encrypted_point_pages_of_64(admin):
    point, _ = stored_point(io.BytesIO(bytes(4096)))
    block = point.parts.get().block
    ImagePart.objects.bulk_create(
        ImagePart(image=point, index=i, block=block) for i in range(1, 70)
    )

    def page(after):
        query = SimpleNamespace(query_params={"after": str(after)})
        return blocks.part_list(query, point).data

    first = page(-1)
    assert len(first["parts"]) == blocks.DECRYPTED_PAGE == 64
    assert first["next"] == 63
    rest = page(63)
    assert [p["i"] for p in rest["parts"]] == list(range(64, 70))
    assert rest["next"] is None


def test_export_needs_free_space(admin, monkeypatch):
    point, _ = stored_point(io.BytesIO(bytes(4096)))
    monkeypatch.setattr(recovery_vm, "free_bytes", lambda path: 4095)
    job = export_job(admin, point)
    assert job.status == "failed" and "free space" in job.result["detail"]
    assert [p.name for p in recovery_jobs.directory().iterdir()] == ["builds.lock"]


def test_one_build_at_a_time(admin, monkeypatch):
    point, _ = stored_point(io.BytesIO(bytes(4096)))
    sent = []
    monkeypatch.setattr(recovery_jobs.run_recovery, "delay", sent.append)
    first = str(post(admin, point, "export", format="raw").data["id"])
    with recovery_jobs.exclusive() as held:
        assert held
        recovery_jobs.run_recovery.run(first)
        assert RecoveryJob.objects.get(pk=first).status == "queued"
        recovery_jobs.purge_recovery()
        assert sent == []
    recovery_jobs.purge_recovery()
    assert sent == [first]
    recovery_jobs.run_recovery.run(sent.pop())
    assert RecoveryJob.objects.get(pk=first).status == "ready"
    second = post(admin, point, "download", paths=["x"]).data["id"]
    RecoveryJob.objects.filter(pk=second).update(status="running")
    with recovery_jobs.exclusive():
        recovery_jobs.purge_recovery()
    assert RecoveryJob.objects.get(pk=second).status == "running"
    recovery_jobs.purge_recovery()
    job = RecoveryJob.objects.get(pk=second)
    assert (job.status, job.result["detail"]) == ("failed", recovery_jobs.DEAD)


def test_files_job_served_by_nginx(admin, settings):
    point, _ = stored_point(pax())
    job, data = fetched(admin, point, paths=["folder/test.bin"], archive=True)
    assert (job.result["name"], job.result["size"]) == ("recovery.tar.gz", len(data))
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        assert tf.extractfile("folder/test.bin").read() == b"data"
    served = post(admin, point, "artifact", job=job.pk)
    assert served["X-Accel-Redirect"] == f"/private/recovery/{job.pk}.export"
    assert served["Content-Disposition"] == 'attachment; filename="recovery.tar.gz"'
    assert not served.content
    settings.DEBUG = True
    debug = post(admin, point, "artifact", job=job.pk)
    assert b"".join(debug.streaming_content) == data
    settings.DEBUG = False
    assert post(admin, point, "delete_export", job=job.pk).status_code == 204
    assert not recovery_jobs.artifact(job).exists()
    settings.ULRMM_IMAGING_RESERVE_BYTES = 1 << 62
    job, data = fetched(admin, point, paths=["folder"])
    assert data is None
    assert (job.status, job.result["detail"]) == ("failed", recovery_jobs.NO_SPACE)
    assert not list(recovery_jobs.directory().glob("*.partial"))
    assert not list(recovery_jobs.directory().glob("*.export"))


def test_download_link(admin):
    from urllib.parse import urlsplit

    from django.core.cache import cache

    point, password = stored_point(pax(), "zk")
    try:
        job, _ = fetched(admin, point, paths=["folder/test.bin"])
        url = post(admin, point, "link", job=job.pk).data["url"]
        assert url.startswith("https://")
        target = urlsplit(url).path
        token = target.rstrip("/").rsplit("/", 1)[1]
        assert target == f"/imaging/recovery/file/{token}/"
        client = APIClient()
        got = client.get(target, secure=True)
        assert got["X-Accel-Redirect"] == f"/private/recovery/{job.pk}.export"
        assert got["Content-Disposition"] == 'attachment; filename="test.bin"'
        assert client.get(target, secure=True).status_code == 200
        assert client.get(target).status_code == 403
        assert not AuditLog.objects.filter(message__contains=token).exists()
        unlock.access(point.storage_key_id, revoke=True)
        assert client.get(target, secure=True).status_code == 423
        vault.unlock_key(point.storage_key, password, 60, "fixture")
        assert client.get(target[:-2] + "x/", secure=True).status_code == 404
        cache.delete(recovery.link_key(token))
        assert client.get(target, secure=True).status_code == 404
        url = post(admin, point, "link", job=job.pk).data["url"]
        assert post(admin, point, "delete_export", job=job.pk).status_code == 204
        assert client.get(urlsplit(url).path, secure=True).status_code == 404
    finally:
        unlock.access(point.storage_key_id, revoke=True)


def test_locked_push_does_not_block_others(admin):
    a = baker.make("agents.Agent", agent_id=uuid.uuid4().hex)
    user = baker.make("accounts.User", username=a.agent_id, agent=a, is_active=True)
    agent = APIClient()
    agent.force_authenticate(user, Token.objects.create(user=user))
    keys = {c["kid"]: base64.b64decode(c["ed"]) for c in signing.command_claim()}
    FakeAgent(a.agent_id, keys, master=secrets.token_bytes(32)).identity(a)
    locked, _ = stored_point(pax(), "zk", agent=a)
    usable, _ = stored_point(pax(), agent=a)
    try:
        jobs = []
        for point in (locked, usable):
            queued = post(admin, point, "push", target=a.agent_id, paths=["folder"])
            recovery_jobs.run_recovery.run(str(queued.data["id"]))
            jobs.append(queued.data["id"])
        assert {j.status for j in RecoveryJob.objects.filter(pk__in=jobs)} == {"queued"}
        unlock.access(locked.storage_key_id, revoke=True)
        path = f"/api/v3/{a.agent_id}/imaging/recovery/"
        claimed = agent.get(path, secure=True, HTTP_X_ULRMM_SEAL="1")
        assert claimed["X-ULRMM-Sealed"] == "1"
        assert RecoveryJob.objects.get(pk=jobs[1]).status == "running"
        assert RecoveryJob.objects.get(pk=jobs[0]).status == "queued"
        assert agent.get(path, secure=True, HTTP_X_ULRMM_SEAL="1").status_code == 423
        # an archive the agent never fetched goes with the job
        RecoveryJob.objects.filter(pk=jobs[0]).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        recovery_jobs.purge_recovery()
        assert not (recovery_jobs.directory() / f"{jobs[0]}.export").exists()
    finally:
        unlock.access(locked.storage_key_id, revoke=True)


def test_overlapping_selection_of_a_large_folder():
    class Large(browse.Archive):
        def __init__(self):
            pass

        def entries(self, keep):
            for i in range(250001):
                if keep(name := f"big/d{i:06}"):
                    yield browse.Entry(name, stat.S_IFDIR | 0o755)

    folder = browse.Entry("big", stat.S_IFDIR | 0o755)
    first = browse.Entry("big/d000000", stat.S_IFDIR | 0o755)
    src = SimpleNamespace(point=SimpleNamespace(storage_key_id=None))
    names = [
        chunk[:100].rstrip(b"\0").rstrip(b"/")
        for chunk in browse.archive(src, Large(), [first, folder, folder, first])
        if len(chunk) == 512
    ]
    assert names[:2] == [b"big", b"big/d000000"]
    assert len(names) == len(set(names)) == 250002


def test_linux_names_list_search_and_download(admin):
    odd = "v/caf\udce9"
    point = archive_of(
        ("v/root/libc6:amd64.list", tarfile.REGTYPE, b"dpkg"),
        ("v/back\\slash", tarfile.REGTYPE, b"bs"),
        ("v/new\nline", tarfile.REGTYPE, b"nl"),
        (odd, tarfile.REGTYPE, b"latin1"),
    )
    listed = post(admin, point, "list", path="v")
    assert listed.status_code == 200, listed.data
    assert {e["path"] for e in json.loads(listed.content)["entries"]} == {
        "v/root",
        "v/back\\slash",
        "v/new\nline",
        "v/caf\ufffd",
    }
    found = json.loads(post(admin, point, "list", search="LIBC6:").content)
    assert [e["path"] for e in found["entries"]] == ["v/root/libc6:amd64.list"]
    job, data = fetched(admin, point, paths=["v", "v/root", "v"])
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        names = tf.getnames()
        assert tf.extractfile(odd).read() == b"latin1"
    assert len(names) == len(set(names)) == 6
    assert b"v/caf\xe9" in gzip.decompress(data)
    job, data = fetched(admin, point, paths=["v/new\nline"])
    assert (data, job.result["name"]) == (b"nl", "new\nline")
    served = post(admin, point, "artifact", job=job.pk)
    assert served["Content-Disposition"] == 'attachment; filename="new_line"'
    assert fetched(admin, point, paths=["v/root/libc6:amd64.list"])[1] == b"dpkg"
    assert fetched(admin, point, paths=["v/back\\slash"])[1] == b"bs"
    # a name that is not UTF-8 is reached through its folder only
    for action, body in (("download", {"paths": [odd]}), ("list", {"path": odd})):
        response = admin.post(
            f"/imaging/recovery/{point.pk}/{action}/",
            json.dumps(body),
            content_type="application/json",
            secure=True,
        )
        assert response.status_code == 400
    for path in ("v/../etc", "/v", "v//x", "v/a\x00b", ".."):
        assert post(admin, point, "download", paths=[path]).status_code == 400


def test_ext4_names_that_windows_or_utf8_refuse(admin, tmp_path):
    mkfs = shutil.which("mkfs.ext4") or pytest.skip("mkfs.ext4 is missing")
    tree = tmp_path / "tree"
    (tree / "dpkg").mkdir(parents=True)
    (tree / "dpkg" / "libc6:amd64.list").write_bytes(b"dpkg")
    (tree / "new\nline").write_bytes(b"nl")
    with open(os.fsencode(tree) + b"/caf\xe9", "wb") as file:
        file.write(b"latin1")
    disk = tmp_path / "ext4.img"
    subprocess.run(
        [mkfs, "-q", "-F", "-b", "4096", "-d", str(tree), str(disk), "8M"], check=True
    )
    point, _ = stored_point(io.BytesIO(disk.read_bytes()))
    listed = post(admin, point, "list")
    assert listed.status_code == 200, listed.data
    names = {e["path"] for e in json.loads(listed.content)["entries"]}
    assert {"dpkg", "new\nline", "caf\ufffd"} <= names
    found = json.loads(post(admin, point, "list", search="amd64").content)
    assert [e["path"] for e in found["entries"]] == ["dpkg/libc6:amd64.list"]
    job, data = fetched(admin, point, paths=[""])
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        assert tf.extractfile("caf\udce9").read() == b"latin1"
        assert tf.extractfile("dpkg/libc6:amd64.list").read() == b"dpkg"
    job, data = fetched(admin, point, paths=["new\nline"])
    assert data == b"nl"
    served = post(admin, point, "artifact", job=job.pk)
    assert served["Content-Disposition"] == 'attachment; filename="new_line"'
