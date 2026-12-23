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
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils import timezone
from model_bakery import baker
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from deploy import signing
from deploy.tests.test_envelope import FakeAgent
from logs.models import AuditLog
from . import blocks, browse, file_index, recovery, recovery_jobs, recovery_vm
from . import restore_tests, unlock, vault
from .models import Image, ImageBlock, ImagePart, RecoveryJob, RecoveryProfile
from .storage import StoreUnavailable, image_file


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


def disk(**kwargs):
    fields = dict(uri="nbd+unix:///", sector=512, login=False, sure=True)
    return recovery_vm.Disk(**fields | kwargs)


@pytest.mark.parametrize("controller", recovery_vm.CONTROLLERS)
def test_sandbox_contract(monkeypatch, tmp_path, settings, controller):
    code, store = tmp_path / "OVMF_CODE.fd", tmp_path / "OVMF_VARS.fd"
    code.touch()
    settings.RECOVERY_OVMF = str(code)
    args = recovery_vm.boot_args(disk(), "uefi", controller, 60)
    text = " ".join(args)
    assert args[args.index("-nic") + 1] == "none" and "netdev" not in text
    assert "snapshot=on" in text and f"readonly=on,file={code}" in text
    assert "-S" in args and "vars.fd" not in text
    assert args.index("--no-new-privs") < args.index("prlimit")
    assert "--cpu=180" in args and "--core=0" in args and "spawn=deny" in text
    assert f"--as={6 << 30}" in args and f"--fsize={8 << 30}" in args
    assert {"virtio": "virtio-blk-pci", "ahci": "ide-hd", "nvme": "nvme,"}[
        controller
    ] in text
    store.touch()
    text = " ".join(recovery_vm.boot_args(disk(sector=4096), "uefi", controller, 60))
    assert "unit=1,file=vars.fd" in text
    assert controller == "ahci" or "logical_block_size=4096" in text
    assert "pflash" not in " ".join(
        recovery_vm.boot_args(disk(), "bios", controller, 60)
    )


def legacy_point(raw, compression="none"):
    """A point from before block storage: one file in its folder."""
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
    return p


@pytest.mark.parametrize("compression", ["none", "gzip"])
def test_original_upload(admin, compression):
    p = legacy_point(pax().getvalue(), compression)
    assert recovery_jobs.scrub(p)["status"] == "verified"
    assert post(admin, p, "list", search="test.bin").data["entries"][0]["size"] == 4
    assert fetched(admin, p, paths=["folder/test.bin"])[1] == b"data"


def test_converted_export_reports_a_locked_key(admin, monkeypatch):
    point, _ = stored_point(io.BytesIO(bytes(4096)), "zk")

    def convert(command, **kwargs):
        unlock.access(point.storage_key_id, revoke=True)
        address = next(a for a in command if "socket=" in a).split("socket=")[1]
        with socket.socket(socket.AF_UNIX) as sock, sock.makefile("rb") as wire:
            sock.settimeout(10)
            sock.connect(address)
            sock.sendall(struct.pack("!I8sII", 3, b"IHAVEOPT", 1, 0))
            sock.sendall(struct.pack("!IHHQQI", 0x25609513, 0, 0, 1, 0, 64))
            assert struct.unpack("!IIQ", wire.read(44)[28:])[1] == 5
        raise subprocess.CalledProcessError(1, "qemu-img")

    monkeypatch.setattr(recovery_vm.shutil, "which", lambda name: name)
    monkeypatch.setattr(recovery_vm.subprocess, "run", convert)
    try:
        job = export_job(admin, point, "qcow2")
        assert job.status == "locked" and "Unlock" in job.result["detail"]
    finally:
        unlock.access(point.storage_key_id, revoke=True)


def test_appliance_lists_only_files_and_folders():
    modes = {
        "a": stat.S_IFREG,
        "dir": stat.S_IFDIR,
        "fifo": stat.S_IFIFO,
        "link": stat.S_IFLNK,
        "null": stat.S_IFCHR,
        "sock": stat.S_IFSOCK,
    }
    keys = ("st_size", "st_mtime_sec", "st_uid", "st_gid")
    fs = browse.Appliance(
        SimpleNamespace(
            ls=lambda path: list(modes),
            is_symlink=lambda path: path == "/link",
            lstatns=lambda path: {
                **dict.fromkeys(keys, 1),
                "st_mode": modes[path[1:]] | 0o640,
            },
        )
    )
    found = list(fs.list(browse.Entry("", stat.S_IFDIR)))
    assert [(e.path, e.directory) for e in found] == [("a", False), ("dir", True)]
    with pytest.raises(browse.Invalid):
        fs.lookup("sock")


def test_nbd_read_only(monkeypatch):
    connections = []

    class Kept(recovery_vm.NBD):
        def setup(self):
            super().setup()
            connections.append(self.connection)

    monkeypatch.setattr(recovery_vm, "NBD", Kept)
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
                    # a guest may read nothing for many minutes
                    assert connections[0].gettimeout() is None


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
    with pytest.raises(browse.Invalid):
        recovery_jobs.scrub(point)


def scrub_job(admin, point):
    pk = post(admin, point, "scrub").data["id"]
    recovery_jobs.run_recovery.run(str(pk))
    point.refresh_from_db()
    return RecoveryJob.objects.get(pk=pk)


def test_scrub_retires_what_it_finds_damaged(
    admin, monkeypatch, django_capture_on_commit_callbacks
):
    from . import tasks

    sent = []
    monkeypatch.setattr(tasks, "_notice", lambda key, *a: sent.append(key))
    point, _ = stored_point(io.BytesIO(secrets.token_bytes(4096)))
    block = point.parts.get().block
    with image_file(block, write=True) as f:
        f.write(b"damaged")
    with django_capture_on_commit_callbacks(execute=True):
        job = scrub_job(admin, point)
    point.refresh_from_db()
    assert job.status == "failed" and "damaged" in job.result["detail"]
    assert point.status == "failed"
    block.refresh_from_db()
    assert block.namespace == f"corrupt/{block.pk}"
    assert sent == [f"backup:scrub:{block.pk}"]
    # every block reads back, the point as a whole does not
    point, _ = stored_point(io.BytesIO(secrets.token_bytes(4096)))
    export = export_job(admin, point)
    Image.objects.filter(pk=point.pk).update(raw_sha256="0" * 64, sha256="0" * 64)
    job = scrub_job(admin, point)
    assert (job.status, point.status) == ("failed", "failed")
    assert job.result["detail"].startswith(point.reason)
    # the open window still gets the result and can remove an export
    assert post(admin, point, "jobs").data["jobs"][0]["result"] == job.result
    assert post(admin, point, "delete_export", job=str(export.pk)).status_code == 204
    assert not recovery_jobs.artifact(export).exists()
    assert post(admin, point, "scrub").status_code == 404


def test_scrub_keeps_an_image_whose_folder_is_away(admin, tmp_path):
    point = legacy_point(b"legacy" * 100)
    folder = Path(settings.ULRMM_IMAGING_ROOT) / point.destination
    away = folder.with_name("away")
    folder.rename(away)
    job = scrub_job(admin, point)
    away.rename(folder)
    assert (job.status, point.status) == ("unavailable_host_capability", "verified")
    with image_file(point, write=True) as f:
        f.write(b"damaged")
    job = scrub_job(admin, point)
    assert (job.status, point.status) == ("failed", "failed")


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
    # counts from the end of the build
    assert 180 <= (job.expires_at - job.created_at).total_seconds() < 240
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


def test_slow_export_keeps_its_whole_lifetime(admin, settings):
    settings.RECOVERY_EXPORT_TTL_SECONDS = 180
    point, _ = stored_point(io.BytesIO(bytes(4096)))
    pk = post(admin, point, "export", format="raw").data["id"]
    job = RecoveryJob.objects.get(pk=pk)
    # five hours behind another build
    job.expires_at -= timedelta(hours=5)
    job.save()
    recovery_jobs.run_recovery.run(str(pk))
    job.refresh_from_db()
    assert job.status == "ready" and recovery_jobs.artifact(job).exists()
    assert 170 <= (job.expires_at - timezone.now()).total_seconds() <= 180
    # a lost job still ends
    lost = post(admin, point, "export", format="raw").data["id"]
    lost = RecoveryJob.objects.get(pk=lost)
    assert lost.expires_at - lost.created_at <= recovery_jobs.WORKING
    lost.expires_at -= recovery_jobs.WORKING
    lost.save()
    recovery_jobs.purge_recovery()
    lost.refresh_from_db()
    assert lost.status == "expired"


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


class Clock:
    """Stands in for the time module of recovery_vm."""

    def __init__(self):
        self.now = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Guest:
    """A process and its QMP. `reads` gives the read operations at a time."""

    def __init__(self, clock, reads=lambda now: 0, resets=lambda now: 0, code=None):
        self.clock, self.reads, self.reset_count, self.code = clock, reads, resets, code
        self.resets = 0
        self.off = self.panic = None

    def poll(self):
        return self.code

    def wait(self, timeout):
        if self.code is None:
            raise subprocess.TimeoutExpired("qemu", timeout)

    def __call__(self, command):
        assert command == "query-blockstats"
        self.resets = self.reset_count(self.clock.now)
        reads = self.reads(self.clock.now)
        return [
            {"device": "pflash0", "stats": {"rd_operations": self.clock.now * 100}},
            {"device": "point", "stats": {"rd_operations": reads}},
        ]


@pytest.fixture
def waited(monkeypatch, tmp_path, settings):
    settings.ULRMM_IMAGING_RESERVE_BYTES = 0
    clock = Clock()
    monkeypatch.setattr(recovery_vm, "time", clock)
    log = tmp_path / "boot.log"

    def wait(serial=b"", limits=(300, 1200), kind=None, **guest):
        clock.now = 0
        log.write_bytes(serial)
        guest = Guest(clock, **guest)
        point = SimpleNamespace(storage_key_id=None)
        reason = recovery_vm.wait_boot(
            tmp_path, guest, guest, point, kind or disk(), limits
        )
        return reason, clock.now

    return wait


def test_signs_of_a_start(waited):
    marker = b"secret\r\r\nULRMM_BOOT_OK\r\r\n"
    assert waited(marker)[0] == "started"
    # the guest printed it and switched itself off between two looks
    assert waited(marker, code=0)[0] == "started"
    assert waited(b"x\nULRMM_BOOT_OKAY\r\n", code=0)[0] == "stopped"
    login = b"\r\nDebian 12 host ttyS0\r\n\r\nhost login: "
    assert waited(login, code=0)[0] == "stopped"
    assert waited(login, kind=disk(login=True))[0] == "started"


def test_ends_of_a_start(waited):
    # a prompt or a panic reads nothing more
    assert waited(reads=lambda now: min(now, 100) * 50) == ("no_signal", 400)
    # a few reads of a watchdog or a log do not count as a start
    assert waited(reads=lambda now: now // 60) == ("no_signal", 300)
    assert waited(reads=lambda now: now * 50) == ("too_slow", 1200)
    assert waited(reads=lambda now: now * 50, limits=(300, 90)) == ("too_slow", 90)
    assert waited(resets=lambda now: now // 100) == ("restarts", 300)
    assert waited(resets=lambda now: min(2, now // 10)) == ("no_signal", 300)
    # QEMU itself failed: that says nothing about the point
    with pytest.raises(ValueError, match="QEMU ended with -9"):
        waited(code=-9)


def test_wait_ends_on_what_the_server_lost(waited, settings):
    for error in (unlock.Locked(), blocks.CorruptBlock()):
        with pytest.raises(type(error)):
            waited(kind=disk(failures=[error]))
    settings.ULRMM_IMAGING_RESERVE_BYTES = 1 << 62
    with pytest.raises(recovery_vm.NotPossible) as refused:
        waited()
    assert refused.value.reason == "no_space" and "GiB" in refused.value.detail


def test_free_inodes(monkeypatch, tmp_path, settings):
    settings.ULRMM_IMAGING_RESERVE_BYTES = 0
    info = SimpleNamespace(f_bavail=1 << 30, f_frsize=4096, f_files=1000, f_favail=50)
    monkeypatch.setattr(recovery_vm.os, "statvfs", lambda path: info)
    recovery_vm.check_space(tmp_path)
    info.f_favail = 49
    with pytest.raises(recovery_vm.NotPossible) as refused:
        recovery_vm.check_space(tmp_path)
    assert refused.value.reason == "no_space" and "inodes" in refused.value.detail
    # btrfs has no table of inodes
    info.f_files = info.f_favail = 0
    recovery_vm.check_space(tmp_path)


@pytest.fixture
def started(monkeypatch, tmp_path):
    """The outcome of a start whose attempts end with the given reasons."""

    def start(*reasons, **kind):
        seen, rest = [], list(reasons)

        def attempt(point, folder, kind, timeout, facts):
            assert not list(folder.iterdir())
            (folder / "vm").touch()
            seen.append(facts["controller"])
            return rest.pop(0), "shot"

        monkeypatch.setattr(recovery_vm, "attempt", attempt)
        result = recovery_vm._start(None, tmp_path, disk(**kind), None, {})
        assert not list(tmp_path.iterdir()) and not rest and result[-1] == "shot"
        return *result[:2], seen

    return start


def test_controllers_in_turn(started):
    every = ["virtio", "ahci", "nvme"]
    assert started("started") == ("passed", "started", every[:1])
    assert started("no_signal", "started") == ("passed", "started", every[:2])
    assert started("no_signal", "restarts", "stopped") == ("failed", "stopped", every)
    assert started("too_slow") == ("inconclusive", "too_slow", every[:1])
    assert started("no_signal", "no_signal", sector=4096) == (
        "failed",
        "no_signal",
        ["virtio", "nvme"],
    )
    ends = ["no_signal"] * 3
    assert started(*ends, sure=False)[:2] == ("inconclusive", "no_signal")


def test_controllers_and_stop_codes_of_windows(started):
    def windows(*reasons):
        return started(*reasons, windows=object(), sure=False)

    every = ["virtio", "ahci", "nvme"]
    lacks = "storage_driver"
    assert windows(lacks, "started") == ("passed", "started", every[:2])
    assert windows(lacks, lacks, lacks) == ("inconclusive", lacks, every)
    # the controller that found the disk has the say
    assert windows(lacks, "stop_code") == ("failed", "stop_code", every[:2])
    assert windows(lacks, "no_signal", lacks) == ("inconclusive", "no_signal", every)
    assert windows("recovery") == ("failed", "recovery", every[:1])
    assert windows("ram_disk") == ("inconclusive", "ram_disk", every[:1])
    for reason in ("restarts", "stopped"):
        assert windows(*[reason] * 3)[:2] == ("inconclusive", reason)
    assert windows("too_slow")[:2] == ("inconclusive", "too_slow")
    # the database holds 255 characters
    texts = [*recovery_vm.WINDOWS_ENDS.values(), recovery_vm.NO_KVM]
    assert max(map(len, texts)) <= 255


def test_stop_code_in_the_detail(monkeypatch, tmp_path):
    def attempt(point, folder, disk, timeout, facts):
        disk.stop = 0xC000021A if facts["controller"] == "ahci" else 0x7B
        return "stop_code" if disk.stop != 0x7B else "storage_driver", None

    monkeypatch.setattr(recovery_vm, "attempt", attempt)
    facts = {}
    result = recovery_vm._start(None, tmp_path, disk(windows=object()), None, facts)
    assert result[2] == "Windows stopped with code 0xC000021A."
    assert facts["controller"] == "ahci"


def raw_disk(first=b"", size=1 << 20):
    """A disk with an MBR and one partition at 64 KiB."""
    head = bytearray(1 << 16)
    head[510:512] = b"\x55\xaa"
    head[446:462] = struct.pack("<8xII", 128, (size >> 9) - 128)
    head[450] = 0x83
    return bytes(head) + first + bytes(size - (1 << 16) - len(first))


@pytest.mark.parametrize(
    "native,agent,expected",
    [
        (dict(method="linux-files-v1", boot_mode="uefi"), "amd64", ("rebuild", "uefi")),
        (dict(method="linux-files-v1", boot_mode="bios"), "386", ("rebuild", "bios")),
        (dict(method="linux-files-v1", boot_mode="bios"), None, ("rebuild", "bios")),
        (dict(method="linux-files-v1", boot_mode="uefi"), "386", "architecture"),
        (dict(method="linux-files-v1", boot_mode="uefi"), "arm64", "architecture"),
        (dict(method="linux-files-v1", boot_mode="firmware"), "amd64", "architecture"),
        (dict(method="windows-vss-volumes-v1"), "amd64", "no_kvm"),
        (dict(method="windows-vss-volumes-v1"), "arm64", "architecture"),
        (dict(method="windows-wbadmin-tar-v1"), "amd64", "method"),
        (dict(method="macos-timemachine-disk-v1"), "arm64", "method"),
    ],
)
def test_plan_per_method(native, agent, expected, monkeypatch):
    monkeypatch.setattr(recovery_vm, "kvm", lambda: False)
    point = SimpleNamespace(native=native, agent=None)
    if agent:
        point.agent = SimpleNamespace(goarch=agent)
    if isinstance(expected, tuple):
        assert recovery_vm.plan(point) == expected
        return
    with pytest.raises(recovery_vm.NotPossible) as refused:
        recovery_vm.plan(point)
    assert refused.value.reason == expected and refused.value.detail


def test_plan_of_raw_disks(admin):
    def plan(raw):
        point, _ = stored_point(io.BytesIO(raw))
        try:
            return recovery_vm.plan(point)
        except recovery_vm.NotPossible as e:
            return e.reason

    assert plan(raw_disk()) == ("direct", "bios")
    assert plan(raw_disk(b"LUKS\xba\xbe\0\1")) == "encrypted"
    assert plan(raw_disk(b"\xeb\x58\x90-FVE-FS-")) == "encrypted"
    assert plan(bytes(1 << 20)) == "method"
    assert plan(pax().getvalue()) == "method"


def test_missing_tools_name_the_packages(monkeypatch):
    monkeypatch.setattr(recovery_vm, "which", lambda name: name != "mkfs.ext4")
    monkeypatch.setattr(recovery_vm, "firmware_path", lambda: None)
    monkeypatch.setattr(recovery_vm, "fakeroot_library", lambda: None)
    assert recovery_vm.missing_tools("direct", "bios") == []
    assert recovery_vm.missing_tools("rebuild", "uefi") == [
        "e2fsprogs",
        "fakeroot",
        "ovmf",
    ]


@pytest.fixture
def ready(monkeypatch):
    """A server with the tools, whose virtual machine starts every system."""
    monkeypatch.setattr(recovery_vm, "missing_tools", lambda *a: [])
    monkeypatch.setattr(recovery_vm, "available_memory", lambda: 8 << 30)
    monkeypatch.setattr(recovery_vm, "check_space", lambda *a: None)

    def attempt(point, folder, kind, timeout, facts):
        facts["accelerator"] = "tcg"
        return "started", "c2hvdA=="

    monkeypatch.setattr(recovery_vm, "attempt", attempt)
    return monkeypatch


KEYS = set(recovery_vm.outcome("passed", "started"))


def test_results_of_a_start(admin, ready, tmp_path):
    point, _ = stored_point(io.BytesIO(raw_disk()))

    def verify(**patches):
        with ready.context() as patch:
            for name, value in patches.items():
                patch.setattr(recovery_vm, name, value)
            result = recovery_vm.verify_boot(point, tmp_path)
        assert KEYS <= set(result) <= KEYS | {"screenshot"}
        return result

    def raising(error):
        def call(*args):
            raise error

        return call

    passed = verify()
    assert passed["status"] == "boot_verified" and passed["screenshot"] == "c2hvdA=="
    assert (passed["controller"], passed["firmware"]) == ("virtio", "bios")
    for name, value, expected in [
        (
            "missing_tools",
            lambda *a: ["ovmf"],
            ("unavailable_host_capability", "not_possible", "missing_tools"),
        ),
        (
            "available_memory",
            lambda: 2 << 30,
            ("unavailable_host_capability", "not_possible", "no_memory"),
        ),
        (
            "check_space",
            raising(recovery_vm.NotPossible("no_space", "1")),
            ("unavailable_host_capability", "not_possible", "no_space"),
        ),
        (
            "attempt",
            raising(StoreUnavailable("x")),
            ("unavailable_host_capability", "not_possible", "storage"),
        ),
        (
            "attempt",
            raising(unlock.Locked("x")),
            ("locked", "not_possible", "locked"),
        ),
        (
            "attempt",
            raising(blocks.CorruptBlock("x")),
            ("boot_failed", "failed", "damaged_block"),
        ),
        (
            "attempt",
            raising(OSError("x")),
            ("failed", "inconclusive", "server_error"),
        ),
        (
            "attempt",
            raising(subprocess.SubprocessError("x")),
            ("failed", "inconclusive", "server_error"),
        ),
        (
            "attempt",
            lambda *a: ("too_slow", None),
            ("boot_timeout", "inconclusive", "too_slow"),
        ),
        (
            "plan",
            raising(recovery_vm.NotPossible("method", "x")),
            ("not_supported", "not_possible", "method"),
        ),
        (
            "plan",
            raising(recovery_vm.NotPossible("no_kvm", "x")),
            ("unavailable_host_capability", "not_possible", "no_kvm"),
        ),
    ]:
        result = verify(**{name: value})
        got = result["status"], result["result"], result["reason"]
        assert got == expected and result["detail"]


def test_results_of_a_rebuilt_disk(ready, tmp_path):
    native = dict(method="linux-files-v1", boot_mode="bios")
    point = SimpleNamespace(pk=1, native=native, agent=None, storage_key_id=None)
    source = MagicMock()
    source.return_value.__enter__.return_value = SimpleNamespace(size=1, sector=512)
    ready.setattr(browse, "Source", source)

    def verify(ends="no_signal", **built):
        built = dict(marker=True, enforcing=False, skipped=0) | built
        ready.setattr(recovery_vm, "rebuild", lambda src, folder: built)
        seen = []

        def attempt(point, folder, kind, timeout, facts):
            seen.append(kind.login)
            return ends, None

        ready.setattr(recovery_vm, "attempt", attempt)
        result = recovery_vm.verify_boot(point, tmp_path)
        return result["result"], result["reason"], seen[:1], result["detail"]

    assert verify()[:3] == ("failed", "no_signal", [False])
    assert verify(enforcing=True)[:3] == ("inconclusive", "no_signal", [False])
    assert verify(marker=False)[:3] == ("inconclusive", "no_signal", [True])
    assert "lacks 3 large extended attributes" in verify("started", skipped=3)[3]
    assert verify(reason="restore_error", detail="x") == (
        *("failed", "restore_error", []),
        "x",
    )
    for reason in ("missing_tools", "method"):
        assert verify(reason=reason, detail="x")[:2] == ("not_possible", reason)


@pytest.fixture
def ended(monkeypatch):
    calls = []
    for name in ("finished", "manual"):
        monkeypatch.setattr(
            restore_tests, name, lambda *a, name=name: calls.append((name, *a))
        )
    return calls


def boot_job(point, **data):
    fields = dict(operation="boot", actor="fixture", status="queued")
    expires = timezone.now() + timedelta(days=1)
    return RecoveryJob.objects.create(
        **dict(image=point, expires_at=expires) | fields | data
    )


SCHEDULED = {"scheduled": True}


def test_scheduled_start_reports_once_and_keeps_no_picture(admin, ready, ended):
    point, _ = stored_point(io.BytesIO(raw_disk()))
    job = boot_job(point, options=SCHEDULED)
    recovery_jobs.run_recovery.run(str(job.pk))
    recovery_jobs.run_recovery.run(str(job.pk))
    ((name, got, result, shot),) = ended
    assert (name, got.pk, shot) == ("finished", job.pk, b"shot")
    assert result["result"] == "passed" and "screenshot" not in result
    job.refresh_from_db()
    assert job.status == "boot_verified" and "screenshot" not in job.result
    ended.clear()
    queued = post(admin, point, "boot").data
    recovery_jobs.run_recovery.run(str(queued["id"]))
    assert [call[0] for call in ended] == ["manual"]
    job = RecoveryJob.objects.get(pk=queued["id"])
    assert job.result["screenshot"] == "c2hvdA=="


def test_time_limit_and_origin_of_a_start(admin):
    def boot(mode, native=None, **data):
        point, _ = stored_point(io.BytesIO(bytes(4096)), mode)
        if native:
            Image.objects.filter(pk=point.pk).update(native=native)
            point.refresh_from_db()
        job = post(admin, point, "boot", **data).data
        assert job["scheduled"] is False
        return RecoveryJob.objects.get(pk=job["id"])

    # the key of a zero-knowledge point is unlocked for minutes only
    assert boot("zk").options == {"timeout": 180}
    assert boot("zk", timeout=60).options == {"timeout": 60}
    assert boot("zk", {"method": browse.WINDOWS_VSS_METHOD}).options == {}
    assert boot(None).options == {}
    point = boot("escrow").image
    boot_job(point, options=SCHEDULED)
    jobs = post(admin, point, "jobs").data["jobs"]
    assert [job["scheduled"] for job in jobs] == [True, False]


def test_every_end_of_a_scheduled_start_is_reported(admin, ready, ended):
    point, _ = stored_point(io.BytesIO(raw_disk()))

    def end(error=None, **data):
        def verify(*args):
            raise error

        if error:
            ready.setattr(recovery_vm, "verify_boot", verify)
        job = boot_job(point, options=SCHEDULED, **data)
        return job

    job = end(KeyError("x"))
    with pytest.raises(KeyError):
        recovery_jobs.run_recovery.run(str(job.pk))
    job = end(OSError("x"))
    recovery_jobs.run_recovery.run(str(job.pk))
    # the worker died, and a job that no worker ever took
    end(status="running")
    recovery_jobs.purge_recovery()
    end(expires_at=timezone.now() - timedelta(seconds=1))
    recovery_jobs.purge_recovery()
    recovery_jobs.purge_recovery()
    assert [(name, r["result"], r["reason"]) for name, _, r, _ in ended] == [
        ("finished", "inconclusive", "server_error"),
        ("finished", "inconclusive", "server_error"),
        ("finished", "inconclusive", "interrupted"),
        ("finished", "inconclusive", "interrupted"),
    ]
    assert all(KEYS <= set(call[2]) for call in ended)


def test_point_that_failed_while_its_start_waited(admin, ready, ended):
    point, _ = stored_point(io.BytesIO(raw_disk()))
    job = boot_job(point, options=SCHEDULED)
    Image.objects.filter(pk=point.pk).update(status="failed")
    recovery_jobs.run_recovery.run(str(job.pk))
    assert ended[0][2]["reason"] == "server_error"
    assert "no longer verified" in ended[0][2]["detail"]


def test_damaged_block_fails_the_test_and_the_point(
    admin, ready, ended, django_capture_on_commit_callbacks
):
    point, _ = stored_point(io.BytesIO(raw_disk(secrets.token_bytes(4096))))
    with image_file(point.parts.first().block, write=True) as file:
        file.seek(-1, 2)
        last = file.read(1)
        file.seek(-1, 2)
        file.write(bytes([last[0] ^ 1]))
    job = boot_job(point, options=SCHEDULED)
    with django_capture_on_commit_callbacks(execute=True):
        recovery_jobs.run_recovery.run(str(job.pk))
    assert ended[0][2]["reason"] == "damaged_block"
    assert ended[0][2]["result"] == "failed"
    point.refresh_from_db()
    assert point.status == "failed"


def test_one_start_at_a_time_and_a_person_first(admin, ready, ended, monkeypatch):
    point, _ = stored_point(io.BytesIO(raw_disk()))
    sent = []
    monkeypatch.setattr(recovery_jobs.run_recovery, "delay", sent.append)
    test, later = (boot_job(point, options=SCHEDULED) for _ in range(2))
    RecoveryJob.objects.filter(pk=test.pk).update(status="running")
    manual = boot_job(point, options={"timeout": 90})
    with recovery_jobs.exclusive("boot") as held:
        assert held
        for job in (manual, later):
            recovery_jobs.run_recovery.run(str(job.pk))
            job.refresh_from_db()
            assert job.status == "queued"
        recovery_jobs.purge_recovery()
    assert (manual.result, later.result) == ({"detail": recovery_jobs.WAITS}, {})
    assert not sent and not ended
    RecoveryJob.objects.filter(pk=test.pk).update(status="boot_verified")
    # the message of the scheduled one comes first; the person still goes first
    recovery_jobs.run_recovery.run(str(later.pk))
    manual.refresh_from_db()
    assert manual.status == "boot_verified" and "detail" in manual.result
    assert sent == [str(later.pk)]
    recovery_jobs.run_recovery.run(sent.pop())
    later.refresh_from_db()
    assert later.status == "boot_verified" and not sent


def test_folder_of_a_start(admin, ready, monkeypatch, tmp_path, caplog):
    point, _ = stored_point(io.BytesIO(raw_disk()))
    root = tmp_path / "recovery"
    root.mkdir()
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(recovery_jobs, "directory", lambda: root)
    seen = []

    def verify(point, folder, timeout):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
        (folder / "disk.raw").write_bytes(b"secret")
        seen.append(folder)
        recovery_jobs.recover_boots(timezone.now())
        assert folder.exists()
        raise OSError

    monkeypatch.setattr(recovery_vm, "verify_boot", verify)
    job = boot_job(point)
    recovery_jobs.run_recovery.run(str(job.pk))
    assert seen == [root / f"{job.pk}.boot"] and not seen[0].exists()
    # a killed worker leaves its folder behind
    left = root / f"{uuid.uuid4()}.boot"
    left.mkdir()
    # deeper than the number of files that a worker may open
    fd = os.open(left, os.O_RDONLY)
    for _ in range(1100):
        os.mkdir("d", dir_fd=fd)
        below = os.open("d", os.O_RDONLY, dir_fd=fd)
        os.close(fd)
        fd = below
    os.close(fd)
    recovery_jobs.recover_boots(timezone.now())
    assert not left.exists() and "Could not delete" not in caplog.text
    left.mkdir()
    monkeypatch.setattr(recovery_jobs.subprocess, "run", lambda *a, **k: None)
    recovery_jobs.recover_boots(timezone.now())
    assert f"Could not delete {left}" in caplog.text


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


def test_file_index_refuses_a_huge_header_before_it_is_read():
    info = tarfile.TarInfo("././@PaxHeader")
    info.type, info.size = tarfile.XHDTYPE, 4 << 30
    read = []

    class Stream(io.BytesIO):
        size = 5 << 30

        def read(self, n=-1):
            read.append(n)
            return super().read(n)

    with pytest.raises(browse.Invalid):
        list(file_index.members(Stream(info.tobuf() + bytes(10240))))
    assert max(read) <= 10240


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


def test_push_of_a_moved_device_does_not_block_others(
    admin, django_capture_on_commit_callbacks
):
    a = baker.make("agents.Agent", agent_id=uuid.uuid4().hex)
    moved = baker.make("agents.Agent", agent_id=uuid.uuid4().hex, site=a.site)
    user = baker.make("accounts.User", username=a.agent_id, agent=a, is_active=True)
    agent = APIClient()
    agent.force_authenticate(user, Token.objects.create(user=user))
    keys = {c["kid"]: base64.b64decode(c["ed"]) for c in signing.command_claim()}
    FakeAgent(a.agent_id, keys, master=secrets.token_bytes(32)).identity(a)
    jobs = []
    for source in (moved, a):
        point, _ = stored_point(pax(), agent=source)
        queued = post(admin, point, "push", target=a.agent_id, paths=["folder"])
        assert queued.status_code == 202, queued.data
        recovery_jobs.run_recovery.run(str(queued.data["id"]))
        jobs.append(RecoveryJob.objects.get(pk=queued.data["id"]))
    other = baker.make("agents.Agent", agent_id=uuid.uuid4().hex).site
    type(moved).objects.filter(pk=moved.pk).update(site=other)
    path = f"/api/v3/{a.agent_id}/imaging/recovery/"
    with django_capture_on_commit_callbacks(execute=True):
        claimed = agent.get(path, secure=True, HTTP_X_ULRMM_SEAL="1")
    assert claimed["X-ULRMM-Sealed"] == "1"
    for job in jobs:
        job.refresh_from_db()
    assert [j.status for j in jobs] == ["failed", "running"]
    assert "another client" in jobs[0].result["detail"]
    assert [recovery_jobs.artifact(j).exists() for j in jobs] == [False, True]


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
        chunk[:100].rstrip(b"\0")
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
