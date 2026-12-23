# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Interrupted checks, key sessions, the scrub beside locked keys, lost
recovery jobs and ext2/ext3 block maps."""

import hashlib
import io
import os
import secrets
import shutil
import subprocess
import threading
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest
from django.core.cache import cache
from django.utils import timezone
from logs.models import AuditLog
from model_bakery import baker
from rest_framework.test import APIClient

from . import blocks, integrity, protection, recovery_jobs, tasks, unlock, vault
from .models import Image, ImageBlock, RecoveryJob
from .storage import StoreUnavailable, fanned
from .test_recovery import admin, fetched, media_path, post, stored_point  # noqa: F401

BLOCK = blocks.BLOCK
WAITING = "Unlock this backup key to continue verification."


@pytest.fixture
def small(monkeypatch):
    """Blocks of 4 KiB, so many of them stay cheap."""
    monkeypatch.setattr(blocks, "BLOCK", 4096)
    cache.clear()
    yield
    cache.clear()


def verifying(size, mode="zk"):
    point, password = stored_point(io.BytesIO(secrets.token_bytes(size)), mode)
    Image.objects.filter(pk=point.pk).update(status="verifying")
    return point, password


def counted(monkeypatch, stop=None):
    """The block reads of a check; `stop` runs before the read of that number."""
    reads = []
    real = blocks.checked_block

    def read(image, block):
        reads.append(block.pk)
        if stop and len(reads) == stop[0]:
            stop[1]()
        return real(image, block)

    monkeypatch.setattr(blocks, "checked_block", read)
    return reads


def test_sha256_state_goes_on():
    data = secrets.token_bytes(1000)
    for cut in (0, 1, 63, 64, 65, 999, 1000):
        first = blocks.Sha256()
        first.update(data[:cut])
        second = blocks.Sha256(first.ctx.raw)
        second.update(data[cut:])
        assert second.hexdigest() == hashlib.sha256(data).hexdigest()
        # reading the digest does not end the hash
        assert second.hexdigest() == hashlib.sha256(data).hexdigest()


def test_check_goes_on_with_the_next_key_session(admin, small, monkeypatch):  # noqa
    point, password = verifying(6 * 4096)
    key = point.storage_key
    lock = lambda: unlock.access(key.pk, revoke=True)  # noqa: E731
    reads = counted(monkeypatch, (5, lock))
    tasks.verify_image.run(str(point.pk))
    point.refresh_from_db()
    assert (point.status, point.reason, len(reads)) == ("verifying", WAITING, 5)
    assert ImageBlock.objects.filter(checked_at__isnull=False).count() == 4
    # a retry with the key still locked keeps the place and logs nothing more
    logged = AuditLog.objects.filter(message__contains="waiting for key")
    assert logged.count() == 1
    tasks.verify_image.run(str(point.pk))
    assert logged.count() == 1
    del reads[:]
    vault.unlock_key(key, password, 60, "fixture")
    try:
        tasks.verify_image.run(str(point.pk))
    finally:
        lock()
    point.refresh_from_db()
    assert (point.status, len(reads)) == ("verified", 2)
    assert cache.get(f"imaging:verify:{point.pk}") is None


def test_kept_progress_never_hides_damage(admin, small, monkeypatch):  # noqa
    # the last block is damaged: what was read before does not save the point
    point, password = verifying(6 * 4096, "escrow")
    rows = list(point.parts.select_related("block").order_by("index"))

    def away():
        raise StoreUnavailable("x")

    reads = counted(monkeypatch, (4, away))
    tasks.verify_image.run(str(point.pk))
    assert Image.objects.get(pk=point.pk).status == "verifying"
    path = lambda row: os.path.join(  # noqa: E731
        blocks.settings.ULRMM_IMAGING_ROOT, row.destination, fanned(str(row.pk))
    )
    with open(path(rows[5].block), "r+b") as file:
        file.write(bytes(80))
    tasks.verify_image.run(str(point.pk))
    assert Image.objects.get(pk=point.pk).status == "failed"
    assert len(reads) == 4 + 3

    # a block of the part already read that was found damaged since
    point, _ = verifying(6 * 4096, "escrow")
    del reads[:]
    tasks.verify_image.run(str(point.pk))
    blocks.report_corrupt_dependency(point.parts.get(index=0).block)
    with open(path(point.parts.get(index=0).block), "r+b") as file:
        file.write(bytes(80))
    tasks.verify_image.run(str(point.pk))
    assert Image.objects.get(pk=point.pk).status == "failed"

    # another seal starts from the first block
    point, _ = verifying(6 * 4096, "escrow")
    del reads[:]
    tasks.verify_image.run(str(point.pk))
    Image.objects.filter(pk=point.pk).update(raw_sha256="0" * 64)
    tasks.verify_image.run(str(point.pk))
    assert (Image.objects.get(pk=point.pk).status, len(reads)) == ("failed", 4 + 6)


def test_worker_that_stops_keeps_its_place(admin, small, monkeypatch):  # noqa
    monkeypatch.setattr(blocks.Check, "EVERY", 2)
    point, _ = verifying(6 * 4096, "escrow")

    def killed():
        raise SystemExit

    reads = counted(monkeypatch, (6, killed))
    with pytest.raises(SystemExit):
        tasks.verify_image.run(str(point.pk))
    del reads[:]
    tasks.verify_image.run(str(point.pk))
    assert (Image.objects.get(pk=point.pk).status, len(reads)) == ("verified", 2)


def test_extending_a_session_leaves_no_gap(admin):  # noqa: F811
    password = secrets.token_urlsafe(27)
    key = vault.create_key("zk", password, "fixture")
    vault.unlock_key(key, password, 60, "fixture")
    stop, refused = threading.Event(), []

    def reader():
        while not stop.is_set():
            try:
                unlock.access(key.pk)
            except unlock.Locked as error:
                refused.append(error)

    # as many as the API and worker processes that may ask at the same moment
    threads = [threading.Thread(target=reader) for _ in range(30)]
    for thread in threads:
        thread.start()
    try:
        for _ in range(5):
            vault.unlock_key(key, password, 60, "fixture")
    finally:
        stop.set()
        for thread in threads:
            thread.join()
    assert not refused
    # the new end counts, also an earlier one
    vault.unlock_key(key, password, 1, "fixture")
    time.sleep(1.1)
    with pytest.raises(unlock.Locked):
        unlock.access(key.pk)
    # a foreign secret opens nothing and cannot keep a session open
    vault.unlock_key(key, password, 60, "fixture")
    assert unlock._extend(key.pk, bytearray(32), 900) is False
    unlock.access(key.pk, revoke=True)
    with pytest.raises(unlock.Locked):
        unlock.access(key.pk)


def test_session_folder_is_private(admin):  # noqa: F811
    folder = unlock._folder()
    assert folder.stat().st_mode & 0o777 == 0o700
    folder.chmod(0o755)
    with pytest.raises(unlock.Locked):
        unlock.access(secrets.token_hex(8))


def test_unlock_wakes_the_waiting_check(admin, monkeypatch):  # noqa: F811
    monkeypatch.setattr(protection, "stepup_denied", lambda *a: None)
    point, password = verifying(4096)
    woken = []
    monkeypatch.setattr(tasks.verify_image, "delay", woken.append)
    r = admin.post(
        f"/imaging/keys/{point.storage_key_id}/unlock/",
        dict(passphrase=password),
        format="json",
        secure=True,
    )
    unlock.access(point.storage_key_id, revoke=True)
    assert (r.status_code, woken) == (200, [str(point.pk)])


def test_scrub_beside_a_locked_key(admin, small, settings, monkeypatch):  # noqa
    monkeypatch.setattr(tasks, "_notice", lambda *a: None)
    zk, password = stored_point(io.BytesIO(secrets.token_bytes(4 * 4096)), "zk")
    other, _ = stored_point(io.BytesIO(secrets.token_bytes(3 * 4096)), "escrow")
    unlock.access(zk.storage_key_id, revoke=True)
    old = timezone.now() - timedelta(days=60)
    ImageBlock.objects.filter(imagepart__image=zk).update(checked_at=old)
    ImageBlock.objects.filter(imagepart__image=other).update(
        checked_at=old + timedelta(days=5)
    )
    # less than the locked blocks alone hold
    settings.ULRMM_IMAGING_SCRUB_BYTES = 3 * 4096
    assert integrity.scrub()["blocks"] == 3
    assert integrity.status()["cycle_completed_at"] is None
    assert ImageBlock.objects.filter(imagepart__image=zk, checked_at=old).count() == 4
    # without the key a missing file still shows, over several runs
    monkeypatch.setattr(integrity, "LOCKED_FILES", 1)
    gone = ImageBlock.objects.filter(imagepart__image=zk).order_by("-pk")[0]
    os.unlink(
        os.path.join(
            settings.ULRMM_IMAGING_ROOT, gone.destination, fanned(str(gone.pk))
        )
    )
    assert [integrity.scrub()["corrupt"] for _ in range(4)] == [0, 0, 0, 1]
    # unlocked, the rest is read
    vault.unlock_key(zk.storage_key, password, 60, "fixture")
    try:
        settings.ULRMM_IMAGING_SCRUB_BYTES = 1 << 30
        assert integrity.scrub()["blocks"] == 3
    finally:
        unlock.access(zk.storage_key_id, revoke=True)


def test_an_absent_store_holds_back_no_other(admin, monkeypatch):  # noqa: F811
    one, _ = stored_point(io.BytesIO(bytes(4096)), "zk")
    two, _ = stored_point(io.BytesIO(bytes(4096)), "zk")
    for point in (one, two):
        unlock.access(point.storage_key_id, revoke=True)
    first, second = ImageBlock.objects.order_by("pk")
    seen = []

    def stored(point, block):
        seen.append(block.pk)
        if block.pk == first.pk:
            raise StoreUnavailable("x")
        return True

    monkeypatch.setattr(integrity, "stored", stored)
    integrity.scrub()
    assert seen == [first.pk, second.pk]


def test_lock_waits_for_an_opening_session(admin, monkeypatch):  # noqa: F811
    password = secrets.token_urlsafe(27)
    key = vault.create_key("zk", password, "fixture")
    opening, real = threading.Event(), unlock._spawn

    def slow(*args):
        opening.set()
        time.sleep(0.3)
        real(*args)

    monkeypatch.setattr(unlock, "_spawn", slow)
    secret = bytearray(secrets.token_bytes(32))
    thread = threading.Thread(target=unlock.start, args=(key.pk, secret, 60))
    thread.start()
    opening.wait(5)
    unlock.stop(key.pk)
    thread.join()
    with pytest.raises(unlock.Locked):
        unlock.access(key.pk)


def test_restore_records_the_key_once(
    admin, small, django_capture_on_commit_callbacks  # noqa: F811
):
    point, _ = stored_point(io.BytesIO(secrets.token_bytes(8 * 4096)), "escrow")
    read = AuditLog.objects.filter(message__contains="block verification or restore")
    with django_capture_on_commit_callbacks(execute=True):
        profile = post(admin, point, "profile", pin=secrets.token_hex(32)).data
    client = APIClient()
    path = media_path(profile)
    with django_capture_on_commit_callbacks(execute=True):
        opened = client.get(
            path + "open/", secure=True, HTTP_X_RECOVERY_TOKEN=profile["token"]
        )
    assert read.count() == 1
    for index in range(8):
        with django_capture_on_commit_callbacks(execute=True):
            answer = client.get(
                path + f"block/?index={index}",
                secure=True,
                HTTP_X_RECOVERY_SESSION=opened.data["ticket"],
            )
        assert answer.status_code == 200
    assert read.count() == 1
    # another point is another record
    other, _ = stored_point(io.BytesIO(bytes(4096)), "escrow")
    blocks.verify_point(other)
    assert read.count() == 2


def test_lost_checks_end_or_start_again(admin, monkeypatch):  # noqa: F811
    point, _ = stored_point(io.BytesIO(bytes(4096)))
    sent = []
    monkeypatch.setattr(recovery_jobs.run_recovery, "delay", sent.append)

    def job(**data):
        return RecoveryJob.objects.create(
            image=point,
            actor="fixture",
            expires_at=timezone.now() + timedelta(days=1),
            **data,
        )

    dead = job(operation="scrub", status="running")
    lost = job(operation="scrub", status="queued")
    # another worker still checks: nothing is known about the jobs
    with recovery_jobs.exclusive("checks", shared=True):
        recovery_jobs.purge_recovery()
    dead.refresh_from_db()
    assert (dead.status, sent) == ("running", [])
    recovery_jobs.purge_recovery()
    dead.refresh_from_db()
    assert dead.status == "failed" and "worker stopped" in dead.result["detail"]
    assert sent == []
    RecoveryJob.objects.filter(pk=lost.pk).update(
        created_at=timezone.now() - timedelta(minutes=6)
    )
    for _ in range(2):
        recovery_jobs.purge_recovery()
    assert sent == [str(lost.pk)]
    recovery_jobs.run_recovery.run(str(lost.pk))
    lost.refresh_from_db()
    assert lost.status == "verified"


def test_push_whose_answer_got_lost_is_offered_again(admin):  # noqa: F811
    point, _ = stored_point(io.BytesIO(bytes(4096)))

    def push(result):
        return RecoveryJob.objects.create(
            image=point,
            actor="fixture",
            operation="push",
            target=baker.make("agents.Agent"),
            status="running",
            result=result,
            expires_at=timezone.now() + timedelta(days=1),
        )

    now = timezone.now().timestamp()
    lost = push(dict(size=5, claimed=now - 700))
    fresh = push(dict(size=5, claimed=now - 60))
    fetching = push(dict(size=5))
    # also before the first job made the recovery folder
    shutil.rmtree(recovery_jobs.directory())
    recovery_jobs.purge_recovery()
    for job in (lost, fresh, fetching):
        job.refresh_from_db()
    assert (lost.status, lost.result) == ("queued", dict(size=5))
    assert fresh.status == fetching.status == "running"


@pytest.mark.skipif(not shutil.which("mke2fs"), reason="needs mke2fs")
@pytest.mark.parametrize("kind,size", [("ext2", 1024), ("ext3", 4096), ("ext4", 4096)])
def test_large_files_of_each_ext(admin, tmp_path, kind, size):  # noqa: F811
    tree = tmp_path / "tree"
    tree.mkdir()
    # over one level of block numbers; at 1 KiB the last needs three
    files = {"direct": 5000, "single": 60_000, "double": 6 << 20}
    if size == 1024:
        files["triple"] = 70 << 20
    for name, length in files.items():
        (tree / name).write_bytes(secrets.token_bytes(length))
    with open(tree / "holes", "wb") as file:
        file.seek(5 << 20)
        file.write(b"end")
    image = tmp_path / "fs.img"
    command = ["mke2fs", "-q", "-t", kind, "-b", str(size), "-d", str(tree)]
    subprocess.run([*command, str(image), "120M"], check=True)
    with open(image, "rb") as stream:
        point, _ = stored_point(stream, None)
    for name in [*files, "holes"]:
        job, data = fetched(admin, point, paths=[name])
        assert job.status == "ready", (name, job.result)
        assert data == (tree / name).read_bytes(), name


def test_block_map_stays_inside_the_disk():
    from .browse import Ext, Invalid

    fs = Ext.__new__(Ext)
    fs.src, fs.part = SimpleNamespace(at=lambda *a: b"\xff" * a[1]), dict(
        offset=0, size=1 << 20
    )
    fs.block = 1024
    data = b"\xff" * 60
    for logical in (12, 12 + 256, 12 + 256 + 256**2):
        with pytest.raises(Invalid):
            fs.mapped(data, logical)
    with pytest.raises(Invalid):
        fs.mapped(data, 12 + 256 + 256**2 + 256**3)
