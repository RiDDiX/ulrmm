# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Local read-only NBD endpoint for a single verified snapshot, exports and QMP."""

import base64
import contextlib
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from django.conf import settings
from django.db import connections

from . import browse
from .storage import free_bytes


class NBD(socketserver.StreamRequestHandler):
    def handle(self):
        src, offset, size = self.server.view
        self.connection.settimeout(180)

        def send(fmt, *args):
            self.wfile.write(struct.pack("!" + fmt, *args))

        def get(n):
            data = self.rfile.read(n)
            if len(data) != n:
                raise EOFError
            return data

        try:
            # Fixed newstyle. HAS_FLAGS | READ_ONLY. Never negotiate writes,
            # structured replies, resize, TRIM, or access to a second export.
            self.wfile.write(b"NBDMAGICIHAVEOPT\x00\x03")
            (flags,) = struct.unpack("!I", get(4))
            while True:
                magic, opt, n = struct.unpack("!8sII", get(16))
                if magic != b"IHAVEOPT" or n > 65536:
                    return
                get(n)
                if opt == 1:
                    send("QH", size, 3)
                    if not flags & 2:
                        self.wfile.write(bytes(124))
                    break
                if opt in (6, 7):
                    send("QIIIHQH", 0x3E889045565A9, opt, 3, 12, 0, size, 3)
                send(
                    "QIII",
                    0x3E889045565A9,
                    opt,
                    1 if opt in (2, 6, 7) else 0x80000001,
                    0,
                )
                if opt == 7:
                    break
                if opt == 2:
                    return
            while True:
                magic, flags, cmd, handle, at, n = struct.unpack("!IHHQQI", get(28))
                if magic != 0x25609513 or cmd == 2:
                    break
                if cmd != 0 or flags or n > 32 << 20 or at + n > size:
                    send("IIQ", 0x67446698, 22, handle)
                    break
                try:
                    with self.server.read_lock:
                        data = b"".join(
                            src.at(offset + at + i, min(n - i, 2 << 20))
                            for i in range(0, n, 2 << 20)
                        )
                except Exception:
                    send("IIQ", 0x67446698, 5, handle)
                    break
                send("IIQ", 0x67446698, 0, handle)
                self.wfile.write(data)
        except (OSError, EOFError):
            pass
        finally:
            connections.close_all()


class LocalServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = False


@contextlib.contextmanager
def serve(src, part=None, uid=None):
    with tempfile.TemporaryDirectory(prefix="r4-", dir="/tmp") as name:
        path = name + "/cas"
        with LocalServer(path, NBD) as server:
            server.read_lock = threading.Lock()
            server.view = (
                (src, part["offset"], part["size"]) if part else (src, 0, src.size)
            )
            os.chmod(path, 0o600)
            if uid is not None:
                os.chown(path, uid, -1)
                os.chown(name, uid, -1)
            thread = threading.Thread(
                target=server.serve_forever, args=(0.05,), daemon=True
            )
            thread.start()
            try:
                yield path
            finally:
                server.shutdown()
                thread.join()


def descriptor(src):
    layout = src.point.capture_manifest or {}
    parts = browse.partitions(src)
    browse.require(
        not parts[0].get("format")
        and (src.point.native or {}).get("method") != browse.WINDOWS_VSS_METHOD,
        "Select a raw disk or volume image.",
    )
    firmware = (
        layout.get("boot_mode")
        or src.point.boot_mode
        or (src.point.native or {}).get("boot_mode")
        or ""
    ).lower()
    efi = firmware == "uefi" or (
        firmware != "bios"
        and any(p.get("type") == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" for p in parts)
    )
    return dict(
        size=src.size,
        sector_size=src.sector,
        firmware="uefi" if efi else "bios",
        partitions=parts,
    )


def create_private(path):
    return os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb")


def export(src, fmt, dest):
    browse.require(fmt in ("raw", "qcow2", "vmdk", "vhdx"))
    info = descriptor(src)
    reserve = settings.ULRMM_IMAGING_RESERVE_BYTES
    if free_bytes(dest.parent) < src.size + reserve:
        return dict(
            status="failed",
            detail=f"Not enough free space for this export. It needs {src.size} bytes and keeps the imaging reserve of {reserve} bytes free.",
        )
    if fmt == "raw":
        with create_private(dest) as out:
            for pos in range(0, src.size, blocks := 2 << 20):
                buf = src.at(pos, min(blocks, src.size - pos))
                if buf.count(0) == len(buf):
                    out.seek(len(buf), 1)
                else:
                    out.write(buf)
            out.truncate(src.size)
    else:
        if not shutil.which("qemu-img"):
            return dict(
                status="unavailable_host_capability", detail="Install qemu-img."
            )
        with serve(src) as path:
            uri = "nbd+unix:///?socket=" + path
            subprocess.run(
                ["qemu-img", "convert", "-f", "raw", "-O", fmt, uri, str(dest)],
                umask=0o077,
                timeout=86400,
                check=True,
            )
            actual = json.loads(
                subprocess.check_output(
                    ["qemu-img", "info", "--output=json", str(dest)], timeout=60
                )
            )
            browse.require(
                actual["format"] == fmt and actual["virtual-size"] == src.size,
                "Export geometry mismatch.",
            )
    boot = "ovmf" if info["firmware"] == "uefi" else "seabios"
    return dict(
        status="ready",
        format=fmt,
        **info,
        proxmox=f'VMID=$(pvesh get /cluster/nextid)\nqm create "$VMID" --name recovered --memory 4096 --bios {boot} --scsihw virtio-scsi-pci\nqm importdisk "$VMID" recovery.{fmt} local-lvm\n# Attach the imported unused disk as scsi0 and choose it as the boot disk.',
        vmware="Choose matching firmware. Import the VMDK with vmkfstools -i recovery.vmdk recovered.vmdk before attaching it to the VM.",
    )


def firmware_path():
    for path in (
        getattr(settings, "RECOVERY_OVMF", ""),
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/ovmf/OVMF.fd",
    ):
        if path and Path(path).is_file():
            return path
    return None


def boot_args(uri, sector, firmware, timeout):
    program = shutil.which("qemu-system-x86_64")
    if (
        not program
        or not shutil.which("prlimit")
        or not shutil.which("setpriv")
        or firmware == "uefi"
        and not firmware_path()
    ):
        return None
    args = [
        "setpriv",
        "--pdeathsig",
        "KILL",
        "--no-new-privs",
        "prlimit",
        f"--cpu={timeout}",
        "--as=2147483648",
        "--fsize=536870912",
        "--nofile=128",
        "--core=0",
        "--",
        program,
        "-nodefaults",
        "-display",
        "none",
        "-vga",
        "std",
        "-nic",
        "none",
        "-no-reboot",
        "-smp",
        "1",
        "-m",
        "512",
        "-accel",
        "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg",
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-S",  # Give the guest its full boot budget after QMP is ready.
        "-qmp",
        "unix:qmp,server=on,wait=off",
        "-serial",
        "file:boot.log",
        "-drive",
        f"if=none,id=point,file={uri},format=raw,snapshot=on",
        "-device",
        f"virtio-blk-pci,drive=point,logical_block_size={sector},physical_block_size={sector}",
    ]
    if firmware == "uefi":
        args += [
            "-drive",
            f"if=pflash,format=raw,unit=0,readonly=on,file={firmware_path()}",
        ]
    return args


@contextlib.contextmanager
def monitor(folder, proc):
    deadline = time.monotonic() + 10
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        while True:
            try:
                sock.connect(str(folder / "qmp"))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        with sock.makefile("rb") as file:

            def read():
                while True:
                    data = json.loads(file.readline(65536))
                    if "event" not in data:
                        return data

            def execute(command, **args):
                sock.sendall(
                    json.dumps(dict(execute=command, arguments=args)).encode() + b"\n"
                )
                if "return" not in read():
                    raise ValueError("QMP command failed")

            if "QMP" not in read():
                raise ValueError("Missing QMP greeting")
            execute("qmp_capabilities")
            execute("cont")
            yield execute


def qmp_screen(folder, execute):
    execute("screendump", filename="boot.png", format="png")
    data = read_evidence(folder / "boot.png", 2 << 20)
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return base64.b64encode(data).decode()


def read_evidence(path, limit):
    with os.fdopen(
        os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK), "rb"
    ) as f:
        f.seek(max(0, os.fstat(f.fileno()).st_size - limit))
        return f.read(limit)


def wait_boot(folder, proc, point, wait):
    deadline = time.monotonic() + wait
    while True:
        browse.unlocked(point)
        # Read AFTER poll, even on exit. A guest may print the marker and
        # power off between polls. Never persist arbitrary guest serial data.
        code = proc.poll()
        with contextlib.suppress(FileNotFoundError):
            data = read_evidence(folder / "boot.log", 8192)
            if re.search(rb"(?m)^ULRMM_BOOT_OK\r?$", data):
                return dict(status="boot_verified", log="ULRMM_BOOT_OK")
            if re.search(rb"(?m)^[^\r\n:]{1,120} login:", data):
                return dict(status="boot_verified", log="login:")
        if code is not None:
            return dict(status="boot_failed", exit_code=code, stage="guest")
        if time.monotonic() >= deadline:
            return dict(status="boot_timeout", stage="guest")
        time.sleep(0.1)


def verify_boot(src, timeout=90):
    info = descriptor(src)
    wait = min(180, max(10, timeout))
    uid = os.geteuid() or 65534
    start = time.monotonic()
    evidence = dict(status="boot_failed", firmware=info["firmware"], boot_duration_ms=0)
    with serve(src, uid=uid) as path, tempfile.TemporaryDirectory(
        prefix="boot-", dir="/tmp"
    ) as temp:
        folder = Path(temp)
        args = boot_args(
            "nbd+unix:///?socket=" + path, src.sector, info["firmware"], wait
        )
        if not args:
            return dict(
                evidence,
                status="unavailable_host_capability",
                detail="Missing QEMU, OVMF or sandbox tools.",
            )
        priv = {}
        if os.geteuid() == 0:
            priv = dict(user=uid, group=uid, extra_groups=[])
            os.chown(temp, uid, uid)
        proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=temp,
            umask=0o077,
            start_new_session=True,
            env=dict(PATH=os.environ["PATH"], HOME=temp, TMPDIR=temp),
            **priv,
        )
        try:
            with contextlib.ExitStack() as stack:
                try:
                    execute = stack.enter_context(monitor(folder, proc))
                except (OSError, ValueError):
                    evidence.update(stage="startup", exit_code=proc.poll())
                else:
                    evidence["startup_ms"] = round((time.monotonic() - start) * 1000)
                    evidence.update(wait_boot(folder, proc, src.point, wait))
                    if proc.poll() is None:
                        with contextlib.suppress(ValueError, OSError):
                            evidence["screenshot"] = qmp_screen(folder, execute)
        finally:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
        evidence["boot_duration_ms"] = round((time.monotonic() - start) * 1000)
    return evidence
