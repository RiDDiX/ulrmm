# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Local read-only NBD endpoint for a single verified snapshot, exports and QMP."""

import base64
import contextlib
import json
import logging
import os
import re
import select
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings
from django.db import connections

from . import blocks, browse, unlock, windows
from .models import LINUX_FILES_METHOD, MACOS_METHOD, WINDOWS_METHOD, WINDOWS_VSS_METHOD
from .storage import StoreUnavailable, free_bytes

logger = logging.getLogger(__name__)

GIB = 1 << 30
MEMORY = 2 * GIB
WINDOWS_MEMORY = 4 * GIB
# (without a read, in all) in seconds for one start. systemd waits 90 s for a
# missing disk without a read; an emulated system is many times slower. Windows
# first sets up the devices of the virtual machine, and may finish updates.
LIMITS = {"kvm": (300, 1200), "tcg": (900, 5400), "windows": (300, 3600)}
REBUILD_LIMIT = 4 * 3600
RESTARTS = 2
POLL = 2
# seconds between two presses of the power button, and without a read before one
PRESS = 60
QUIET = 20
# the ACPI register PM1_EN of q35, and its bit for the power button
PM1_EN = 0x602
PWRBTN_EN = 0x100
# the boot manager loads the recovery environment as one file of some hundred MB;
# of Windows itself less than 100 MB, before its kernel turns the button on.
# A waiting feature update starts such a file too, from the Windows partition
RECOVERY_ENVIRONMENT = 200 << 20
# the Hyper-V features report a stop code; without vmx and svm Windows does not
# start a hypervisor of its own, which would hide it. Without hv-stimer (it needs
# vpindex and synic) Windows takes its ticks from the slow HPET
WINDOWS_CPU = (
    "host,vmx=off,svm=off,hv-relaxed,hv-vapic,hv-spinlocks=0x1fff,hv-time,"
    "hv-vpindex,hv-synic,hv-stimer,hv-crash"
)
INACCESSIBLE_BOOT_DEVICE = 0x7B
# file system, root, boot, LVM and LUKS partitions of Linux
LINUX_TYPES = {
    "0fc63daf-8483-4772-8e79-3d69d8477de4",
    "4f68bce3-e8cd-4db1-96e7-fbcaf984b709",
    "bc13c2ff-59e6-4262-a352-b275fd6f7172",
    "e6d6d379-f507-44c2-a23c-238f2a3df928",
    "ca7d7ccb-63ed-4c53-861c-1742536059cc",
}
NO_KVM = (
    "Windows needs hardware virtualization (KVM) on an x86-64 server, and the service "
    "user access to /dev/kvm. In a virtual machine turn on nested virtualization. See "
    "Restore test in docs/BACKUP_RECOVERY.md."
)
# an initramfs for one machine holds only the driver of its own controller
CONTROLLERS = ("virtio", "ahci", "nvme")
# a normal user may not have the folders of the disk tools in the path
PATH = os.environ.get("PATH", "") + ":/usr/sbin:/sbin"
VM_TOOLS = {
    "qemu-system-x86_64": "qemu-system-x86",
    "prlimit": "util-linux",
    "setpriv": "util-linux",
}
REBUILD_TOOLS = {
    "faked-sysv": "fakeroot",
    "mkfs.ext4": "e2fsprogs",
    "debugfs": "e2fsprogs",
    "mkfs.fat": "dosfstools",
    "mcopy": "mtools",
    "sfdisk": "fdisk",
    "fdisk": "fdisk",
    "mkswap": "util-linux",
}
HELPER = "riddix/scripts/ulrmm_image_recovery.py"


class NotPossible(RuntimeError):
    """This server cannot start this point; that says nothing about the point."""

    def __init__(self, reason, detail):
        super().__init__(detail)
        self.reason, self.detail = reason, detail


class Ended(Exception):
    """A test that ends before a system could start."""

    def __init__(self, result, reason, detail):
        super().__init__(detail)
        self.outcome = (result, reason, detail)


@dataclass
class Disk:
    uri: str
    sector: int
    # what counts as a start besides the marker, and whether its absence counts
    login: bool
    sure: bool
    note: str = ""
    failures: list | tuple = ()
    # the system disk of a Windows live backup
    windows: "SystemDisk | None" = None
    # the stop code of Windows, once it reported one
    stop: int = 0


class SystemDisk:
    """The system disk of a Windows live backup without a copy: the partition
    table and the partitions at their places, zeros between them, and the backup
    partition table, made from the first one, at the end."""

    def __init__(self, src):
        self.src = src
        members, layout = browse.windows_layout(src.point)
        disk = next(d for d in layout["disks"] if d["system"])
        browse.require(windows._gpt(src.point, disk, members))
        self.sector = sector = disk["sector_size"]
        last = disk["size"] // sector - 1
        self.size = (last + 1) * sector
        head = src.at(*members[f"d/{disk['key']}/head.raw"])
        header = bytearray(head[sector : 2 * sector])
        (length,) = struct.unpack_from("<I", header, 12)
        table, count, entry = struct.unpack_from("<QII", header, 72)
        entries = head[table * sector : table * sector + count * entry]
        spot = last - -(-len(entries) // sector)
        browse.require(spot > 0)
        struct.pack_into("<QQ", header, 24, last, 1)
        struct.pack_into("<Q", header, 72, spot)
        header[16:20] = bytes(4)
        struct.pack_into("<I", header, 16, zlib.crc32(header[:length]))
        self.tables = [(0, head), (spot * sector, entries), (last * sector, header)]
        self.parts = [
            (p["offset"], p["length"], members[p["member"]][0], p["role"])
            for p in disk["partitions"]
            if p["member"]
        ]
        # bytes read from the recovery partition
        self.recovery = 0

    def at(self, start, n):
        out = bytearray(n)
        for begin, data in self.tables:
            low, high = max(start, begin), min(start + n, begin + len(data))
            if low < high:
                out[low - start : high - start] = data[low - begin : high - begin]
        # after the tables: the head may reach into the first partition
        for begin, size, member, role in self.parts:
            low, high = max(start, begin), min(start + n, begin + size)
            if low < high:
                out[low - start : high - start] = self.src.at(
                    member + low - begin, high - low
                )
                if role == "recovery":
                    self.recovery += high - low
        return bytes(out)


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
            # a guest may read nothing for as long as LIMITS allow
            self.connection.settimeout(None)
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
                except Exception as exc:
                    self.server.failures.append(exc)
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
def serve(src, part=None, uid=None, failures=None):
    """Yields the socket. A failed read reaches the client only as an I/O error;
    its exception is added to `failures`."""
    with tempfile.TemporaryDirectory(prefix="r4-", dir="/tmp") as name:
        path = name + "/cas"
        with LocalServer(path, NBD) as server:
            server.read_lock = threading.Lock()
            server.failures = [] if failures is None else failures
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
            except Exception:
                for failure in server.failures:
                    if isinstance(failure, unlock.Locked):
                        raise failure
                raise
            finally:
                server.shutdown()
                thread.join()


def _firmware(point, parts):
    known = (
        (point.capture_manifest or {}).get("boot_mode")
        or point.boot_mode
        or (point.native or {}).get("boot_mode")
        or ""
    ).lower()
    efi = known == "uefi" or (
        known != "bios"
        and any(p.get("type") == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" for p in parts)
    )
    return "uefi" if efi else "bios"


def descriptor(src):
    parts = browse.partitions(src)
    browse.require(
        not parts[0].get("format")
        and (src.point.native or {}).get("method") != browse.WINDOWS_VSS_METHOD,
        "Select a raw disk or volume image.",
    )
    return dict(
        size=src.size,
        sector_size=src.sector,
        firmware=_firmware(src.point, parts),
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


def which(name):
    return shutil.which(name, path=PATH)


def kvm():
    # the guests are x86, an ARM server can only emulate them
    if os.uname().machine != "x86_64":
        return False
    try:
        os.close(os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC))
    except OSError:
        return False
    return True


def plan(point):
    """(kind, firmware) of the test start of a point, or NotPossible."""
    native = point.native or {}
    method = native.get("method")
    if method in (WINDOWS_METHOD, MACOS_METHOD):
        raise NotPossible("method", "This kind of backup holds no disk that can start.")
    mode = native.get("boot_mode")
    arch = point.agent and point.agent.goarch or ""
    # a 32-bit system starts through BIOS only
    if (
        mode == "firmware"
        or arch not in ("", "amd64", "386")
        or (arch == "386" and mode == "uefi")
    ):
        raise NotPossible(
            "architecture", "The server can only start systems for PC hardware (x86)."
        )
    if method == LINUX_FILES_METHOD:
        return "rebuild", "uefi" if mode == "uefi" else "bios"
    if method == WINDOWS_VSS_METHOD:
        if not kvm():
            raise NotPossible("no_kvm", NO_KVM)
        with browse.Source(point):
            layout = browse.windows_layout(point)[1]
        types = {
            p["type"] for d in layout["disks"] if d["system"] for p in d["partitions"]
        }
        if types & LINUX_TYPES:
            raise NotPossible(
                "other_system",
                "The system disk also holds a Linux system. The server cannot tell "
                "which of the two started.",
            )
        return "windows", "uefi" if layout["firmware"] == "uefi" else "bios"
    with browse.Source(point) as src:
        parts = browse.partitions(src)
        if parts[0].get("format"):
            raise NotPossible(
                "method", "This backup holds files and no disk that can start."
            )
        if len(parts) == 1 and not parts[0]["offset"]:
            raise NotPossible(
                "method",
                "This backup holds a single volume and no disk that can start.",
            )
        for part in parts:
            head = src.at(part["offset"], min(16, part["size"]))
            if head[:6] == b"LUKS\xba\xbe" or head[3:11] == b"-FVE-FS-":
                raise NotPossible(
                    "encrypted", "The disk is encrypted and asks for a key at start."
                )
        return "direct", _firmware(point, parts)


def missing_tools(kind, firmware):
    """The packages that this server lacks for a test start."""
    tools = VM_TOOLS | (REBUILD_TOOLS if kind == "rebuild" else {})
    missing = {package for name, package in tools.items() if not which(name)}
    if firmware == "uefi" and not firmware_path():
        missing.add("ovmf")
    if kind == "rebuild" and not fakeroot_library():
        missing.add("fakeroot")
    return sorted(missing)


def fakeroot_library():
    for path in Path("/usr/lib").glob("*/libfakeroot/libfakeroot-sysv.so"):
        return str(path)
    return None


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


def drop_root(*paths):
    """Popen arguments. Only tests run as root; the guest never does."""
    if os.geteuid():
        return {}
    for path in paths:
        os.chown(path, 65534, 65534)
    return dict(user=65534, group=65534, extra_groups=[])


def stop(proc):
    if proc.poll() is None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
    proc.wait(timeout=60)


def stop_faked(proc):
    """faked removes its message queues only when it may end by itself."""
    proc.terminate()
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(10)
    stop(proc)


def available_memory():
    for line in Path("/proc/meminfo").read_text().splitlines():
        name, _, value = line.partition(":")
        if name == "MemAvailable":
            return int(value.split()[0]) << 10
    raise ValueError("MemAvailable is missing")


def check_space(folder, need=0):
    reserve = settings.ULRMM_IMAGING_RESERVE_BYTES
    free = free_bytes(folder)
    if free < need + reserve:
        raise NotPossible(
            "no_space",
            f"Not enough free space for the test: {free / GIB:.1f} GiB are free, it "
            f"needs {need / GIB:.1f} GiB next to the imaging reserve of "
            f"{reserve / GIB:.1f} GiB.",
        )
    # a rebuild writes one real file per file of the point; btrfs reports 0
    info = os.statvfs(folder)
    if info.f_files and info.f_favail < info.f_files // 20:
        raise NotPossible(
            "no_space",
            "Not enough free inodes for the test: less than 5 % of the file system "
            "are free.",
        )


def rebuild(src, folder):
    """Runs rebuild.py on the stream of a live Linux backup. The result is
    folder/disk.raw and what rebuild.py says about it."""
    deadline = time.monotonic() + REBUILD_LIMIT
    env = dict(
        PATH=PATH,
        HOME=str(folder),
        TMPDIR=str(folder),
        LC_ALL="C.UTF-8",
        MTOOLS_SKIP_CHECK="1",
    )
    options = dict(cwd=folder, umask=0o077, start_new_session=True, **drop_root())

    def guard():
        check_space(folder)
        if time.monotonic() >= deadline:
            hours = REBUILD_LIMIT // 3600
            raise Ended(
                "inconclusive",
                "too_slow",
                f"The test copy of the disk was not complete after {hours} hours.",
            )

    with contextlib.ExitStack() as stack:
        # The fakeroot script leaves its daemon behind when it is killed.
        # faked-tcp would listen on every network interface.
        faked = subprocess.Popen(
            ["setpriv", "--pdeathsig", "TERM", "faked-sysv", "--foreground"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            **options,
        )
        stack.enter_context(faked.stdout)
        stack.callback(stop_faked, faked)
        key = faked.stdout.readline().partition(b":")[0]
        if not key.isdigit():
            raise ValueError("faked-sysv did not start")
        env.update(FAKEROOTKEY=key.decode(), LD_PRELOAD=fakeroot_library())
        errors = stack.enter_context(create_private(folder / "rebuild.log"))
        here = Path(__file__).resolve()
        native = src.point.native
        wanted = {k: native.get(k) for k in ("boot_mode", "sector_size")}
        child = subprocess.Popen(
            ["setpriv", "--pdeathsig", "KILL", "--no-new-privs", "nice", "-n", "10"]
            + ["prlimit", f"--as={4 * GIB}", "--core=0", "--"]
            + [sys.executable, "-I", "-B", str(here.with_name("rebuild.py"))]
            + [str(here.parents[3] / HELPER), json.dumps(wanted)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errors,
            env=env,
            **options,
        )
        stack.enter_context(child.stdout)
        stack.callback(stop, child)
        feed(src, child, guard)
        while True:
            guard()
            browse.unlocked(src.point)
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(POLL)
                break
        if child.returncode:
            log = read_evidence(folder / "rebuild.log", 4096).decode("utf-8", "replace")
            raise ValueError(f"rebuild.py failed: {log.strip().rpartition(chr(10))[2]}")
        return json.loads(child.stdout.readlines()[-1])


def feed(src, child, guard):
    """The stream of a point into a program. One that stopped reading has a result."""
    pipe = child.stdin.fileno()
    os.set_blocking(pipe, False)
    try:
        for pos in range(0, src.size, 2 << 20):
            data = memoryview(src.at(pos, min(2 << 20, src.size - pos)))
            while data:
                guard()
                if select.select([], [pipe], [], POLL)[1]:
                    data = data[os.write(pipe, data) :]
    except BrokenPipeError:
        pass
    child.stdin.close()


def boot_args(disk, firmware, controller, limit):
    size = disk.sector
    memory = WINDOWS_MEMORY if disk.windows else MEMORY
    blocksize = f"logical_block_size={size},physical_block_size={size}"
    args = [
        *("setpriv", "--pdeathsig", "KILL", "--no-new-privs"),
        *("nice", "-n", "10"),
        "prlimit",
        f"--cpu={3 * limit}",
        f"--as={memory + 4 * GIB}",
        f"--fsize={8 * GIB}",
        "--nofile=128",
        "--core=0",
        "--",
        "qemu-system-x86_64",
        "-nodefaults",
        "-display",
        "none",
        "-vga",
        "std",
        "-nic",
        "none",
        # a stopped guest stays, so that its last events and screen can be read
        *(("-machine", "q35,hpet=off", "-no-shutdown") if disk.windows else ()),
        "-cpu",
        WINDOWS_CPU if disk.windows else "max",
        "-smp",
        "2",
        "-m",
        str(memory >> 20),
        # QEMU takes the first one that works
        *(("-accel", "kvm") if disk.windows or kvm() else ()),
        *(() if disk.windows else ("-accel", "tcg,tb-size=256")),
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-S",  # Give the guest its full boot budget after QMP is ready.
        "-qmp",
        "unix:qmp,server=on,wait=off",
        "-serial",
        "file:boot.log",
        "-drive",
        f"if=none,id=point,file={disk.uri},format=raw,snapshot=on",
        *{
            "virtio": ("-device", f"virtio-blk-pci,drive=point,{blocksize}"),
            "ahci": (
                *("-device", "ich9-ahci,id=sata"),
                *("-device", "ide-hd,drive=point,bus=sata.0"),
            ),
            "nvme": ("-device", f"nvme,drive=point,serial=ulrmm,{blocksize}"),
        }[controller],
    ]
    if firmware == "uefi":
        code = firmware_path()
        args += ["-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}"]
        if firmware_variables(code):
            args += ["-drive", "if=pflash,format=raw,unit=1,file=vars.fd"]
    return args


def firmware_variables(code):
    """The empty variable store that belongs to split firmware code."""
    path = Path(code)
    store = path.with_name(path.name.replace("CODE", "VARS"))
    return store if store != path and store.is_file() else None


@contextlib.contextmanager
def monitor(folder, proc):
    """Starts the guest and yields its QMP; `resets` counts its restarts, `off`
    says whether it went off after a press of the power button since the last one,
    `panic` is its stop code."""
    deadline = time.monotonic() + 30
    with contextlib.ExitStack() as stack:
        sock = stack.enter_context(socket.socket(socket.AF_UNIX))
        # a busy emulator answers late
        sock.settimeout(60)
        fd = os.open(folder, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        while True:
            try:
                # the length of a socket path is limited, that of the folder is not
                sock.connect(f"/proc/self/fd/{fd}/qmp")
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        file = stack.enter_context(sock.makefile("rb"))

        def read():
            while True:
                data = json.loads(file.readline(65536))
                if "event" not in data:
                    return data
                event, more = data["event"], data.get("data", {})
                if event == "RESET":
                    execute.resets += 1
                    execute.pressed = False
                elif event in ("SUSPEND", "SUSPEND_DISK") or (
                    event == "SHUTDOWN" and more.get("reason") == "guest-shutdown"
                ):
                    execute.off = execute.pressed
                elif event == "GUEST_PANICKED":
                    execute.panic = more.get("info", {}).get("arg1", 0)

        def execute(command, **args):
            sock.sendall(
                json.dumps(dict(execute=command, arguments=args)).encode() + b"\n"
            )
            reply = read()
            if "return" not in reply:
                raise ValueError("QMP command failed")
            return reply["return"]

        execute.resets = 0
        execute.pressed = False
        execute.off = execute.panic = execute.shot = None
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


def black(png):
    """Whether the screen shows nothing; one chunk holds all of such a picture."""
    with contextlib.suppress(zlib.error):
        data = zlib.decompressobj().decompress(png.partition(b"IDAT")[2])
        # a line starts with its filter type
        return max(data, default=255) <= 4
    return False


def listens(execute):
    """Whether the guest has turned the power button on; if not, QEMU drops a
    press. The error screen of the boot manager never does, and switches itself
    off after a minute."""
    command = {"command-line": f"i /h {PM1_EN:#x}"}
    reply = execute("human-monitor-command", **command)
    value = int(reply.partition("=")[2], 16)
    # all ones: the firmware has not set the register up yet
    return value != 0xFFFF and bool(value & PWRBTN_EN)


def press(folder, execute):
    """Presses the power button. After the answer there is no screen to keep, and
    while Windows shuts down it is black."""
    with contextlib.suppress(ValueError, OSError):
        shot = qmp_screen(folder, execute)
        if shot and not black(base64.b64decode(shot)):
            execute.shot = shot
    # again: it may have restarted since the last look
    if listens(execute):
        execute("system_powerdown")
        # only now: read() may just have seen a guest that went off by itself
        execute.pressed = True


def read_evidence(path, limit):
    with os.fdopen(
        os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK), "rb"
    ) as f:
        f.seek(max(0, os.fstat(f.fileno()).st_size - limit))
        return f.read(limit)


def wait_boot(folder, proc, execute, point, disk, limits):
    """Why this start ended: started, stopped, restarts, no_signal, too_slow,
    storage_driver, stop_code, recovery or ram_disk."""
    idle, total = limits
    begin = active = pressed = time.monotonic()
    seen = resets = loaded = 0
    awake = False
    while True:
        browse.unlocked(point)
        if disk.failures:
            raise disk.failures[0]
        check_space(folder)
        # Read AFTER poll, even on exit. A guest may print the marker and
        # power off between polls. Never persist arbitrary guest serial data.
        code = proc.poll()
        with contextlib.suppress(FileNotFoundError):
            data = read_evidence(folder / "boot.log", 1 << 16)
            if re.search(rb"(?m)^ULRMM_BOOT_OK\r*$", data):
                return "started"
            if disk.login and re.search(rb"(?m)^[^\r\n:]{1,120} login:", data):
                return "started"
        if code:
            raise ValueError(f"QEMU ended with {code}")
        if code is not None:
            return "stopped"
        try:
            stats = next(
                drive["stats"]
                for drive in execute("query-blockstats")
                if drive.get("device") == "point"
            )
            if disk.windows and execute.resets != resets:
                resets, loaded, awake = execute.resets, stats["rd_bytes"], False
            if disk.windows and not awake:
                awake = listens(execute)
        except (OSError, ValueError):
            # the guest may have switched itself off just now
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(5)
                continue
            raise
        now = time.monotonic()
        if disk.windows and execute.panic is not None:
            disk.stop = execute.panic
            storage = disk.stop == INACCESSIBLE_BOOT_DEVICE
            return "storage_driver" if storage else "stop_code"
        if disk.windows and execute.off is not None:
            return "started" if execute.off else "stopped"
        if execute.resets > RESTARTS:
            return "restarts"
        if disk.windows and not awake:
            if stats["rd_bytes"] - loaded >= RECOVERY_ENVIRONMENT:
                image = disk.windows.recovery >= RECOVERY_ENVIRONMENT // 2
                return "recovery" if image else "ram_disk"
        if stats["rd_operations"] >= seen + 20:
            seen, active = stats["rd_operations"], now
        if now - begin >= total:
            return "too_slow"
        if now - active >= idle:
            return "no_signal"
        # one that comes too early or finds the screen off has no effect
        if awake and (now - pressed >= PRESS or pressed < active <= now - QUIET):
            press(folder, execute)
            pressed = now
        time.sleep(POLL)


def attempt(point, folder, disk, timeout, facts):
    """One start of the disk on one controller: (reason, screenshot)."""
    limit = timeout or max(total for _, total in LIMITS.values())
    if facts["firmware"] == "uefi" and (store := firmware_variables(firmware_path())):
        shutil.copyfile(store, folder / "vars.fd")
        drop_root(folder / "vars.fd")
    proc = subprocess.Popen(
        boot_args(disk, facts["firmware"], facts["controller"], limit),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=folder,
        umask=0o077,
        start_new_session=True,
        env=dict(PATH=PATH, HOME=str(folder), TMPDIR=str(folder)),
        **drop_root(folder),
    )
    try:
        with monitor(folder, proc) as execute:
            facts["accelerator"] = "kvm" if execute("query-kvm")["enabled"] else "tcg"
            idle, total = LIMITS["windows" if disk.windows else facts["accelerator"]]
            limits = (idle, timeout or total)
            reason = wait_boot(folder, proc, execute, point, disk, limits)
            shot = execute.shot
            if proc.poll() is None and not (execute.off and shot):
                if reason == "started":
                    # the login screen follows the permission to log in
                    time.sleep(5)
                with contextlib.suppress(ValueError, OSError):
                    shot = qmp_screen(folder, execute) or shot
            return reason, shot
    finally:
        stop(proc)


SERVER_ERROR = "The server could not run this test. Its log names the reason."
FAILED = {
    "no_signal": "The system did not get to the point where it allows logins.",
    "restarts": "The system restarted again and again and did not allow logins.",
    "stopped": "The system switched itself off before it allowed logins.",
}
WINDOWS_ENDS = {
    "started": "Windows started and answered the power button.",
    "no_signal": "Windows did not answer the power button. The screenshot shows how "
    "far it came.",
    "too_slow": "Windows did not answer the power button before the time ran out. "
    "The screenshot shows how far it came.",
    "restarts": "Windows restarted again and again.",
    "stopped": "The system switched itself off, and not because of the power button. "
    "The screenshot shows how far it came.",
    "ram_disk": "The boot manager started a small system from memory instead of "
    "Windows: a waiting feature update or a recovery environment. This may say nothing "
    "about the backup.",
    "storage_driver": "Windows stopped with code 0x7B on every storage controller of "
    "the virtual machine. It starts only with the storage driver of its own hardware, "
    "such as Intel RST or VMD. This says nothing about the backup.",
}


def outcome(result, reason, detail="", **facts):
    """The result of a boot job. The status names are those of older versions."""
    if reason in ("server_error", "interrupted"):
        status = "failed"
    elif reason == "locked":
        status = "locked"
    elif reason in ("missing_tools", "no_kvm", "no_memory", "no_space", "storage"):
        status = "unavailable_host_capability"
    else:
        status = {
            "passed": "boot_verified",
            "failed": "boot_failed",
            "inconclusive": "boot_timeout",
            "not_possible": "not_supported",
        }[result]
    return (
        dict(
            status=status,
            result=result,
            reason=reason,
            detail=detail,
            method="",
            firmware="",
            controller="",
            accelerator="",
            duration_seconds=0,
        )
        | facts
    )


def verify_boot(point, folder, timeout=None):
    """Starts a point in a virtual machine without a network. Every end that says
    something about the point or this server is a result, not an exception."""
    begin = time.monotonic()
    facts = dict(firmware="", controller="", accelerator="")
    shot = None
    try:
        *result, shot = _verify(point, folder, timeout, facts)
    except Ended as e:
        result = e.outcome
    except NotPossible as e:
        result = ("not_possible", e.reason, e.detail)
    except unlock.Locked:
        result = ("not_possible", "locked", "Unlock the key and start a new job.")
    except StoreUnavailable:
        result = ("not_possible", "storage", "The backup storage is not reachable.")
    except blocks.CorruptBlock:
        result = ("failed", "damaged_block", "A block of this point is damaged.")
    except browse.Invalid as e:
        result = ("inconclusive", "server_error", str(e))
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        logger.warning("Start of image %s ended: %s", point.pk, str(e)[:300])
        result = ("inconclusive", "server_error", SERVER_ERROR)
    evidence = outcome(
        *result,
        method=(point.native or {}).get("method") or "",
        duration_seconds=round(time.monotonic() - begin),
        **facts,
    )
    if shot:
        evidence["screenshot"] = shot
    return evidence


def _verify(point, folder, timeout, facts):
    drop_root(folder)
    kind, facts["firmware"] = plan(point)
    if missing := missing_tools(kind, facts["firmware"]):
        raise NotPossible(
            "missing_tools",
            f"Install these packages on the server: {', '.join(missing)}.",
        )
    guest = kind == "windows"
    free = available_memory()
    need = (WINDOWS_MEMORY if guest else MEMORY) + GIB
    if free < need:
        raise NotPossible(
            "no_memory",
            f"The test needs {need / GIB:.0f} GiB of free memory; "
            f"{free / GIB:.1f} GiB are free.",
        )
    with browse.Source(point) as src:
        if kind != "rebuild":
            check_space(folder, 4 * GIB)
            failures = []
            view = SystemDisk(src) if guest else src
            with serve(view, uid=os.geteuid() or 65534, failures=failures) as path:
                disk = Disk(
                    f"nbd+unix:///?socket={path}",
                    view.sector,
                    login=not guest,
                    sure=False,
                    failures=failures,
                    windows=view if guest else None,
                )
                return _start(point, folder, disk, timeout, facts)
        # the restored files, and the disk made of them
        check_space(folder, 2 * src.size + GIB)
        built = rebuild(src, folder)
        disk = Disk(str(folder / "disk.raw"), src.sector, login=False, sure=True)
    if built.get("reason") in ("missing_tools", "method"):
        raise NotPossible(built["reason"], built["detail"])
    if "reason" in built:
        raise Ended("failed", built["reason"], built["detail"])
    # without the marker a login prompt is the only sign
    disk.login = not built["marker"]
    # SELinux may refuse the unit, which has no label
    disk.sure = built["marker"] and not built["enforcing"]
    if built["skipped"]:
        disk.note = (
            f" The test copy lacks {built['skipped']} large extended attributes."
        )
    return _start(point, folder, disk, timeout, facts)


def _start(point, folder, disk, timeout, facts):
    """Tries the controllers in turn: (result, reason, detail, screenshot)."""
    end = None
    for controller in CONTROLLERS:
        if controller == "ahci" and disk.sector != 512:
            continue
        facts["controller"] = controller
        with tempfile.TemporaryDirectory(prefix="vm-", dir=folder) as name:
            reason, shot = attempt(point, Path(name), disk, timeout, facts)
        # a missing driver says less than what another controller showed
        if end is None or reason != "storage_driver":
            end = reason, shot, controller
        if reason in ("started", "too_slow", "stop_code", "recovery", "ram_disk"):
            break
    reason, shot, facts["controller"] = end
    if reason == "stop_code":
        result, detail = "failed", f"Windows stopped with code 0x{disk.stop:X}."
    elif reason == "recovery":
        result = "failed"
        detail = "Windows did not start; its recovery environment did."
    elif disk.windows and reason in WINDOWS_ENDS:
        result = "passed" if reason == "started" else "inconclusive"
        detail = WINDOWS_ENDS[reason]
    elif reason == "started":
        result, detail = "passed", "The system started and allowed logins."
    elif reason == "too_slow":
        result = "inconclusive"
        detail = "The system was still starting when the time ran out."
    elif disk.sure:
        result, detail = "failed", FAILED[reason]
    else:
        result = "inconclusive"
        detail = "The system gave no sign of a start that the server can read."
    return result, reason, detail + disk.note, shot
