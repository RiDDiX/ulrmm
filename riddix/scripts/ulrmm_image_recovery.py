#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Capture or recover a Linux system disk with a ULRMM transfer."""

import argparse
import array
import bisect
import contextlib
import decimal
import errno
import fcntl
import getpass
import gzip
import hashlib
import http.client
import json
import os
import platform
import posixpath
import re
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from pathlib import Path

CHUNK = 4 * 1024 * 1024
NATIVE_CHUNK = 2 * 1024 * 1024
NATIVE_METHOD = "linux-offline-disk-v1"
FILES_METHOD = "linux-files-v1"
RESTORE_ROOT = "/run/ulrmm-restore"
RESTORE_TOOLS = (
    "sfdisk",
    "blockdev",
    "udevadm",
    "lsblk",
    "wipefs",
    "blkid",
    "mount",
    "umount",
    "mkfs.ext4",
    "e2fsck",
    "mkfs.fat",
    "fsck.vfat",
    "mkswap",
)
APPROVED = (
    "agent_id",
    "image_id",
    "network_mode",
    "compression",
    "sha256",
    "raw_sha256",
    "size",
)
UUID_TEXT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
VOLUME_KEY = re.compile(r"root|boot|esp|[sx]-[0-9a-f-]{1,36}")
STREAM_META = (".ulrmm/layout.json", ".ulrmm/index.jsonl.gz", ".ulrmm/report.json")
REGULAR = (tarfile.REGTYPE, tarfile.AREGTYPE)
MEMBER_TYPES = (
    *REGULAR,
    tarfile.DIRTYPE,
    tarfile.SYMTYPE,
    tarfile.LNKTYPE,
    tarfile.CHRTYPE,
    tarfile.BLKTYPE,
    tarfile.FIFOTYPE,
)
GPT_ATTRS = {0: "RequiredPartition", 1: "NoBlockIOProtocol", 2: "LegacyBIOSBootable"}
# The disk head and the partitions without a file system of a point that does
# not boot through UEFI.
BOOT_MAX = 64 << 20
SHA256_TEXT = re.compile("[0-9a-f]{64}")
VSS_METHOD = "windows-vss-volumes-v1"
MSR_TYPE = "e3c9e316-0b5c-4db8-817d-f92df00215ae"
PARTS_PAGE = 2048
KEEPALIVE = 600
SEAL_V2 = b"ulrmm-seal-2\n"
MIB = 1 << 20
BLKZEROOUT = 0x127F
BLKRRPART = 0x125F
ZERO_PAGE = bytes(4096)
BY_ID = Path("/dev/disk/by-id")
# Every transfer request is retried after a network error or a reply from a
# restarting server, up to 62 s in all.
RETRIES = 5
RETRY_STATUS = (502, 503, 504)


class RecoveryError(Exception):
    pass


class ImageIntegrityError(RecoveryError):
    pass


class TransportError(RecoveryError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class BoundHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, interface, **kwargs):
        super().__init__(*args, **kwargs)
        self.interface = interface
        self._create_connection = self.connect_bound

    def connect_bound(self, address, timeout, source_address):
        try:
            result = subprocess.run(
                ["ip", "-json", "-details", "link", "show", "dev", self.interface],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            (link,) = json.loads(result.stdout)
            index = socket.if_nametoindex(self.interface)
            if (
                link["linkinfo"]["info_kind"] != "wireguard"
                or link["ifindex"] != index
                or "UP" not in link["flags"]
            ):
                raise TransportError("Waiting for the configured WireGuard interface")
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            raise TransportError(
                "Waiting for the configured WireGuard interface"
            ) from exc

        # A fresh socket for every request avoids reusing a connection from another route.
        for family, kind, protocol, _, peer in socket.getaddrinfo(
            *address, type=socket.SOCK_STREAM
        ):
            with contextlib.ExitStack() as close:
                sock = close.enter_context(socket.socket(family, kind, protocol))
                sock.settimeout(timeout)
                try:
                    sock.setsockopt(
                        socket.SOL_SOCKET,
                        socket.SO_BINDTODEVICE,
                        self.interface.encode() + b"\0",
                    )
                    if socket.if_nametoindex(self.interface) != index:
                        raise TransportError(
                            "WireGuard interface changed during connection setup"
                        )
                    sock.connect(peer)
                except OSError:
                    continue
                close.pop_all()
                return sock
        raise TransportError(
            "Waiting for a ULRMM connection through the configured WireGuard interface"
        )


class BoundHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, interface, context):
        super().__init__(context=context)
        self.interface = interface

    def https_open(self, req):
        def connect(*args, **kwargs):
            return BoundHTTPSConnection(*args, interface=self.interface, **kwargs)

        return self.do_open(connect, req, context=self._context)


class Transfer:
    def __init__(self, url, token, interface=None, ca_file=None):
        self.url = url
        self.token = token
        context = ssl.create_default_context(cafile=ca_file)
        https = (
            BoundHTTPSHandler(interface, context)
            if interface
            else urllib.request.HTTPSHandler(context=context)
        )
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(), https
        )
        self.last = time.monotonic()

    def keepalive(self, parts):
        """Renew a restore grant during long local work: the server extends it an
        hour per request, so after 10 quiet minutes ask for an empty part page."""
        last = self.last
        if time.monotonic() - last > KEEPALIVE:
            indices = parts[0]
            try:
                self.request(
                    "GET", f"parts/list/?after={indices[-1] if indices else -1}"
                )
            except (OSError, http.client.HTTPException, RecoveryError):
                # local work needs no server; the next real request reports a dead grant
                self.last = last

    def request(
        self, method, endpoint="", payload=None, limit=64 * 1024, committed=None
    ):
        self.last = time.monotonic()
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept-Encoding": "identity",
        }
        if isinstance(payload, dict):
            payload = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        elif payload is not None:
            headers["Content-Type"] = "application/octet-stream"
        req = urllib.request.Request(
            self.url + endpoint, payload, headers, method=method
        )
        for attempt in range(RETRIES + 1):
            if attempt:
                time.sleep(2**attempt)
            try:
                with self.opener.open(req, timeout=60) as response:
                    if response.status not in (200, 201, 202, 204, 206):
                        raise RecoveryError(f"{method} returned HTTP {response.status}")
                    body = response.read(limit + 1)
                    # http.client returns a body cut off by a dropped link without error.
                    size = response.headers.get("Content-Length")
                    if size and len(body) < min(int(size), limit + 1):
                        raise http.client.IncompleteRead(body)
                break
            except urllib.error.HTTPError as exc:
                # A conflict after a lost reply: the earlier attempt committed the chunk.
                if (
                    attempt
                    and exc.code == 409
                    and committed is not None
                    and json.loads(self.request("GET")).get("offset") == committed
                ):
                    return b""
                if exc.code not in RETRY_STATUS or attempt == RETRIES:
                    raise RecoveryError(
                        f"{method} returned HTTP {exc.code}. Check the transfer status in ULRMM."
                    ) from exc
            except (OSError, http.client.HTTPException, TransportError):
                if attempt == RETRIES:
                    raise
        if len(body) > limit:
            raise RecoveryError("Server response exceeds the transfer limit")
        return body


def parse_transfer_url(url):
    parts = urllib.parse.urlsplit(url)
    prefix, sep, transfer_id = parts.path.rstrip("/").rpartition("/")
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or not sep
        or not prefix.endswith("/imaging/transfers")
        or not parts.path.endswith("/")
    ):
        raise RecoveryError("Use the HTTPS transfer URL displayed in ULRMM")
    try:
        return str(uuid.UUID(transfer_id))
    except ValueError as exc:
        raise RecoveryError("Invalid transfer ID") from exc


def recovery_environment():
    if platform.system() != "Linux" or os.geteuid() != 0:
        raise RecoveryError(
            "Boot a dedicated Linux recovery environment and run as root"
        )
    if "ulrmm.recovery=1" not in Path("/proc/cmdline").read_text().split():
        raise RecoveryError(
            "Boot the recovery environment with kernel parameter ulrmm.recovery=1"
        )
    architecture = platform.machine()
    if architecture != "x86_64":
        raise RecoveryError("Recovery currently supports x86_64 Linux systems")
    try:
        device_uuid = uuid.UUID(
            Path("/sys/class/dmi/id/product_uuid").read_text().strip()
        )
    except (OSError, ValueError) as exc:
        raise RecoveryError(
            "A valid local DMI product UUID is required to pair the recovery transfer"
        ) from exc
    if device_uuid.int in (0, (1 << 128) - 1):
        raise RecoveryError(
            "A valid local DMI product UUID is required to pair the recovery transfer"
        )
    mode = "uefi" if Path("/sys/firmware/efi").is_dir() else "bios"
    return {
        "architecture": architecture,
        "boot_mode": mode,
        "device_uuid": str(device_uuid),
    }


@contextlib.contextmanager
def open_disk(disk_id, writable=False):
    if not re.fullmatch(r"(?:ata|nvme|scsi|usb|virtio|wwn)-[A-Za-z0-9_.:+-]+", disk_id):
        raise RecoveryError("Select a whole disk by its stable /dev/disk/by-id name")
    disk = BY_ID / disk_id
    device = disk.resolve(strict=True)
    selected = device.stat()
    if not stat.S_ISBLK(selected.st_mode):
        raise RecoveryError("Selected path is not a block device")
    sysfs = Path(
        f"/sys/dev/block/{os.major(selected.st_rdev)}:{os.minor(selected.st_rdev)}"
    )
    if (
        not sysfs.exists()
        or (sysfs / "partition").exists()
        or any((sysfs / "slaves").iterdir())
    ):
        raise RecoveryError("Select a whole physical or virtual disk")
    flags = os.O_RDWR if writable else os.O_RDONLY
    # A Linux exclusive block open also excludes mounted/claimed partitions.
    fd = os.open(device, flags | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r+b" if writable else "rb", buffering=0) as stream:
        actual = os.fstat(fd)
        if (
            actual.st_rdev != selected.st_rdev
            or not stat.S_ISBLK(actual.st_mode)
            or disk.resolve(strict=True) != device
            or disk.stat().st_rdev != actual.st_rdev
        ):
            raise RecoveryError("Selected disk changed while opening it")
        # Determine geometry from the opened descriptor so it matches the disk used for I/O.
        size_request = 0x80001272 | struct.calcsize("@L") << 16  # BLKGETSIZE64
        size = struct.unpack("=Q", fcntl.ioctl(fd, size_request, bytes(8)))[0]
        sector = struct.unpack("=I", fcntl.ioctl(fd, 0x1268, bytes(4)))[0]  # BLKSSZGET
        if sector not in (512, 4096) or not size or size % sector:
            raise RecoveryError("Unsupported disk geometry")
        if writable and fcntl.ioctl(fd, 0x125E, bytes(4)) != bytes(4):  # BLKROGET
            raise RecoveryError("Restore target is read-only")
        yield stream, {"disk_id": disk_id, "raw_size": size, "sector_size": sector}


def inspect(*command):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
            check=True,
            env=os.environ | {"LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RecoveryError(
            f"Could not inspect the offline system with {command[0]}"
        ) from exc
    return result.stdout


def verify_source(device, boot_mode, *, require_gpt=False):
    devices = json.loads(
        inspect(
            "lsblk",
            "--json",
            "--paths",
            "--output",
            "NAME,TYPE,FSTYPE,UUID,PARTUUID,PARTTYPE,PTTYPE,LABEL,PARTLABEL",
            device,
        )
    )["blockdevices"]
    if (
        len(devices) != 1
        or devices[0]["type"] != "disk"
        or devices[0]["fstype"]
        or devices[0]["pttype"] not in (("gpt",) if require_gpt else ("dos", "gpt"))
    ):
        raise RecoveryError("Recovery supports a single partitioned Linux system disk")
    partitions = devices[0].get("children", [])
    supported = (None, "ext4", "vfat", "swap")
    if any(
        p["type"] != "part" or p.get("children") or p["fstype"] not in supported
        for p in partitions
    ):
        raise RecoveryError(
            "Recovery source contains unsupported storage, encryption or volume management"
        )
    sources = {}
    candidates = []
    for part in partitions:
        for field, prefix in (
            ("uuid", "UUID="),
            ("partuuid", "PARTUUID="),
            ("label", "LABEL="),
            ("partlabel", "PARTLABEL="),
        ):
            if part.get(field):
                # Only UUIDs are case-insensitive, labels are not.
                key = prefix + (
                    part[field].lower()
                    if field in ("uuid", "partuuid")
                    else part[field]
                )
                if key in sources and field in ("uuid", "partuuid"):
                    raise RecoveryError(
                        "Recovery source has ambiguous partition identities"
                    )
                # A label several partitions share is refused only where fstab uses it.
                sources[key] = None if key in sources else part
        if part["fstype"] != "ext4":
            continue
        path = part["name"]
        header = inspect("dumpe2fs", "-h", path)
        if (
            not re.search(r"^Filesystem state:\s+clean$", header, re.MULTILINE)
            or "needs_recovery" in header
        ):
            raise RecoveryError("An ext4 partition was not shut down cleanly")
        release = inspect("debugfs", "-R", "cat /usr/lib/os-release", path)
        if not release:
            release = inspect("debugfs", "-R", "cat /etc/os-release", path)
        if re.search(r"^ID=", release, re.MULTILINE):
            candidates.append(part)
    if len(candidates) != 1:
        raise RecoveryError(
            "Could not identify exactly one Linux system partition on this disk"
        )
    root = candidates[0]
    fstab = inspect("debugfs", "-R", "cat /etc/fstab", root["name"])
    mounts = {}
    excluded = {}
    for line in fstab.splitlines():
        fields = line.partition("#")[0].split()
        if not fields:
            continue
        if len(fields) < 4:
            raise RecoveryError("Linux system has an unsupported fstab entry")
        source, mount, filesystem, options = fields[:4]
        # mount and systemd clean the path, so "/boot/" is /boot
        if mount.startswith("/"):
            mount = "/" + os.path.normpath(mount).lstrip("/")
        required = mount in ("/", "/boot", "/boot/efi", "/efi")
        if filesystem in ("proc", "sysfs", "devpts", "tmpfs") and source in (
            filesystem,
            "none",
        ):
            continue
        # Boot skips noauto entries unless systemd automounts them, and a swap file
        # lives on a file system checked here.
        opts = options.split(",")
        if ("noauto" in opts and "x-systemd.automount" not in opts) or (
            filesystem == "swap"
            and source.startswith("/")
            and not source.startswith("/dev/")
        ):
            continue
        # bind mounts and pseudo file systems hold no disk of their own, and a
        # by-* link to a partition of this disk is in the image
        if not required and (
            "bind" in opts
            or "rbind" in opts
            or not any(c in source for c in "/=")
            or (
                source.startswith("/dev/disk/by-")
                and os.path.realpath(source) in {p["name"] for p in partitions}
            )
        ):
            continue
        key = fstab_key(source)
        # Storage off this disk is not in the image and not needed to boot it.
        # Kernel names of this disk's partitions differ in recovery, so they are
        # listed here although the agent refuses them on the running system.
        if key not in sources and not required:
            point = "swap" if filesystem == "swap" else mount
            excluded.setdefault(point, fields[0])
            continue
        part = sources.get(key)
        if part is None or filesystem != part["fstype"] or mount in mounts:
            raise RecoveryError(
                "Linux fstab references storage outside the supported source disk or file systems"
            )
        if filesystem != "swap":
            mounts[mount] = part
    if mounts.get("/") != root:
        raise RecoveryError(
            "Linux fstab does not identify the selected ext4 root partition"
        )
    if "/boot" in mounts and mounts["/boot"]["fstype"] != "ext4":
        raise RecoveryError("A separate /boot must use ext4 on the selected disk")
    if boot_mode == "uefi":
        esp = mounts.get("/boot/efi") or mounts.get("/efi", {})
        if esp.get("fstype") != "vfat" or esp.get("parttype") not in (
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
            "0xef",
        ):
            raise RecoveryError(
                "UEFI capture requires the EFI system partition on the selected disk in fstab"
            )
    return [f"{point} ({source})" for point, source in excluded.items()]


def fstab_key(source):
    kind, sep, value = source.removeprefix("/dev/disk/by-").partition("/")
    if source.startswith("/dev/disk/by-") and sep:
        source = f"{kind.upper()}={value}"
    prefix, sep, value = source.partition("=")
    return prefix + sep + (value.lower() if prefix.endswith("UUID") else value)


def read_chunks(stream, size):
    remaining = size
    while remaining:
        try:
            block = stream.read(min(CHUNK, remaining))
        except OSError as exc:
            raise RecoveryError("Could not read the entire disk or image") from exc
        if not block:
            raise RecoveryError("Disk or image ended before the declared size")
        remaining -= len(block)
        yield block


class Upload:
    def __init__(self, transfer, resume):
        self.transfer = transfer
        self.resume = resume
        self.offset = 0
        self.pending = bytearray()
        self.digest = hashlib.sha256()
        self.failed = False

    def write(self, data):
        if self.failed:
            return len(data)
        self.digest.update(data)
        self.pending.extend(data)
        while len(self.pending) >= CHUNK:
            self.send(CHUNK)
        return len(data)

    def send(self, length):
        next_offset = self.offset + length
        # shortcut: bytes regenerated below the committed offset are dropped
        # unchecked, so a capture resumed with another zlib build fails only the
        # server's final verification; compare the committed tail first if that
        # case shows up in practice.
        if self.resume < next_offset:
            start = max(self.resume - self.offset, 0)
            offset = self.offset + start
            try:
                self.transfer.request(
                    "PUT",
                    f"data/?offset={offset}",
                    bytes(self.pending[start:length]),
                    committed=next_offset,
                )
            except (RecoveryError, OSError, http.client.HTTPException):
                self.failed = True
                raise
        del self.pending[:length]
        self.offset = next_offset

    def complete(self, raw_sha256):
        # The server refuses an empty chunk, and a stream of whole chunks has none left.
        if self.pending:
            self.send(len(self.pending))
        if self.offset < self.resume:
            raise RecoveryError(
                "The recorded upload offset exceeds the local image size"
            )
        self.transfer.request(
            "POST",
            "complete/",
            {
                "size": self.offset,
                "sha256": self.digest.hexdigest(),
                "raw_sha256": raw_sha256,
            },
        )


def capture(transfer, manifest, disk, geometry):
    transfer.request("POST", "manifest/", geometry)
    resume = manifest["offset"]
    if type(resume) is not int or resume < 0:
        raise RecoveryError("Invalid upload offset")
    upload = Upload(transfer, resume)
    raw_hash = hashlib.sha256()
    compression = manifest["compression"]
    if compression == "gzip":
        encoder = gzip.GzipFile(
            filename="",
            fileobj=upload,
            mode="wb",
            compresslevel=manifest["compression_level"],
            mtime=0,
        )
    elif compression == "none":
        encoder = contextlib.nullcontext(upload)
    else:
        raise RecoveryError("Unsupported image compression")
    with encoder as output:
        for data in read_chunks(disk, geometry["raw_size"]):
            raw_hash.update(data)
            output.write(data)
    upload.complete(raw_hash.hexdigest())


def verify_target(manifest, geometry):
    for field, value in geometry.items():
        if manifest[field] != value:
            raise RecoveryError(
                f"Restore target {field} does not match the approved image"
            )


def disk_restore_manifest(manifest):
    native = manifest.get("native")
    if not native:
        return manifest
    if (
        native["method"] != NATIVE_METHOD
        or manifest["compression"] != "none"
        or native["size"] != manifest["raw_size"]
    ):
        raise RecoveryError("The selected image is not a native Linux disk image")
    return manifest | {
        "sha256": manifest["raw_sha256"],
        "architecture": "x86_64",
        "sector_size": native["sector_size"],
        "boot_mode": native["boot_mode"],
    }


def stage_restore(transfer, manifest, raw, directory):
    total = manifest["size"]
    raw_size = manifest["raw_size"]
    if (
        type(total) is not int
        or total <= 0
        or type(raw_size) is not int
        or raw_size <= 0
    ):
        raise RecoveryError("Invalid image size")
    for key in ("sha256", "raw_sha256"):
        if not isinstance(manifest[key], str) or not re.fullmatch(
            "[a-f0-9]{64}", manifest[key]
        ):
            raise RecoveryError("Invalid image checksum")
    compression = manifest["compression"]
    if (
        compression not in ("none", "gzip")
        or compression == "none"
        and total != raw_size
    ):
        raise RecoveryError("Unsupported compression or image size")
    storage = os.fstatvfs(raw.fileno())
    required = total + raw_size if compression == "gzip" else raw_size
    if storage.f_bavail * storage.f_frsize < required:
        raise RecoveryError("Insufficient free staging space for image verification")
    with (
        tempfile.TemporaryFile(dir=directory)
        if compression == "gzip"
        else contextlib.nullcontext(raw)
    ) as stored:
        digest = hashlib.sha256()
        chunk_size = NATIVE_CHUNK if manifest.get("native") else CHUNK
        for offset in range(0, total, chunk_size):
            expected = min(chunk_size, total - offset)
            chunk = transfer.request("GET", f"data/?offset={offset}", limit=expected)
            if len(chunk) != expected:
                raise ImageIntegrityError("Server returned an incomplete image chunk")
            stored.write(chunk)
            digest.update(chunk)
        if digest.hexdigest() != manifest["sha256"]:
            raise ImageIntegrityError(
                "Stored image SHA-256 does not match the approval"
            )
        stored.seek(0)
        if compression == "gzip":
            digest = hashlib.sha256()
            with gzip.GzipFile(fileobj=stored) as decoder:
                for chunk in read_chunks(decoder, raw_size):
                    raw.write(chunk)
                    digest.update(chunk)
                if decoder.read(1):
                    raise ImageIntegrityError("Image expands beyond its declared size")
        if digest.hexdigest() != manifest["raw_sha256"]:
            raise ImageIntegrityError(
                "Raw disk image SHA-256 does not match the approval"
            )
    raw.flush()
    raw.seek(0)


def restore(transfer, manifest, args, host, verify, confirm):
    manifest = disk_restore_manifest(manifest)
    with verify(args.disk_id) as (_, geometry):
        verify_target(manifest, geometry | host)
    with tempfile.TemporaryFile(dir=args.staging_dir) as raw:
        try:
            stage_restore(transfer, manifest, raw, args.staging_dir)
        except (ImageIntegrityError, gzip.BadGzipFile, EOFError, zlib.error):
            # A client report requests an independent check of the server's copy.
            with contextlib.suppress(RecoveryError, OSError, http.client.HTTPException):
                transfer.request("POST", "integrity-failed/", {})
            raise
        if not confirm():
            raise RecoveryError("Restore confirmation does not match")
        current = disk_restore_manifest(json.loads(transfer.request("GET")))
        if any(current[field] != manifest[field] for field in APPROVED):
            raise RecoveryError("Restore approval changed during verification")
        with verify(args.disk_id, writable=True) as (disk, geometry):
            verify_target(manifest, geometry | host)
            verify_target(current, geometry | host)
            for chunk in read_chunks(raw, geometry["raw_size"]):
                if disk.write(chunk) != len(chunk):
                    raise RecoveryError("Short write while restoring the disk")
            os.fsync(disk.fileno())
            os.posix_fadvise(disk.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
            disk.seek(0)
            digest = hashlib.sha256()
            for chunk in read_chunks(disk, geometry["raw_size"]):
                digest.update(chunk)
            if digest.hexdigest() != manifest["raw_sha256"]:
                raise RecoveryError(
                    "Restored disk failed SHA-256 readback verification"
                )
        try:
            transfer.request(
                "POST", "complete/", {"raw_sha256": manifest["raw_sha256"]}
            )
        except (RecoveryError, OSError, http.client.HTTPException) as exc:
            raise RecoveryError(
                f"Disk readback verified, but ULRMM could not record completion. {exc}"
            ) from exc


def run(*command, stdin=None):
    try:
        result = subprocess.run(
            command,
            input=stdin,
            capture_output=True,
            text=True,
            errors="replace",
            check=True,
            env=os.environ | {"LC_ALL": "C"},
        )
    except subprocess.CalledProcessError as exc:
        lines = (exc.stderr or exc.stdout or "").strip().splitlines()
        detail = lines[-1] if lines else f"exit status {exc.returncode}"
        raise RecoveryError(f"{command[0]} failed: {detail}") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise RecoveryError(f"Could not run {command[0]}") from exc
    return result.stdout


class BlockReader:
    """The point stream, fetched block by block, with its block-list digest.

    With the part map of a sparse point, a block without a part is zeros made
    here and a fetched block must carry its listed id. So is a block wholly
    inside skip, the data range of a member that is read through."""

    def __init__(self, transfer, size, parts=None):
        self.transfer = transfer
        self.size = size
        self.offset = 0
        self.block = b""
        self.position = 0
        self.digest = hashlib.sha256()
        self.parts = parts
        self.skip = (0, 0)

    def fetch(self):
        expected = min(NATIVE_CHUNK, self.size - self.offset)
        known = None
        if self.parts is not None:
            known = part_id(self.parts, self.offset // NATIVE_CHUNK)
            start, end = self.skip
            if known is None or start <= self.offset and self.offset + expected <= end:
                self.transfer.keepalive(self.parts)
                self.offset += expected
                return bytes(expected)
        try:
            block = self.transfer.request(
                "GET", f"data/?offset={self.offset}", limit=expected
            )
        except RecoveryError as exc:
            if getattr(exc.__cause__, "code", None) == 409:
                raise ImageIntegrityError("A block of this point is damaged") from exc
            raise
        if len(block) != expected:
            raise ImageIntegrityError("Server returned an incomplete image chunk")
        block_id = hashlib.sha256(block).digest()
        if known is not None and block_id != known:
            raise ImageIntegrityError("A block of this point is damaged")
        self.digest.update(block_id)
        self.offset += expected
        return block

    def read(self, size=-1):
        if self.position == len(self.block):
            if self.offset == self.size:
                return b""
            self.block, self.position = self.fetch(), 0
        end = len(self.block) if size < 0 else self.position + size
        data = self.block[self.position : end]
        self.position += len(data)
        return data

    def drain(self):
        while self.offset < self.size:
            self.fetch()


def blank_target(verify, disk_id, native):
    with verify(disk_id) as (disk, geometry):
        if geometry["sector_size"] != native["sector_size"]:
            raise RecoveryError("Restore target sector size differs from the source.")
        if geometry["raw_size"] < native["min_target_size"]:
            raise RecoveryError(
                "Restore target is smaller than the recorded partitions."
            )
        device = os.readlink(f"/proc/self/fd/{disk.fileno()}")
        (target,) = json.loads(
            run("lsblk", "--json", "--paths", "--output", "NAME", device)
        )["blockdevices"]
        probe = subprocess.run(["blkid", "-p", device], capture_output=True)
        if (
            target.get("children")
            or run("wipefs", "--no-act", device).strip()
            or probe.returncode != 2
        ):
            raise RecoveryError(
                "Restore target is not blank. Wipe it first with: "
                f"wipefs -a /dev/disk/by-id/{disk_id}"
            )
    return device, geometry


def safe_path(path):
    return isinstance(path, str) and all(
        part not in ("", ".", "..") and "\0" not in part for part in path.split("/")
    )


def check_layout(layout, native):
    def need(condition):
        if not condition:
            raise ValueError

    def number(value):
        need(type(value) is int and 0 < value < 2**63)
        return value

    uefi = layout["format"] == 1
    disk = layout["disk"]
    dos = not uefi and disk["pttype"] == "dos"
    need(
        disk["pttype"] in (("gpt",) if uefi else ("gpt", "dos"))
        and disk["sector_size"] == native["sector_size"]
        and isinstance(disk["id"], str)
        and disk["id"]
        and (
            re.fullmatch("[0-9a-f]{8}", disk["ptuuid"])
            if dos
            else UUID_TEXT.fullmatch(disk["ptuuid"])
        )
    )
    parts = {}
    for part in disk["partitions"]:
        number(part["start"])
        number(part["size"])
        need(
            number(part["number"]) <= (4 if dos else 128)
            and part["number"] not in parts
        )
        if dos:
            # primary partitions only: no extended container
            need(
                re.fullmatch("0x[0-9a-f]{1,2}", part["type"])
                and part["type"] not in ("0x5", "0xf", "0x85")
                and part["uuid"] == f"{disk['ptuuid']}-{part['number']:02x}"
                and part["attrs"] in ("0x0", "0x80")
            )
        else:
            need(
                UUID_TEXT.fullmatch(part["type"]) and UUID_TEXT.fullmatch(part["uuid"])
            )
        need(isinstance(part["name"], str))
        # sfdisk script syntax: no quote, backslash or control character; GPT
        # names hold 36 UTF-16 units
        name = part["name"]
        if (
            '"' in name
            or "\\" in name
            or not name.isprintable()
            or len(name.encode("utf-16-le")) > 72
        ):
            print(
                f"Partition {part['number']} is restored without its name "
                f"{part['name'][:40]!r}."
            )
            part["name"] = ""
        need(re.fullmatch(r"0x[0-9a-f]{1,16}", part["attrs"]))
        parts[part["number"]] = part
    need(parts)
    keys, used, restored = set(), set(), {}
    for item in layout["filesystems"]:
        need(VOLUME_KEY.fullmatch(item["key"]) and item["key"] not in keys)
        keys.add(item["key"])
        if item["disk"] != disk["id"]:
            continue
        need(item["partition"] in parts and item["partition"] not in used)
        need(isinstance(item["label"], str) and item["mount"].startswith("/"))
        used.add(item["partition"])
        if item["fs"] == "ext4":
            ext4 = item["ext4"]
            number(ext4["inode_count"])
            need(
                UUID_TEXT.fullmatch(item["uuid"])
                and ext4["block_size"] in (1024, 2048, 4096)
                and ext4["inode_size"] in (128, 256, 512, 1024)
                and isinstance(ext4["features"], list)
                and all(re.fullmatch("[a-z0-9_]+", f) for f in ext4["features"])
            )
        else:
            need(
                item["fs"] == "vfat"
                and isinstance(item["uuid"], str)
                and item["vfat"]["fat_bits"] in (12, 16, 32)
                and re.fullmatch("[0-9a-f]{8}", item["vfat"]["volume_id"])
            )
        restored[item["key"]] = item
    for swap in layout["swap"]:
        need(swap["partition"] in parts and swap["partition"] not in used)
        need(not swap["uuid"] or UUID_TEXT.fullmatch(swap["uuid"]))
        need(isinstance(swap["label"], str))
        used.add(swap["partition"])
    need(restored.get("root", {}).get("fs") == "ext4")
    need(not uefi or restored.get("esp", {}).get("fs") == "vfat")
    for swap in layout["swap_files"]:
        need(swap["key"] in restored and restored[swap["key"]]["fs"] == "ext4")
        need(safe_path(swap["path"]) and number(swap["size"]))
        need(not swap["uuid"] or UUID_TEXT.fullmatch(swap["uuid"]))
        need(isinstance(swap["label"], str))
    if not uefi:
        boot, sector = layout["boot"], disk["sector_size"]
        head = boot["head"]
        # the head ends where the first partition starts
        start = min(part["start"] for part in parts.values())
        need(
            number(head["size"]) == start * sector
            and SHA256_TEXT.fullmatch(head["sha256"])
        )
        total = head["size"]
        for raw in boot["raw"]:
            need(raw["partition"] in parts and raw["partition"] not in used)
            used.add(raw["partition"])
            size = parts[raw["partition"]]["size"] * sector
            need(number(raw["size"]) == size and SHA256_TEXT.fullmatch(raw["sha256"]))
            total += size
        need(total <= BOOT_MAX and isinstance(boot["loader"], str))
        need(type(boot["pmbr_active"]) is bool and not (dos and boot["pmbr_active"]))
        if not dos:
            first = boot["first_lba"]
            need(
                type(first) is int
                and 2 * sector + 16384 <= first * sector <= head["size"]
            )
    return list(restored.values())


def files_layout(tar, native, host):
    first = tar.next()
    if (
        first is None
        or first.name != STREAM_META[0]
        or first.type not in REGULAR
        or first.size > 4 << 20
    ):
        raise RecoveryError("The point stream does not start with its layout")
    layout = json.loads(tar.extractfile(first).read())
    tar.members.clear()
    # format 2: a point that boots through BIOS or device-tree firmware
    if (
        not isinstance(layout, dict)
        or layout.get("format") not in (1, 2)
        or layout.get("method") != FILES_METHOD
    ):
        raise RecoveryError(
            "The point layout has an unsupported format. "
            "Use current ULRMM recovery media."
        )
    mode = layout.get("boot_mode")
    if mode != native.get("boot_mode") or mode not in (
        ("uefi",) if layout["format"] == 1 else ("bios", "firmware")
    ):
        raise RecoveryError("The point layout is invalid")
    # only the EFI loader depends on the architecture
    if mode == "uefi" and layout.get("arch") != host["architecture"]:
        raise RecoveryError(
            f"The point was captured on {str(layout.get('arch'))[:32]}. "
            "Boot recovery media for that architecture."
        )
    try:
        return layout, check_layout(layout, native)
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise RecoveryError("The point layout is invalid") from exc


def boot_members(tar, layout):
    """Read the boot area members that follow a format 2 layout and check them."""
    if layout["format"] == 1:
        return None
    boot = layout["boot"]
    wanted = [(".ulrmm/boot/head.bin", boot["head"])]
    wanted += [(f".ulrmm/boot/part-{raw['partition']}.bin", raw) for raw in boot["raw"]]
    found = []
    for name, item in wanted:
        member = tar.next()
        tar.members.clear()
        if (
            member is None
            or member.name != name
            or member.type not in REGULAR
            or member.size != item["size"]
        ):
            raise RecoveryError("The point stream does not hold its boot area")
        data = tar.extractfile(member).read()
        if hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise RecoveryError("The boot area in the point does not match its layout")
        found.append(data)
    return {
        "head": found[0],
        "raw": {raw["partition"]: data for raw, data in zip(boot["raw"], found[1:])},
    }


def ext4_options(item):
    ext4 = item["ext4"]
    return [
        "-U",
        item["uuid"],
        "-b",
        str(ext4["block_size"]),
        "-I",
        str(ext4["inode_size"]),
        "-N",
        str(ext4["inode_count"]),
        "-O",
        ",".join(["none", *ext4["features"]]),
    ]


def identity_options(item):
    return [
        *(("-U", item["uuid"]) if item["uuid"] else ()),
        *(("-L", item["label"]) if item["label"] else ()),
    ]


def gpt_attrs(value):
    bits = int(value, 16)
    return " ".join(
        GPT_ATTRS.get(bit, f"GUID:{bit}")
        for bit in (*range(3), *range(48, 64))
        if bits >> bit & 1
    )


def partition_script(device, layout):
    """The input for sfdisk that writes the recorded partition table."""
    disk = layout["disk"]
    separator = "p" if device[-1].isdigit() else ""
    dos = disk["pttype"] == "dos"
    if dos:
        script = ["label: dos", f"label-id: 0x{disk['ptuuid']}", "unit: sectors"]
    else:
        script = ["label: gpt", f"label-id: {disk['ptuuid']}", "unit: sectors"]
    if layout["format"] == 2 and not dos:
        # sfdisk otherwise starts at 2048 and refuses a boot loader partition below it
        script.append(f"first-lba: {layout['boot']['first_lba']}")
    for part in disk["partitions"]:
        line = (
            f"{device}{separator}{part['number']} : start={part['start']}, "
            f"size={part['size']}, "
        )
        if dos:
            bootable = ", bootable" if part["attrs"] == "0x80" else ""
            script.append(line + f"type={part['type'][2:]}" + bootable)
            continue
        line += f'type={part["type"]}, uuid={part["uuid"]}, name="{part["name"]}"'
        attrs = gpt_attrs(part["attrs"])
        script.append(line + (f', attrs="{attrs}"' if attrs else ""))
    return "\n".join(script) + "\n"


def partition(device, layout):
    run(
        "sfdisk",
        "--lock",
        "--no-reread",
        "--wipe",
        "never",
        device,
        stdin=partition_script(device, layout),
    )
    run("blockdev", "--rereadpt", device)
    run("udevadm", "settle")
    # by-partuuid may name the original disk, which carries the same ids; the
    # PARTN column is missing before util-linux 2.39
    (target,) = json.loads(
        run("lsblk", "--json", "--paths", "--output", "NAME,PARTUUID", device)
    )["blockdevices"]
    separator = "p" if device[-1].isdigit() else ""
    nodes = {}
    for part in layout["disk"]["partitions"]:
        found = [
            child["name"]
            for child in target.get("children", [])
            if child["name"] == f"{device}{separator}{part['number']}"
            and (child.get("partuuid") or "").lower() == part["uuid"]
        ]
        if len(found) != 1:
            raise RecoveryError("The new partitions did not appear on the target")
        nodes[part["number"]] = found[0]
    return nodes


def boot_pieces(layout, head):
    """The parts of the recorded disk head that belong around the new table."""
    sector = layout["disk"]["sector_size"]
    # the new table stays: MBR entries from byte 440, and for GPT header and entries
    keep = 2 * sector + 16384 if layout["disk"]["pttype"] == "gpt" else 512
    pieces = [(0, head[:440]), (keep, head[keep:])]
    if layout["boot"]["pmbr_active"]:
        pieces.append((446, b"\x80"))
    return pieces


def write_boot(device, layout, boot, nodes):
    """Write the recorded boot area around the new partition table and read it back."""
    writes = {nodes[number]: [(0, data)] for number, data in boot["raw"].items()}
    # the whole disk last: closing it makes udev re-read the table and drop the nodes
    writes[device] = boot_pieces(layout, boot["head"])
    for path, pieces in writes.items():
        fd = os.open(path, os.O_RDWR | os.O_EXCL | os.O_CLOEXEC)
        try:
            for offset, data in pieces:
                if os.pwrite(fd, data, offset) != len(data):
                    raise RecoveryError("Short write while restoring the boot area")
            os.fsync(fd)
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            if any(os.pread(fd, len(data), offset) != data for offset, data in pieces):
                raise RecoveryError("The restored boot area failed its readback check")
        finally:
            os.close(fd)
    run("udevadm", "settle")


def member_path(name, keys, roots):
    parts = name.split(b"/")
    if (
        b"\0" in name
        or len(parts) < 2
        or parts[0] != b"v"
        or parts[1] not in keys
        or any(part in (b"", b".", b"..") for part in parts[2:])
    ):
        raise RecoveryError(
            "The point stream holds an unsafe member name: "
            + name.decode("utf-8", "replace")[:300]
        )
    if parts[1] not in roots:
        return parts[1], None, None
    root, fs = roots[parts[1]]
    return parts[1], b"/".join([root, *parts[2:]]), fs


def metadata(member):
    try:
        mtime = decimal.Decimal(member.pax_headers.get("mtime", member.mtime))
        nanoseconds = int(mtime.scaleb(9))
    except (ArithmeticError, ValueError) as exc:
        raise RecoveryError("The point stream holds an invalid file time") from exc
    xattrs = {
        key.removeprefix("SCHILY.xattr."): value.encode("utf-8", "surrogateescape")
        for key, value in member.pax_headers.items()
        if key.startswith("SCHILY.xattr.")
    }
    return member.uid, member.gid, member.mode & 0o7777, nanoseconds, xattrs


def apply_metadata(path, fs, meta, chmod=True):
    uid, gid, mode, nanoseconds, xattrs = meta
    if fs != "vfat":
        os.chown(path, uid, gid, follow_symlinks=False)
        if chmod:
            os.chmod(path, mode)
        for name, value in xattrs.items():
            os.setxattr(path, name, value, follow_symlinks=False)
    os.utime(path, ns=(nanoseconds, nanoseconds), follow_symlinks=False)


def write_file(tar, member, path, previous):
    flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    if not previous:
        flags |= os.O_CREAT | os.O_EXCL
    with open(os.open(path, flags, 0o600), "wb") as output:
        info = os.fstat(output.fileno())
        if previous and previous != (info.st_dev, info.st_ino):
            raise RecoveryError("A re-appended file names another restored file")
        output.truncate(0)
        source = tar.extractfile(member)
        while chunk := source.read(1 << 20):
            for start in range(0, len(chunk), len(ZERO_PAGE)):
                page = chunk[start : start + len(ZERO_PAGE)]
                if page == ZERO_PAGE[: len(page)]:
                    output.seek(len(page), os.SEEK_CUR)
                else:
                    output.write(page)
        output.truncate(member.size)
    return info.st_dev, info.st_ino


def extract(tar, keys, roots):
    # Symlinks come last, so no write below a restore root follows one.
    files, symlinks, directories = {}, [], []
    while (member := tar.next()) is not None:
        tar.members.clear()
        if member.name in STREAM_META:
            continue
        name = member.name.encode("utf-8", "surrogateescape")
        key, path, fs = member_path(name, keys, roots)
        if member.type not in MEMBER_TYPES or (
            fs == "vfat" and member.type not in (*REGULAR, tarfile.DIRTYPE)
        ):
            raise RecoveryError(
                "The point stream holds an unsupported member: "
                + name.decode("utf-8", "replace")[:300]
            )
        if path is None:
            continue
        meta = metadata(member)
        if member.isdir():
            os.makedirs(path, exist_ok=True)
            directories.append((path, fs, meta))
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if member.issym():
            target = member.linkname.encode("utf-8", "surrogateescape")
            symlinks.append((path, target, fs, meta))
        elif member.islnk():
            link = member.linkname.encode("utf-8", "surrogateescape")
            if files.get(link, (None,))[0] != key:
                raise RecoveryError(
                    "The point stream holds a hard link to a file it has not restored"
                )
            os.link(member_path(link, keys, roots)[1], path, follow_symlinks=False)
        else:
            if member.type in REGULAR:
                previous = files.get(name, (None,))[1:]
                files[name] = (key, *write_file(tar, member, path, previous))
            elif member.isfifo():
                os.mkfifo(path, 0o600)
            else:
                kind = stat.S_IFCHR if member.ischr() else stat.S_IFBLK
                device = os.makedev(member.devmajor, member.devminor)
                os.mknod(path, 0o600 | kind, device)
            apply_metadata(path, fs, meta)
    for path, target, fs, meta in symlinks:
        os.symlink(target, path)
        apply_metadata(path, fs, meta, chmod=False)
    for path, fs, meta in sorted(directories, key=lambda d: -d[0].count(b"/")):
        apply_metadata(path, fs, meta)


def open_below(root, relative, flags, makedirs=False):
    """Open a regular file below root without following any symlink on the way."""
    if not safe_path(relative):
        raise RecoveryError(f"Unsafe path on the restored disk: {relative!r}")
    *parents, name = relative.split("/")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parents:
            if makedirs:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, 0o755, dir_fd=fd)
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
            )
            os.close(fd)
            fd = child
        # a pipe must not wait for its other end; regular files ignore the flag
        flags |= os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        opened = os.open(name, flags, 0o600, dir_fd=fd)
        if not stat.S_ISREG(os.fstat(opened).st_mode):
            os.close(opened)
            raise RecoveryError(
                f"{relative} on the restored disk is not a regular file"
            )
        return opened
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise RecoveryError(
                f"{relative} on the restored disk passes through a symbolic link"
            ) from exc
        if exc.errno == errno.ENXIO:
            raise RecoveryError(
                f"{relative} on the restored disk is not a regular file"
            ) from exc
        raise
    finally:
        os.close(fd)


def add_nofail(text, restored):
    lines = []
    for line in text.splitlines(keepends=True):
        fields = line.split()
        if (
            len(fields) >= 3
            and not fields[0].startswith("#")
            and any(c in fields[0] for c in "/=")
            and fstab_key(fields[0]) not in restored
        ):
            options = fields[3].split(",") if len(fields) > 3 else ["defaults"]
            if "nofail" not in options:
                fields[3:4] = [",".join([*options, "nofail"])]
                line = " ".join(fields) + line[len(line.rstrip("\r\n")) :]
        lines.append(line)
    return "".join(lines)


def efi_entry(layout):
    entry = layout.get("efi_entry")
    if (
        isinstance(entry, dict)
        and all(
            isinstance(entry.get(field), str)
            and 0 < len(entry[field]) <= 255
            and entry[field].isprintable()
            for field in ("loader", "label")
        )
        and safe_path(entry["loader"].replace("\\", "/").strip("/"))
    ):
        return entry
    return None


def copy_loader(esp, source, name):
    target = open_below(
        esp, f"EFI/BOOT/{name}", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, makedirs=True
    )
    with open(source, "rb") as copy_from, open(target, "wb") as copy_to:
        shutil.copyfileobj(copy_from, copy_to)


def fallback_loader(esp, layout):
    # shortcut: x64 names only, the helper runs on x86_64; add aa64 with arm64 media
    with contextlib.suppress(FileNotFoundError):
        os.close(open_below(esp, "EFI/BOOT/BOOTX64.EFI", os.O_RDONLY))
        return True
    entry = efi_entry(layout)
    if entry:
        loaders = [entry["loader"].replace("\\", "/").strip("/")]
    else:
        folder = f"EFI/{layout.get('os_id')}"
        loaders = [f"{folder}/shimx64.efi", f"{folder}/grubx64.efi"]
    for loader in loaders:
        try:
            source = open_below(esp, loader, os.O_RDONLY)
        except FileNotFoundError:
            continue
        copy_loader(esp, source, "BOOTX64.EFI")
        folder, _, name = loader.rpartition("/")
        if name.lower().startswith("shim"):
            # the shim of openSUSE loads grub.efi
            for extra in ("grubx64.efi", "mmx64.efi", "grub.efi", "MokManager.efi"):
                with contextlib.suppress(FileNotFoundError):
                    path = posixpath.join(folder, extra)
                    copy_loader(esp, open_below(esp, path, os.O_RDONLY), extra)
        return True
    print("No boot loader found to copy to EFI/BOOT/BOOTX64.EFI.")
    return False


def finish_files(layout, restored):
    roots = {item["key"]: f"{RESTORE_ROOT}/{item['key']}" for item in restored}
    mounts = {item["key"]: item["mount"] for item in restored}
    parts = {part["number"]: part for part in layout["disk"]["partitions"]}
    sources = set()
    for item in [*restored, *layout["swap"]]:
        part = parts[item["partition"]]
        for kind, value in (
            ("UUID", item["uuid"].lower()),
            ("PARTUUID", part["uuid"]),
            ("LABEL", item["label"]),
            ("PARTLABEL", part["name"]),
        ):
            if value:
                sources.add(f"{kind}={value}")
    for swap in layout["swap_files"]:
        fd = open_below(
            roots[swap["key"]], swap["path"], os.O_WRONLY | os.O_CREAT | os.O_EXCL
        )
        try:
            os.posix_fallocate(fd, 0, swap["size"])
            os.fchmod(fd, 0o600)
            run("mkswap", *identity_options(swap), f"/proc/{os.getpid()}/fd/{fd}")
        finally:
            os.close(fd)
        sources.add(posixpath.join(mounts[swap["key"]], swap["path"]))
    try:
        fd = open_below(roots["root"], "etc/fstab", os.O_RDWR)
    except FileNotFoundError:
        fd = None
    if fd is not None:
        with open(
            fd, "r+", encoding="utf-8", errors="surrogateescape", newline=""
        ) as fstab:
            text = fstab.read()
            changed = add_nofail(text, sources)
            if changed != text:
                fstab.seek(0)
                fstab.write(changed)
                fstab.truncate()
    return layout["format"] != 1 or fallback_loader(roots["esp"], layout)


def restore_files(transfer, manifest, args, host, verify, confirm):
    native = manifest["native"]
    raw_size = manifest["raw_size"]
    if (
        manifest["compression"] != "none"
        or type(raw_size) is not int
        or raw_size <= 0
        or not re.fullmatch("[a-f0-9]{64}", str(manifest["raw_sha256"]))
    ):
        raise RecoveryError("The selected point is not a live Linux file backup")
    # a point that boots through BIOS or the board's firmware needs no EFI step
    if (
        native.get("boot_mode") not in ("bios", "firmware")
        and host["boot_mode"] != "uefi"
    ):
        raise RecoveryError("Boot the recovery media in UEFI mode.")
    for tool in RESTORE_TOOLS:
        if not shutil.which(tool):
            raise RecoveryError(f"Recovery media lacks {tool}.")
    device, geometry = blank_target(verify, args.disk_id, native)
    reader = BlockReader(transfer, raw_size)
    mounted = []
    try:
        with tarfile.open(
            fileobj=reader, mode="r|", encoding="utf-8", errors="surrogateescape"
        ) as tar:
            layout, restored = files_layout(tar, native, host)
            boot = boot_members(tar, layout)
            sector = layout["disk"]["sector_size"]
            parts = layout["disk"]["partitions"]
            end = max(part["start"] + part["size"] for part in parts) * sector
            # only GPT keeps a backup table at the end of the disk
            if layout["disk"]["pttype"] == "gpt":
                end += 16384 + sector
            if geometry["raw_size"] < end:
                raise RecoveryError(
                    "Restore target is smaller than the recorded partitions."
                )
            sizes = {part["number"]: part["size"] * sector for part in parts}
            for item in restored:
                if item["fs"] != "ext4":
                    continue
                size = sizes[item["partition"]]
                with tempfile.NamedTemporaryFile() as probe:
                    os.ftruncate(probe.fileno(), size)
                    result = subprocess.run(
                        ["mkfs.ext4", "-n", "-F", "-q", *ext4_options(item)]
                        + [probe.name, str(size // item["ext4"]["block_size"])],
                        capture_output=True,
                        text=True,
                        errors="replace",
                    )
                if result.returncode:
                    raise RecoveryError(
                        "This recovery media cannot create the recorded ext4 "
                        f"features: {result.stderr.strip()}"
                    )
            if not confirm():
                raise RecoveryError("Restore confirmation does not match")
            current = json.loads(transfer.request("GET"))
            if any(current[field] != manifest[field] for field in APPROVED):
                raise RecoveryError("Restore approval changed during verification")
            if blank_target(verify, args.disk_id, native) != (device, geometry):
                raise RecoveryError("Selected disk changed while opening it")
            # Nothing touches the target before this point.
            nodes = partition(device, layout)
            if boot:
                write_boot(device, layout, boot, nodes)
            for item in restored:
                node = nodes[item["partition"]]
                label = item["label"]
                if item["fs"] == "ext4":
                    label = ("-L", label) if label else ()
                    run("mkfs.ext4", "-F", "-q", *label, *ext4_options(item), node)
                else:
                    label = ("-n", label) if label else ()
                    fat = item["vfat"]
                    bits = str(fat["fat_bits"])
                    run("mkfs.fat", "-F", bits, "-i", fat["volume_id"], *label, node)
            for swap in layout["swap"]:
                run("mkswap", *identity_options(swap), nodes[swap["partition"]])
            roots = {}
            for item in restored:
                path = f"{RESTORE_ROOT}/{item['key']}"
                os.makedirs(path, mode=0o700, exist_ok=True)
                node = nodes[item["partition"]]
                # nodev: a device node from the stream can be created, never opened
                run("mount", "-t", item["fs"], "-o", "nodev,nosuid,noexec", node, path)
                mounted.append(path)
                roots[item["key"].encode()] = (os.fsencode(path), item["fs"])
            keys = {item["key"].encode() for item in layout["filesystems"]}
            extract(tar, keys, roots)
        reader.drain()
        if reader.digest.hexdigest() != manifest["raw_sha256"]:
            raise ImageIntegrityError("Block-list SHA-256 does not match the approval")
        bootable = finish_files(layout, restored)
        os.sync()
        while mounted:
            run("umount", mounted[-1])
            mounted.pop()
    except ImageIntegrityError as exc:
        with contextlib.suppress(RecoveryError, OSError, http.client.HTTPException):
            transfer.request("POST", "integrity-failed/", {})
        raise RecoveryError(
            "Restore stopped: the point failed its integrity check. "
            "Only the blank target was written."
        ) from exc
    except tarfile.TarError as exc:
        raise RecoveryError(f"The point stream is not a valid backup: {exc}") from exc
    finally:
        for path in reversed(mounted):
            subprocess.run(["umount", path], capture_output=True)
    for item in restored:
        node = nodes[item["partition"]]
        if item["fs"] == "ext4":
            run("e2fsck", "-fn", node)
        else:
            run("fsck.vfat", "-n", node)
    uefi = layout["format"] == 1
    entry = efi_entry(layout) if uefi and shutil.which("efibootmgr") else None
    if entry:
        esp = next(item for item in restored if item["key"] == "esp")
        try:
            run(
                "efibootmgr",
                "--create",
                "--disk",
                device,
                "--part",
                str(esp["partition"]),
                "--loader",
                entry["loader"],
                "--label",
                entry["label"],
            )
        except RecoveryError as exc:
            print(exc)
            entry = None
    if not uefi:
        print(
            "The disk boots through its own boot loader; no firmware entry is needed."
        )
    elif not bootable:
        print(
            "The files were restored, but the disk has no boot loader. "
            "Install one from the rescue system before you start it."
        )
    elif not entry:
        print(
            "Firmware boot entry not created; "
            "the disk boots through EFI/BOOT/BOOTX64.EFI."
        )
    try:
        transfer.request("POST", "complete/", {"raw_sha256": manifest["raw_sha256"]})
    except (RecoveryError, OSError, http.client.HTTPException) as exc:
        raise RecoveryError(
            f"The disk was restored, but ULRMM could not record completion. {exc}"
        ) from exc


def part_list(transfer, manifest):
    """Every page of parts/list/, checked against the seal: (indices, ids)."""
    raw_size, seal = manifest["raw_size"], manifest["raw_sha256"]
    indices, ids = array.array("Q"), bytearray()
    digest, count, after = None, None, -1

    def refuse(why):
        raise RecoveryError(f"The part list of this point is invalid: {why}.")

    try:
        while True:
            page = json.loads(
                transfer.request("GET", f"parts/list/?after={after}", limit=1 << 20)
            )
            if digest is None:
                count = page["parts_count"]
                digest = hashlib.sha256(SEAL_V2 + struct.pack(">QQ", raw_size, count))
            if (
                page["raw_size"] != raw_size
                or page["seal"] != seal
                or page["parts_count"] != count
            ):
                refuse("it describes another point")
            if len(page["parts"]) > PARTS_PAGE:
                refuse("a page holds too many entries")
            for part in page["parts"]:
                i, size, block = part["i"], part["size"], bytes.fromhex(part["id"])
                if type(i) is not int or i <= (indices[-1] if indices else -1):
                    refuse("the indices do not rise")
                if type(size) is not int or size <= 0 or len(block) != 32:
                    refuse("an entry is malformed")
                if i * NATIVE_CHUNK + size > raw_size:
                    refuse("an entry lies beyond the point")
                if size != NATIVE_CHUNK and i * NATIVE_CHUNK + size != raw_size:
                    refuse("a block other than the last is short")
                indices.append(i)
                ids += block
                digest.update(struct.pack(">Q", i) + block)
            if page["next"] is None:
                break
            if not page["parts"] or page["next"] != indices[-1]:
                refuse("the pages do not follow each other")
            after = page["next"]
    except (KeyError, TypeError, ValueError, struct.error) as exc:
        raise RecoveryError("The part list of this point is invalid.") from exc
    if len(indices) != count:
        refuse("the number of parts differs from the sealed count")
    if digest.hexdigest() != seal:
        refuse("the seal digest differs")
    return indices, ids


def part_id(parts, index):
    """The id of the part at a stream block index, or None for a gap."""
    indices, ids = parts
    k = bisect.bisect_left(indices, index)
    if k < len(indices) and indices[k] == index:
        return bytes(ids[32 * k : 32 * k + 32])
    return None


def zero_out(fd, start, length):
    fcntl.ioctl(fd, BLKZEROOUT, struct.pack("QQ", start, length))


def reread(fd):
    fcntl.ioctl(fd, BLKRRPART)


def pieces(offset, size):
    """(member offset, length, stream block) of member data at a stream offset,
    cut at the block grid."""
    k = 0
    while k < size:
        n = min(NATIVE_CHUNK - (offset + k) % NATIVE_CHUNK, size - k)
        yield k, n, (offset + k) // NATIVE_CHUNK
        k += n


def gap_piece(parts, index, at, length, sector):
    # a gap piece off the sector grid is written as zeros instead
    return part_id(parts, index) is None and not (at | length) % sector


def vss_layout(data, native):
    """The layout.json of a Windows point; returns it and its system disk."""

    def need(condition, rule):
        if not condition:
            raise RecoveryError(f"The point layout is invalid: {rule}.")

    try:
        layout = json.loads(data)
    except ValueError as exc:
        raise RecoveryError("The point layout is invalid: it is not JSON.") from exc
    if not isinstance(layout, dict) or layout.get("format") != 1:
        raise RecoveryError(
            "The point layout has an unsupported format. "
            "Use current ULRMM recovery media."
        )
    try:
        need(layout["method"] == VSS_METHOD, "it belongs to another method")
        disks = layout["disks"]
        need(isinstance(disks, list) and 0 < len(disks) <= 8, "it has 1 to 8 disks")
        keys = set()
        for disk in disks:
            key, sector, size, gpt = (
                disk["key"],
                disk["sector_size"],
                disk["size"],
                disk["gpt"],
            )
            need(
                UUID_TEXT.fullmatch(key) and key == disk["guid"] and key not in keys,
                "a disk key is not its GPT GUID",
            )
            keys.add(key)
            need(
                sector in (512, 4096)
                and type(size) is int
                and 0 < size
                and size % sector == 0,
                "a disk geometry is invalid",
            )
            entries, entry_size = gpt["entries"], gpt["entry_size"]
            need(
                type(entries) is int
                and type(entry_size) is int
                and 0 < entries
                and 128 <= entry_size
                and entry_size % 8 == 0
                # gpt-backup.raw holds at most 33 sectors of 4096 bytes
                and (1 - (-entries * entry_size // sector)) * sector <= 33 * 4096,
                "a partition table size is invalid",
            )
            parts = disk["partitions"]
            need(
                isinstance(parts, list) and len(parts) <= 128,
                "a disk has too many partitions",
            )
            numbers = set()
            for part in parts:
                number, offset, length = part["number"], part["offset"], part["length"]
                need(
                    type(number) is int
                    and 0 < number <= entries
                    and number not in numbers,
                    "a partition number is invalid",
                )
                numbers.add(number)
                need(
                    type(offset) is int
                    and type(length) is int
                    and 0 < offset
                    and 0 < length
                    and not (offset | length) % sector
                    and offset + length <= size,
                    "a partition lies outside its disk",
                )
                need(
                    UUID_TEXT.fullmatch(part["type"])
                    and UUID_TEXT.fullmatch(part["id"])
                    and type(part["attributes"]) is int
                    and 0 <= part["attributes"] < 1 << 64
                    and isinstance(part["name"], str)
                    and len(part["name"]) <= 36
                    and isinstance(part["mount"], str),
                    "a partition entry is invalid",
                )
                need(
                    part["member"]
                    == (None if part["read"] == "none" else f"p/{key}/{number}.raw")
                    and part["read"] in ("shadow", "raw-double", "raw", "none"),
                    "a partition member is invalid",
                )
        system = [disk for disk in disks if disk["system"] is True]
        need(len(system) == 1, "it has not exactly one system disk")
        (system,) = system
        need(system["style"] == "gpt", "the system disk does not use GPT")
        for part in system["partitions"]:
            need(
                part["member"] or part["type"] == MSR_TYPE,
                f"partition {part['number']} of the system disk has no member",
            )
        need(
            sum(part["role"] == "esp" for part in system["partitions"]) == 1,
            "the system disk has no single EFI system partition",
        )
        need(
            system["size"] == native["size"]
            and system["sector_size"] == native["sector_size"],
            "the system disk differs from the approved one",
        )
    except (KeyError, TypeError, AttributeError) as exc:
        raise RecoveryError(
            "The point layout is invalid: a field is missing or has the wrong type."
        ) from exc
    return layout, system


def gpt_crc(header):
    header = bytearray(header)
    header[16:20] = bytes(4)
    header[16:20] = struct.pack("<I", zlib.crc32(header))
    return bytes(header)


def gpt_backup(primary, last, sectors):
    """The backup header of a primary GPT header on a disk whose last LBA is last."""
    backup = bytearray(primary)
    struct.pack_into("<QQ", backup, 24, last, 1)
    struct.pack_into("<Q", backup, 72, last - sectors)
    return gpt_crc(backup)


def gpt_restore(disk, head, backup, target):
    """The recorded GPT moved to a target of target bytes: the head with its new
    protective MBR and primary header, and the backup area with its offset."""
    sector, key = disk["sector_size"], disk["key"]

    def need(condition):
        if not condition:
            raise RecoveryError(
                f"The partition table of disk {key} does not match the layout."
            )

    header = head[sector : 2 * sector]
    size, crc = struct.unpack_from("<II", header, 12)
    need(header[:8] == b"EFI PART" and 92 <= size <= sector)
    need(zlib.crc32(header[:16] + bytes(4) + header[20:size]) == crc)
    first, last = struct.unpack_from("<QQ", header, 40)
    at, count, entry_size, entries_crc = struct.unpack_from("<QIII", header, 72)
    gpt = disk["gpt"]
    need(
        struct.unpack_from("<Q", header, 24)[0] == 1
        and str(uuid.UUID(bytes_le=header[56:72])) == key
        and (count, entry_size, first, last)
        == (gpt["entries"], gpt["entry_size"], gpt["first_usable"], gpt["last_usable"])
    )
    sectors = -(-count * entry_size // sector)
    need(2 <= at and (at + sectors) * sector <= len(head))
    entries = head[at * sector : at * sector + count * entry_size]
    need(zlib.crc32(entries) == entries_crc)
    found = set()
    for k in range(count):
        entry = entries[k * entry_size : k * entry_size + 128]
        if any(entry[:16]):
            low, high = struct.unpack_from("<QQ", entry, 32)
            kind, ident = uuid.UUID(bytes_le=entry[:16]), uuid.UUID(
                bytes_le=entry[16:32]
            )
            found.add(
                (k + 1, str(kind), str(ident), low * sector, (high - low + 1) * sector)
            )
    need(
        found
        == {
            (p["number"], p["type"], p["id"], p["offset"], p["length"])
            for p in disk["partitions"]
        }
    )
    need(head[450] == 0xEE and head[510:512] == b"\x55\xaa")
    end = target // sector - 1
    usable = end - sectors - 1
    if any(
        (p["offset"] + p["length"]) // sector - 1 > usable for p in disk["partitions"]
    ):
        raise RecoveryError(
            "A partition ends beyond the last usable sector of the target disk."
        )
    primary = bytearray(header[:size])
    struct.pack_into("<Q", primary, 32, end)
    struct.pack_into("<Q", primary, 48, usable)
    tail = header[size:]
    area = (
        head[at * sector : (at + sectors) * sector]
        + gpt_backup(primary, end, sectors)
        + tail
    )
    # a disk grown without moving its table holds no backup header at its end
    mine = backup[-sector:]
    length, check = struct.unpack_from("<II", mine, 12)
    recorded = (
        mine[:8] == b"EFI PART"
        and 92 <= length <= sector
        and zlib.crc32(mine[:16] + bytes(4) + mine[20:length]) == check
        and struct.unpack_from("<QQ", mine, 24) == (disk["size"] // sector - 1, 1)
    )
    if target == disk["size"] and recorded and area != backup:
        raise RecoveryError("The backup partition table differs from the recorded one.")
    mbr = bytearray(head[:sector])
    struct.pack_into("<I", mbr, 458, min(end, 0xFFFFFFFF))
    return (
        bytes(mbr) + gpt_crc(primary) + tail + head[2 * sector :],
        area,
        (end - sectors) * sector,
    )


def gpt_single(disk, part, target):
    """Protective MBR, GPT and backup GPT of a disk that holds only part, at 1 MiB."""
    sector = disk["sector_size"]
    sectors = 16384 // sector
    end = target // sector - 1
    first = MIB // sector
    entry = (
        uuid.UUID(part["type"]).bytes_le
        + uuid.UUID(part["id"]).bytes_le
        + struct.pack(
            "<QQQ", first, first + part["length"] // sector - 1, part["attributes"]
        )
        + part["name"].encode("utf-16-le")[:72].ljust(72, b"\0")
    )
    entries = entry.ljust(16384, b"\0")
    header = struct.pack(
        "<8sIIIIQQQQ16sQIII",
        b"EFI PART",
        0x10000,
        92,
        0,
        0,
        1,
        end,
        2 + sectors,
        end - sectors - 1,
        uuid.UUID(disk["guid"]).bytes_le,
        2,
        128,
        128,
        zlib.crc32(entries),
    )
    mbr = bytearray(sector)
    struct.pack_into(
        "<B3sB3sII", mbr, 446, 0, b"\0\2\0", 0xEE, b"\xff" * 3, 1, min(end, 0xFFFFFFFF)
    )
    mbr[510:512] = b"\x55\xaa"
    pad = bytes(sector - 92)
    return [
        (0, bytes(mbr) + gpt_crc(header) + pad + entries),
        ((end - sectors) * sector, entries + gpt_backup(header, end, sectors) + pad),
    ]


def write_at(fd, data, offset):
    if os.pwrite(fd, data, offset) != len(data):
        raise RecoveryError("Short write while restoring the disk")


def write_member(transfer, tar, member, fd, start, parts, sector):
    """Write a member's data from start; a gap piece is zeroed, not written.
    Returns the SHA-256 of every written piece that is not a whole block."""
    source = tar.extractfile(member)
    partial = {}
    for k, n, index in pieces(member.offset_data, member.size):
        # a stream that ends inside the member raises tarfile.ReadError here
        data = source.read(n)
        if gap_piece(parts, index, start + k, n, sector):
            transfer.keepalive(parts)
            zero_out(fd, start + k, n)
            continue
        write_at(fd, data, start + k)
        if n != NATIVE_CHUNK:
            partial[start + k] = hashlib.sha256(data).digest()
    return partial


def read_back(transfer, fd, parts, written, sector):
    """Every written piece against its id or hash, and up to 64 zeroed gap pieces
    spread over the gaps, as zeros."""

    def walk():
        for start, offset, size, partial in written:
            for k, n, index in pieces(offset, size):
                yield start + k, n, index, partial

    total = sum(gap_piece(parts, index, at, n, sector) for at, n, index, _ in walk())
    sample = min(total, 64)
    chosen = {j * total // sample for j in range(sample)}
    seen = 0
    for at, n, index, partial in walk():
        transfer.keepalive(parts)
        if gap_piece(parts, index, at, n, sector):
            if seen in chosen and any(os.pread(fd, n, at)):
                return False
            seen += 1
        elif hashlib.sha256(os.pread(fd, n, at)).digest() != (
            partial.get(at) or part_id(parts, index)
        ):
            return False
    return True


def vss_stream(transfer, manifest, parts, fd, geometry, volume):
    """Walk a Windows point and write the target; returns the written members and
    the first two sectors, which the caller writes last."""
    native, target = manifest["native"], geometry["raw_size"]
    reader = BlockReader(transfer, manifest["raw_size"], parts)
    seen, written, gpt, wanted = {}, [], {}, {}
    order, report, first = [".ulrmm/layout.json"], None, None

    def unexpected(name):
        raise RecoveryError(f"The point holds an unexpected member {name[:300]}.")

    with tarfile.open(
        fileobj=reader, mode="r|", encoding="utf-8", errors="surrogateescape"
    ) as tar:
        while (member := tar.next()) is not None:
            tar.members.clear()
            name = member.name
            if (
                len(seen) == len(order)
                or name != order[len(seen)]
                or member.type not in REGULAR
            ):
                unexpected(name)
            seen[name] = (member.offset_data, member.size)
            kind, _, rest = name.partition("/")
            if name == ".ulrmm/layout.json":
                if member.size > MIB:
                    raise RecoveryError("The point layout is invalid: it is too large.")
                layout, system = vss_layout(tar.extractfile(member).read(), native)
                disks = {disk["key"]: disk for disk in layout["disks"]}
                members = {
                    p["member"]: (disk, p)
                    for disk in layout["disks"]
                    for p in disk["partitions"]
                    if p["member"]
                }
                # per disk, the system disk first: head, backup GPT, partitions
                others = sorted(set(disks) - {system["key"]})
                for key in (system["key"], *others):
                    order += [f"d/{key}/head.raw", f"d/{key}/gpt-backup.raw"]
                    order += [
                        p["member"]
                        for p in sorted(
                            disks[key]["partitions"], key=lambda p: p["offset"]
                        )
                        if p["member"]
                    ]
                order += [".ulrmm/filecheck.json", ".ulrmm/report.json"]
                if not volume:
                    wanted = {
                        p["member"]: p["offset"]
                        for p in system["partitions"]
                        if p["member"]
                    }
                    continue
                disk, part = next(
                    (
                        (disk, p)
                        for disk, p in members.values()
                        if not disk["system"] and p["mount"] == volume
                    ),
                    (None, None),
                )
                if part is None:
                    raise RecoveryError(
                        f"This point holds no backed-up volume {volume} "
                        "on another disk."
                    )
                sector = disk["sector_size"]
                if sector != geometry["sector_size"]:
                    raise RecoveryError(
                        "Restore target sector size differs from the source."
                    )
                if target < MIB + part["length"] + 16384 + sector:
                    raise RecoveryError(
                        f"The target disk is too small for volume {volume}."
                    )
                (_, head), (at, area) = gpt_single(disk, part, target)
                write_at(fd, head[2 * sector :], 2 * sector)
                write_at(fd, area, at)
                first = head[: 2 * sector]
                wanted = {part["member"]: MIB}
            elif kind == "d":
                key, item = rest.split("/")
                disk = disks[key]
                sector, table = disk["sector_size"], disk["gpt"]
                entries = -(-table["entries"] * table["entry_size"] // sector)
                if member.size != (
                    MIB if item == "head.raw" else (1 + entries) * sector
                ):
                    unexpected(name)
                if volume or key != system["key"]:
                    continue
                gpt[item] = tar.extractfile(member).read()
                if len(gpt) < 2:
                    continue
                head, area, at = gpt_restore(
                    system, gpt["head.raw"], gpt["gpt-backup.raw"], target
                )
                # MBR and primary header last: a half-written disk shows no table
                write_at(fd, head[2 * sector :], 2 * sector)
                write_at(fd, area, at)
                first = head[: 2 * sector]
                # the MSR holds no data and is not in the point
                for p in system["partitions"]:
                    if not p["member"]:
                        zero_out(fd, p["offset"], p["length"])
            elif kind == "p":
                disk, part = members[name]
                if member.size != part["length"]:
                    unexpected(name)
                if name not in wanted:
                    reader.skip = (member.offset_data, member.offset_data + member.size)
                    continue
                start = wanted[name]
                partial = write_member(
                    transfer, tar, member, fd, start, parts, disk["sector_size"]
                )
                written.append((start, member.offset_data, member.size, partial))
            elif member.size > (256 << 10 if rest == "report.json" else MIB):
                unexpected(name)
            elif rest == "report.json":
                report = tar.extractfile(member).read()
    if len(seen) < len(order):
        raise RecoveryError(f"The point stream lacks {order[len(seen)]}.")
    try:
        report = json.loads(report)
        listed = {(m["name"], m["offset"], m["size"]) for m in report["members"]}
        ok = report["format"] == 1 and len(report["members"]) <= 1040
    except (ValueError, KeyError, TypeError) as exc:
        raise RecoveryError("The report of this point is invalid.") from exc
    del seen[".ulrmm/report.json"]
    if not ok or listed != {(n, *at) for n, at in seen.items()}:
        raise RecoveryError("The report of this point does not match its stream.")
    return written, first


def restore_windows(transfer, manifest, args, host, verify, confirm):
    """Restore a Windows point: its system disk, or the grant's volume as the only
    partition of a blank disk."""
    native, raw_size = manifest["native"], manifest["raw_size"]
    volume = manifest.get("volume") or ""
    if (
        native["method"] != VSS_METHOD
        or manifest["compression"] != "none"
        or type(raw_size) is not int
        or raw_size <= 0
        or not re.fullmatch("[a-f0-9]{64}", str(manifest["raw_sha256"]))
    ):
        raise RecoveryError("The selected point is not a Windows volume backup")
    target = native
    if volume:
        # the server's summary of the layout; the stream's layout is checked again
        found = [
            (disk, p)
            for disk in (native.get("layout_summary") or {}).get("disks", [])
            if not disk["system"]
            for p in disk["partitions"]
            if p["imaged"] and p["mount"] == volume
        ]
        if not found:
            raise RecoveryError(
                f"This point holds no backed-up volume {volume} on another disk."
            )
        disk, part = found[0]
        target = {"sector_size": disk["sector_size"], "min_target_size": 0}
        minimum = MIB + part["length"] + 16384 + disk["sector_size"]
    elif host["boot_mode"] != "uefi":
        raise RecoveryError("Boot the recovery media in UEFI mode.")
    parts = part_list(transfer, manifest)
    device, geometry = blank_target(verify, args.disk_id, target)
    if volume and geometry["raw_size"] < minimum:
        raise RecoveryError(f"The target disk is too small for volume {volume}.")
    if not confirm():
        raise RecoveryError("Restore confirmation does not match")
    current = json.loads(transfer.request("GET"))
    if (
        any(current[field] != manifest[field] for field in APPROVED)
        or (current.get("volume") or "") != volume
    ):
        raise RecoveryError("Restore approval changed during verification")
    if blank_target(verify, args.disk_id, target) != (device, geometry):
        raise RecoveryError("Selected disk changed while opening it")
    try:
        with verify(args.disk_id, writable=True) as (disk, opened):
            if opened != geometry:
                raise RecoveryError("Selected disk changed while opening it")
            fd = disk.fileno()
            written, first = vss_stream(
                transfer, manifest, parts, fd, geometry, volume
            )
            os.fsync(fd)
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            if not read_back(transfer, fd, parts, written, geometry["sector_size"]):
                raise RecoveryError("Restored disk failed read-back verification.")
            write_at(fd, first, 0)
            os.fsync(fd)
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            if os.pread(fd, len(first), 0) != first:
                raise RecoveryError("Restored disk failed read-back verification.")
            # the written disk does not depend on the kernel's view of it
            with contextlib.suppress(OSError):
                reread(fd)
    except ImageIntegrityError as exc:
        with contextlib.suppress(RecoveryError, OSError, http.client.HTTPException):
            transfer.request("POST", "integrity-failed/", {})
        raise RecoveryError(
            "Restore stopped: the point failed its integrity check."
        ) from exc
    except tarfile.TarError as exc:
        raise RecoveryError(f"The point stream is not a valid backup: {exc}") from exc
    try:
        transfer.request("POST", "complete/", {"raw_sha256": manifest["raw_sha256"]})
    except (RecoveryError, OSError, http.client.HTTPException) as exc:
        raise RecoveryError(
            f"The disk was restored, but ULRMM could not record completion. {exc}"
        ) from exc
    if volume:
        return f"Volume {volume} was restored to {device} as its only partition."
    return (
        "Restore completed. Keep the original disk detached: "
        "the restored disk carries the same disk and partition GUIDs."
    )


def restorer(manifest):
    """The restore of a transfer's point by its method."""
    method = (manifest.get("native") or {}).get("method")
    return {FILES_METHOD: restore_files, VSS_METHOD: restore_windows}.get(
        method, restore
    )


def poll_capture(args, token):
    if not args.poll_url.endswith("/poll/"):
        raise RecoveryError("Use the capture pairing URL displayed in ULRMM")
    parse_transfer_url(args.poll_url.removesuffix("poll/"))
    pairing = Transfer(args.poll_url, token, args.interface, args.ca_file)
    reply = pairing.request("GET")
    if not reply:
        return None
    grant = json.loads(reply)
    parse_transfer_url(grant["url"])
    if (
        urllib.parse.urlsplit(grant["url"]).netloc
        != urllib.parse.urlsplit(args.poll_url).netloc
        or grant["network_mode"] != args.network_mode
    ):
        raise RecoveryError(
            "The grant differs from the approved pairing origin or network mode"
        )
    return grant


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--identify",
        choices=("capture", "restore"),
        help="Check the local disk and show the identity used to pair the grant",
    )
    source.add_argument("--url", help="HTTPS transfer URL from ULRMM")
    source.add_argument(
        "--check-capture-fd", action="store_true", help=argparse.SUPPRESS
    )
    source.add_argument(
        "--poll-url",
        help="Check the paired offline device for a due backup; read its token from stdin",
    )
    parser.add_argument(
        "--disk-id", required=True, help="Stable name under /dev/disk/by-id"
    )
    parser.add_argument(
        "--staging-dir", help="Private staging directory on a separate filesystem"
    )
    parser.add_argument(
        "--network-mode",
        choices=("internal", "internet"),
        help="Network mode displayed in the ULRMM transfer grant",
    )
    parser.add_argument(
        "--interface", help="WireGuard interface required for internal mode"
    )
    parser.add_argument("--ca-file", help="Custom ULRMM TLS CA certificate")
    args = parser.parse_args()
    host = recovery_environment()
    if args.check_capture_fd:
        # The recovery agent holds the exclusive read-only block handle for capture.
        fd = 3
        stable = BY_ID / args.disk_id
        if (
            not re.fullmatch(
                r"(?:ata|nvme|scsi|usb|virtio|wwn)-[A-Za-z0-9_.:+-]+", args.disk_id
            )
            or not stat.S_ISBLK(os.fstat(fd).st_mode)
            or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
            or stable.resolve(strict=True) != Path(os.readlink("/proc/self/fd/3"))
            or stable.stat().st_rdev != os.fstat(fd).st_rdev
        ):
            raise RecoveryError("Invalid recovery agent capture descriptor")
        verify_source(
            str(stable.resolve(strict=True)), host["boot_mode"], require_gpt=True
        )
        return
    if args.identify:
        with open_disk(args.disk_id) as (disk, geometry):
            if args.identify == "capture":
                verify_source(
                    os.readlink(f"/proc/self/fd/{disk.fileno()}"), host["boot_mode"]
                )
            print(json.dumps(geometry | host))
        return
    if not args.network_mode:
        raise RecoveryError(
            "Select the --network-mode displayed in the ULRMM transfer grant"
        )
    if args.network_mode == "internal" and not args.interface:
        raise RecoveryError(
            "Waiting for a configured WireGuard interface (--interface) in internal mode"
        )
    if args.interface and not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", args.interface):
        raise RecoveryError("Invalid WireGuard interface name")
    if args.url:
        parse_transfer_url(args.url)
    if sys.stdin.isatty():
        token = getpass.getpass("ULRMM transfer token: ")
    else:
        token = sys.stdin.readline(4096).strip()
    if not re.fullmatch(r"[A-Za-z0-9._~-]{20,512}", token):
        raise RecoveryError("Invalid transfer token")
    if args.poll_url:
        grant = poll_capture(args, token)
        if grant is None:
            print("No offline capture due.")
            return
        args.url, token = grant["url"], grant["token"]
    transfer_id = parse_transfer_url(args.url)
    transfer = Transfer(args.url, token, args.interface, args.ca_file)
    manifest = json.loads(transfer.request("GET"))
    if manifest["network_mode"] != args.network_mode:
        raise RecoveryError("Network mode does not match the ULRMM transfer grant")
    verify_target(
        manifest, {"disk_id": args.disk_id, "device_uuid": host["device_uuid"]}
    )
    if manifest["direction"] == "capture":
        if manifest.get("native"):
            if manifest["native"]["method"] != NATIVE_METHOD:
                raise RecoveryError("The capture grant uses a different imaging method")
            command = [
                "/usr/bin/ulrmm-agent",
                "imaging-capture",
                "--url",
                args.url,
                "--image",
                manifest["image_id"],
                "--target",
                manifest["agent_id"],
                "--disk",
                args.disk_id,
                "--network-mode",
                args.network_mode,
            ]
            if args.interface:
                command.extend(("--interface", args.interface))
            if args.ca_file:
                command.extend(("--ca", args.ca_file))
            if subprocess.run(command, input=token + "\n", text=True).returncode:
                raise RecoveryError("Native Linux agent capture failed")
            print("Upload accepted. Check image verification in ULRMM.")
            return
        print(f"Capturing device {manifest['agent_id']!r} from disk {args.disk_id!r}.")
        with open_disk(args.disk_id) as (disk, geometry):
            excluded = verify_source(
                os.readlink(f"/proc/self/fd/{disk.fileno()}"), host["boot_mode"]
            )
            if excluded:
                print("Not included: " + ", ".join(excluded))
            capture(transfer, manifest, disk, geometry | host)
        print("Upload accepted. Check image verification in ULRMM.")
    elif manifest["direction"] == "restore" and not args.poll_url:
        method = restorer(manifest)
        if method is restore and not args.staging_dir:
            raise RecoveryError(
                "Restore requires --staging-dir on a separate filesystem"
            )
        phrase = f"RESTORE {transfer_id} {args.disk_id}"
        action = (
            "Overwrite disk" if method is restore else "Partition and write blank disk"
        )

        def confirm():
            with open("/dev/tty", "w") as terminal:
                terminal.write(
                    f"{action} {args.disk_id!r} on device {manifest['agent_id']!r} "
                    f"with image {manifest['image_id']!r}? Type {phrase}: "
                )
                terminal.flush()
            with open("/dev/tty") as confirmation:
                return confirmation.readline(4096).rstrip("\n") == phrase

        if method is restore_windows:
            print(restore_windows(transfer, manifest, args, host, open_disk, confirm))
        elif method is restore_files:
            restore_files(transfer, manifest, args, host, open_disk, confirm)
            board = manifest["native"].get("boot_mode") == "firmware"
            print(
                "Restore completed. "
                + ("Put the disk into the same board. " if board else "")
                + "Keep the original disk detached: "
                "the restored disk carries the same UUIDs."
            )
        else:
            restore(transfer, manifest, args, host, open_disk, confirm)
            print("Restore completed and disk readback verified.")
    else:
        raise RecoveryError("Unsupported transfer direction")


if __name__ == "__main__":
    try:
        main()
    except (
        RecoveryError,
        OSError,
        ValueError,
        KeyError,
        EOFError,
        TypeError,
        http.client.HTTPException,
        zlib.error,
    ) as exc:
        sys.exit(f"ULRMM recovery: {exc}")
