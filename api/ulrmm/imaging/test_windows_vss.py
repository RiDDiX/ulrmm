# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import base64
import copy
import gzip
import hashlib
import io
import json
import tarfile
import uuid
import zlib
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from django.utils import timezone

from deploy import envelope
from logs.models import AuditLog

from .blocks import BLOCK
from .models import (
    WINDOWS_VSS_METHOD,
    BackupRun,
    Image,
    ImageStatus,
    NativeInventory,
    Transfer,
)
from .native import AGENT_STOPPED
from .runs import WarningSerializer
from .storage import fanned
from .tasks import verify_image
from .test_poll import PollBase, agent_check
from .test_sparse import SparseCase, seal_digest
from .windows import BAD_FILECHECK, BAD_METADATA, BAD_REPORT, NEWER

MiB = 1024**2
S = 512
DISK = "6f1d2c3b-4a59-4e8d-9c7b-1a2b3c4d5e6f"
DATA = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
DISK_SIZE, DATA_SIZE = 64 * MiB, 32 * MiB
ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
MSR_TYPE = "e3c9e316-0b5c-4db8-817d-f92df00215ae"
BASIC = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
SEED = "00112233445566778899aabbccddeeff"
LAST_USABLE = DISK_SIZE // S - 34
MIN_TARGET = 7 * MiB + 33 * S
TABLE = f"The partition table of disk {DISK} does not match the layout."
INVALID = "The Windows layout of this point is invalid: "
VOLUME_TEXT = "Choose a backed-up volume of another disk."


def vol(n):
    return "\\\\?\\Volume{%08x-0000-4000-8000-000000000000}\\" % n


VSS_CAP = {
    "method": WINDOWS_VSS_METHOD,
    "ready": True,
    "scope": "The Windows system disk with all its partitions and the selected volumes, read from one VSS snapshot.",
    "recovery": "Boot the ULRMM recovery media and restore the system disk to a blank disk with the same sector size and at least the shown size.",
    "reason": "The Windows UEFI layout passed preflight; volumes are read from a VSS snapshot.",
    "encryption": "unencrypted",
    "source_id": DISK,
    "device_uuid": "90cb53c8-01ea-444d-b1f1-23abcd127ace",
    "boot_mode": "uefi",
    "size": DISK_SIZE,
    "sector_size": S,
    "min_target_size": MIN_TARGET,
    "volumes": [
        {
            "id": vol(3),
            "mount": "C:",
            "fs": "NTFS",
            "kind": "system",
            "disk": DISK,
            "size": 4 * MiB,
            "used": MiB,
            "consistency": "vss-snapshot",
            "reason": "",
        },
        {
            "id": vol(1),
            "mount": "",
            "fs": "FAT32",
            "kind": "system",
            "disk": DISK,
            "size": MiB,
            "used": 0,
            "consistency": "vss-snapshot",
            "reason": "",
        },
        {
            "id": vol(9),
            "mount": "D:",
            "fs": "NTFS",
            "kind": "extra",
            "disk": DATA,
            "size": 2 * MiB,
            "used": MiB,
            "consistency": "vss-snapshot",
            "reason": "",
        },
        {
            "id": "",
            "mount": "",
            "fs": "NTFS",
            "kind": "unsupported",
            "disk": DATA,
            "size": MiB,
            "used": 0,
            "consistency": "",
            "reason": "Assign a drive letter to select this volume.",
        },
    ],
}
WBADMIN_CAP = {
    "method": "windows-wbadmin-tar-v1",
    "ready": False,
    "scope": "Critical volumes",
    "recovery": "WinRE",
    "reason": "Windows Server Backup needs a staging volume.",
    "encryption": "unencrypted source",
    "source_id": DISK,
    "device_uuid": VSS_CAP["device_uuid"],
    "boot_mode": "uefi",
    "size": DISK_SIZE,
    "sector_size": S,
}


def part(number, ptype, offset, length, role, fs="", mount="", member=True, **kw):
    return {
        "number": number,
        "type": ptype,
        "id": str(uuid.UUID(int=0x1000 + number + kw.pop("disk", 0))),
        "offset": offset,
        "length": length,
        "attributes": kw.pop("attributes", 0),
        "name": kw.pop("name", "Basic data partition"),
        "role": role,
        "volume": vol(number) if fs else "",
        "mount": mount,
        "fs": fs,
        "bitlocker": "off",
        "member": member,
        "read": "shadow" if member else "none",
    }


def gpt_head(guid, size, parts):
    """The first MiB of a disk: protective MBR, GPT header and entry array."""
    entries = bytearray(128 * 128)
    for p in parts:
        name = p["name"].encode("utf-16-le").ljust(72, b"\0")
        entry = (
            uuid.UUID(p["type"]).bytes_le
            + uuid.UUID(p["id"]).bytes_le
            + (p["offset"] // S).to_bytes(8, "little")
            + ((p["offset"] + p["length"]) // S - 1).to_bytes(8, "little")
            + p["attributes"].to_bytes(8, "little")
            + name
        )
        entries[(p["number"] - 1) * 128 : p["number"] * 128] = entry
    hdr = bytearray(92)
    hdr[0:8] = b"EFI PART"
    hdr[8:12] = (0x10000).to_bytes(4, "little")
    hdr[12:16] = (92).to_bytes(4, "little")
    hdr[24:32] = (1).to_bytes(8, "little")
    hdr[32:40] = (size // S - 1).to_bytes(8, "little")
    hdr[40:48] = (34).to_bytes(8, "little")
    hdr[48:56] = (size // S - 34).to_bytes(8, "little")
    hdr[56:72] = uuid.UUID(guid).bytes_le
    hdr[72:80] = (2).to_bytes(8, "little")
    hdr[80:84] = (128).to_bytes(4, "little")
    hdr[84:88] = (128).to_bytes(4, "little")
    hdr[88:92] = zlib.crc32(entries).to_bytes(4, "little")
    hdr[16:20] = zlib.crc32(hdr).to_bytes(4, "little")
    head = bytearray(MiB)
    head[510:512] = b"\x55\xaa"
    head[450] = 0xEE
    head[454:462] = (1).to_bytes(4, "little") + (size // S - 1).to_bytes(4, "little")
    head[S : S + 92] = hdr
    head[2 * S : 2 * S + len(entries)] = entries
    return head


def boot(magic_at, magic, length):
    data = bytearray(length)
    data[0:3] = b"\xebR\x90"
    data[magic_at : magic_at + len(magic)] = magic
    data[510:512] = b"\x55\xaa"
    return data


def pattern(n, seed):
    out = bytearray()
    while len(out) < n:
        out += hashlib.sha256(seed + len(out).to_bytes(8, "big")).digest()
    return bytes(out[:n])


# stream offsets of the members; the C: member's second block stays zero (a gap)
POS = {
    ".ulrmm/layout.json": 512,
    f"d/{DISK}/head.raw": 2 * MiB,
    f"d/{DISK}/gpt-backup.raw": 3 * MiB + 512,
    f"p/{DISK}/1.raw": 4 * MiB,
    f"p/{DISK}/3.raw": 6 * MiB,
    f"d/{DATA}/head.raw": 10 * MiB,
    f"d/{DATA}/gpt-backup.raw": 11 * MiB + 512,
    f"p/{DATA}/1.raw": 12 * MiB,
    ".ulrmm/filecheck.json": 14 * MiB + 512,
}
C = POS[f"p/{DISK}/3.raw"]
FILE_A = pattern(8192, b"a")
FILE_B = pattern(8192, b"b")
FILE_C = pattern(4096, b"c")


def model():
    """The parts of a good point: layout, filecheck and member data."""
    system = [
        part(
            1,
            ESP_TYPE,
            MiB,
            MiB,
            "esp",
            "FAT32",
            member=f"p/{DISK}/1.raw",
            name="EFI system partition",
            attributes=0x8000000000000001,
        ),
        part(
            2,
            MSR_TYPE,
            2 * MiB,
            MiB,
            "msr",
            member=None,
            name="Microsoft reserved partition",
        ),
        part(
            3,
            BASIC,
            3 * MiB,
            4 * MiB,
            "windows",
            "NTFS",
            "C:",
            member=f"p/{DISK}/3.raw",
        ),
    ]
    extra = [
        part(
            1,
            BASIC,
            MiB,
            2 * MiB,
            "data",
            "NTFS",
            "D:",
            member=f"p/{DATA}/1.raw",
            disk=0x100,
        ),
        # not selected: listed without a member
        part(2, BASIC, 3 * MiB, MiB, "data", "NTFS", "E:", member=None, disk=0x100),
    ]

    def disk(guid, size, parts, is_system):
        return {
            "key": guid,
            "system": is_system,
            "style": "gpt",
            "guid": guid,
            "size": size,
            "sector_size": S,
            "gpt": {
                "entries": 128,
                "entry_size": 128,
                "first_usable": 34,
                "last_usable": size // S - 34,
            },
            "partitions": parts,
        }

    layout = {
        "format": 1,
        "method": WINDOWS_VSS_METHOD,
        "firmware": "uefi",
        "windows": {"build": 26200, "product_type": 1},
        "disks": [
            disk(DISK, DISK_SIZE, system, True),
            disk(DATA, DATA_SIZE, extra, False),
        ],
    }
    c_member = boot(3, b"NTFS    ", 2 * MiB)
    c_member[64 * 1024 : 64 * 1024 + 8192] = FILE_A
    c_member[128 * 1024 : 128 * 1024 + 8192] = FILE_B
    c_member[192 * 1024 : 192 * 1024 + 4096] = FILE_C
    data = {
        f"d/{DISK}/head.raw": gpt_head(DISK, DISK_SIZE, system),
        f"d/{DISK}/gpt-backup.raw": bytes(range(256)) * (33 * S // 256),
        f"p/{DISK}/1.raw": boot(82, b"FAT32   ", MiB),
        # the second half of C: is all zero and is not stored
        f"p/{DISK}/3.raw": bytes(c_member) + bytes(2 * MiB),
        f"d/{DATA}/head.raw": gpt_head(DATA, DATA_SIZE, extra),
        f"d/{DATA}/gpt-backup.raw": bytes(range(256)) * (33 * S // 256),
        f"p/{DATA}/1.raw": bytes(boot(3, b"NTFS    ", 2 * MiB)),
    }
    files = [
        {
            "path": "Windows\\System32\\drivers\\etc\\hosts",
            "record": 70123,
            "size": 5000,
            "init_size": 5000,
            "resident": None,
            "runs": [[C + 64 * 1024, 8192]],
            "sha256": hashlib.sha256(FILE_A[:5000]).hexdigest(),
        },
        {
            "path": "Users\\Public\\log.txt",
            "record": 70200,
            "size": 8000,
            "init_size": 3000,
            "resident": None,
            "runs": [[C + 128 * 1024, 8192]],
            "sha256": hashlib.sha256(FILE_B[:3000] + bytes(5000)).hexdigest(),
        },
        {
            "path": "ProgramData\\sparse.bin",
            "record": 70300,
            "size": 12288,
            "init_size": 12288,
            "resident": None,
            "runs": [[C + 192 * 1024, 4096], [None, 4096], [C + 3 * MiB, 4096]],
            "sha256": hashlib.sha256(FILE_C + bytes(8192)).hexdigest(),
        },
        {
            "path": "Windows\\win.ini",
            "record": 70400,
            "size": 13,
            "init_size": 13,
            "resident": base64.b64encode(b"; for 16-bit\n").decode(),
            "runs": [],
            "sha256": hashlib.sha256(b"; for 16-bit\n").hexdigest(),
        },
    ]
    for f in files:
        f.update(member=f"p/{DISK}/3.raw", cluster_size=4096)
    filecheck = {"format": 1, "seed": SEED, "count": 32, "eligible": 4, "files": files}
    return layout, filecheck, data


def build(
    layout_hook=None,
    filecheck_hook=None,
    data_hook=None,
    report_hook=None,
    layout_raw=None,
):
    """(blocks, raw size, member locations) of a Windows point stream."""
    layout, filecheck, data = model()
    # each hook edits its document in place
    for hook, doc in (
        (layout_hook, layout),
        (filecheck_hook, filecheck),
        (data_hook, data),
    ):
        if hook:
            hook(doc)
    data[".ulrmm/layout.json"] = json.dumps(layout).encode()
    if layout_raw is not None:
        data[".ulrmm/layout.json"] = layout_raw
    data[".ulrmm/filecheck.json"] = json.dumps(filecheck).encode()
    report_at = POS[".ulrmm/filecheck.json"] + len(data[".ulrmm/filecheck.json"]) + 512
    report = {
        "format": 1,
        "writers": [{"name": "System Writer", "state": "STABLE", "failure": ""}],
        "volumes": [],
        "retries": [],
        "checks": {
            "mft": {"records": 0, "runs": 0, "violations": 0},
            "file_check": {"eligible": 4, "chosen": 4, "skipped": 0},
        },
        "members": [{"name": n, "offset": POS[n], "size": len(data[n])} for n in POS],
        "warnings": [],
        "timings_ms": {"metadata": 1, "snapshot": 1, "scan": 1, "transfer": 1},
    }
    if report_hook:
        report_hook(report)
    data[".ulrmm/report.json"] = json.dumps(report).encode()
    stream = bytearray(report_at + len(data[".ulrmm/report.json"]))
    for name, at in {**POS, ".ulrmm/report.json": report_at}.items():
        stream[at : at + len(data[name])] = data[name]
    blocks = {}
    for index in range(-(-len(stream) // BLOCK)):
        piece = bytes(stream[index * BLOCK : (index + 1) * BLOCK])
        if any(piece):
            blocks[index] = piece
    locations = {
        "layout": {
            "offset": POS[".ulrmm/layout.json"],
            "size": len(data[".ulrmm/layout.json"]),
        },
        "filecheck": {
            "offset": POS[".ulrmm/filecheck.json"],
            "size": len(data[".ulrmm/filecheck.json"]),
        },
        "report": {"offset": report_at, "size": len(data[".ulrmm/report.json"])},
    }
    return blocks, len(stream), locations


def vector():
    """(blocks, raw size, member locations) of the agent's stream vector."""
    stream = gzip.decompress(
        (Path(__file__).parent / "testdata/vss_stream.tar.gz").read_bytes()
    )
    with tarfile.open(fileobj=io.BytesIO(stream)) as tar:
        member = tar.getmember(".ulrmm/report.json")
        at = {"report": {"offset": member.offset_data, "size": member.size}}
    report = json.loads(stream[member.offset_data : member.offset_data + member.size])
    for m in report["members"]:
        key = {".ulrmm/layout.json": "layout", ".ulrmm/filecheck.json": "filecheck"}
        if m["name"] in key:
            at[key[m["name"]]] = {"offset": m["offset"], "size": m["size"]}
    blocks = {}
    for index in range(-(-len(stream) // BLOCK)):
        piece = stream[index * BLOCK : (index + 1) * BLOCK]
        if any(piece):
            blocks[index] = piece
    return blocks, len(stream), at


class WindowsPoint(SparseCase):
    def point(self, seed=SEED, built=None, **hooks):
        blocks, raw_size, locations = built or build(**hooks)
        native = {k: VSS_CAP[k] for k in ("min_target_size", "volumes", "device_uuid")}
        image = self.image(
            size=DISK_SIZE, sector_size=S, file_check_seed=seed, **native
        )
        self.run = BackupRun.objects.create(
            image=image, trigger="manual", status="running"
        )
        image, client, path = self.upload(blocks, image)
        body = {
            "size": raw_size,
            "parts": len(blocks),
            "sha256": seal_digest(raw_size, sorted(blocks.items())),
            **locations,
        }
        response = self.seal(client, path, body)
        self.assertEqual(response.status_code, 202, response.data)
        verify_image(str(image.pk))
        image.refresh_from_db()
        return image

    def failed(self, reason, **hooks):
        image = self.point(**hooks)
        self.assertEqual(
            (image.status, image.reason), (ImageStatus.FAILED, reason[:255])
        )
        return image


class TestWindowsPoint(WindowsPoint):
    def test_file_check_passes(self):
        image = self.point()
        self.assertEqual(image.status, ImageStatus.VERIFIED, image.reason)
        # the second block of C: was a gap
        self.assertNotIn(4, set(image.parts.values_list("index", flat=True)))
        self.assertEqual(image.native["file_check"], {"files": 4, "eligible": 4})
        self.run.refresh_from_db()
        self.assertEqual((self.run.status, self.run.warnings), ("succeeded", []))

    def test_layout_summary_stored(self):
        image = self.point()
        summary = image.native["layout_summary"]
        self.assertEqual(summary["firmware"], "uefi")
        self.assertEqual(
            [
                (d["guid"], d["system"], d["style"], d["size"], d["sector_size"])
                for d in summary["disks"]
            ],
            [(DISK, True, "gpt", DISK_SIZE, S), (DATA, False, "gpt", DATA_SIZE, S)],
        )
        self.assertEqual(
            [(p["mount"], p["imaged"]) for p in summary["disks"][1]["partitions"]],
            [("D:", True), ("E:", False)],
        )
        self.assertEqual(
            summary["disks"][0]["partitions"],
            [
                {
                    "number": 1,
                    "role": "esp",
                    "fs": "FAT32",
                    "mount": "",
                    "length": MiB,
                    "imaged": True,
                },
                {
                    "number": 2,
                    "role": "msr",
                    "fs": "",
                    "mount": "",
                    "length": MiB,
                    "imaged": False,
                },
                {
                    "number": 3,
                    "role": "windows",
                    "fs": "NTFS",
                    "mount": "C:",
                    "length": 4 * MiB,
                    "imaged": True,
                },
            ],
        )

    def test_agent_stream_vector_verifies(self):
        blocks, raw_size, locations = vector()
        # the zero block inside the Windows member is a gap
        self.assertLess(len(blocks), -(-raw_size // BLOCK))
        image = self.point(built=(blocks, raw_size, locations))
        self.assertEqual(image.status, ImageStatus.VERIFIED, image.reason)
        disks = image.native["layout_summary"]["disks"]
        self.assertEqual(
            [
                [(p["number"], p["role"], p["imaged"]) for p in d["partitions"]]
                for d in disks
            ],
            [
                [
                    (1, "esp", True),
                    (2, "msr", False),
                    (3, "windows", True),
                    (4, "recovery", True),
                ],
                [(1, "data", True), (2, "data", False)],
            ],
        )

    def test_layout_validation_table(self):
        def disks(fn):
            return lambda layout: fn(layout["disks"])

        def system(fn):
            return disks(lambda d: fn(d[0]))

        def drop(key):
            return system(lambda d: d.pop(key))

        def parts(fn):
            return system(lambda d: fn(d["partitions"]))

        cases = [
            (lambda layout: layout.update(format="1"), "the format is unknown"),
            (lambda layout: layout.update(format=0), "the format is unknown"),
            (lambda layout: layout.update(format=True), "the format is unknown"),
            (
                lambda layout: layout.update(method="windows-wbadmin-tar-v1"),
                "the method differs",
            ),
            (lambda layout: layout.pop("firmware"), "the firmware is missing"),
            (disks(lambda d: d.clear()), "it does not list 1 to 8 disks"),
            (
                disks(lambda d: d.extend(copy.deepcopy(d[1:]) * 7)),
                "it does not list 1 to 8 disks",
            ),
            (drop("gpt"), "a disk entry is malformed"),
            (system(lambda d: d.update(sector_size=1024)), "a disk entry is malformed"),
            (
                system(lambda d: d.update(guid=DISK.upper())),
                "a disk entry is malformed",
            ),
            (system(lambda d: d.update(key="../x")), "a disk entry is malformed"),
            (disks(lambda d: d[1].update(key=DISK)), "a disk entry is malformed"),
            (
                parts(lambda p: p.extend(copy.deepcopy(p[1:2]) * 126)),
                f"disk {DISK} has more than 128 partitions",
            ),
            (
                parts(lambda p: p[2].update(bitlocker="on")),
                f"a partition entry of disk {DISK} is malformed",
            ),
            (
                parts(lambda p: p[1].update(member=f"p/{DISK}/2.raw")),
                f"a partition entry of disk {DISK} is malformed",
            ),
            (
                parts(lambda p: p[2].update(member=f"p/{DISK}/1.raw")),
                f"a partition entry of disk {DISK} is malformed",
            ),
            (
                parts(lambda p: p[2].update(number=1)),
                f"a partition entry of disk {DISK} is malformed",
            ),
            (
                parts(lambda p: p[2].update(attributes=2**64)),
                f"a partition entry of disk {DISK} is malformed",
            ),
            (
                parts(lambda p: p[2].update(name="x" * 37)),
                f"a partition entry of disk {DISK} is malformed",
            ),
            (
                parts(lambda p: p[2].update(role="boot")),
                f"a partition entry of disk {DISK} is malformed",
            ),
            (
                parts(lambda p: p[2].update(offset=DISK_SIZE - MiB)),
                f"partition 3 lies outside disk {DISK}",
            ),
            (
                disks(lambda d: d[1].update(system=True)),
                "it has not exactly one GPT system disk",
            ),
            (
                disks(lambda d: d[0].update(system=False)),
                "it has not exactly one GPT system disk",
            ),
            (system(lambda d: d.update(style="mbr")), "a disk entry is malformed"),
            (disks(lambda d: d[1].update(style="mbr")), "a disk entry is malformed"),
            (
                parts(lambda p: p[1].update(role="esp")),
                "the system disk has not exactly one EFI system partition",
            ),
            (
                parts(lambda p: p[0].update(type=BASIC)),
                "the system disk has not exactly one EFI system partition",
            ),
            (
                system(lambda d: d.update(size=DISK_SIZE * 2)),
                "the system disk differs from the backup source",
            ),
            (
                parts(lambda p: p[2].update(member=None, read="none")),
                "partition 3 of the system disk has no member",
            ),
            (
                parts(lambda p: p[2].update(length=2 * MiB)),
                f"partition 3 of disk {DISK} has no member of its length",
            ),
            (
                disks(lambda d: d[1]["partitions"][0].update(member=f"p/{DATA}/7.raw")),
                f"partition 1 of disk {DATA} has no member of its length",
            ),
        ]
        for hook, rule in cases:
            with self.subTest(rule=rule):
                self.failed(INVALID + rule + ".", layout_hook=hook)
        self.failed(INVALID + "it is not a JSON object.", layout_raw=b"[1]")
        self.failed(BAD_REPORT, report_hook=lambda r: r.update(format=2))
        self.failed(BAD_REPORT, report_hook=lambda r: r.update(format=True))
        self.failed(
            BAD_REPORT, report_hook=lambda r: r["members"].append(r["members"][0])
        )
        self.failed(
            BAD_REPORT,
            report_hook=lambda r: r["members"].extend(
                [{"name": f"x{i}", "offset": 0, "size": 1} for i in range(1040)]
            ),
        )
        self.failed(
            BAD_REPORT, report_hook=lambda r: r["members"][0].update(offset=10**12)
        )

    def test_malformed_documents_refused(self):
        def parts(fn):
            return lambda layout: fn(layout["disks"][0]["partitions"])

        malformed = INVALID + f"a partition entry of disk {DISK} is malformed."
        for reason, hooks in (
            (malformed, {"layout_hook": parts(lambda p: p[2].pop("member"))}),
            (malformed, {"layout_hook": parts(lambda p: p.append([4, BASIC]))}),
            (
                INVALID + "it does not list 1 to 8 disks.",
                {"layout_hook": lambda layout: layout.update(disks=2)},
            ),
            (
                BAD_FILECHECK,
                {"filecheck_hook": lambda fc: fc["files"][0].pop("resident")},
            ),
            (
                BAD_FILECHECK,
                {"filecheck_hook": lambda fc: fc["files"][0].update(runs="x")},
            ),
        ):
            with self.subTest(reason=reason, hooks=hooks):
                self.failed(reason, **hooks)
        # a broken document no rule caught still fails the point
        with patch("imaging.windows._boot_sectors", side_effect=KeyError("fs")):
            self.failed(BAD_METADATA)

    def test_4k_sector_point(self):
        # GPT header, entry array and partition LBAs all in 4 KiB sectors
        with patch(f"{__name__}.S", 4096):
            image = self.point()
        self.assertEqual(image.status, ImageStatus.VERIFIED, image.reason)
        self.assertEqual(
            [d["sector_size"] for d in image.native["layout_summary"]["disks"]],
            [4096, 4096],
        )

    def test_newer_layout_format_refused(self):
        self.failed(NEWER, layout_hook=lambda layout: layout.update(format=2))

    def test_gpt_crc_and_layout_match(self):
        head = f"d/{DISK}/head.raw"

        def flip(at):
            def hook(data):
                data[head][at] ^= 0xFF

            return hook

        def rewrite(fn):
            def hook(data):
                layout, _, _ = model()
                parts = layout["disks"][0]["partitions"]
                fn(parts)
                data[head] = gpt_head(DISK, DISK_SIZE, parts)

            return hook

        for name, hook in (
            ("signature", flip(S)),
            ("header CRC", flip(S + 40)),
            ("entry array CRC", flip(2 * S + 200)),
            ("entry offset", rewrite(lambda p: p[2].update(offset=3 * MiB + S))),
            ("entry type", rewrite(lambda p: p[2].update(type=MSR_TYPE))),
            ("entry id", rewrite(lambda p: p[2].update(id=str(uuid.uuid4())))),
            ("missing entry", rewrite(lambda p: p.pop(1))),
            (
                "extra entry",
                rewrite(lambda p: p.append(part(4, BASIC, 7 * MiB, MiB, "data"))),
            ),
        ):
            with self.subTest(name=name):
                self.failed(TABLE, data_hook=hook)
        with self.subTest(name="disk guid"):
            self.failed(
                TABLE,
                data_hook=lambda d: d.update(
                    {
                        head: gpt_head(
                            DATA, DISK_SIZE, model()[0]["disks"][0]["partitions"]
                        )
                    }
                ),
            )

        # every disk lists all its partitions, the unselected ones without a member
        def unlisted(data):
            extra = model()[0]["disks"][1]["partitions"]
            data[f"d/{DATA}/head.raw"] = gpt_head(
                DATA,
                DATA_SIZE,
                extra + [part(3, BASIC, 5 * MiB, MiB, "data", disk=0x100)],
            )

        self.failed(
            f"The partition table of disk {DATA} does not match the layout.",
            data_hook=unlisted,
        )

    def test_boot_sector_magic(self):
        def clear(name, at):
            def hook(data):
                member = bytearray(data[name])
                member[at : at + 8] = b"\0" * 8
                data[name] = bytes(member)

            return hook

        self.failed(
            "Volume C: has no valid boot sector.", data_hook=clear(f"p/{DISK}/3.raw", 3)
        )
        self.failed(
            f"Volume p/{DISK}/1.raw has no valid boot sector.",
            data_hook=clear(f"p/{DISK}/1.raw", 82),
        )
        self.failed(
            "Volume D: has no valid boot sector.", data_hook=clear(f"p/{DATA}/1.raw", 3)
        )

    def test_file_check_mismatch_fails_point_with_reason(self):
        def changed(fc):
            fc["files"][0]["sha256"] = "0" * 64

        image = self.failed(
            "The file check failed: Windows\\System32\\drivers\\etc\\hosts differs from the snapshot.",
            filecheck_hook=changed,
        )
        self.run.refresh_from_db()
        self.assertEqual(self.run.status, "failed")
        self.failed(
            "The file check failed: Windows\\win.ini differs from the snapshot.",
            filecheck_hook=lambda fc: fc["files"][3].update(
                resident=base64.b64encode(b"; for 32-bit\n").decode()
            ),
        )
        long = "x\\" * 200
        self.failed(
            f"The file check failed: {long} differs from the snapshot.",
            filecheck_hook=lambda fc: fc["files"][2].update(path=long, sha256="1" * 64),
        )
        self.assertEqual(image.native.get("layout_summary"), None)

    def test_file_check_seed_mismatch_fails(self):
        self.failed(BAD_FILECHECK, seed="ffeeddccbbaa99887766554433221100")
        self.failed(
            BAD_FILECHECK, filecheck_hook=lambda fc: fc.update(seed=SEED.upper())
        )
        self.failed(BAD_FILECHECK, seed=None)

    def test_file_check_runs_outside_member_refused(self):
        for change in (
            {"runs": [[C - 4096, 8192]]},
            {"runs": [[C + 4 * MiB - 4096, 8192]]},
            {"runs": [[C + 64 * 1024, 4096]]},
            {"runs": [[C + 64 * 1024, 5000]]},
            {"runs": [[C + 64 * 1024, 8192]] * 4097},
            {"runs": [[C + 64 * 1024]]},
            {"runs": [[str(C), 8192]]},
            {"size": 64 * MiB + 1},
            {"init_size": 5001},
            {"member": f"p/{DISK}/9.raw"},
            {"member": ["p"]},
            {"resident": "AAAA"},
            {"sha256": "x"},
        ):
            with self.subTest(change=str(change)[:60]):
                self.failed(
                    BAD_FILECHECK,
                    filecheck_hook=lambda fc, c=change: fc["files"][0].update(c),
                )
        self.failed(
            BAD_FILECHECK,
            filecheck_hook=lambda fc: fc["files"].extend(fc["files"][:1] * 61),
        )
        self.failed(BAD_FILECHECK, filecheck_hook=lambda fc: fc.update(format=2))
        self.failed(
            BAD_FILECHECK,
            filecheck_hook=lambda fc: fc["files"][3].update(resident="!!"),
        )

    def test_file_check_none_eligible_warns(self):
        image = self.point(filecheck_hook=lambda fc: fc.update(files=[], eligible=0))
        self.assertEqual(image.status, ImageStatus.VERIFIED, image.reason)
        self.assertEqual(image.native["file_check"], {"files": 0, "eligible": 0})
        self.run.refresh_from_db()
        self.assertEqual(self.run.status, "succeeded")
        self.assertEqual(
            self.run.warnings,
            [{"code": "vss", "detail": "No file was eligible for the file check."}],
        )

    def test_init_size_zero_fill(self):
        # the agent hashes zeros past the initialized size, not the stale clusters
        def raw_tail(fc):
            fc["files"][1]["sha256"] = hashlib.sha256(FILE_B[:8000]).hexdigest()

        self.failed(
            "The file check failed: Users\\Public\\log.txt differs from the snapshot.",
            filecheck_hook=raw_tail,
        )
        image = self.point(
            filecheck_hook=lambda fc: fc["files"][1].update(
                init_size=0, sha256=hashlib.sha256(bytes(8000)).hexdigest()
            )
        )
        self.assertEqual(image.status, ImageStatus.VERIFIED, image.reason)

    def test_recheck_runs_windows_checks(self):
        image = self.point()
        self.assertEqual(image.status, ImageStatus.VERIFIED)
        Image.objects.filter(pk=image.pk).update(
            native={**image.native, "layout_summary": None}
        )
        verify_image(str(image.pk), recheck=True)
        image.refresh_from_db()
        self.assertEqual(image.status, ImageStatus.VERIFIED)
        self.assertEqual(image.native["layout_summary"]["firmware"], "uefi")
        # the seed of the claim no longer matches the stored file check
        Image.objects.filter(pk=image.pk).update(
            native={**image.native, "file_check_seed": "f" * 32}
        )
        verify_image(str(image.pk), recheck=True)
        image.refresh_from_db()
        self.assertEqual(
            (image.status, image.reason), (ImageStatus.FAILED, BAD_FILECHECK)
        )

    def restore(self, image, **body):
        confirmation = {
            "device_uuid": VSS_CAP["device_uuid"],
            "disk_id": "nvme-Target_Disk_0001",
            "target_agent_id": self.agent.agent_id,
            "confirmed": True,
            "raw_size": MIN_TARGET,
            "sector_size": S,
            **body,
        }
        url = f"/imaging/agents/{self.agent.agent_id}/images/{image.pk}/restore-access/"
        with patch("imaging.views.stepup_denied", return_value=None):
            return self.client.post(
                url,
                {k: v for k, v in confirmation.items() if v is not None},
                format="json",
            )

    def test_access_rules_for_vss_restore(self):
        image = self.point()
        small = "The target disk must be at least as large as the recorded partitions and use the source sector size."
        for unfit in (
            {"raw_size": MIN_TARGET - 1},
            {"sector_size": 4096},
            {"raw_size": None},
        ):
            response = self.restore(image, **unfit)
            self.assertEqual(response.status_code, 400, unfit)
            self.assertIn(small, str(response.data))
        response = self.restore(image)
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(Transfer.objects.get(pk=response.data["claim"]).volume, "")
        stored = image.parts.order_by("index").last().block
        (self.root / self.profile.destination / fanned(str(stored.pk))).unlink()
        response = self.restore(image)
        self.assertEqual(response.status_code, 409)
        self.assertIn("missing from the image store", response.data["detail"])

    def test_access_volume_rules(self):
        image = self.point()
        minimum = 2 * MiB + 2 * MiB
        small = f"The target disk must hold at least {minimum} bytes and use the sector size of the volume's disk."
        for volume in ("E:", "C:", "d:", "D", "DD:", 3):
            response = self.restore(image, volume=volume, raw_size=10 * minimum)
            self.assertEqual(response.status_code, 400, volume)
            self.assertEqual(response.data, {"volume": [VOLUME_TEXT]}, volume)
        for unfit in (
            {"raw_size": minimum - 1},
            {"sector_size": 4096},
            {"raw_size": None},
        ):
            response = self.restore(image, volume="D:", **unfit)
            self.assertEqual(response.status_code, 400, unfit)
            self.assertIn(small, str(response.data))
        # an empty choice is the system disk
        response = self.restore(image, volume="", raw_size=minimum)
        self.assertIn("as large as the recorded partitions", str(response.data))
        # the system-disk minimum does not apply to one volume
        response = self.restore(image, volume="D:", raw_size=minimum)
        self.assertEqual(response.status_code, 201, response.data)
        grant = Transfer.objects.get(pk=response.data["claim"])
        self.assertEqual(grant.volume, "D:")
        self.assertTrue(
            AuditLog.objects.filter(
                message__endswith=f"transfer {grant.id}, volume D:."
            ).exists()
        )
        # a point without a layout summary has no volumes to choose
        Image.objects.filter(pk=image.pk).update(
            native={**image.native, "layout_summary": None}
        )
        response = self.restore(image, volume="D:", raw_size=minimum)
        self.assertEqual(response.data, {"volume": [VOLUME_TEXT]})

    def test_transfer_metadata_carries_volume(self):
        image = self.point()
        client, path, _ = self.grant(image, Transfer.Direction.RESTORE, volume="D:")
        data = client.get(path, **self.transport).data
        self.assertEqual(
            (data["volume"], data["compression"], data["size"]),
            ("D:", "none", image.raw_size),
        )
        client, path, _ = self.grant(image, Transfer.Direction.RESTORE)
        self.assertEqual(client.get(path, **self.transport).data["volume"], "")
        capture = self.image(size=DISK_SIZE)
        client, path, _ = self.grant(capture)
        data = client.get(path, **self.transport).data
        self.assertEqual(
            (data["volume"], data["compression"], data["compression_level"]),
            ("", "zstd", 3),
        )


class TestVSSPoll(PollBase):
    def setUp(self):
        super().setUp()
        self.wbadmin = {**self.cap}
        self.cap = copy.deepcopy(VSS_CAP)

    def test_capability_rules_for_vss(self):
        text = "A ready provider must identify its source and recovery procedure."
        no_system = {**VSS_CAP, "volumes": VSS_CAP["volumes"][2:]}
        for cap in (
            no_system,
            {**VSS_CAP, "min_target_size": 0},
            {**VSS_CAP, "min_target_size": DISK_SIZE + 1},
        ):
            response = self.worker.post(
                self.url, {"capability": cap}, format="json", secure=True
            )
            self.assertEqual(response.status_code, 400)
            self.assertIn(text, str(response.data))
        # not ready needs neither
        self.assertEqual(
            self.poll(capability={**no_system, "ready": False}).status_code, 204
        )
        self.assertEqual(self.poll().status_code, 204)
        stored = NativeInventory.objects.get(agent=self.agent).capability
        self.assertEqual(stored["volumes"][0]["consistency"], "vss-snapshot")

    def test_capabilities_list_rules(self):
        both = [self.cap, WBADMIN_CAP]
        r = self.poll(protocol=2, capabilities=both)
        self.assertEqual(r.status_code, 204, getattr(r, "data", None))
        self.assertEqual(
            [c["method"] for c in self.state().capabilities],
            [WINDOWS_VSS_METHOD, WBADMIN_CAP["method"]],
        )
        self.assertEqual(
            NativeInventory.objects.get(agent=self.agent).capability["method"],
            WINDOWS_VSS_METHOD,
        )
        # the wbadmin primary with only the VSS entry
        r = self.poll(protocol=2, capability=WBADMIN_CAP, capabilities=[self.cap])
        self.assertEqual(r.status_code, 400)
        self.assertIn("The capability list must name the reported method.", str(r.data))
        linux = {**self.cap, "method": "linux-files-v1"}
        r = self.poll(protocol=2, capabilities=both + [linux])
        self.assertEqual(r.status_code, 400)
        self.assertIn(
            "The capture method belongs to a different platform.", str(r.data)
        )
        r = self.poll(protocol=2, capabilities=[self.cap, self.cap])
        self.assertEqual(r.status_code, 400)
        self.assertIn("Report each method once.", str(r.data))
        # wbadmin primary with both entries is the device before the switch
        r = self.poll(
            protocol=2,
            capability=WBADMIN_CAP,
            capabilities=[WBADMIN_CAP, {**self.cap, "ready": False}],
        )
        self.assertEqual(r.status_code, 204)

    def switched(self):
        return AuditLog.objects.filter(
            message="Backup method switched from windows-wbadmin-tar-v1 to windows-vss-volumes-v1."
        )

    def wbadmin_point(self):
        r = self.poll(capability=self.wbadmin)
        self.assertEqual(r.status_code, 204)
        old = self.queue()
        self.assertEqual(old.native["method"], "windows-wbadmin-tar-v1")
        return old

    def test_method_switch_audit_and_replacement(self):
        old = self.wbadmin_point()
        with patch("imaging.tasks.wake_imaging_agent.delay"):
            r = self.poll(protocol=2, capabilities=[self.cap, WBADMIN_CAP])
        self.assertEqual(r.status_code, 204)
        self.assertEqual(self.switched().count(), 1)
        self.assertFalse(Image.objects.filter(pk=old.pk).exists())
        new = Image.objects.get(agent=self.agent)
        self.assertEqual(
            (
                new.native["method"],
                new.status,
                new.trigger,
                new.operator,
                new.compression,
            ),
            (WINDOWS_VSS_METHOD, ImageStatus.WAITING, "manual", self.john, "zstd"),
        )
        self.assertTrue(
            AuditLog.objects.filter(
                message=f"Backup point {old.pk} replaced by {new.pk} after the method switch."
            ).exists()
        )
        # the same primary again is no switch
        self.poll(protocol=2, capabilities=[self.cap, WBADMIN_CAP])
        self.assertEqual(self.switched().count(), 1)
        self.assertEqual(Image.objects.get(agent=self.agent).pk, new.pk)

    def replaced(self, old, **poll):
        with patch("imaging.tasks.wake_imaging_agent.delay"):
            # a ready VSS probe is the only entry the agent sends
            r = self.poll(protocol=2, capabilities=[self.cap], **poll)
        self.assertEqual(r.status_code, 204)
        self.assertEqual(self.switched().count(), 1)
        self.assertFalse(Image.objects.filter(pk=old.pk).exists())
        new = Image.objects.get(agent=self.agent)
        self.assertEqual(
            (new.native["method"], new.status),
            (WINDOWS_VSS_METHOD, ImageStatus.WAITING),
        )
        self.assertTrue(
            AuditLog.objects.filter(
                message=f"Backup point {old.pk} replaced by {new.pk} after the method switch."
            ).exists()
        )
        return new

    def test_switch_replaces_point_with_live_transfer(self):
        old = self.wbadmin_point()
        transfer = Transfer.objects.create(
            image=old,
            direction="capture",
            target=self.agent,
            token_digest="x",
            expires_at=timezone.now() + timedelta(hours=1),
        )
        self.replaced(old)
        self.assertFalse(
            Transfer.objects.filter(
                pk=transfer.pk, expires_at__gt=timezone.now()
            ).exists()
        )
        # a not ready VSS primary audits the switch but replaces nothing
        Image.objects.update(status=ImageStatus.FAILED)
        old = self.wbadmin_point()
        not_ready = {**self.cap, "ready": False}
        self.poll(
            protocol=2, capability=not_ready, capabilities=[not_ready, WBADMIN_CAP]
        )
        self.assertEqual(self.switched().count(), 2)
        self.assertEqual(
            Image.objects.get(agent=self.agent, status=ImageStatus.WAITING).pk, old.pk
        )

    def test_switch_audited_on_stale_poll(self):
        old = self.wbadmin_point()
        version = self.state().config_version
        stale = {
            "version": version,
            "hash": "",
            "status": "none",
            "errors": [],
            "checks_version": version + 1,
        }
        self.replaced(old, config=stale)

    def test_switch_replaces_uploading_point(self):
        old = self.wbadmin_point()
        Image.objects.filter(pk=old.pk).update(status=ImageStatus.UPLOADING)
        self.replaced(old)

    def test_policy_warns_of_unmatched_drive_letter(self):
        self.assertEqual(self.poll().status_code, 204)
        body = {
            "name": "Volumes",
            "scope": "assigned",
            "config": {"volumes": ["Z:", "D:"]},
            "agents": [self.agent.agent_id],
        }
        with (
            patch("imaging.tasks.wake_imaging_agent.delay"),
            self.captureOnCommitCallbacks(execute=True),
        ):
            r = self.client.post("/imaging/policies/", body, format="json")
        self.assertEqual(r.status_code, 201, r.data)
        self.assertEqual(
            r.data["warnings"],
            [
                {
                    "agent_id": self.agent.agent_id,
                    "hostname": self.agent.hostname,
                    "unmatched": ["Z:"],
                    "unusable": [],
                }
            ],
        )

    def test_queue_vss_point_zstd_and_include(self):
        self.assertEqual(self.poll().status_code, 204)
        r = self.client.put(
            self.uri,
            {"set": {"volumes": ["D:"], "compression": "gzip", "compression_level": 9}},
            format="json",
        )
        self.assertEqual(r.status_code, 200, r.data)
        image = self.queue()
        self.assertEqual((image.compression, image.compression_level), ("zstd", 3))
        native = image.native
        self.assertEqual(native["include"], [vol(3), vol(1), vol(9)])
        self.assertEqual(native["missing"], [])
        self.assertEqual(native["stream_limit"], DISK_SIZE + 2 * MiB)
        Image.objects.update(status=ImageStatus.FAILED)
        self.assertEqual(
            self.client.put(
                self.uri, {"set": {"volumes": []}}, format="json"
            ).status_code,
            200,
        )
        native = self.queue().native
        self.assertEqual(
            (native["include"], native["stream_limit"]), ([vol(3), vol(1)], DISK_SIZE)
        )

    def test_queue_vss_point_none_compression(self):
        self.assertEqual(self.poll().status_code, 204)
        r = self.client.put(self.uri, {"set": {"compression": "none"}}, format="json")
        self.assertEqual(r.status_code, 200, r.data)
        image = self.queue()
        self.assertEqual((image.compression, image.compression_level), ("none", 0))

    def test_claim_carries_seed_and_run_config(self):
        self.identity()
        self.poll(protocol=2, seal=True)
        image = self.queue()
        seeds = []
        for _ in range(2):
            with patch(
                "imaging.native.envelope.seal_response", wraps=envelope.seal_response
            ) as seal:
                r = self.poll(protocol=2, seal=True)
            self.assertEqual(r.status_code, 200)
            data = seal.call_args.args[2]
            image.refresh_from_db()
            self.assertRegex(data["file_check_seed"], r"\A[0-9a-f]{32}\Z")
            self.assertEqual(image.native["file_check_seed"], data["file_check_seed"])
            self.assertEqual(
                (
                    data["run_config"]["exclude_paging_files"],
                    data["run_config"]["vss_writer_failure"],
                ),
                (True, "warn"),
            )
            seeds.append(data["file_check_seed"])
            # the run ended interrupted: the next poll claims the point again
            BackupRun.objects.update(status="interrupted")
            Transfer.objects.update(expires_at=timezone.now())
        self.assertNotEqual(*seeds)
        # a wbadmin point gets no seed, and the device settings reach the claim
        Image.objects.update(status=ImageStatus.FAILED)
        self.poll(capability=self.wbadmin)
        r = self.client.put(
            self.uri,
            {"set": {"exclude_paging_files": False, "vss_writer_failure": "fail"}},
            format="json",
        )
        self.assertEqual(r.status_code, 200, r.data)
        self.queue()
        with patch(
            "imaging.native.envelope.seal_response", wraps=envelope.seal_response
        ) as seal:
            r = self.poll(
                protocol=2,
                seal=True,
                capability=self.wbadmin,
                capabilities=[self.wbadmin],
            )
        self.assertEqual(r.status_code, 200)
        data = seal.call_args.args[2]
        self.assertNotIn("file_check_seed", data)
        self.assertEqual(
            (
                data["run_config"]["exclude_paging_files"],
                data["run_config"]["vss_writer_failure"],
            ),
            (False, "fail"),
        )

    def test_restarted_agent_fails_its_vss_point(self):
        self.identity()
        self.poll(protocol=2, seal=True)
        image = self.queue()
        self.assertEqual(self.poll(protocol=2, seal=True).status_code, 200)
        run = BackupRun.objects.get(image=image, status="running")
        # a poll means the agent holds no run, and the snapshot is gone with it
        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(self.poll(protocol=2, seal=True).status_code, 204)
        run.refresh_from_db()
        image.refresh_from_db()
        self.assertEqual((run.status, run.reason), ("failed", AGENT_STOPPED))
        self.assertEqual((image.status, image.reason), ("failed", AGENT_STOPPED))
        self.assertFalse(
            Transfer.objects.filter(image=image, expires_at__gt=timezone.now()).exists()
        )
        self.assertEqual(self.state().consecutive_failures, 1)
        # the device takes the next point at once
        self.queue()
        self.assertEqual(self.poll(protocol=2, seal=True).status_code, 200)

    def test_fix_audit_names_fix_text_without_argv(self):
        fix = "Set the shadow storage of C: to 10 percent of the volume."
        check = agent_check(
            "fixed",
            id="win.shadow_storage",
            fix=fix,
            fixed_at=1764000000000,
            blocking=False,
        )
        self.assertEqual(self.poll(protocol=2, checks=[check]).status_code, 204)
        self.assertTrue(
            AuditLog.objects.filter(
                message=f"Backup readiness fix win.shadow_storage applied: {fix}"
            ).exists()
        )
        self.assertTrue(
            WarningSerializer(data={"code": "vss", "detail": "x"}).is_valid()
        )
