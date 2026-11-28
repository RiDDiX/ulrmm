# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import contextlib
import copy
import gzip
import hashlib
import io
import json
import os
import random
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import ulrmm_image_recovery as recovery

BLOCK = recovery.NATIVE_CHUNK
MIB = 1 << 20
SECTOR = 512
SYSTEM = "6f0f5a7e-3c2b-4d8e-9a51-0c6d1f2e3a4b"
EXTRA = "9b1e4c2d-7a6f-4e3b-8c5d-1a2b3c4d5e6f"
ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
MSR = "e3c9e316-0b5c-4db8-817d-f92df00215ae"
DATA = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
WINRE = "de94bba4-06d1-4d40-a16a-bfd50179d6ac"
SEAL_VECTORS = (
    Path(__file__).resolve().parents[2] / "api/ulrmm/imaging/testdata/seal_vectors.json"
)
BIOS = {"architecture": "x86_64", "boot_mode": "bios"}
UEFI = {"architecture": "x86_64", "boot_mode": "uefi"}


def part_id(n):
    return f"1c3e5a7b-9d2f-4e61-8a0b-c4d5e6f708{n:02x}"


def seal(raw_size, parts):
    """The seal digest v2 of (index, id hex) pairs."""
    digest = hashlib.sha256(
        b"ulrmm-seal-2\n" + struct.pack(">QQ", raw_size, len(parts))
    )
    for index, ident in parts:
        digest.update(struct.pack(">Q", index) + bytes.fromhex(ident))
    return digest.hexdigest()


def make_gpt(disk, size, specs, sector=SECTOR):
    """head.raw (the first MiB) and gpt-backup.raw of a disk with these entries."""
    last = size // sector - 1
    entries = bytearray(128 * 128)
    for p in specs:
        struct.pack_into(
            "<16s16sQQQ72s",
            entries,
            (p["number"] - 1) * 128,
            uuid.UUID(p["type"]).bytes_le,
            uuid.UUID(p["id"]).bytes_le,
            p["offset"] // sector,
            (p["offset"] + p["length"]) // sector - 1,
            p["attributes"],
            p["name"].encode("utf-16-le"),
        )
    sectors = len(entries) // sector

    def header(mine, other, at):
        fields = (b"EFI PART", 0x10000, 92, 0, 0, mine, other, 2 + sectors)
        fields += (last - sectors - 1, uuid.UUID(disk).bytes_le, at, 128, 128)
        h = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", *fields, zlib.crc32(entries)))
        h[16:20] = struct.pack("<I", zlib.crc32(h))
        return bytes(h).ljust(sector, b"\0")

    mbr = bytearray(sector)
    mbr[446:462] = struct.pack(
        "<B3sB3sII", 0, b"\0\2\0", 0xEE, b"\xff" * 3, 1, min(last, 0xFFFFFFFF)
    )
    mbr[510:512] = b"\x55\xaa"
    head = (bytes(mbr) + header(1, last, 2) + bytes(entries)).ljust(MIB, b"\0")
    return head, bytes(entries) + header(last, 1, last - sectors)


def contents(rng, size, used):
    """size bytes: random 2 MiB pieces at the indices in used, zeros elsewhere."""
    data = bytearray(size)
    for k in used:
        data[k * BLOCK : (k + 1) * BLOCK] = rng.randbytes(min(BLOCK, size - k * BLOCK))
    return bytes(data)


def member_header(name, size, offset):
    """The tar header of a member; one of at least one block ends on the grid."""
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = size, 0o600, 0
    if size >= BLOCK:
        gap = -offset % BLOCK
        gap += BLOCK if gap < 2048 else 0
        record = gap - 1024
        # padding is a PAX comment, as the agent writes it
        info.pax_headers = {"comment": "x" * (record - len(str(record)) - 10)}
    header = info.tobuf(tarfile.PAX_FORMAT)
    assert size < BLOCK or (offset + len(header)) % BLOCK == 0
    return header


def tar_members(members):
    """A PAX tar of (name, data); returns it and the data offset and size per name."""
    out, at = bytearray(), {}
    for name, data in members:
        out += member_header(name, len(data), len(out))
        at[name] = (len(out), len(data))
        out += data + bytes(-len(data) % 512)
    return out, at


def make_disk(rng, key, size, specs, system):
    """A disk: its layout entry, its image bytes and its stream members."""
    head, backup = make_gpt(key, size, specs)
    image = bytearray(size)
    image[:MIB], image[-len(backup) :] = head, backup
    members = [(f"d/{key}/head.raw", head), (f"d/{key}/gpt-backup.raw", backup)]
    partitions = []
    for p in specs:
        data = contents(rng, p["length"], p["used"]) if p["used"] is not None else None
        member = f"p/{key}/{p['number']}.raw" if data is not None else None
        if data is not None:
            image[p["offset"] : p["offset"] + p["length"]] = data
            members.append((member, data))
        partitions.append(
            {k: p[k] for k in ("number", "type", "id", "offset", "length")}
            | {"attributes": p["attributes"], "name": p["name"], "role": p["role"]}
            | {"volume": "", "mount": p["mount"], "fs": p["fs"], "bitlocker": "off"}
            | {"member": member, "read": "shadow" if member else "none"}
        )
    disk = {"key": key, "system": system, "style": "gpt", "guid": key}
    disk |= {"size": size, "sector_size": SECTOR, "partitions": partitions}
    disk["gpt"] = {"entries": 128, "entry_size": 128, "first_usable": 34}
    disk["gpt"]["last_usable"] = size // SECTOR - 34
    return disk, bytes(image), members


def spec(number, kind, offset, length, role, used, mount="", fs="", name=""):
    ident = part_id(number + 16 * (mount == "D:"))
    attributes = 0 if role == "windows" else 1 << 63
    return (
        {"number": number, "type": kind, "id": ident, "offset": offset}
        | {"length": length, "attributes": attributes, "name": name, "role": role}
        | {"used": used, "mount": mount, "fs": fs}
    )


SYSTEM_SPECS = [
    spec(1, ESP, 1 * MIB, 4 * MIB, "esp", [0], fs="FAT32", name="EFI system partition"),
    spec(2, MSR, 5 * MIB, 2 * MIB, "msr", None, name="Microsoft reserved partition"),
    spec(3, DATA, 7 * MIB, 10 * MIB, "windows", [0, 2, 3], "C:", "NTFS"),
    spec(4, WINRE, 17 * MIB, 4 * MIB, "recovery", [1], fs="NTFS"),
    # lengths off the block grid: a short last piece, and one inside a block
    spec(5, DATA, 21 * MIB, 5 * MIB, "data", [0, 2], fs="NTFS"),
    spec(6, DATA, 26 * MIB, 1 * MIB, "other", [0]),
]
EXTRA_SPECS = [
    spec(1, DATA, 1 * MIB, 8 * MIB, "data", [0, 3], "D:", "NTFS", "Data"),
    # a volume that was not selected: in the layout without a member
    spec(2, DATA, 9 * MIB, 4 * MIB, "data", None, "E:", "NTFS", "Old"),
]


def make_point(change=None, extra=(), drop=(), damage=None, order=None, report=True):
    """A synthetic Windows point as the agent streams it: a 32 MiB system disk with
    ESP, MSR, C:, a recovery partition and two short ones, and a 16 MiB disk with
    D: and the unselected E:. Members, layout.json, filecheck.json and report.json
    follow the agent's stream writer."""
    rng = random.Random(7)
    system, image, members = make_disk(rng, SYSTEM, 32 * MIB, SYSTEM_SPECS, True)
    other, other_image, other_members = make_disk(
        rng, EXTRA, 16 * MIB, EXTRA_SPECS, False
    )
    layout = {"format": 1, "method": recovery.VSS_METHOD, "firmware": "uefi"}
    layout |= {"windows": {"build": 26200, "product_type": 1}, "disks": [system, other]}
    if change:
        change(layout)
    data = json.dumps(layout).encode()
    members = [(".ulrmm/layout.json", data), *members, *other_members, *extra]
    check = {"format": 1, "seed": "00" * 16, "count": 32, "eligible": 0, "files": []}
    members.append((".ulrmm/filecheck.json", json.dumps(check).encode()))
    members = [(name, damage(name, body) if damage else body) for name, body in members]
    members = [m for m in members if m[0] not in drop]
    if order:
        members = order(members)
    stream, at = tar_members(members)
    listed = [{"name": n, "offset": o, "size": s} for n, (o, s) in at.items()]
    log = {"format": 1, "writers": [], "volumes": [], "retries": []}
    log["checks"] = {"mft": {"records": 0, "runs": 0, "violations": 0}}
    log["checks"]["file_check"] = {"eligible": 0, "chosen": 0, "skipped": 0}
    log |= {"members": listed, "warnings": [], "timings_ms": {"transfer": 0}}
    tail = tar_members([(".ulrmm/report.json", json.dumps(log).encode())])[0]
    raw = bytes(stream + (tail if report else b"") + bytes(1024))
    summary = {"firmware": "uefi", "disks": []}
    for disk in (system, other):
        summary["disks"].append(
            {k: disk[k] for k in ("guid", "system", "style", "size", "sector_size")}
            | {
                "partitions": [
                    {k: p[k] for k in ("number", "role", "fs", "mount", "length")}
                    | {"imaged": p["member"] is not None}
                    for p in disk["partitions"]
                ]
            }
        )
    native = {"method": recovery.VSS_METHOD, "size": 32 * MIB, "sector_size": SECTOR}
    native |= {"min_target_size": 27 * MIB + 33 * SECTOR, "layout_summary": summary}
    point = SimpleNamespace(
        native=native, image=image, other_image=other_image, layout=layout
    )
    point.offsets = at
    return with_raw(point, raw)


def with_raw(point, raw):
    """A copy of point with the stream raw, its parts listed and sealed again;
    blocks of zeros are gaps."""
    parts = [
        (
            i // BLOCK,
            hashlib.sha256(raw[i : i + BLOCK]).hexdigest(),
            len(raw[i : i + BLOCK]),
        )
        for i in range(0, len(raw), BLOCK)
        if any(raw[i : i + BLOCK])
    ]
    point = SimpleNamespace(**vars(point))
    point.raw, point.parts = raw, parts
    point.seal = seal(len(raw), [(i, d) for i, d, _ in parts])
    return point


def fetched(point, unwanted):
    """The data/ offsets a restore requests: every present block except those
    wholly inside the data of a member that is not written."""
    ranges = [point.offsets[name] for name in unwanted]
    return [
        i * BLOCK
        for i, _, _ in point.parts
        if not any(at <= i * BLOCK and (i + 1) * BLOCK <= at + n for at, n in ranges)
    ]


AGENT_VECTOR = (
    Path(__file__).resolve().parents[2] / "api/ulrmm/imaging/testdata/vss_stream.tar.gz"
)


def agent_point():
    """The agent's stream vector as a point: raw, parts, seal, layout and offsets."""
    raw = gzip.decompress(AGENT_VECTOR.read_bytes())
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        offsets = {m.name: (m.offset_data, m.size) for m in tar.getmembers()}
        layout = json.load(tar.extractfile(".ulrmm/layout.json"))
    (system,) = [d for d in layout["disks"] if d["system"]]
    end = max(p["offset"] + p["length"] for p in system["partitions"])
    summary = {"disks": copy.deepcopy(layout["disks"])}
    for disk in summary["disks"]:
        for p in disk["partitions"]:
            p["imaged"] = p["member"] is not None
    native = {"method": recovery.VSS_METHOD, "size": system["size"]}
    native |= {"sector_size": system["sector_size"], "layout_summary": summary}
    native["min_target_size"] = end + 33 * system["sector_size"]
    point = SimpleNamespace(native=native, layout=layout, system=system)
    point.offsets = offsets
    return with_raw(point, raw)


class Server:
    """The transfer endpoints a restore grant uses, served from a point in memory."""

    keepalive = recovery.Transfer.keepalive

    def __init__(self, point, volume="", page=recovery.PARTS_PAGE):
        self.point, self.page = point, page
        self.manifest = {
            "native": point.native,
            "compression": "none",
            "size": len(point.raw),
            "raw_size": len(point.raw),
            "sha256": point.seal,
            "raw_sha256": point.seal,
            "agent_id": "win",
            "image_id": "image",
            "network_mode": "internet",
            "volume": volume,
        }
        self.listing = None
        self.data, self.completed, self.reported = [], None, False
        self.last, self.calls = recovery.time.monotonic(), []

    def request(
        self, method, endpoint="", payload=None, limit=64 << 10, committed=None
    ):
        self.last = recovery.time.monotonic()
        self.calls.append((self.last, endpoint))
        if not endpoint:
            return json.dumps(self.manifest)
        if endpoint.startswith("parts/list/?after="):
            after = int(endpoint.rpartition("=")[2])
            rows = [p for p in self.point.parts if p[0] > after][: self.page + 1]
            more, rows = len(rows) > self.page, rows[: self.page]
            body = {
                "raw_size": len(self.point.raw),
                "parts_count": len(self.point.parts),
                "seal": self.point.seal,
                "sparse": True,
                "parts": [
                    {"i": i, "id": d, "size": s, "stored": s} for i, d, s in rows
                ],
                "next": rows[-1][0] if more else None,
            }
            if self.listing:
                self.listing(body)
            data = json.dumps(body).encode()
        elif endpoint.startswith("data/?offset="):
            offset = int(endpoint.rpartition("=")[2])
            self.data.append(offset)
            data = self.point.raw[offset : offset + BLOCK]
        elif endpoint == "complete/":
            self.completed, data = payload, b""
        else:
            assert endpoint == "integrity-failed/", endpoint
            self.reported, data = True, b""
        assert len(data) <= limit
        return data


def tools(command, **kwargs):
    """lsblk, wipefs and blkid of a blank target."""
    name = command[0]
    listing = {"blockdevices": [{"name": command[-1]}]}
    output = json.dumps(listing) if name == "lsblk" else ""
    return subprocess.CompletedProcess(command, 2 if name == "blkid" else 0, output, "")


REAL_RUN = subprocess.run


def sfdisk(test, path):
    """sfdisk's own check and dump of a GPT, or None without sfdisk."""
    if not shutil.which("sfdisk"):
        return None
    env = os.environ | {"LC_ALL": "C"}
    for command in (["sfdisk", "--verify", path], ["sfdisk", "--json", path]):
        check = REAL_RUN(command, capture_output=True, text=True, env=env)
        test.assertEqual((check.returncode, check.stderr), (0, ""))
    return json.loads(check.stdout)["partitiontable"]


def gpt_header(image, lba):
    h = image[lba * SECTOR : (lba + 1) * SECTOR]
    fields = struct.unpack_from("<8sIIIIQQQQ16sQIII", h)
    return fields, zlib.crc32(h[:16] + bytes(4) + h[20:92]) == fields[3]


class WindowsRestoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.point = make_point()

    def restore(self, point=None, size=32 * MIB, volume="", fill=False, zero=True):
        """restore_windows onto a file that stands in for the target disk."""
        server = Server(point or self.point, volume)
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = folder / "target"
        with path.open("wb") as target:
            target.write(random.Random(3).randbytes(size) if fill else b"")
            target.truncate(size)
        run = SimpleNamespace(
            server=server, path=path, zeroed=[], reread=[], writable=0
        )
        run.geometry = {"raw_size": size, "sector_size": SECTOR}

        @contextlib.contextmanager
        def verify(disk_id, writable=False):
            run.writable += writable
            with path.open("r+b" if writable else "rb", buffering=0) as disk:
                yield disk, run.geometry | {"disk_id": disk_id}

        def zero_out(fd, start, length):
            run.zeroed.append((start, length))
            if zero:
                os.pwrite(fd, bytes(length), start)

        run.confirm = mock.Mock(return_value=True)
        run.call = lambda host=UEFI: recovery.restore_windows(
            server,
            dict(server.manifest),
            SimpleNamespace(disk_id="nvme-target"),
            host,
            verify,
            run.confirm,
        )
        self.enterContext(mock.patch.object(recovery, "zero_out", zero_out))
        self.enterContext(mock.patch.object(recovery, "reread", run.reread.append))
        self.enterContext(mock.patch.object(recovery.subprocess, "run", tools))
        return run

    def assertRefused(self, run, message, host=UEFI):
        with self.assertRaisesRegex(recovery.RecoveryError, message):
            run.call(host)
        self.assertIsNone(run.server.completed)

    def test_part_list_pages_and_seal_v2(self):
        vectors = json.loads(SEAL_VECTORS.read_text())
        self.assertGreaterEqual(len(vectors), 5)
        for vector in vectors:
            raw_size, listed = vector["raw_size"], vector["parts"]
            self.assertEqual(seal(raw_size, listed), vector["sha256"])
            point = SimpleNamespace(raw=bytes(raw_size), seal=vector["sha256"])
            point.native = {"method": recovery.VSS_METHOD}
            point.parts = [(i, d, min(BLOCK, raw_size - i * BLOCK)) for i, d in listed]
            for page in (1, 2048):
                with self.subTest(raw_size=raw_size, page=page):
                    server = Server(point, page=page)
                    indices, ids = recovery.part_list(server, server.manifest)
                    self.assertEqual(list(indices), [i for i, _ in listed])
                    self.assertEqual(ids.hex(), "".join(d for _, d in listed))
                    present = {i for i, _ in listed}
                    for index in range(raw_size // BLOCK + 1):
                        known = recovery.part_id((indices, ids), index)
                        self.assertEqual(known is not None, index in present)

    def test_part_list_refusals(self):
        def first(body, **change):
            body["parts"][0].update(change)

        def swap(body):
            body["parts"][:2] = body["parts"][1::-1]

        cases = [
            (swap, "the indices do not rise"),
            (lambda b: b["parts"].insert(1, dict(b["parts"][0])), "do not rise"),
            (
                lambda b: first(b, size=BLOCK - 1),
                "a block other than the last is short",
            ),
            (lambda b: b["parts"][-1].update(i=b["parts"][-1]["i"] + 1), "beyond"),
            (lambda b: b["parts"][-1].update(size=BLOCK), "beyond the point"),
            (lambda b: b.update(parts_count=b["parts_count"] + 1), "sealed count"),
            (lambda b: b.update(seal="0" * 64), "describes another point"),
            (lambda b: b.update(raw_size=b["raw_size"] + 1), "describes another"),
            (lambda b: b["parts"].pop(), "differs from the sealed count"),
            (lambda b: first(b, id="0" * 64), "the seal digest differs"),
            (lambda b: b["parts"].extend([b["parts"][-1]] * 2048), "too many entries"),
            (lambda b: b.update(next=b["parts"][0]["i"]), "do not follow each other"),
            (lambda b: first(b, id="zz"), "The part list of this point is invalid."),
            (lambda b: first(b, size=0), "an entry is malformed"),
            (lambda b: first(b, id="00" * 31), "an entry is malformed"),
        ]
        for change, message in cases:
            with self.subTest(message=message):
                run = self.restore()
                run.server.listing = change
                self.assertRefused(run, message)
                # refused before the target is opened for writing or a block is read
                self.assertEqual((run.writable, run.server.data), (0, []))
                run.confirm.assert_not_called()

    def test_gap_produced_locally_no_request(self):
        run = self.restore()
        run.call()
        present = [i * BLOCK for i, _, _ in self.point.parts]
        self.assertEqual(run.server.data, fetched(self.point, [f"p/{EXTRA}/1.raw"]))
        self.assertLess(len(present), -(-len(self.point.raw) // BLOCK))
        self.assertEqual(run.server.completed, {"raw_sha256": self.point.seal})

    def test_present_block_id_mismatch_refused(self):
        point = copy.copy(self.point)
        index = point.parts[3][0]
        raw = bytearray(point.raw)
        raw[index * BLOCK + 100] ^= 1
        point.raw = bytes(raw)
        run = self.restore(point)
        self.assertRefused(
            run, "Restore stopped: the point failed its integrity check."
        )
        self.assertTrue(run.server.reported)

    def test_unexpected_member_refused(self):
        def damage_c(name, body):
            return body[:-SECTOR] if name == f"p/{SYSTEM}/3.raw" else body

        cases = [
            (dict(extra=[("v/root/etc/passwd", b"x")]), "unexpected member v/root"),
            (dict(extra=[(f"d/{SYSTEM}/other.raw", b"x")]), "unexpected member d/"),
            (dict(extra=[(f"p/{EXTRA}/9.raw", b"x")]), "unexpected member p/"),
            (dict(extra=[(f"p/{part_id(1)}/1.raw", b"x")]), "unexpected member p/"),
            (dict(extra=[("../escape", b"x")]), "unexpected member ../escape"),
            (
                dict(extra=[(f"d/{SYSTEM}/head.raw", bytes(MIB))]),
                "unexpected member d/",
            ),
            (dict(damage=damage_c), f"unexpected member p/{SYSTEM}/3.raw"),
            (dict(drop=[f"p/{SYSTEM}/3.raw"]), f"unexpected member p/{SYSTEM}/4.raw"),
            # members: layout, system head, backup, p 1, 3 to 6, other head, backup, p 1
            (
                dict(order=lambda m: [m[0], *m[8:11], *m[1:8], *m[11:]]),
                f"member d/{EXTRA}",
            ),
            (
                dict(order=lambda m: [*m[:4], m[5], m[4], *m[6:]]),
                f"member p/{SYSTEM}/4.raw",
            ),
            (
                dict(order=lambda m: [*m[:3], m[4], m[3], *m[5:]]),
                f"member p/{SYSTEM}/3.raw",
            ),
            (dict(report=False), "lacks .ulrmm/report.json"),
            (dict(drop=[".ulrmm/filecheck.json"]), "unexpected member .ulrmm/report"),
            (dict(drop=[f"d/{SYSTEM}/gpt-backup.raw"]), "unexpected member p/"),
            (dict(drop=[".ulrmm/layout.json"]), "unexpected member d/"),
        ]
        for kwargs, message in cases:
            with self.subTest(message=message):
                self.assertRefused(self.restore(make_point(**kwargs)), message)

    def test_report_must_match_stream(self):
        # the report's entry of layout.json, whose data starts after one header
        raw = self.point.raw.replace(b'"offset": 512,', b'"offset": 513,', 1)
        self.assertNotEqual(raw, self.point.raw)
        run = self.restore(with_raw(self.point, raw))
        self.assertRefused(run, "report of this point does not match")
        at = self.point.raw.index(b'{"format": 1, "writers"')
        raw = self.point.raw[:at] + b"[" + self.point.raw[at + 1 :]
        run = self.restore(with_raw(self.point, raw))
        self.assertRefused(run, "The report of this point is invalid.")

    def test_layout_caps(self):
        native = self.point.native
        layout = self.point.layout

        def disk(field, value, index=0):
            return lambda doc: doc["disks"][index].update({field: value})

        def part(field, value, index=0):
            return lambda doc: doc["disks"][0]["partitions"][index].update(
                {field: value}
            )

        cases = [
            (lambda d: d.update(format=2), "unsupported format"),
            (lambda d: d.update(method="linux-files-v1"), "another method"),
            (lambda d: d["disks"].extend([d["disks"][1]] * 7), "1 to 8 disks"),
            (lambda d: d["disks"][0]["partitions"].extend([{}] * 125), "too many"),
            (disk("guid", EXTRA), "not its GPT GUID"),
            (disk("key", "Disk0"), "not its GPT GUID"),
            (disk("sector_size", 1024), "geometry is invalid"),
            (lambda d: d["disks"][0]["gpt"].update(entry_size=64), "table size"),
            (lambda d: d["disks"][0]["gpt"].update(entries=4096), "table size"),
            (part("number", 129), "partition number"),
            (part("number", 1, 1), "partition number"),
            (part("offset", 31 * MIB), "outside its disk"),
            (part("length", 1000), "outside its disk"),
            (part("type", "ESP"), "partition entry is invalid"),
            (part("attributes", 1 << 64), "partition entry is invalid"),
            (part("name", "x" * 37), "partition entry is invalid"),
            (part("member", f"p/{SYSTEM}/9.raw"), "partition member is invalid"),
            (part("read", "none"), "partition member is invalid"),
            (part("member", None, 2), "partition member is invalid"),
            (disk("system", True, 1), "not exactly one system disk"),
            (disk("system", False), "not exactly one system disk"),
            (disk("style", "mbr"), "does not use GPT"),
            (part("role", "data"), "no single EFI system partition"),
            (disk("size", 64 * MIB), "differs from the approved one"),
            (lambda d: d["disks"][0].pop("gpt"), "missing or has the wrong type"),
        ]
        for change, message in cases:
            with self.subTest(message=message):
                doc = copy.deepcopy(layout)
                change(doc)
                with self.assertRaisesRegex(recovery.RecoveryError, message):
                    recovery.vss_layout(json.dumps(doc), native)
        self.assertEqual(recovery.vss_layout(json.dumps(layout), native)[0], layout)
        big = make_point(change=lambda d: d.update(pad=" " * MIB))
        self.assertRefused(self.restore(big), "layout is invalid: it is too large")

    def test_gpt_rewrite_larger_disk(self):
        size = 40 * MIB
        run = self.restore(size=size)
        run.call()
        image = run.path.read_bytes()
        last = size // SECTOR - 1
        primary, primary_ok = gpt_header(image, 1)
        backup, backup_ok = gpt_header(image, last)
        self.assertTrue(primary_ok and backup_ok)
        self.assertEqual(primary[5:9], (1, last, 34, last - 33))
        self.assertEqual(backup[5:9], (last, 1, 34, last - 33))
        self.assertEqual((primary[10], backup[10]), (2, last - 32))
        self.assertEqual(primary[13], backup[13])
        entries = image[2 * SECTOR : 34 * SECTOR]
        self.assertEqual(image[(last - 32) * SECTOR : last * SECTOR], entries)
        self.assertEqual(zlib.crc32(entries), primary[13])
        self.assertEqual(struct.unpack_from("<B3xII", image, 450), (0xEE, 1, last))
        # boot code, entries and partitions are the source disk's
        self.assertEqual(image[:446], self.point.image[:446])
        self.assertEqual(
            image[2 * SECTOR : 27 * MIB], self.point.image[2 * SECTOR : 27 * MIB]
        )
        table = sfdisk(self, run.path)
        if table:
            self.assertEqual(
                (table["id"].lower(), table["lastlba"]), (SYSTEM, last - 33)
            )
            self.assertEqual(
                [(p["start"], p["size"]) for p in table["partitions"]],
                [(p["offset"] // SECTOR, p["length"] // SECTOR) for p in SYSTEM_SPECS],
            )

    def test_gpt_same_size_equals_backup_raw(self):
        run = self.restore(fill=True)
        run.call()
        self.assertEqual(run.path.read_bytes(), self._expected(fill=True))

        def damage(name, body):
            return body[:-1] + b"\x01" if name.endswith("gpt-backup.raw") else body

        run = self.restore(make_point(damage=damage))
        self.assertRefused(run, "backup partition table differs from the recorded one")
        self.assertEqual(run.path.read_bytes(), bytes(32 * MIB))

    def test_gpt_same_size_stale_backup_rewritten(self):
        def backup(change):
            def damage(name, body):
                if name != f"d/{SYSTEM}/gpt-backup.raw":
                    return body
                body = bytearray(body)
                change(body, len(body) - SECTOR)
                return bytes(body)

            return damage

        def header_crc(body, at):
            body[at + 16 : at + 20] = bytes(4)
            struct.pack_into("<I", body, at + 16, zlib.crc32(body[at : at + 92]))

        def zeros(body, at):
            body[:] = bytes(len(body))

        def elsewhere(body, at):
            # the backup header of the disk before it was grown
            struct.pack_into("<Q", body, at + 24, 32 * MIB // SECTOR - 100)
            header_crc(body, at)

        def entries(body, at):
            body[60] ^= 1
            struct.pack_into("<I", body, at + 88, zlib.crc32(body[:at]))
            header_crc(body, at)

        last = 32 * MIB // SECTOR - 1
        for change in (zeros, elsewhere):
            with self.subTest(change=change.__name__):
                run = self.restore(make_point(damage=backup(change)))
                run.call()
                image = run.path.read_bytes()
                self.assertTrue(gpt_header(image, last)[1])
                self.assertEqual(image, self._expected(fill=False))
        run = self.restore(make_point(damage=backup(entries)))
        self.assertRefused(run, "backup partition table differs from the recorded one")
        self.assertEqual(run.path.read_bytes(), bytes(32 * MIB))

    def _expected(self, fill):
        """The source disk where the restore writes, the target's old bytes elsewhere."""
        expected = bytearray(
            random.Random(3).randbytes(32 * MIB) if fill else bytes(32 * MIB)
        )
        expected[:MIB] = self.point.image[:MIB]
        expected[-33 * SECTOR :] = self.point.image[-33 * SECTOR :]
        for p in SYSTEM_SPECS:
            expected[p["offset"] : p["offset"] + p["length"]] = self.point.image[
                p["offset"] : p["offset"] + p["length"]
            ]
        return bytes(expected)

    def test_partition_beyond_last_usable_refused(self):
        point = copy.copy(self.point)
        point.native = point.native | {"min_target_size": 0}
        run = self.restore(point, size=27 * MIB)
        self.assertRefused(run, "A partition ends beyond the last usable sector")
        self.assertEqual(run.path.read_bytes(), bytes(27 * MIB))

    def test_zeroout_called_for_gaps_and_msr(self):
        run = self.restore(fill=True)
        run.call()
        gaps = [
            (p["offset"] + k * BLOCK, BLOCK)
            for p in SYSTEM_SPECS
            if p["used"] is not None
            for k in range(p["length"] // BLOCK)
            if k not in p["used"]
        ]
        self.assertEqual(sorted(run.zeroed), sorted([(5 * MIB, 2 * MIB), *gaps]))
        image = run.path.read_bytes()
        for start, length in run.zeroed:
            self.assertEqual(image[start : start + length], bytes(length))
        self.assertEqual(len(run.reread), 1)

    def test_readback_detects_nonzero_gap(self):
        run = self.restore(fill=True, zero=False)
        self.assertRefused(run, "Restored disk failed read-back verification.")
        run = self.restore(fill=True)
        with mock.patch.object(recovery.os, "pread", lambda fd, n, at: b"\1" * n):
            self.assertRefused(run, "Restored disk failed read-back verification.")

    def test_other_disk_members_not_written(self):
        run = self.restore()
        run.call()
        image = run.path.read_bytes()
        self.assertEqual(image, self._expected(fill=False))
        piece = self.point.other_image[MIB : MIB + 4096]
        self.assertNotIn(piece, image)
        # read through without a request: D: holds two present blocks
        present = [i * BLOCK for i, _, _ in self.point.parts]
        self.assertEqual(run.server.data, fetched(self.point, [f"p/{EXTRA}/1.raw"]))
        self.assertEqual(len(present) - len(run.server.data), 2)

    def test_volume_grant_skips_system_disk_blocks(self):
        run = self.restore(size=16 * MIB, volume="D:")
        run.call()
        unwanted = [f"p/{SYSTEM}/{n}.raw" for n in (1, 3, 4, 5, 6)]
        self.assertEqual(run.server.data, fetched(self.point, unwanted))
        # ESP 1, C: 3, recovery 1 and the whole block of the 5 MiB partition; its
        # last block and the 1 MiB one share blocks with tar headers
        present = [i * BLOCK for i, _, _ in self.point.parts]
        self.assertEqual(len(present) - len(run.server.data), 6)
        start, size = self.point.offsets[f"p/{SYSTEM}/5.raw"]
        self.assertIn((start + size) // BLOCK * BLOCK, run.server.data)
        self.assertEqual(run.server.completed, {"raw_sha256": self.point.seal})

    def test_dispatch_by_method(self):
        self.assertIs(
            recovery.restorer({"native": {"method": recovery.VSS_METHOD}}),
            recovery.restore_windows,
        )
        self.assertIs(
            recovery.restorer({"native": {"method": recovery.FILES_METHOD}}),
            recovery.restore_files,
        )
        self.assertIs(
            recovery.restorer({"native": {"method": recovery.NATIVE_METHOD}}),
            recovery.restore,
        )
        self.assertIs(recovery.restorer({}), recovery.restore)
        for change, host, message in [
            (
                {"native": {**self.point.native, "method": recovery.FILES_METHOD}},
                UEFI,
                "not a Windows volume backup",
            ),
            ({"compression": "gzip"}, UEFI, "not a Windows volume backup"),
            ({"raw_sha256": "x"}, UEFI, "not a Windows volume backup"),
            ({}, BIOS, "Boot the recovery media in UEFI mode."),
        ]:
            with self.subTest(message=message, change=change):
                run = self.restore()
                run.server.manifest.update(change)
                self.assertRefused(run, message, host)
                self.assertEqual(run.writable, 0)

        run = self.restore()
        run.confirm.side_effect = (
            lambda: run.server.manifest.update(volume="D:") or True
        )
        self.assertRefused(run, "Restore approval changed during verification")
        self.assertEqual(run.writable, 0)

    def test_volume_grant_writes_single_partition_gpt(self):
        size = 16 * MIB
        run = self.restore(size=size, volume="D:")
        text = run.call(BIOS)
        self.assertEqual(
            text, f"Volume D: was restored to {run.path} as its only partition."
        )
        image = run.path.read_bytes()
        last = size // SECTOR - 1
        primary, primary_ok = gpt_header(image, 1)
        backup, backup_ok = gpt_header(image, last)
        self.assertTrue(primary_ok and backup_ok)
        self.assertEqual(str(uuid.UUID(bytes_le=primary[9])), EXTRA)
        self.assertEqual(
            primary[5:13], (1, last, 34, last - 33, primary[9], 2, 128, 128)
        )
        self.assertEqual(
            backup[5:13], (last, 1, 34, last - 33, primary[9], last - 32, 128, 128)
        )
        entries = image[2 * SECTOR : 34 * SECTOR]
        self.assertEqual(zlib.crc32(entries), primary[13])
        self.assertEqual(image[(last - 32) * SECTOR : last * SECTOR], entries)
        kind, ident, first, end, attributes = struct.unpack_from("<16s16sQQQ", entries)
        recorded = EXTRA_SPECS[0]
        self.assertEqual(
            (str(uuid.UUID(bytes_le=kind)), str(uuid.UUID(bytes_le=ident))),
            (recorded["type"], recorded["id"]),
        )
        self.assertEqual((first, end, attributes), (2048, 2048 + 16384 - 1, 1 << 63))
        self.assertEqual(entries[56:64].decode("utf-16-le"), "Data")
        self.assertEqual(entries[128:], bytes(len(entries) - 128))
        self.assertEqual(struct.unpack_from("<B3xII", image, 450), (0xEE, 1, last))
        self.assertEqual(image[510:512], b"\x55\xaa")
        table = sfdisk(self, run.path)
        if table:
            self.assertEqual(table["id"].lower(), EXTRA)
            self.assertEqual(
                [
                    (p["start"], p["size"], p["uuid"].lower())
                    for p in table["partitions"]
                ],
                [(2048, 16384, recorded["id"])],
            )

    def test_volume_grant_writes_only_that_member(self):
        size = 16 * MIB
        run = self.restore(size=size, volume="D:")
        run.call()
        image = run.path.read_bytes()
        self.assertEqual(image[MIB : 9 * MIB], self.point.other_image[MIB : 9 * MIB])
        self.assertEqual(image[34 * SECTOR : MIB], bytes(MIB - 34 * SECTOR))
        self.assertEqual(
            image[9 * MIB : size - 33 * SECTOR], bytes(size - 9 * MIB - 33 * SECTOR)
        )
        gaps = [(MIB + k * BLOCK, BLOCK) for k in (1, 2)]
        self.assertEqual(run.zeroed, gaps)
        self.assertNotIn(self.point.image[7 * MIB : 7 * MIB + 4096], image)

    def test_volume_grant_target_too_small_refused(self):
        run = self.restore(size=9 * MIB + 16 * SECTOR, volume="D:")
        self.assertRefused(run, "The target disk is too small for volume D:.")
        run.confirm.assert_not_called()
        self.assertEqual(run.writable, 0)
        # the point's own layout decides again before anything is written
        summary = copy.deepcopy(self.point.native["layout_summary"])
        summary["disks"][1]["partitions"][0]["length"] = MIB
        point = with_raw(self.point, self.point.raw)
        point.native = point.native | {"layout_summary": summary}
        run = self.restore(point, size=9 * MIB + 16 * SECTOR, volume="D:")
        self.assertRefused(run, "The target disk is too small for volume D:.")
        self.assertEqual(run.path.read_bytes(), bytes(9 * MIB + 16 * SECTOR))
        point = make_point(change=lambda d: d["disks"][1].update(sector_size=4096))
        point.native = self.point.native
        run = self.restore(point, size=16 * MIB, volume="D:")
        self.assertRefused(run, "Restore target sector size differs from the source.")
        self.assertEqual(run.path.read_bytes(), bytes(16 * MIB))

    def test_volume_grant_unknown_mount_refused(self):
        for volume in ("E:", "C:", "Z:"):
            with self.subTest(volume=volume):
                run = self.restore(size=16 * MIB, volume=volume)
                self.assertRefused(
                    run, f"holds no backed-up volume {volume} on another"
                )
                self.assertEqual((run.writable, run.server.data), (0, []))
        # the server's summary names D:, the point's own layout does not
        point = make_point(
            change=lambda d: d["disks"][1]["partitions"][0].update(mount="F:")
        )
        point.native = point.native | {
            "layout_summary": self.point.native["layout_summary"]
        }
        run = self.restore(point, size=16 * MIB, volume="D:")
        self.assertRefused(run, "holds no backed-up volume D: on another")
        self.assertEqual(run.path.read_bytes(), bytes(16 * MIB))

    def test_partition_table_mismatch_refused(self):
        def head(offset, flip):
            def damage(name, body):
                if name != f"d/{SYSTEM}/head.raw":
                    return body
                body = bytearray(body)
                body[offset] ^= flip
                return bytes(body)

            return damage

        def partition(d):
            d["disks"][0]["partitions"][2].update(id=part_id(99))

        for kwargs in (
            dict(damage=head(SECTOR + 20, 1)),  # reserved: only the header CRC
            dict(damage=head(2 * SECTOR + 60, 1)),  # a name: only the entry CRC
            dict(damage=head(450, 1)),  # protective MBR type
            dict(change=partition),
            dict(change=lambda d: d["disks"][0]["gpt"].update(first_usable=40)),
        ):
            with self.subTest(kwargs=kwargs):
                run = self.restore(make_point(**kwargs))
                self.assertRefused(
                    run, f"partition table of disk {SYSTEM} does not match"
                )
                self.assertEqual(run.path.read_bytes(), bytes(32 * MIB))

    def test_target_and_stream_refusals(self):
        run = self.restore()
        run.confirm.return_value = False
        self.assertRefused(run, "Restore confirmation does not match")
        self.assertEqual(run.writable, 0)
        run = self.restore()
        run.confirm.side_effect = lambda: run.geometry.update(raw_size=64 * MIB) or True
        self.assertRefused(run, "Selected disk changed while opening it")
        # a broken first header: the stream is no tar
        run = self.restore(with_raw(self.point, b"\xff" * 8 + self.point.raw[8:]))
        self.assertRefused(run, "The point stream is not a valid backup")
        with self.assertRaisesRegex(recovery.RecoveryError, "it is not JSON"):
            recovery.vss_layout(b"{", self.point.native)

    def test_readback_samples_64_gaps(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (folder / "disk").write_bytes(bytes(200 * 4096))
        real, reads = os.pread, []

        def pread(fd, n, at):
            reads.append(at)
            return real(fd, n, at)

        gaps = (recovery.array.array("Q"), bytearray())
        written = [(0, 0, 200 * 4096, {})]
        server = mock.Mock()
        with mock.patch.object(recovery, "NATIVE_CHUNK", 4096), (folder / "disk").open(
            "r+b"
        ) as disk, mock.patch.object(recovery.os, "pread", pread):
            fd = disk.fileno()
            self.assertTrue(recovery.read_back(server, fd, gaps, written, SECTOR))
            self.assertEqual(reads, [j * 200 // 64 * 4096 for j in range(64)])
            os.pwrite(disk.fileno(), b"\1", 196 * 4096 + 7)
            self.assertFalse(recovery.read_back(server, fd, gaps, written, SECTOR))
            # fewer gaps than samples: every one is read
            reads.clear()
            few = [(0, 0, 11 * 4096, {})]
            self.assertTrue(recovery.read_back(server, fd, gaps, few, SECTOR))
            self.assertEqual(reads, [j * 4096 for j in range(11)])

    def test_keepalive_during_long_gap_run(self):
        clock = [0.0]
        self.enterContext(
            mock.patch.object(
                recovery, "time", SimpleNamespace(monotonic=lambda: clock[0])
            )
        )
        # one member of 12 blocks: 4 with data, then 8 gaps
        data = random.Random(5).randbytes(4 * BLOCK) + bytes(8 * BLOCK)
        stream = tar_members([("p/x/1.raw", data)])[0] + bytes(1024)
        point = with_raw(SimpleNamespace(native=self.point.native), bytes(stream))
        server = Server(point)
        parts = recovery.part_list(server, server.manifest)
        renew = f"parts/list/?after={parts[0][-1]}"

        def zero_out(fd, start, length):
            clock[0] += 250

        def pread(fd, n, at):
            clock[0] += 250
            return real(fd, n, at)

        real = os.pread
        self.enterContext(mock.patch.object(recovery, "zero_out", zero_out))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (folder / "disk").write_bytes(bytes(len(data)))
        reader = recovery.BlockReader(server, len(point.raw), parts)
        with (folder / "disk").open("r+b", buffering=0) as disk, tarfile.open(
            fileobj=reader, mode="r|"
        ) as tar:
            member = tar.next()
            fd = disk.fileno()
            partial = recovery.write_member(server, tar, member, fd, 0, parts, SECTOR)
            # 250 s per zeroed gap: a request once more than 600 s passed
            alive = [t for t, endpoint in server.calls if endpoint == renew]
            self.assertEqual(alive, [750, 1500])
            self.assertEqual(clock[0], 2000)
            written = [(0, member.offset_data, 4 * BLOCK, partial)]
            with mock.patch.object(recovery.os, "pread", pread):
                self.assertTrue(recovery.read_back(server, fd, parts, written, SECTOR))
        alive = [t for t, endpoint in server.calls if endpoint == renew]
        self.assertEqual(alive, [750, 1500, 2250])
        self.assertEqual(clock[0], 3000)

    def test_keepalive_failure_does_not_stop_local_work(self):
        clock = [0.0]
        self.enterContext(
            mock.patch.object(
                recovery, "time", SimpleNamespace(monotonic=lambda: clock[0])
            )
        )

        class Failing:
            keepalive = recovery.Transfer.keepalive

            def __init__(self):
                self.last, self.calls = 0.0, []

            def request(self, method, endpoint="", **_):
                self.last = clock[0]
                self.calls.append((clock[0], endpoint))
                raise OSError("network is unreachable")

        server = Failing()
        parts = ([3, 7], {})
        clock[0] = 601
        server.keepalive(parts)
        self.assertEqual(server.calls, [(601, "parts/list/?after=7")])
        # the old time stays, so the next call renews again
        self.assertEqual(server.last, 0.0)
        clock[0] = 602
        server.keepalive(parts)
        self.assertEqual(len(server.calls), 2)
        self.assertEqual(server.calls[1], (602, "parts/list/?after=7"))

    def test_partition_table_written_last(self):
        real = recovery.write_at
        for volume, size, start in (("", 32 * MIB, 7 * MIB), ("D:", 16 * MIB, MIB)):
            with self.subTest(volume=volume):

                def failing(fd, data, offset):
                    if offset == start:
                        raise recovery.RecoveryError("Short write while restoring")
                    real(fd, data, offset)

                run = self.restore(size=size, volume=volume)
                with mock.patch.object(recovery, "write_at", failing):
                    self.assertRefused(run, "Short write while restoring")
                image = run.path.read_bytes()
                self.assertEqual(image[: 2 * SECTOR], bytes(2 * SECTOR))
                self.assertNotEqual(image[2 * SECTOR : 3 * SECTOR], bytes(SECTOR))
                run = self.restore(size=size, volume=volume)
                run.call()
                image = run.path.read_bytes()
                self.assertTrue(gpt_header(image, 1)[1])
                self.assertEqual(image[510:512], b"\x55\xaa")
                if not volume:
                    expected = self.point.image[: 2 * SECTOR]
                    self.assertEqual(image[: 2 * SECTOR], expected)
        run, pread = self.restore(), os.pread

        def blank_head(fd, n, at):
            return bytes(n) if at == 0 else pread(fd, n, at)

        with mock.patch.object(recovery.os, "pread", blank_head):
            self.assertRefused(run, "Restored disk failed read-back verification.")

    def test_system_partition_without_member_refused(self):
        def change(layout):
            layout["disks"][0]["partitions"][2].update(member=None, read="none")

        run = self.restore(make_point(change=change))
        self.assertRefused(
            run, "layout is invalid: partition 3 of the system disk has no member."
        )
        self.assertEqual(run.path.read_bytes(), bytes(32 * MIB))

    def test_target_partitioned_during_confirmation_refused(self):
        run = self.restore()

        def partitioned(command, **kwargs):
            result = tools(command)
            if command[0] == "wipefs":
                result.stdout = f"{command[-1]} 0x200 gpt\n"
            return result

        def confirm():
            patch = mock.patch.object(recovery.subprocess, "run", partitioned)
            self.enterContext(patch)
            return True

        run.confirm.side_effect = confirm
        self.assertRefused(run, "Restore target is not blank")
        self.assertEqual(run.writable, 0)
        self.assertEqual(run.path.read_bytes(), bytes(32 * MIB))

    def test_gpt_writers_4096_sectors_and_3_tib(self):
        specs = [
            spec(1, ESP, MIB, 4 * MIB, "esp", None, name="EFI"),
            spec(3, DATA, 5 * MIB, 8 * MIB, "windows", None, "C:"),
        ]
        for sector, target in ((4096, 48 * MIB), (4096, 32 * MIB), (SECTOR, 3 << 40)):
            with self.subTest(sector=sector, target=target):
                head, backup = make_gpt(SYSTEM, 32 * MIB, specs, sector)
                count = 16384 // sector
                disk = {"key": SYSTEM, "guid": SYSTEM, "size": 32 * MIB}
                disk["sector_size"], disk["gpt"] = sector, {
                    "entries": 128,
                    "entry_size": 128,
                    "first_usable": 2 + count,
                    "last_usable": 32 * MIB // sector - count - 2,
                }
                disk["partitions"] = [
                    {k: p[k] for k in ("number", "type", "id", "offset", "length")}
                    for p in specs
                ]
                new, area, at = recovery.gpt_restore(disk, head, backup, target)
                self.assertEqual(new[2 * sector :], head[2 * sector :])
                entries = check_gpt(self, sector, target, new, area, at)
                self.assertEqual(entries, head[2 * sector : 2 * sector + 16384])
                part = disk["partitions"][1] | {"attributes": 0, "name": "C"}
                (zero, first), (at, area) = recovery.gpt_single(disk, part, target)
                self.assertEqual((zero, len(first)), (0, 2 * sector + 16384))
                entries = check_gpt(self, sector, target, first, area, at)
                self.assertEqual(
                    struct.unpack_from("<QQ", entries, 32),
                    (MIB // sector, 9 * MIB // sector - 1),
                )
                self.assertEqual(entries[128:], bytes(16384 - 128))

    def test_target_at_minimum_size(self):
        minimum = self.point.native["min_target_size"]
        run = self.restore(size=minimum)
        run.call()
        image = run.path.read_bytes()
        primary, primary_ok = gpt_header(image, 1)
        self.assertTrue(primary_ok and gpt_header(image, minimum // SECTOR - 1)[1])
        self.assertEqual(primary[8], 27 * MIB // SECTOR - 1)
        sfdisk(self, run.path)
        run = self.restore(size=minimum - SECTOR)
        self.assertRefused(run, "smaller than the recorded partitions")
        point = copy.copy(self.point)
        point.native = point.native | {"min_target_size": 0}
        run = self.restore(point, size=minimum - SECTOR)
        self.assertRefused(run, "A partition ends beyond the last usable sector")
        self.assertEqual(run.path.read_bytes(), bytes(minimum - SECTOR))
        # a volume: 1 MiB, its length and the backup table
        minimum = 9 * MIB + 33 * SECTOR
        run = self.restore(size=minimum, volume="D:")
        run.call()
        image = run.path.read_bytes()
        primary, primary_ok = gpt_header(image, 1)
        self.assertTrue(primary_ok and gpt_header(image, minimum // SECTOR - 1)[1])
        self.assertEqual(primary[8], 9 * MIB // SECTOR - 1)
        sfdisk(self, run.path)
        run = self.restore(size=minimum - SECTOR, volume="D:")
        self.assertRefused(run, "The target disk is too small for volume D:.")
        self.assertEqual(run.writable, 0)

    def test_agent_stream_vector_restores_system_disk(self):
        point = agent_point()
        system, raw = point.system, point.raw
        (other,) = [d for d in point.layout["disks"] if not d["system"]]

        def data(name):
            at, n = point.offsets[name]
            return raw[at : at + n]

        present = {i for i, _, _ in point.parts}
        expected = []
        for p in system["partitions"]:
            if not p["member"]:
                expected.append((p["offset"], p["length"]))
                continue
            at, n = point.offsets[p["member"]]
            expected += [
                (p["offset"] + i * BLOCK - at, BLOCK)
                for i in range(at // BLOCK, (at + n) // BLOCK)
                if i not in present and at <= i * BLOCK
            ]
        unwanted = [p["member"] for p in other["partitions"] if p["member"]]
        head = data(f"d/{system['key']}/head.raw")
        for size in (system["size"], system["size"] + 8 * MIB):
            with self.subTest(size=size):
                run = self.restore(point, size=size, fill=True)
                run.call()
                image = run.path.read_bytes()
                for p in system["partitions"]:
                    at, n = p["offset"], p["length"]
                    member = data(p["member"]) if p["member"] else bytes(n)
                    self.assertTrue(image[at : at + n] == member, p["number"])
                # the vector holds a zero block inside C:, written as a gap
                self.assertGreater(len(expected), 1)
                self.assertEqual(sorted(run.zeroed), sorted(expected))
                last = size // SECTOR - 1
                primary, primary_ok = gpt_header(image, 1)
                backup, backup_ok = gpt_header(image, last)
                self.assertTrue(primary_ok and backup_ok)
                self.assertEqual(primary[5:9], (1, last, 34, last - 33))
                self.assertEqual(backup[5:9], (last, 1, 34, last - 33))
                self.assertEqual((primary[10], backup[10]), (2, last - 32))
                self.assertEqual(str(uuid.UUID(bytes_le=primary[9])), system["guid"])
                entries = image[2 * SECTOR : 34 * SECTOR]
                self.assertEqual(entries, head[2 * SECTOR : 34 * SECTOR])
                self.assertEqual(image[(last - 32) * SECTOR : last * SECTOR], entries)
                self.assertEqual(zlib.crc32(entries), primary[13])
                self.assertEqual(
                    struct.unpack_from("<B3xII", image, 450), (0xEE, 1, last)
                )
                self.assertEqual(image[:446], head[:446])
                for name in unwanted:
                    self.assertNotIn(data(name)[:4096], image)
                self.assertEqual(run.server.data, fetched(point, unwanted))
                self.assertEqual(run.server.completed, {"raw_sha256": point.seal})
                table = sfdisk(self, run.path)
                if table:
                    self.assertEqual(
                        [(p["start"], p["size"]) for p in table["partitions"]],
                        [
                            (p["offset"] // SECTOR, p["length"] // SECTOR)
                            for p in system["partitions"]
                        ],
                    )

    def test_agent_stream_vector_restores_volume(self):
        point = agent_point()
        (disk,) = [d for d in point.layout["disks"] if not d["system"]]
        (part,) = [p for p in disk["partitions"] if p["mount"] == "D:"]
        size = 8 * MIB
        run = self.restore(point, size=size, volume="D:", fill=True)
        run.call(BIOS)
        image = run.path.read_bytes()
        at = (size // SECTOR - 33) * SECTOR
        entries = check_gpt(self, SECTOR, size, image[:MIB], image[at:], at)
        primary = gpt_header(image, 1)[0]
        self.assertEqual(str(uuid.UUID(bytes_le=primary[9])), disk["guid"])
        kind, ident, first, end, attributes = struct.unpack_from("<16s16sQQQ", entries)
        self.assertEqual(
            (str(uuid.UUID(bytes_le=kind)), str(uuid.UUID(bytes_le=ident))),
            (part["type"], part["id"]),
        )
        length = part["length"] // SECTOR
        self.assertEqual(
            (first, end, attributes), (2048, 2047 + length, part["attributes"])
        )
        self.assertEqual(entries[128:], bytes(len(entries) - 128))
        start, n = point.offsets[part["member"]]
        self.assertTrue(image[MIB : MIB + n] == point.raw[start : start + n])
        self.assertEqual(run.server.completed, {"raw_sha256": point.seal})
        table = sfdisk(self, run.path)
        if table:
            self.assertEqual(table["id"].lower(), disk["guid"])
            self.assertEqual(
                [
                    (p["start"], p["size"], p["uuid"].lower())
                    for p in table["partitions"]
                ],
                [(2048, length, part["id"])],
            )


def check_gpt(test, sector, target, head, area, at):
    """Protective MBR, primary and backup GPT of a target of target bytes, as a
    writer returns them; returns the entry array."""
    last, count = target // sector - 1, 16384 // sector
    test.assertEqual(
        struct.unpack_from("<B3sB3sII", head, 446),
        (0, b"\0\2\0", 0xEE, b"\xff" * 3, 1, min(last, 0xFFFFFFFF)),
    )
    test.assertEqual(head[510:512], b"\x55\xaa")
    entries = head[2 * sector : 2 * sector + 16384]
    headers = []
    for data in (head[sector : 2 * sector], area[16384:]):
        fields = struct.unpack_from("<8sIIIIQQQQ16sQIII", data)
        test.assertEqual(zlib.crc32(data[:16] + bytes(4) + data[20:92]), fields[3])
        test.assertEqual(
            (fields[0], fields[2], fields[11:14]),
            (b"EFI PART", 92, (128, 128, zlib.crc32(entries))),
        )
        test.assertEqual(fields[7:9], (2 + count, last - count - 1))
        test.assertEqual(data[92:], bytes(sector - 92))
        headers.append(fields)
    (primary, backup) = headers
    test.assertEqual((primary[5], primary[6], primary[10]), (1, last, 2))
    test.assertEqual((backup[5], backup[6], backup[10]), (last, 1, last - count))
    test.assertEqual(primary[9], backup[9])
    test.assertEqual((at, area[:16384]), ((last - count) * sector, entries))
    return entries


if __name__ == "__main__":
    unittest.main()
