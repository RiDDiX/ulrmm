# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Server checks of a Windows VSS point: report, layout, partition tables,
boot sectors and the seeded file check, all read from the stored blocks."""

import base64
import binascii
import hashlib
import json
import logging
import re
import uuid
import zlib

from .blocks import BLOCK, DIGEST, MEMBER_CAPS, CorruptBlock, read_range
from .models import OPEN_RUNS, WINDOWS_VSS_METHOD
from .runs import WARNINGS_KEEP

logger = logging.getLogger(__name__)

MiB = 1024**2
MEMBERS_MAX = 1040
DISKS_MAX = 8
PARTITIONS_MAX = 128
FILES_MAX = 64
RUNS_MAX = 4096
FILE_MAX = 64 * MiB
ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
MSR = "e3c9e316-0b5c-4db8-817d-f92df00215ae"
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
SEED = re.compile(r"[0-9a-f]{32}\Z")
ROLES = ("esp", "msr", "windows", "recovery", "data", "other")
READS = ("shadow", "raw-double", "raw", "none")
BAD_REPORT = "The Windows report of this point is invalid."
BAD_FILECHECK = "The file check of this point is invalid."
BAD_METADATA = "The Windows metadata of this point is invalid."
NEWER = "This point was written by a newer agent; update the server."
NO_FILES = {"code": "vss", "detail": "No file was eligible for the file check."}


class Refused(Exception):
    """The point fails verification with this reason."""


def _int(value, low=0, high=2**63 - 1):
    return type(value) is int and low <= value <= high


def _str(value, limit):
    return isinstance(value, str) and len(value) <= limit


def _json(image, loc, cap, reason):
    if not (
        isinstance(loc, dict)
        and _int(loc.get("offset"))
        and _int(loc.get("size"), 1, cap)
    ):
        raise Refused(reason)
    try:
        doc = json.loads(read_range(image, loc["offset"], loc["size"]))
    except (ValueError, RecursionError):
        raise Refused(reason) from None
    if not isinstance(doc, dict):
        raise Refused(reason)
    return doc


def _report(image, loc):
    report = _json(image, loc, MEMBER_CAPS["report"], BAD_REPORT)
    entries = report.get("members")
    if (
        type(report.get("format")) is not int
        or report["format"] != 1
        or not isinstance(entries, list)
        or len(entries) > MEMBERS_MAX
    ):
        raise Refused(BAD_REPORT)
    members = {}
    for m in entries:
        if not (
            isinstance(m, dict)
            and _str(m.get("name"), 255)
            and _int(m.get("offset"))
            and _int(m.get("size"))
            and m["offset"] + m["size"] <= image.raw_size
            and m["name"] not in members
        ):
            raise Refused(BAD_REPORT)
        members[m["name"]] = (m["offset"], m["size"])
    return members


def _partition_ok(p):
    return (
        isinstance(p, dict)
        and _int(p.get("number"), 1, 2**32 - 1)
        and isinstance(p.get("type"), str)
        and GUID.match(p["type"])
        and isinstance(p.get("id"), str)
        and GUID.match(p["id"])
        and _int(p.get("offset"))
        and _int(p.get("length"), 1)
        and _int(p.get("attributes"), 0, 2**64 - 1)
        and _str(p.get("name"), 36)
        and p.get("role") in ROLES
        and _str(p.get("volume"), 300)
        and _str(p.get("mount"), 255)
        and _str(p.get("fs"), 32)
        and p.get("bitlocker") == "off"
        and "member" in p
        and (p["member"] is None or _str(p["member"], 255))
        and p.get("read") in READS
        and (p["member"] is None) == (p["read"] == "none")
    )


def _disk_ok(d):
    gpt = d.get("gpt") if isinstance(d, dict) else None
    return (
        isinstance(d, dict)
        and isinstance(d.get("key"), str)
        and GUID.match(d["key"])
        and type(d.get("system")) is bool
        # volumes of MBR disks are not backed up
        and d.get("style") == "gpt"
        and isinstance(d.get("guid"), str)
        and GUID.match(d["guid"])
        and _int(d.get("size"), 1)
        and d.get("sector_size") in (512, 4096)
        and type(d["sector_size"]) is int
        and isinstance(gpt, dict)
        and all(
            _int(gpt.get(k))
            for k in ("entries", "entry_size", "first_usable", "last_usable")
        )
        and isinstance(d.get("partitions"), list)
    )


def _layout_rule(layout, native, members):
    """The first broken rule of a layout, or ""."""
    if layout.get("method") != WINDOWS_VSS_METHOD:
        return "the method differs"
    if not _str(layout.get("firmware"), 16):
        return "the firmware is missing"
    disks = layout.get("disks")
    if not isinstance(disks, list) or not 1 <= len(disks) <= DISKS_MAX:
        return "it does not list 1 to 8 disks"
    keys, names = set(), set()
    for d in disks:
        if not _disk_ok(d) or d["key"] in keys:
            return "a disk entry is malformed"
        keys.add(d["key"])
        if len(d["partitions"]) > PARTITIONS_MAX:
            return f"disk {d['key']} has more than 128 partitions"
        numbers = set()
        for p in d["partitions"]:
            if not _partition_ok(p) or p["number"] in numbers or p["member"] in names:
                return f"a partition entry of disk {d['key']} is malformed"
            numbers.add(p["number"])
            if p["member"] is not None:
                names.add(p["member"])
            if p["offset"] + p["length"] > d["size"]:
                return f"partition {p['number']} lies outside disk {d['key']}"
    system = [d for d in disks if d["system"]]
    if len(system) != 1:
        return "it has not exactly one GPT system disk"
    esp = [p for p in system[0]["partitions"] if p["role"] == "esp"]
    if len(esp) != 1 or esp[0]["type"] != ESP:
        return "the system disk has not exactly one EFI system partition"
    for p in system[0]["partitions"]:
        if p["member"] is None and p["type"] != MSR:
            return f"partition {p['number']} of the system disk has no member"
    if (system[0]["size"], system[0]["sector_size"]) != (
        native["size"],
        native["sector_size"],
    ):
        return "the system disk differs from the backup source"
    for d in disks:
        for p in d["partitions"]:
            if (
                p["member"] is not None
                and members.get(p["member"], (0, -1))[1] != p["length"]
            ):
                return f"partition {p['number']} of disk {d['key']} has no member of its length"
    return ""


def _layout(image, native, members):
    layout = _json(
        image,
        native["members"].get("layout"),
        MEMBER_CAPS["layout"],
        "The Windows layout of this point is invalid: it is not a JSON object.",
    )
    form = layout.get("format")
    if _int(form) and form > 1:
        raise Refused(NEWER)
    rule = (
        "the format is unknown"
        if form != 1 or type(form) is not int
        else _layout_rule(layout, native, members)
    )
    if rule:
        raise Refused(f"The Windows layout of this point is invalid: {rule}."[:255])
    return layout


def _guid(raw):
    return str(uuid.UUID(bytes_le=bytes(raw)))


def _u(raw, start, size):
    return int.from_bytes(raw[start : start + size], "little")


def _gpt(image, disk, members):
    """The partition table in a disk's head.raw matches the layout."""
    ss, gpt = disk["sector_size"], disk["gpt"]
    head = members.get(f"d/{disk['key']}/head.raw")
    if head is None or not 2 * ss <= head[1] <= MiB:
        return False
    data = read_range(image, head[0], head[1])
    hdr = data[ss : 2 * ss]
    size = _u(hdr, 12, 4)
    if hdr[:8] != b"EFI PART" or not 92 <= size <= ss or _u(hdr, 24, 8) != 1:
        return False
    if zlib.crc32(hdr[:16] + bytes(4) + hdr[20:size]) != _u(hdr, 16, 4):
        return False
    lba, count, entry = _u(hdr, 72, 8), _u(hdr, 80, 4), _u(hdr, 84, 4)
    if (
        _guid(hdr[56:72]) != disk["guid"]
        or (count, entry, _u(hdr, 40, 8), _u(hdr, 48, 8))
        != (gpt["entries"], gpt["entry_size"], gpt["first_usable"], gpt["last_usable"])
        or entry < 128
        or entry % 8
        or lba < 2
        or lba * ss + count * entry > len(data)
    ):
        return False
    table = data[lba * ss : lba * ss + count * entry]
    if zlib.crc32(table) != _u(hdr, 88, 4):
        return False
    listed = {p["number"]: p for p in disk["partitions"]}
    seen = set()
    for n in range(count):
        e = table[n * entry : n * entry + 128]
        if not any(e[:16]):
            continue
        p = listed.get(n + 1)
        if p is None:
            return False
        first, last = _u(e, 32, 8), _u(e, 40, 8)
        if (
            _guid(e[:16]) != p["type"]
            or _guid(e[16:32]) != p["id"]
            or last < first
            or first * ss != p["offset"]
            or (last - first + 1) * ss != p["length"]
        ):
            return False
        seen.add(n + 1)
    return seen == set(listed)


def _boot_sectors(image, layout, members):
    for d in layout["disks"]:
        for p in d["partitions"]:
            magic = {"NTFS": (3, b"NTFS    "), "FAT32": (82, b"FAT32   ")}.get(p["fs"])
            if p["member"] is None or magic is None:
                continue
            start, at = members[p["member"]][0], magic[0]
            if read_range(image, start, min(512, p["length"]))[at : at + 8] != magic[1]:
                raise Refused(
                    f"Volume {p['mount'] or p['member']} has no valid boot sector."[
                        :255
                    ]
                )


def _file_ok(f, members):
    if not (
        isinstance(f, dict)
        and isinstance(f.get("member"), str)
        and f["member"] in members
        and _int(f.get("record"))
        and _str(f.get("path"), 32767)
        and _int(f.get("size"), 0, FILE_MAX)
        and _int(f.get("init_size"), 0, f["size"])
        and _int(f.get("cluster_size"), 1, BLOCK)
        and "resident" in f
        and (f["resident"] is None or _str(f["resident"], MiB))
        and isinstance(f.get("runs"), list)
        and len(f["runs"]) <= RUNS_MAX
        and isinstance(f.get("sha256"), str)
        and DIGEST.match(f["sha256"])
    ):
        return False
    start, size = members[f["member"]]
    cluster, total = f["cluster_size"], 0
    for run in f["runs"]:
        if not (
            isinstance(run, list)
            and len(run) == 2
            and _int(run[1], 1)
            and run[1] % cluster == 0
            and (
                run[0] is None
                or (
                    _int(run[0]) and start <= run[0] and run[0] + run[1] <= start + size
                )
            )
        ):
            return False
        total += run[1]
    if f["resident"] is not None:
        return not f["runs"]
    return total >= -(-f["size"] // cluster) * cluster


def _file_digest(image, f, last):
    size, init = f["size"], f["init_size"]
    digest = hashlib.sha256()
    if f["resident"] is not None:
        try:
            data = base64.b64decode(f["resident"], validate=True)
        except (binascii.Error, ValueError):
            raise Refused(BAD_FILECHECK) from None
        if len(data) < size:
            raise Refused(BAD_FILECHECK)
        digest.update(data[:init] + bytes(size - init))
        return digest.hexdigest()
    pos = 0
    for offset, length in f["runs"]:
        n = min(length, size - pos)
        if n <= 0:
            break
        keep = max(0, min(n, init - pos))
        # bytes past the initialized size read as zeros, as NTFS returns them
        data = (
            read_range(image, offset, keep, last)
            if offset is not None and keep
            else b""
        )
        digest.update(data + bytes(n - len(data)))
        pos += n
    return digest.hexdigest()


def _file_check(image, native, members):
    doc = _json(
        image,
        native["members"].get("filecheck"),
        MEMBER_CAPS["filecheck"],
        BAD_FILECHECK,
    )
    files = doc.get("files")
    if not (
        doc.get("format") == 1
        and type(doc.get("format")) is int
        and isinstance(doc.get("seed"), str)
        and SEED.match(doc["seed"])
        and doc["seed"] == native.get("file_check_seed")
        and _int(doc.get("eligible"))
        and isinstance(files, list)
        and len(files) <= FILES_MAX
        and all(_file_ok(f, members) for f in files)
    ):
        raise Refused(BAD_FILECHECK)
    # shortcut: one query and one block decode per run; 64 files of 4,096
    # scattered runs cost about 262,000 of each; cache by block when that shows
    last = {}
    for f in files:
        if _file_digest(image, f, last) != f["sha256"]:
            raise Refused(
                f"The file check failed: {f['path']} differs from the snapshot."[:255]
            )
    return len(files), doc["eligible"]


def _summary(layout):
    return {
        "firmware": layout["firmware"],
        "disks": [
            {
                "guid": d["guid"],
                "system": d["system"],
                "style": d["style"],
                "size": d["size"],
                "sector_size": d["sector_size"],
                "partitions": [
                    {
                        "number": p["number"],
                        "role": p["role"],
                        "fs": p["fs"],
                        "mount": p["mount"],
                        "length": p["length"],
                        "imaged": p["member"] is not None,
                    }
                    for p in d["partitions"]
                ],
            }
            for d in layout["disks"]
        ],
    }


def check_point(image):
    """(ok, reason) of the Windows checks after the block check passed."""
    native = image.native
    locations = native.get("members")
    try:
        if not isinstance(locations, dict):
            raise Refused(BAD_REPORT)
        members = _report(image, locations.get("report"))
        layout = _layout(image, native, members)
        for disk in layout["disks"]:
            if not _gpt(image, disk, members):
                raise Refused(
                    f"The partition table of disk {disk['guid']} does not match the layout."
                )
        _boot_sectors(image, layout, members)
        files, eligible = _file_check(image, native, members)
        summary = _summary(layout)
    except Refused as refused:
        return False, str(refused)
    except CorruptBlock:
        return False, None
    # a device document the rules above missed refuses the point, never the task
    except (KeyError, TypeError, ValueError, IndexError, AttributeError):
        logger.exception("Windows point %s: document check failed", image.pk)
        return False, BAD_METADATA
    image.native = {
        **native,
        "layout_summary": summary,
        "file_check": {"files": files, "eligible": eligible},
    }
    image.save(update_fields=["native"])
    if not files:
        for run in image.runs.select_for_update().filter(status__in=OPEN_RUNS):
            run.warnings = (run.warnings + [NO_FILES])[:WARNINGS_KEEP]
            run.save(update_fields=["warnings", "updated_at"])
    return True, None
