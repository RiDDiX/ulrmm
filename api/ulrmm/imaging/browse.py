# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Read-only, bounded random access to a verified point. No host filesystem mount."""

import gzip
import io
import os
import posixpath
import stat
import subprocess
import struct
import tarfile
import uuid
import zlib
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass

from . import blocks, unlock, vault
from .models import WINDOWS_VSS_METHOD
from .storage import image_file


class Invalid(ValueError):
    pass


class Pending(Exception):
    """A worker builds the file index of this point."""


def require(condition, detail="Invalid or unsupported backup layout."):
    if not condition:
        raise Invalid(detail)


def safe(name):
    # Linux names may hold ":", "\\" and control characters; never NUL.
    require(
        isinstance(name, str)
        and len(name) <= 4096
        and "\0" not in name
        and (not name or all(p not in ("", ".", "..") for p in name.split("/"))),
        "Unsafe recovery path.",
    )
    return name


def requested(name):
    """A path from a request. A name that is not UTF-8 is reached through its folder."""
    safe(name)
    require(name == name.encode("utf-8", "replace").decode(), "Unsafe recovery path.")
    return name


def unlocked(point):
    if point.storage_key_id and point.storage_key.mode == "zk":
        unlock.access(point.storage_key_id, check=True)


class Source(io.RawIOBase):
    def __init__(self, point):
        super().__init__()
        self.point = point
        self.size = point.raw_size
        self.last = {}
        self.pos = 0
        self.stack = ExitStack()
        self.legacy = None
        self.sector = (
            (point.capture_manifest or {}).get("sector_size")
            or point.sector_size
            or (point.native or {}).get("sector_size")
            or 512
        )
        require(self.size and self.sector in (512, 4096))
        unlocked(point)

    def close(self):
        self.last.clear()
        self.stack.close()
        vault.forget(self.point)
        super().close()

    def at(self, start, n):
        require(
            not self.closed
            and start >= 0
            and 0 <= n <= 8 << 20
            and start + n <= self.size
        )
        unlocked(self.point)
        if not self.point.native:
            # Original uploads predate ImagePart. Gzip seeks can replay a
            # prefix, but never require writing a decompressed image to disk.
            if self.legacy is None:
                file = self.stack.enter_context(image_file(self.point))
                require(os.fstat(file.fileno()).st_size == self.point.size)
                require(self.point.compression in ("none", "gzip"))
                self.legacy = (
                    self.stack.enter_context(gzip.GzipFile(fileobj=file, mode="rb"))
                    if self.point.compression == "gzip"
                    else file
                )
            try:
                require(self.legacy.seek(start) == start)
                data = self.legacy.read(n)
            except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
                raise blocks.CorruptBlock from exc
            require(len(data) == n, "Incomplete legacy image.")
            return data
        out = bytearray()
        while n:
            idx, off = divmod(start, blocks.BLOCK)
            if self.last.get("index") != idx:
                base = idx * blocks.BLOCK
                data = blocks.read_range(
                    self.point, base, min(blocks.BLOCK, self.size - base)
                )
                self.last = dict(index=idx, data=data)
            count = min(n, blocks.BLOCK - off)
            out.extend(self.last["data"][off : off + count])
            start += count
            n -= count
        return bytes(out)

    def read(self, n=-1):
        require(n >= 0)
        data = self.at(self.pos, min(n, self.size - self.pos))
        self.pos += len(data)
        return data

    def seekable(self):
        return True

    def seek(self, offset, whence=0):
        self.pos = (0, self.pos, self.size)[whence] + offset
        require(0 <= self.pos <= self.size)
        return self.pos

    def tell(self):
        return self.pos


def windows_layout(point):
    """The members and the layout of a Windows live backup, both checked."""
    from . import windows

    try:
        members = windows._report(point, point.native["members"]["report"])
        return members, windows._layout(point, point.native, members)
    except windows.Refused as exc:
        raise Invalid("Invalid Windows layout.") from exc


def partitions(src):
    point = src.point
    native = point.native or {}
    layout = point.capture_manifest or {}
    if native.get("method") == WINDOWS_VSS_METHOD:
        members, table = windows_layout(point)
        return [
            dict(name=p["role"], offset=members[p["member"]][0], size=p["length"])
            for d in table["disks"]
            for p in d["partitions"]
            if p["member"]
        ]
    if layout.get("mode") == "files" or src.size >= 512 and src.at(257, 5) == b"ustar":
        return [dict(name="Files", format="pax", offset=0, size=src.size)]
    sector = src.sector
    result = []
    if (
        layout.get("mode") != "partition"
        and src.size >= sector * 2
        and src.at(510, 2) == b"\x55\xaa"
    ):
        mbr = src.at(446, 64)
        if 238 in mbr[4::16]:
            h = bytearray(src.at(sector, sector))
            length, crc = struct.unpack_from("<II", h, 12)
            h[16:20] = bytes(4)
            require(
                h[:8] == b"EFI PART"
                and 92 <= length <= sector
                and zlib.crc32(h[:length]) == crc
            )
            lba, count, stride, crc = struct.unpack_from("<QIII", h, 72)
            require(
                lba >= 2
                and 0 < count <= 4096
                and 128 <= stride <= 4096
                and count * stride <= 1 << 20
            )
            raw = src.at(lba * sector, count * stride)
            require(zlib.crc32(raw) == crc)
            for i in range(count):
                p = raw[i * stride : (i + 1) * stride]
                if not any(p[:16]):
                    continue
                start, end = struct.unpack_from("<QQ", p, 32)
                result.append(
                    dict(
                        name=p[56:128].decode("utf-16le", "replace").strip("\0")
                        or f"GPT {i + 1}",
                        guid=str(uuid.UUID(bytes_le=p[16:32])),
                        type=str(uuid.UUID(bytes_le=p[:16])),
                        offset=start * sector,
                        size=(end - start + 1) * sector,
                    )
                )
        elif (
            src.at(0, 1) not in (b"\xeb", b"\xe9")
            or src.at(82, 5) != b"FAT32"
            and src.at(3, 4) != b"NTFS"
        ):
            for i in range(4):
                if mbr[16 * i + 4]:
                    start, count = struct.unpack_from("<II", mbr, 16 * i + 8)
                    result.append(
                        dict(
                            name=f"MBR {i + 1}",
                            offset=start * sector,
                            size=count * sector,
                        )
                    )
    last = sector
    for p in sorted(result, key=lambda p: p["offset"]):
        require(
            p["offset"] >= last
            and p["size"] > 0
            and p["offset"] + p["size"] <= src.size
        )
        last = p["offset"] + p["size"]
    return result or [dict(name="Volume", offset=0, size=src.size)]


@dataclass
class Entry:
    path: str
    mode: int
    size: int = 0
    mtime: int = 0
    uid: int = 0
    gid: int = 0
    ref: object = None
    attrs: dict = None

    @property
    def directory(self):
        return stat.S_ISDIR(self.mode)

    def public(self):
        # a name that is not UTF-8 shows replacement characters
        name = self.path.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
        return dict(
            path=name,
            directory=self.directory,
            size=self.size,
            mtime=self.mtime,
            permissions=stat.filemode(self.mode),
            uid=self.uid,
            gid=self.gid,
        )


class Archive:
    """A file point through its record index (file_index): one scan per query,
    keeping only the matching entries."""

    def __init__(self, src, wait=False):
        from .file_index import Index

        self.src = src
        self.index = Index(src, wait)

    def entries(self, keep):
        for record in self.index.records():
            if keep(record[0]):
                name, kind, mode, size, mtime, uid, gid, ref, attrs, _ = record
                kind = stat.S_IFDIR if kind == "d" else stat.S_IFREG
                yield Entry(name, kind | mode, size, mtime, uid, gid, ref, attrs)

    def lookup(self, name):
        if not name:
            return Entry("", stat.S_IFDIR | 0o755)
        for entry in self.entries(name.__eq__):
            return entry
        raise Invalid("Missing file or blocked link.")

    def list(self, node):
        return self.walk(node, False)

    def walk(self, node, recursive):
        prefix = node.path + "/" if node.path else ""
        for entry in self.entries(
            lambda name: name.startswith(prefix)
            and (recursive or "/" not in name[len(prefix) :])
        ):
            require(
                entry.path.count("/") - prefix.count("/") < 128,
                "Directory depth exceeded.",
            )
            yield entry

    def read(self, node, offset, n):
        return self.src.at(node.ref + offset, n)


class Ext:
    """Read ext2, ext3 and ext4 directly. No execution of filesystem code in the host kernel."""

    def __init__(self, src, part):
        self.src, self.part = src, part
        sb = self.at(1024, 1024)
        bits = struct.unpack_from("<I", sb, 24)[0]
        require(bits <= 6 and sb[56:58] == b"\x53\xef")
        self.block = 1024 << bits
        self.count, self.per_group, self.inode_size = struct.unpack_from(
            "<I36xI44xH", sb
        )
        self.desc = max(32, struct.unpack_from("<H", sb, 254)[0])
        flags = struct.unpack_from("<I", sb, 96)[0]
        require(
            128 <= self.inode_size <= self.block
            and self.per_group
            and self.desc in (32, 64)
            and not flags & (0x10 | 0x8000 | 0x10000 | 0x20000)
        )
        self.base = max(2048, self.block)

    def at(self, off, n):
        require(off >= 0 and off + n <= self.part["size"])
        return self.src.at(self.part["offset"] + off, n)

    def inode(self, ino, path):
        require(1 <= ino <= self.count)
        group, idx = divmod(ino - 1, self.per_group)
        desc = self.at(self.base + group * self.desc, self.desc)
        table = int.from_bytes(desc[8:12] + desc[40:44], "little")
        raw = self.at(table * self.block + idx * self.inode_size, self.inode_size)
        mode, uid, size = struct.unpack_from("<HHI", raw)
        gid = struct.unpack_from("<H", raw, 24)[0]
        uid += int.from_bytes(raw[120:122], "little") << 16
        gid += int.from_bytes(raw[122:124], "little") << 16
        size += int.from_bytes(raw[108:112], "little") << 32
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            return None
        flags = int.from_bytes(raw[32:36], "little")
        require(not flags & (0x10000000 | 0x800))
        require(size <= (1 << 44), "File exceeds the supported ext4 size.")
        return Entry(
            path,
            mode,
            size,
            int.from_bytes(raw[16:20], "little"),
            uid,
            gid,
            (ino, raw[40:100], flags),
        )

    def extent(self, node, logical):
        _, data, flags = node.ref
        if not flags & 0x80000:
            return self.mapped(data, logical)
        for depth in range(6):
            magic, count, _, level = struct.unpack_from("<HHHH", data)
            require(
                magic == 0xF30A and count <= len(data) // 12 - 1 and level <= 5 - depth
            )
            best = None
            for i in range(count):
                item = data[12 + i * 12 : 24 + i * 12]
                start = int.from_bytes(item[:4], "little")
                if start > logical:
                    break
                best = item
            if best is None:
                return 0, 1
            if not level:
                start, length, high, low = struct.unpack("<IHHI", best)
                delta = logical - start
                if length > 32768 or delta >= length:
                    return 0, 1
                return (high << 32) + low + delta, length - delta
            data = self.at(
                int.from_bytes(best[4:10], "little") * self.block, self.block
            )
        raise Invalid("Invalid extent depth.")

    def mapped(self, data, logical):
        """The block map of ext2 and ext3: 12 direct blocks, then one, two and
        three levels of blocks that hold 32-bit block numbers."""
        if logical < 12:
            data, spot = data[:48], logical
        else:
            logical -= 12
            per = self.block // 4
            level = 1
            while logical >= per**level:
                logical -= per**level
                level += 1
                require(level <= 3)
            pointer = struct.unpack_from("<I", data, 44 + 4 * level)[0]
            for step in range(level - 1, -1, -1):
                if not pointer:
                    # a missing map block is a hole of all it would cover
                    return 0, per ** (step + 1) - logical
                spot, logical = divmod(logical, per**step)
                data = self.at(pointer * self.block, self.block)
                pointer = struct.unpack_from("<I", data, 4 * spot)[0]
        found = struct.unpack_from(f"<{len(data) // 4}I", data)
        first = found[spot]
        count = 1
        while spot + count < len(found) and found[spot + count] == (
            first and first + count
        ):
            count += 1
        return first, count

    def read(self, node, offset, n):
        out = bytearray()
        while n:
            logical, shift = divmod(offset, self.block)
            physical, count = self.extent(node, logical)
            take = min(n, count * self.block - shift)
            out.extend(
                self.at(physical * self.block + shift, take)
                if physical
                else bytes(take)
            )
            n -= take
            offset += take
        return bytes(out)

    def list(self, node):
        require(node.directory and node.size <= 256 << 20)
        for off in range(0, node.size, self.block):
            raw = self.read(node, off, self.block)
            i = 0
            while i < len(raw):
                require(i + 8 <= len(raw))
                ino, n, length = struct.unpack_from("<IHB", raw, i)
                require(8 + length <= n <= len(raw) - i)
                name = raw[i + 8 : i + 8 + length]
                if ino and name not in (b".", b".."):
                    component = safe(name.decode("utf8", "surrogateescape"))
                    require(component and "/" not in component)
                    child = self.inode(ino, posixpath.join(node.path, component))
                    if child:
                        yield child
                i += n

    def lookup(self, name):
        node = self.inode(2, "")
        if name:
            for part in name.split("/"):
                node = next(
                    (x for x in self.list(node) if posixpath.basename(x.path) == part),
                    None,
                )
                require(node, "Missing file or blocked link.")
        return node


class Appliance:
    """Optional libguestfs appliance for XFS, Btrfs, NTFS and FAT volumes."""

    def __init__(self, g):
        self.g = g

    def lookup(self, name):
        current = ""
        for component in name.split("/"):
            current += "/" + component
            attrs = self.g.lstatns(current)
            mode = attrs["st_mode"]
            require(
                stat.S_ISDIR(mode) or stat.S_ISREG(mode) and current == "/" + name,
                "Blocked link or special file.",
            )
        return self.entry(name, attrs)

    def entry(self, name, attrs):
        return Entry(
            name,
            attrs["st_mode"],
            attrs["st_size"],
            attrs["st_mtime_sec"],
            attrs["st_uid"],
            attrs["st_gid"],
        )

    def list(self, node):
        for name in self.g.ls("/" + node.path):
            if "/" in name:
                raise Invalid("Unsafe directory entry.")
            path = posixpath.join(node.path, safe(name))
            attrs = self.g.lstatns("/" + path)
            if stat.S_ISDIR(attrs["st_mode"]) or stat.S_ISREG(attrs["st_mode"]):
                yield self.entry(path, attrs)

    def read(self, node, offset, n):
        return self.g.pread("/" + node.path, n, offset)


@contextmanager
def volume(src, index=0, wait=False):
    parts = partitions(src)
    require(type(index) is int and 0 <= index < len(parts), "Unknown partition.")
    p = parts[index]
    if p.get("format") == "pax":
        yield Archive(src, wait)
        return
    if p["size"] >= 2048 and src.at(p["offset"] + 1080, 2) == b"\x53\xef":
        yield Ext(src, p)
        return
    from .recovery_vm import serve

    try:
        import guestfs
    except ImportError:
        raise Invalid(
            "This filesystem requires the isolated libguestfs appliance."
        ) from None
    with serve(src, p) as sock:
        g = guestfs.GuestFS(python_return_dict=True)
        try:
            g.set_tmpdir(os.path.dirname(sock))
            g.set_network(False)
            g.set_backend("direct")
            # Some libguestfs bindings hold the GIL during add_drive's
            # overlay creation, blocking our NBD thread. Create it explicitly.
            overlay = sock + ".qcow2"
            subprocess.run(
                [
                    "qemu-img",
                    "create",
                    "-q",
                    "-f",
                    "qcow2",
                    "-F",
                    "raw",
                    "-b",
                    "nbd+unix:///?socket=" + sock,
                    overlay,
                ],
                check=True,
                umask=0o077,
                timeout=60,
            )
            g.add_drive_opts(overlay, format="qcow2")
            g.launch()
            dev = g.list_devices()[0]
            fs = g.vfs_type(dev)
            require(fs in ("xfs", "btrfs", "ntfs", "vfat", "exfat"))
            g.mount_options("ro,norecovery" if fs == "xfs" else "ro", dev, "/")
            yield Appliance(g)
        except (RuntimeError, subprocess.SubprocessError) as exc:
            raise Invalid(
                "The read-only guest appliance could not open this filesystem or path."
            ) from exc
        finally:
            g.close()


def walk(fs, node, recursive):
    if isinstance(fs, Archive):
        # one bounded index scan; the index caps the entries
        yield from fs.walk(node, recursive)
        return
    stack = [(node, 0)]
    visited = 0
    while stack:
        parent, depth = stack.pop()
        require(depth < 128, "Directory depth exceeded.")
        for item in fs.list(parent):
            visited += 1
            require(
                visited <= 250000,
                "The folder holds more than 250,000 entries. Choose a smaller folder.",
            )
            if recursive and item.directory:
                stack.append((item, depth + 1))
            yield item


def browse(src, index, path, search):
    with volume(src, index) as fs:
        root = fs.lookup(requested(path))
        require(root.directory)
        matches = []
        for item in walk(fs, root, bool(search)):
            if search.casefold() in item.path.casefold():
                if len(matches) == 2000:
                    return dict(entries=matches, truncated=True)
                matches.append(item.public())
        return dict(entries=matches, truncated=False)


def contents(src, fs, node):
    require(stat.S_ISREG(node.mode))
    for pos in range(0, node.size, 1 << 20):
        unlocked(src.point)
        n = min(1 << 20, node.size - pos)
        data = fs.read(node, pos, n)
        require(len(data) == n, "Incomplete file.")
        yield data


class Header(tarfile.TarInfo):
    def get_info(self):
        # tarfile ends a folder name with "/", which agents refuse in a push
        return {**super().get_info(), "name": self.name}


def archive(src, fs, nodes):
    # A walk yields each path once; only an overlapping selection repeats one.
    roots = [
        node
        for i, node in enumerate(nodes)
        if node.path not in {n.path for n in nodes[:i]}
        and not (
            node.path
            and any(
                n.directory and (not n.path or node.path.startswith(n.path + "/"))
                for n in nodes
            )
        )
    ]

    def members():
        for root in roots:
            yield root
            if root.directory:
                yield from walk(fs, root, True)

    for node in members():
        if not node.path:
            continue
        unlocked(src.point)
        h = Header(safe(node.path))
        h.type = tarfile.DIRTYPE if node.directory else tarfile.REGTYPE
        h.mode = node.mode & 0o777
        h.mtime = node.mtime
        h.uid, h.gid = node.uid, node.gid
        h.pax_headers = node.attrs or {}
        if not node.directory:
            h.size = node.size
        yield h.tobuf(tarfile.PAX_FORMAT)
        if not node.directory:
            yield from contents(src, fs, node)
            yield bytes(-node.size % 512)
    yield bytes(1024)


def gzip_stream(chunks):
    encoder = zlib.compressobj(5, wbits=31)
    for buf in chunks:
        if data := encoder.compress(buf):
            yield data
    yield encoder.flush()
