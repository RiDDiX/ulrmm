# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Builds a disk image from the stream of a live Linux backup.

recovery_vm runs this file as a program under libfakeroot, without Django: the
stream comes on stdin, the work folder is the current one, and the last line
on stdout is the result. It needs no root rights and mounts nothing."""

import contextlib
import errno
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile

DISK = "disk.raw"
TREE = "tree"
MIB = 1 << 20
# mke2fs writes past the end of its buffer at 2040 bytes
MAX_PATH = 1900
UNIT = "etc/systemd/system/ulrmm-boot-test.service"
WANTS = "etc/systemd/system/multi-user.target.d/ulrmm-boot-test.conf"
# where the kernel and the initramfs look for the first program
INIT = ("sbin/init", "etc/init", "bin/init")
# systemd-user-sessions ends the time in which pam_nologin refuses a login
MARKER = {
    UNIT: """[Unit]
Description=ULRMM restore test
After=systemd-user-sessions.service

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'printf "\\\\nULRMM_BOOT_OK\\\\n" >/dev/ttyS0'
""",
    WANTS: "[Unit]\nWants=ulrmm-boot-test.service\n",
}


class Refused(Exception):
    def __init__(self, reason, detail):
        super().__init__(detail)
        self.reason, self.detail = reason, detail


def load(path):
    spec = importlib.util.spec_from_file_location("recovery_helper", path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    helper.RESTORE_ROOT = TREE
    return helper


def run(*command, stdin="", check=True):
    # a tool must not go on when this program is killed
    return subprocess.run(
        ["setpriv", "--pdeathsig", "KILL", *command],
        input=stdin,
        capture_output=True,
        text=True,
        errors="replace",
        check=check,
    )


def tolerate_large_xattrs():
    """libfakeroot refuses an attribute over about 1 KiB. Returns the names left out."""
    skipped = []
    setxattr = os.setxattr

    def tolerant(path, name, value, **kwargs):
        try:
            setxattr(path, name, value, **kwargs)
        except OSError as exc:
            if exc.errno != errno.ERANGE:
                raise
            skipped.append(name)

    os.setxattr = tolerant
    return skipped


def limit_paths(helper):
    member_path = helper.member_path

    def limited(name, keys, roots):
        if len(name) > MAX_PATH:
            raise Refused(
                "method",
                f"The server cannot test a backup with paths over {MAX_PATH} bytes.",
            )
        return member_path(name, keys, roots)

    helper.member_path = limited


def spelled(root, path):
    """The path as the folders below root spell it; new parts stay as they are."""
    parts = path.split("/")
    for i, part in enumerate(parts):
        try:
            names = os.listdir("/".join([root, *parts[:i]]))
        except NotADirectoryError:
            break
        if part in names:
            continue
        same = [name for name in names if name.lower() == part.lower()]
        if not same:
            break
        parts[i] = same[0]
    return "/".join(parts)


def like_fat(helper, layout):
    """The EFI partition is a plain folder here. Its files are found as on the FAT
    file system of a real restore, which ignores case."""
    esp = f"{TREE}/esp"
    open_below = helper.open_below

    def open_any_case(root, relative, *args, **kwargs):
        if root == esp:
            relative = spelled(esp, relative)
        return open_below(root, relative, *args, **kwargs)

    helper.open_below = open_any_case
    entry = helper.efi_entry(layout)
    if not entry:
        return
    # The test starts without the recorded firmware entry. Its loader goes before
    # one that another system on the disk left in EFI/BOOT.
    loader = spelled(esp, entry["loader"].replace("\\", "/").strip("/"))
    fallback = spelled(esp, "EFI/BOOT/BOOTX64.EFI")
    if loader != fallback and os.path.isfile(f"{esp}/{loader}"):
        # shim runs fbx64.efi, which picks any system, before the grub next to it
        for name in (fallback, spelled(esp, "EFI/BOOT/fbx64.efi")):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(f"{esp}/{name}")


def write_at(pieces):
    with open(DISK, "r+b") as disk:
        for offset, data in pieces:
            disk.seek(offset)
            disk.write(data)


def ext4_command(helper, item, *extra):
    # Left out for older e2fsprogs. The data in the file system stays the same.
    new = ("orphan_file", "metadata_csum_seed")
    ext4 = item["ext4"]
    known = [f for f in ext4["features"] if f not in new]
    options = helper.ext4_options(item | {"ext4": ext4 | {"features": known}})
    label = ("-L", item["label"]) if item["label"] else ()
    return ["mkfs.ext4", "-F", "-q", *label, *options, *extra]


def write_table(helper, layout):
    script = helper.partition_script(DISK, layout)
    sector = layout["disk"]["sector_size"]
    if sector == 512:
        run("sfdisk", "--no-reread", "--wipe", "never", DISK, stdin=script)
        return
    # sfdisk before util-linux 2.40 cannot be told the sector size of a file
    with open("table", "w", encoding="utf-8") as file:
        file.write(script)
    command = ["fdisk", "-b", str(sector), "-w", "never", "-W", "never", DISK]
    if "successfully applied" not in run(*command, stdin="I\ntable\nw\n").stdout:
        raise OSError("fdisk refused the partition table")


def write_ext4(helper, item, start, size):
    tree = f"{TREE}/{item['key']}"
    blocks = str(size // item["ext4"]["block_size"])
    run(*ext4_command(helper, item, "-E", f"offset={start}", "-d", tree, DISK, blocks))
    # mke2fs copies the content of the folder, not its own owner and mode
    info = os.stat(tree)
    fields = (
        ("mode", f"0{info.st_mode:o}"),
        ("uid", info.st_uid),
        ("gid", info.st_gid),
    )
    script = "".join(f"set_inode_field <2> {n} {v}\n" for n, v in fields)
    run("debugfs", "-w", "-f", "-", f"{DISK}?offset={start}", stdin=script)


def write_fat(item, start, size, sector):
    fat = item["vfat"]
    bits = fat["fat_bits"]
    # mtools tells the FAT kind from the cluster count; keep FAT32 above 65524
    clusters = ()
    if bits == 32:
        clusters = ("-s", "1")
        if size // sector < 68000:
            bits, clusters = 16, ()
    label = ("-n", item["label"]) if item["label"] else ()
    run(
        *("mkfs.fat", "-F", str(bits), "-i", fat["volume_id"], *label, *clusters),
        *("-S", str(sector), "--offset", str(start // sector)),
        *(DISK, str(size // 1024)),
    )
    names = [entry.path for entry in os.scandir(f"{TREE}/{item['key']}")]
    if names:
        run("mcopy", "-i", f"{DISK}@@{start}", "-s", "-m", "-Q", "-o", *names, "::")


def swap_header(helper, swap, size):
    with open("swap", "wb") as file:
        file.truncate(size)
    run("mkswap", *helper.identity_options(swap), "swap")
    with open("swap", "rb") as file:
        return file.read(4096)


def add_marker(helper, root):
    """The scratch copy tells over its serial line that logins are allowed."""
    for folder in ("usr/lib", "lib"):
        with contextlib.suppress(FileNotFoundError, helper.RecoveryError):
            os.close(helper.open_below(root, f"{folder}/systemd/systemd", os.O_RDONLY))
            break
    else:
        return False
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    try:
        for name, text in MARKER.items():
            with open(helper.open_below(root, name, flags, makedirs=True), "w") as file:
                file.write(text)
                os.fchmod(file.fileno(), 0o644)
    except helper.RecoveryError:
        return False
    return True


def enforcing(helper, root):
    with contextlib.suppress(FileNotFoundError, helper.RecoveryError):
        fd = helper.open_below(root, "etc/selinux/config", os.O_RDONLY)
        with open(fd, errors="replace") as file:
            return any(line.strip() == "SELINUX=enforcing" for line in file)
    return False


def exists(root, path):
    """Whether a path of the guest leads to a file, links read as the guest does."""
    parts, at, hops = path.split("/"), [], 0
    while parts:
        part = parts.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            at = at[:-1]
            continue
        here = os.path.join(root, *at, part)
        if not os.path.lexists(here):
            return False
        if not os.path.islink(here):
            at.append(part)
            continue
        hops += 1
        if hops > 40:
            return False
        target = os.readlink(here)
        parts = target.split("/") + parts
        if target.startswith("/"):
            at = []
    return True


def build(helper, native, stream):
    skipped = tolerate_large_xattrs()
    limit_paths(helper)
    with tarfile.open(
        fileobj=stream, mode="r|", encoding="utf-8", errors="surrogateescape"
    ) as tar:
        layout, restored = helper.files_layout(tar, native, {"architecture": "x86_64"})
        boot = helper.boot_members(tar, layout)
        disk = layout["disk"]
        sector = disk["sector_size"]
        parts = {
            p["number"]: (p["start"] * sector, p["size"] * sector)
            for p in disk["partitions"]
        }
        # GPT keeps a backup table at the end of the disk
        end = max(start + size for start, size in parts.values()) + 16384 + sector
        with open(DISK, "xb") as file:
            file.truncate((end // MIB + 2) * MIB)
        roots = {}
        for item in restored:
            path = f"{TREE}/{item['key']}"
            os.makedirs(path)
            roots[item["key"].encode()] = (os.fsencode(path), item["fs"])
            if item["fs"] == "ext4":
                size = parts[item["partition"]][1] // item["ext4"]["block_size"]
                probe = run(
                    *ext4_command(helper, item, "-n", DISK, str(size)), check=False
                )
                if probe.returncode:
                    raise Refused(
                        "missing_tools",
                        "The e2fsprogs of this server cannot create the recorded "
                        "ext4 features: " + first_line(probe.stderr),
                    )
        write_table(helper, layout)
        if boot:
            write_at(helper.boot_pieces(layout, boot["head"]))
            write_at((parts[n][0], data) for n, data in boot["raw"].items())
        keys = {item["key"].encode() for item in layout["filesystems"]}
        helper.extract(tar, keys, roots)
    while stream.read(MIB):
        pass
    # not created here, so fstab gets nofail for them
    layout["swap_files"] = []
    if layout["format"] == 1:
        like_fat(helper, layout)
    if not helper.finish_files(layout, restored):
        raise Refused(
            "no_boot_loader", "The EFI partition of this point holds no boot loader."
        )
    root = f"{TREE}/root"
    result = dict(marker=add_marker(helper, root), enforcing=enforcing(helper, root))
    if not result["marker"] and not any(exists(root, path) for path in INIT):
        raise Refused(
            "no_init", "This point holds no init program, so its system cannot start."
        )
    for item in restored:
        start, size = parts[item["partition"]]
        if item["fs"] == "ext4":
            write_ext4(helper, item, start, size)
        else:
            write_fat(item, start, size, sector)
        shutil.rmtree(f"{TREE}/{item['key']}")
    for swap in layout["swap"]:
        start, size = parts[swap["partition"]]
        write_at([(start, swap_header(helper, swap, size))])
    return result | dict(skipped=len(skipped))


def first_line(text):
    lines = str(text).strip().splitlines() or [""]
    # the database takes no NUL and no lone surrogate
    line = lines[0][:200].replace("\0", "")
    return line.encode("utf-8", "replace").decode()


def main():
    helper = load(sys.argv[1])
    try:
        # the helper prints notes for the person at the recovery console
        with contextlib.redirect_stdout(sys.stderr):
            result = build(helper, json.loads(sys.argv[2]), sys.stdin.buffer)
    except Refused as exc:
        result = dict(reason=exc.reason, detail=exc.detail)
    except (helper.RecoveryError, tarfile.TarError) as exc:
        # a real restore stops at the same place
        result = dict(reason="restore_error", detail=first_line(exc))
    except subprocess.CalledProcessError as exc:
        sys.exit(f"{exc.cmd[3]}: {first_line(exc.stderr)}")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
