# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import copy
import multiprocessing
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from . import recovery_vm, unlock

SCRIPTS = Path(__file__).resolve().parents[3] / "riddix/scripts"
sys.path.insert(0, str(SCRIPTS))
import test_ulrmm_image_recovery_files as streams  # noqa: E402

sys.path.remove(str(SCRIPTS))
member, directory = streams.member, streams.directory
SYSTEMD = member(b"v/root/usr/lib/systemd/systemd", data=b"elf", mode=0o755)
CAPABILITY = bytes.fromhex("0100000200040000000000000000000000000000")

pytestmark = pytest.mark.skipif(
    not all(recovery_vm.which(tool) for tool in recovery_vm.REBUILD_TOOLS)
    or not recovery_vm.fakeroot_library(),
    reason="needs the packages of the api image",
)


@pytest.fixture(autouse=True)
def reserve(settings):
    settings.ULRMM_IMAGING_RESERVE_BYTES = 0


@pytest.fixture
def folder():
    with tempfile.TemporaryDirectory(prefix="boot-", dir="/tmp") as name:
        recovery_vm.drop_root(name)
        yield Path(name)


def source(data, layout):
    native = dict(
        boot_mode=layout["boot_mode"], sector_size=layout["disk"]["sector_size"]
    )
    return SimpleNamespace(
        point=SimpleNamespace(native=native, storage_key_id=None),
        size=len(data),
        at=lambda start, n: data[start : start + n],
    )


def small(layout, sector=512):
    """The layout on a small disk: the first partition, then the root of 256 MiB."""
    layout = copy.deepcopy(layout)
    layout["disk"]["sector_size"] = sector
    first, root = layout["disk"]["partitions"]
    if sector != 512:
        first |= dict(start=(1 << 20) // sector, size=first["size"] * 512 // sector)
        root["start"] = first["start"] + first["size"]
    root["size"] = (256 << 20) // sector
    layout["filesystems"][0]["ext4"] |= dict(
        inode_count=16384,
        features=["has_journal", "ext_attr", "extent", "64bit", "metadata_csum"]
        + ["orphan_file", "metadata_csum_seed", "filetype"],
    )
    return layout


def rebuilt(folder, layout, *members):
    data = streams.point(*members, layout=layout)
    return recovery_vm.rebuild(source(data, layout), folder)


def output(*command):
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
        env=dict(PATH=recovery_vm.PATH),
    ).stdout


class Files:
    """The root file system of the new disk."""

    def __init__(self, folder, partition):
        start = partition["start"] * 512
        self.image = f"{folder}/disk.raw?offset={start}"
        # a dirty or damaged file system ends with an error
        output("e2fsck", "-fn", self.image)

    def debugfs(self, command):
        return output("debugfs", "-R", command, self.image)


ROOT = [
    member(b"v/root/sbin/init", data=b"init", mode=0o755),
    directory(b"v/root/etc"),
    member(b"v/root/etc/fstab", data=streams.FSTAB.encode()),
    member(b"v/root/usr/bin/ping", data=b"ping" * 5000, mode=0o4755),
    member(b"v/root/usr/bin/ping2", tarfile.LNKTYPE, link=b"v/root/usr/bin/ping"),
    member(b"v/root/bin", tarfile.SYMTYPE, link=b"usr/bin"),
    member(b"v/root/dev/fifo", tarfile.FIFOTYPE),
    member(b"v/root/dev/null", tarfile.CHRTYPE),
    member(b"v/root/shadow", data=b"x", mode=0),
    member(
        b"v/root/net",
        data=b"x",
        records=[(b"SCHILY.xattr.security.capability", CAPABILITY)],
    ),
    member(
        b"v/root/share",
        data=b"x",
        records=[
            (b"SCHILY.xattr.security.NTACL", b"n" * 3000),
            (b"SCHILY.xattr.user.small", b"small"),
        ],
    ),
    SYSTEMD,
]
ESP = [
    directory(b"v/esp/EFI"),
    member(b"v/esp/EFI/debian/shimx64.efi", data=b"shim"),
    member(b"v/esp/EFI/debian/grubx64.efi", data=b"grub"),
]


def test_uefi_disk_holds_the_files_of_the_point(folder):
    layout = small(streams.LAYOUT)
    result = rebuilt(folder, layout, *ROOT, *ESP)
    assert result == dict(marker=True, enforcing=False, skipped=1)
    table = output("sfdisk", "-d", str(folder / "disk.raw"))
    for part in layout["disk"]["partitions"]:
        assert part["uuid"].upper() in table
    files = Files(folder, layout["disk"]["partitions"][1])
    ping = files.debugfs("stat /usr/bin/ping")
    # libfakeroot answers the owner that the stream names, whoever runs this
    assert f"User: {os.getuid():>5}" in ping and "Mode:  04755" in ping
    assert "Links: 2" in ping and "Size: 20000" in ping
    assert "Mode:  0000" in files.debugfs("stat /shadow")
    assert "character special" in files.debugfs("stat /dev/null")
    assert "FIFO" in files.debugfs("stat /dev/fifo")
    assert 'Fast link dest: "usr/bin"' in files.debugfs("stat /bin")
    assert "01 00 00 02" in files.debugfs("ea_get -x /net security.capability")
    share = files.debugfs("ea_list /share")
    assert "user.small" in share and "NTACL" not in share
    fstab = files.debugfs("cat /etc/fstab").splitlines()
    assert "/swapfile none swap sw,nofail 0 0" in fstab
    assert "//nas/backups /mnt/backups cifs credentials=/root/.smb,nofail 0 0" in fstab
    unit = files.debugfs("cat /etc/systemd/system/ulrmm-boot-test.service")
    assert r"printf \"\\nULRMM_BOOT_OK\\n\" >/dev/ttyS0".replace('\\"', '"') in unit
    assert "Wants=ulrmm-boot-test.service" in files.debugfs(
        "cat /etc/systemd/system/multi-user.target.d/ulrmm-boot-test.conf"
    )
    esp = f"{folder}/disk.raw@@{layout['disk']['partitions'][0]['start'] * 512}"
    listed = output("mdir", "-/", "-b", "-i", esp, "::").split()
    assert "::/EFI/BOOT/BOOTX64.EFI" in listed and "::/EFI/BOOT/grubx64.efi" in listed
    # nothing but the disk needs the space while the system runs
    assert not list((folder / "tree").iterdir())


def loader(folder, layout, name="BOOTX64.EFI"):
    start = layout["disk"]["partitions"][0]["start"] * 512
    return output("mtype", "-i", f"{folder}/disk.raw@@{start}", f"::/EFI/BOOT/{name}")


OTHER = [
    member(b"v/esp/EFI/Boot/bootx64.efi", data=b"other"),
    member(b"v/esp/EFI/Boot/fbx64.efi", data=b"any"),
]


@pytest.mark.parametrize(
    "entry,members,expected",
    [
        (None, [member(b"v/esp/EFI/boot/bootx64.efi", data=b"own")], "own"),
        (None, OTHER, "other"),
        (r"\EFI\DEBIAN\SHIMX64.EFI", ESP, "shim"),
        (r"\EFI\debian\shimx64.efi", [*ESP, *OTHER], "shim"),
        # an entry whose loader is gone does not take the other one away
        (r"\EFI\gone\shimx64.efi", OTHER, "other"),
        (r"\EFI\BOOT\BOOTX64.EFI", OTHER, "other"),
    ],
)
def test_boot_loader_is_found_in_any_case(folder, entry, members, expected):
    layout = small(streams.LAYOUT)
    layout["efi_entry"] = entry and dict(loader=entry, label="x")
    assert rebuilt(folder, layout, *ROOT, *members)["marker"]
    assert loader(folder, layout) == expected
    if expected == "shim":
        assert loader(folder, layout, "GRUBX64.EFI") == "grub"
        with pytest.raises(subprocess.CalledProcessError):
            loader(folder, layout, "FBX64.EFI")


@pytest.mark.parametrize(
    "name",
    [
        b"usr/lib/systemd/systemd",
        b"etc/selinux/config",
        b"etc/systemd/system/ulrmm-boot-test.service",
    ],
)
def test_pipe_does_not_stop_the_rebuild(folder, name, monkeypatch):
    monkeypatch.setattr(recovery_vm, "REBUILD_LIMIT", 60)
    pipe = member(b"v/root/" + name, tarfile.FIFOTYPE)
    members = [m for m in ROOT if m != SYSTEMD or b"systemd/systemd" not in name]
    result = rebuilt(folder, small(streams.LAYOUT), *members, pipe, *ESP)
    marker = name == b"etc/selinux/config"
    assert result == dict(marker=marker, enforcing=False, skipped=1)


def test_deep_folders(folder):
    # close to MAX_PATH, one member per level as the agent sends them
    levels = [b"v/root/" + b"/".join([b"a"] * n) for n in range(1, 941)]
    deep = [directory(name) for name in levels]
    deep.append(member(levels[-1] + b"/x", data=b"deep"))
    layout = small(streams.LAYOUT)
    assert rebuilt(folder, layout, *ROOT, *deep, *ESP)["marker"]
    files = Files(folder, layout["disk"]["partitions"][1])
    assert files.debugfs("cat " + "/a" * 940 + "/x") == "deep"
    assert not list((folder / "tree").iterdir())


@pytest.mark.parametrize("size", [64, 124, 512])
def test_small_efi_partition_keeps_its_files(folder, size):
    # mtools cannot read a FAT32 with few clusters
    layout = small(streams.LAYOUT)
    first, root = layout["disk"]["partitions"]
    first["size"] = size * 2048
    root["start"] = first["start"] + first["size"]
    rebuilt(folder, layout, *ROOT[:3], *ESP)
    esp = f"{folder}/disk.raw@@{first['start'] * 512}"
    assert "ABCD-1234" in output("mdir", "-i", esp, "::")
    assert "BOOTX64.EFI" in output("mdir", "-b", "-i", esp, "::/EFI/BOOT")


def test_4k_sectors(folder):
    layout = small(streams.LAYOUT, 4096)
    rebuilt(folder, layout, *ROOT, *ESP)
    table = output("fdisk", "-b", "4096", "-l", str(folder / "disk.raw"))
    first, root = layout["disk"]["partitions"]
    assert f"{first['start']} " in table and f"{root['start']} " in table
    image = f"{folder}/disk.raw?offset={root['start'] * 4096}"
    output("e2fsck", "-fn", image)
    esp = f"{folder}/disk.raw@@{first['start'] * 4096}"
    assert "BOOTX64.EFI" in output("mdir", "-b", "-i", esp, "::/EFI/BOOT")


def test_bios_disk_with_gpt_keeps_its_boot_area(folder):
    layout = small(streams.BIOS_GPT)
    core = member(b".ulrmm/boot/part-1.bin", data=streams.CORE, mode=0o600)
    head = member(b".ulrmm/boot/head.bin", data=streams.BIOS_HEAD, mode=0o600)
    result = rebuilt(folder, layout, head, core, *ROOT)
    assert result["marker"]
    first, root = layout["disk"]["partitions"]
    with open(folder / "disk.raw", "rb") as disk:
        start = disk.read(1 << 20)
        assert start[:440] == streams.BIOS_HEAD[:440]
        assert start[510:520] == b"\x55\xaaEFI PART"
        assert start[34 * 512 :] == streams.BIOS_HEAD[34 * 512 :]
        disk.seek(first["start"] * 512)
        assert disk.read(1 << 20) == streams.CORE
    Files(folder, root)


def test_bios_disk_with_mbr_gets_its_swap(folder):
    layout = copy.deepcopy(streams.MBR)
    root, swap = layout["disk"]["partitions"]
    root["size"], swap["start"], swap["size"] = 1 << 19, 2048 + (1 << 19), 1 << 17
    layout["filesystems"][0]["ext4"]["inode_count"] = 16384
    label = "11111111-2222-3333-4444-555555555555"
    layout["swap"] = [{"partition": 2, "uuid": label, "label": "swap", "size": 1 << 26}]
    head = member(b".ulrmm/boot/head.bin", data=streams.MBR_HEAD, mode=0o600)
    rebuilt(folder, layout, head, *ROOT)
    with open(folder / "disk.raw", "rb") as disk:
        assert disk.read(440) == streams.MBR_HEAD[:440]
        disk.seek(swap["start"] * 512)
        page = disk.read(4096)
    assert page[-10:] == b"SWAPSPACE2"
    assert page[1036:1052].hex() == label.replace("-", "")
    Files(folder, root)


def test_owner_and_mode_of_a_mount_point(folder):
    layout = small(streams.LAYOUT)
    top = member(b"v/root", tarfile.DIRTYPE, mode=0o1777)
    rebuilt(folder, layout, top, *ROOT, *ESP)
    files = Files(folder, layout["disk"]["partitions"][1])
    stat = files.debugfs("stat <2>")
    assert "Mode:  01777" in stat and f"User: {os.getuid():>5}" in stat


def test_marker_never_follows_a_link(folder):
    outside = folder / "outside"
    outside.mkdir()
    recovery_vm.drop_root(outside)
    link = member(
        b"v/root/etc/systemd/system", tarfile.SYMTYPE, link=os.fsencode(outside)
    )
    result = rebuilt(folder, small(streams.LAYOUT), *ROOT, link, *ESP)
    assert not result["marker"] and not list(outside.iterdir())


def test_system_without_systemd_or_with_selinux(folder):
    config = member(b"v/root/etc/selinux/config", data=b"SELINUX=enforcing\n")
    result = rebuilt(folder, small(streams.LAYOUT), *ROOT[:-1], config, *ESP)
    assert result == dict(marker=False, enforcing=True, skipped=1)


@pytest.mark.parametrize(
    "members,reason,text",
    [
        (ROOT, "no_boot_loader", "no boot loader"),
        # what is left when the files were renamed or deleted: a link to nothing
        (
            [
                *ROOT[1:-1],
                member(b"v/root/sbin/init", tarfile.SYMTYPE, link=b"../lib/systemd/x"),
                *ESP,
            ],
            "no_init",
            "no init program",
        ),
        ([*ROOT, member(b"v/root/../x", data=b"x")], "restore_error", "unsafe member"),
        ([*ROOT, member(b"/etc/passwd", data=b"x")], "restore_error", "unsafe member"),
        ([*ROOT, member(b"v/root/x\0y", data=b"x")], "restore_error", "v/root/xy"),
        ([*ROOT, directory(b"v/root" + b"/a" * 1000)], "method", "over 1900 bytes"),
    ],
)
def test_what_stops_a_restore_fails_the_test(folder, members, reason, text):
    result = rebuilt(folder, small(streams.LAYOUT), *members)
    assert result["reason"] == reason and text in result["detail"]
    assert "\0" not in result["detail"]


def test_stream_that_ends_early_is_a_restore_error(folder):
    layout = small(streams.LAYOUT)
    data = streams.point(*ROOT, layout=layout)[: 20 << 10]
    result = recovery_vm.rebuild(source(data, layout), folder)
    assert result["reason"] == "restore_error"


def test_unknown_ext4_feature_is_a_matter_of_this_server(folder):
    layout = small(streams.LAYOUT)
    layout["filesystems"][0]["ext4"]["features"].append("from_the_future")
    result = rebuilt(folder, layout, *ROOT, *ESP)
    assert result["reason"] == "missing_tools" and "e2fsprogs" in result["detail"]


def test_error_of_this_server_is_no_result(folder):
    # a partition too small for its files, which the source disk could not have
    layout = small(streams.LAYOUT)
    layout["disk"]["partitions"][1]["size"] = 16 << 11
    big = member(b"v/root/big", data=os.urandom(24 << 20))
    with pytest.raises(ValueError, match="mkfs.ext4"):
        rebuilt(folder, layout, *ROOT, big, *ESP)


def running(folder):
    """Programs that work in the folder: the command line of each process."""
    found = {}
    for path in Path("/proc").glob("[0-9]*/cwd"):
        try:
            if path.readlink().is_relative_to(folder):
                found[path.parent] = (path.parent / "cmdline").read_bytes()
        except OSError:
            continue
    return found


def queues(key):
    """What the fakeroot daemon with this key left in the kernel."""
    keys = {str(key + n) for n in range(3)}
    return [
        line
        for kind in ("msg", "sem")
        for line in Path("/proc/sysvipc", kind).read_text().splitlines()
        if line.split()[0] in keys
    ]


def fakeroot_key(folder):
    for process, command in running(folder).items():
        if b"rebuild.py" in command:
            for item in (process / "environ").read_bytes().split(b"\0"):
                if item.startswith(b"FAKEROOTKEY="):
                    return int(item.partition(b"=")[2])


def test_programs_of_a_rebuild_are_confined(folder):
    layout = small(streams.LAYOUT)
    data = streams.point(*ROOT, *ESP, layout=layout)
    src = source(data, layout)
    seen = []

    def at(start, n):
        # setpriv, nice and prlimit come before the program itself
        for _ in range(100):
            processes = running(folder)
            if any(
                c.startswith(os.fsencode(sys.executable)) for c in processes.values()
            ):
                break
            time.sleep(0.1)
        key = fakeroot_key(folder)
        assert queues(key)
        for process, command in processes.items():
            links = [os.readlink(fd) for fd in (process / "fd").iterdir()]
            assert not [link for link in links if link.startswith("socket:")]
            if b"rebuild.py" in command:
                limits = (process / "limits").read_text()
                assert f"Max address space         {4 << 30} " in limits
        seen.append((key, len(processes)))
        return data[start : start + n]

    src.at = at
    assert recovery_vm.rebuild(src, folder)["marker"]
    ((key, count),) = seen
    assert count == 2 and not queues(key)


def test_locked_key_ends_the_rebuild(folder):
    layout = small(streams.LAYOUT)
    src = source(bytes(8 << 20), layout)
    data = streams.point(*ROOT, layout=layout)

    def at(start, n):
        if start:
            assert running(folder)
            raise unlock.Locked
        return data[:4096]

    src.at = at
    with pytest.raises(unlock.Locked):
        recovery_vm.rebuild(src, folder)
    assert not running(folder)


def test_rebuild_has_a_limit(folder, monkeypatch):
    monkeypatch.setattr(recovery_vm, "REBUILD_LIMIT", 0)
    with pytest.raises(recovery_vm.Ended) as ended:
        rebuilt(folder, small(streams.LAYOUT), *ROOT, *ESP)
    assert ended.value.outcome[:2] == ("inconclusive", "too_slow")
    assert not running(folder)


def test_no_program_outlives_a_killed_worker(folder):
    layout = small(streams.LAYOUT)
    src = source(bytes(8 << 20), layout)
    data = streams.point(*ROOT, layout=layout)

    def at(start, n):
        if start:
            time.sleep(60)
        return data[:4096]

    src.at = at
    worker = multiprocessing.get_context("fork").Process(
        target=recovery_vm.rebuild, args=(src, folder)
    )
    worker.start()
    for _ in range(100):
        names = b" ".join(running(folder).values())
        if b"faked-sysv" in names and (key := fakeroot_key(folder)):
            break
        time.sleep(0.1)
    else:
        pytest.fail("the rebuild did not start")
    os.kill(worker.pid, signal.SIGKILL)
    worker.join()
    for _ in range(50):
        if not running(folder) and not queues(key):
            return
        time.sleep(0.1)
    pytest.fail(f"still there: {running(folder)} {queues(key)}")
