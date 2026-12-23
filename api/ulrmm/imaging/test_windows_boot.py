# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import base64
import contextlib
import json
import socket
import struct
import subprocess
import tempfile
import threading
import zlib
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from . import browse, recovery_vm
from .test_windows_vss import DISK, DISK_SIZE, WindowsPoint, MiB, S, model

PNG = b"\x89PNG\r\n\x1a\n"


def read_all(path, size):
    """The export behind an NBD socket, read as a client reads it."""
    out = bytearray()
    with socket.socket(socket.AF_UNIX) as sock, sock.makefile("rb") as wire:
        sock.settimeout(30)
        sock.connect(path)
        sock.sendall(struct.pack("!I8sII", 3, b"IHAVEOPT", 1, 0))
        assert struct.unpack("!QH", wire.read(28)[18:]) == (size, 3)
        while len(out) < size:
            n = min(5 * MiB, size - len(out))
            sock.sendall(struct.pack("!IHHQQI", 0x25609513, 0, 0, 1, len(out), n))
            assert struct.unpack("!IIQ", wire.read(16))[1] == 0
            out += wire.read(n)
    return bytes(out)


class TestSystemDisk(WindowsPoint):
    def disk(self, image):
        src = self.enterContext(browse.Source(image))
        return recovery_vm.SystemDisk(src)

    def test_disk_of_the_layout(self):
        image = self.point()
        disk = self.disk(image)
        self.assertEqual((disk.size, disk.sector), (DISK_SIZE, S))
        # the thread of the server cannot see the transaction of this test
        stream = b"".join(iter(lambda: disk.src.read(MiB), b""))
        disk.src = SimpleNamespace(at=lambda start, n: stream[start : start + n])
        with recovery_vm.serve(disk) as path:
            raw = read_all(path, disk.size)
        data = model()[2]
        head = data[f"d/{DISK}/head.raw"]
        expected = bytearray(DISK_SIZE)
        expected[: len(head)] = head
        # the MSR partition at 2 MiB has no member
        expected[MiB : 2 * MiB] = data[f"p/{DISK}/1.raw"]
        expected[3 * MiB : 7 * MiB] = data[f"p/{DISK}/3.raw"]
        end = DISK_SIZE - 33 * S
        self.assertEqual(raw[:end], expected[:end])
        # the backup table: the same entries and a header of its own
        entries, header = raw[end : end + 32 * S], raw[-S:]
        self.assertEqual(entries, head[2 * S : 34 * S])
        last = DISK_SIZE // S - 1
        self.assertEqual(struct.unpack_from("<QQ", header, 24), (last, 1))
        self.assertEqual(struct.unpack_from("<Q", header, 72), (last - 32,))
        self.assertEqual(header[40:72], head[S + 40 : S + 72])
        crc = zlib.crc32(header[:16] + bytes(4) + header[20:92])
        self.assertEqual(struct.unpack_from("<I", header, 16), (crc,))
        # reads across every edge, with any length
        for at in (0, MiB, 2 * MiB, 3 * MiB, 7 * MiB, end, DISK_SIZE - S):
            for start, n in ((at, S), (max(at - 700, 0), 1400), (at, 0)):
                n = min(n, DISK_SIZE - start)
                self.assertEqual(disk.at(start, n), raw[start : start + n])
        self.tools(raw)

    def tools(self, raw):
        sfdisk = recovery_vm.which("sfdisk")
        if not sfdisk:
            return
        with tempfile.NamedTemporaryFile() as file:

            def run(*args):
                command = [sfdisk, *args, file.name]
                return subprocess.run(command, capture_output=True, text=True)

            file.write(raw)
            file.flush()
            checked = run("--verify")
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn("No errors detected", checked.stdout)
            table = run("-d").stdout
            self.assertIn(f"label-id: {DISK.upper()}", table)
            self.assertEqual(table.count("start="), 3)
            # the backup alone gives the same table
            file.seek(S)
            file.write(bytes(S))
            file.flush()
            self.assertEqual(run("-d").stdout, table)
            if sgdisk := recovery_vm.which("sgdisk"):
                file.seek(0)
                file.write(raw)
                file.flush()
                checked = subprocess.run(
                    [sgdisk, "-v", file.name], capture_output=True, text=True
                )
                self.assertIn("No problems found", checked.stdout)

    def test_reads_of_the_recovery_partition_count(self):
        disk = self.disk(self.point())
        disk.parts[1] = (*disk.parts[1][:3], "recovery")
        disk.at(MiB, MiB)
        self.assertEqual(disk.recovery, 0)
        disk.at(3 * MiB - S, 2 * S)
        self.assertEqual(disk.recovery, S)

    def test_linux_on_the_same_disk(self):
        def linux(layout):
            layout["disks"][0]["partitions"][2].update(
                type="0fc63daf-8483-4772-8e79-3d69d8477de4", role="other"
            )

        point = self.point()
        members, layout = browse.windows_layout(point)
        linux(layout)
        with patch.multiple(recovery_vm, kvm=lambda: True), patch.object(
            browse, "windows_layout", return_value=(members, layout)
        ), self.assertRaises(recovery_vm.NotPossible) as refused:
            recovery_vm.plan(point)
        self.assertEqual(refused.exception.reason, "other_system")

    def test_head_never_covers_a_partition(self):
        image = self.point()
        disk = self.disk(image)
        disk.tables[0] = (0, disk.tables[0][1] + b"\xff" * MiB)
        self.assertEqual(disk.at(MiB, MiB), bytes(model()[2][f"p/{DISK}/1.raw"]))

    def test_hostile_points_end_the_test_and_not_the_worker(self):
        def system(fn):
            return dict(layout_hook=lambda layout: fn(layout["disks"][0]))

        def no_head(report):
            report["members"] = [
                m for m in report["members"] if m["name"] != f"d/{DISK}/head.raw"
            ]

        def flip(data):
            data[f"d/{DISK}/head.raw"][S + 80] ^= 1

        for hooks in (
            system(lambda d: d["partitions"][2].update(offset=DISK_SIZE)),
            system(lambda d: d["partitions"][2].update(offset=MiB)),
            system(lambda d: d.update(size=2**62)),
            system(lambda d: d.update(system=False)),
            system(lambda d: d["gpt"].update(entries=2**40)),
            dict(report_hook=no_head),
            dict(data_hook=flip),
        ):
            image = self.point(**hooks)
            self.assertEqual(image.status, "failed")
            with patch.multiple(
                recovery_vm,
                kvm=lambda: True,
                missing_tools=lambda *a: [],
                available_memory=lambda: 8 << 30,
            ), tempfile.TemporaryDirectory() as folder:
                result = recovery_vm.verify_boot(image, Path(folder))
            self.assertEqual(
                (result["result"], result["reason"]), ("inconclusive", "server_error")
            )

    def test_start_of_a_windows_point(self):
        image = self.point()
        seen = []

        def attempt(point, folder, disk, timeout, facts):
            seen.append(facts["controller"])
            self.assertIsInstance(serve.call_args.args[0], recovery_vm.SystemDisk)
            self.assertTrue(disk.windows and not disk.login)
            return "started", "c2hvdA=="

        def verify(memory=8 << 30, kvm=True):
            with patch.multiple(
                recovery_vm,
                kvm=lambda: kvm,
                missing_tools=lambda *a: [],
                available_memory=lambda: memory,
                attempt=attempt,
            ), tempfile.TemporaryDirectory() as folder:
                return recovery_vm.verify_boot(image, Path(folder))

        serve = self.enterContext(
            patch.object(recovery_vm, "serve", wraps=recovery_vm.serve)
        )
        result = verify()
        self.assertEqual(
            (result["result"], result["reason"], result["firmware"]),
            ("passed", "started", "uefi"),
        )
        self.assertEqual(result["detail"], recovery_vm.WINDOWS_ENDS["started"])
        self.assertEqual(seen, ["virtio"])
        # 4 GiB for the guest and 1 GiB for the program
        result = verify(memory=(5 << 30) - 1)
        self.assertEqual(result["reason"], "no_memory")
        self.assertIn("needs 5 GiB", result["detail"])
        result = verify(kvm=False)
        self.assertEqual(
            (result["result"], result["reason"], result["status"]),
            ("not_possible", "no_kvm", "unavailable_host_capability"),
        )
        self.assertIn("/dev/kvm", result["detail"])
        self.assertEqual(len(seen), 1)


class QMP(threading.Thread):
    """Answers like QEMU. `script` names the events that come before a reply."""

    def __init__(self, folder, script, reads, button):
        super().__init__(daemon=True)
        self.button = button
        self.folder, self.script, self.reads = folder, script, reads
        self.calls = Counter()
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(folder / "qmp"))
        self.listener.listen()

    def answer(self, command, arguments):
        if command == "query-kvm":
            return {"enabled": True, "present": True}
        if command == "human-monitor-command":
            assert arguments == {"command-line": "i /h 0x602"}
            value = self.button(self.calls[command])
            return f"portw[0x0602] = 0x{value:04x}\r\n"
        if command == "query-blockstats":
            reads = self.reads(self.calls[command])
            stats = {"rd_operations": reads, "rd_bytes": reads << 20}
            return [{"device": "point", "stats": stats}]
        if command == "screendump":
            name = b"%d" % self.calls[command]
            (self.folder / "boot.png").write_bytes(PNG + name)
        return {}

    def run(self):
        sock, _ = self.listener.accept()
        with self.listener, sock, sock.makefile("rwb") as wire:

            def send(message):
                wire.write(json.dumps(message).encode() + b"\n")
                wire.flush()

            send({"QMP": {}})
            for line in wire:
                message = json.loads(line)
                command = message["execute"]
                self.calls[command] += 1
                for name, data in self.script(command, self.calls):
                    send({"event": name, "data": data, "timestamp": {}})
                send({"return": self.answer(command, message["arguments"])})


@pytest.fixture
def guest(monkeypatch, tmp_path, settings):
    """One attempt with a real process and a scripted QMP."""
    settings.ULRMM_IMAGING_RESERVE_BYTES = 0
    monkeypatch.setattr(recovery_vm, "boot_args", lambda *a: ["sleep", "60"])
    for name, value in dict(
        POLL=0.01, PRESS=0.2, QUIET=0.05, LIMITS={"windows": (1, 2)}
    ).items():
        monkeypatch.setattr(recovery_vm, name, value)
    monkeypatch.setattr(recovery_vm, "drop_root", lambda *a: {})

    def start(
        script=lambda command, calls: (),
        reads=lambda n: 100,
        button=lambda n: 0x120,
        recovery=0,
    ):
        qmp = QMP(tmp_path, script, reads, button)
        qmp.start()
        system = SimpleNamespace(recovery=recovery)
        disk = recovery_vm.Disk("", 512, login=False, sure=False, windows=system)
        facts = dict(firmware="bios", controller="virtio")
        point = SimpleNamespace(storage_key_id=None)
        reason, shot = recovery_vm.attempt(point, tmp_path, disk, None, facts)
        qmp.join(10)
        (tmp_path / "qmp").unlink()
        assert facts["accelerator"] == "kvm"
        shot = shot and base64.b64decode(shot).removeprefix(PNG)
        return reason, shot, qmp.calls, disk

    return start


OFF = ("SHUTDOWN", {"guest": True, "reason": "guest-shutdown"})
RESET = ("RESET", {"guest": True, "reason": "guest-reset"})


def panic(code):
    info = {"type": "hyper-v", "arg1": code, "arg2": 0, "arg3": 0, "arg4": 0, "arg5": 0}
    return "GUEST_PANICKED", {"action": "pause", "info": info}


@pytest.mark.parametrize("event", [OFF, ("SUSPEND", {}), ("SUSPEND_DISK", {})])
def test_answered_press(guest, event):
    def script(command, calls):
        # the first press comes too early for this system
        if calls["system_powerdown"] == 2 and command == "query-blockstats":
            yield event

    reason, shot, calls, _ = guest(script)
    assert (reason, calls["system_powerdown"]) == ("started", 2)
    # the picture from before the press that worked
    assert shot == b"2"


def test_black_screen_replaces_no_picture():
    def picture(colour):
        rows = zlib.compress((b"\1" + bytes(2) + colour + bytes(300)) * 200)
        return PNG + b"IHDR" + struct.pack(">I", len(rows)) + b"IDAT" + rows + b"crc."

    screens = [picture(b"\x80"), picture(bytes(1)), picture(b"\x15"), picture(bytes(1))]
    assert [recovery_vm.black(s) for s in screens] == [False, True] * 2
    assert not recovery_vm.black(PNG + b"1") and not recovery_vm.black(PNG + b"IDAT?")
    execute = Mock(return_value="portw[0x0602] = 0x0120", shot=None)
    kept = []
    for screen in screens:
        with patch.object(
            recovery_vm, "qmp_screen", return_value=base64.b64encode(screen).decode()
        ):
            recovery_vm.press(None, execute)
        kept.append(base64.b64decode(execute.shot))
    assert kept == [screens[0], screens[0], screens[2], screens[2]]


def test_going_off_without_a_press_is_no_proof(guest):
    def alone(command, calls):
        if calls["query-blockstats"] == 2 and command == "query-blockstats":
            yield OFF

    reason, _, calls, _ = guest(alone)
    assert (reason, calls["system_powerdown"]) == ("stopped", 0)

    def together(command, calls):
        # QEMU sent it before it took the press
        if command == "system_powerdown":
            yield OFF

    reason, _, calls, _ = guest(together)
    assert (reason, calls["system_powerdown"]) == ("stopped", 1)

    def restarted(command, calls):
        if calls["system_powerdown"] and command == "query-blockstats":
            yield RESET
            yield OFF

    assert guest(restarted)[0] == "stopped"

    def error_after_restart(command, calls):
        if command == "query-blockstats":
            if calls[command] == 2:
                yield RESET
            elif calls[command] == 60:
                yield OFF

    # Windows ran before the restart, the boot manager gave up after it
    reason, _, calls, _ = guest(error_after_restart, button=lambda n: 0x120 * (n < 3))
    assert (reason, calls["system_powerdown"]) == ("stopped", 0)
    # the restart comes between the look of the loop and that of the press
    reason, _, calls, _ = guest(button=lambda n: 0x120 * (n < 2))
    assert (reason, calls["system_powerdown"]) == ("no_signal", 0)

    def error_screen(command, calls):
        # the boot manager gives up by itself and never turns the button on
        if calls["query-blockstats"] == 40 and command == "query-blockstats":
            yield OFF

    for off in (0x20, 0xFFFF):
        reason, shot, calls, _ = guest(error_screen, button=lambda n: off)
        assert (reason, calls["system_powerdown"]) == ("stopped", 0)
        assert shot == b"1"


def test_recovery_environment_is_not_windows(guest):
    # the boot manager loads it before a kernel turns the button on
    ram = dict(reads=lambda n: n * 90, button=lambda n: 0)
    reason, _, calls, _ = guest(**ram, recovery=250 << 20)
    assert (reason, calls["query-blockstats"]) == ("recovery", 3)
    # a feature update that waits for a restart lies on the Windows partition
    assert guest(**ram, recovery=5 << 20)[0] == "ram_disk"

    # what Windows reads later says nothing, not even while it shuts down
    def shutdown(command, calls):
        if calls["query-blockstats"] == 20 and command == "query-blockstats":
            yield OFF

    def button(n):
        return 0x120 if 1 < n < 5 else 0

    assert guest(shutdown, lambda n: n * 90, button)[0] in ("started", "stopped")

    # nor what it read before a restart
    def restart(command, calls):
        if calls["query-blockstats"] in (2, 4) and command == "query-blockstats":
            yield RESET

    reason, *_ = guest(restart, lambda n: min(n, 5) * 90, lambda n: 0)
    assert reason == "no_signal"
    # the end that QEMU makes of a panic or of a signal is none of the guest
    host = ("SHUTDOWN", {"guest": False, "reason": "host-signal"})
    assert guest(lambda command, calls: [host])[0] == "no_signal"


@pytest.mark.parametrize("code,reason", [(0x7B, "storage_driver"), (0x50, "stop_code")])
def test_stop_code_ends_the_attempt(guest, code, reason):
    def script(command, calls):
        if command == "query-blockstats":
            yield panic(code)

    got, shot, calls, disk = guest(script)
    assert (got, disk.stop) == (reason, code)
    # the blue screen
    assert shot == b"1" and not calls["system_powerdown"]


def test_kvm_needs_an_x86_server(monkeypatch):
    monkeypatch.setattr(recovery_vm.os, "open", lambda *a: 99)
    monkeypatch.setattr(recovery_vm.os, "close", lambda fd: None)
    for machine, usable in (("x86_64", True), ("aarch64", False)):
        monkeypatch.setattr(
            recovery_vm.os, "uname", lambda m=machine: SimpleNamespace(machine=m)
        )
        assert recovery_vm.kvm() is usable


def test_time_limits(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(recovery_vm, "boot_args", lambda *a: ["sleep", "60"])
    monkeypatch.setattr(recovery_vm, "drop_root", lambda *a: {})
    monkeypatch.setattr(recovery_vm, "qmp_screen", lambda *a: None)
    monkeypatch.setattr(
        recovery_vm, "wait_boot", lambda *a: seen.append(a[-1]) or "stopped"
    )
    for kvm, windows in ((False, None), (True, None), (True, SimpleNamespace())):

        @contextlib.contextmanager
        def monitor(folder, proc):
            execute = Mock(return_value={"enabled": kvm}, off=None, shot=None)
            yield execute

        monkeypatch.setattr(recovery_vm, "monitor", monitor)
        disk = recovery_vm.Disk("", 512, login=False, sure=True, windows=windows)
        for timeout in (None, 7):
            facts = dict(firmware="bios", controller="virtio")
            recovery_vm.attempt(None, tmp_path, disk, timeout, facts)
    limits = recovery_vm.LIMITS
    assert seen[::2] == [limits["tcg"], limits["kvm"], limits["windows"]]
    assert seen[1::2] == [(900, 7), (300, 7), (300, 7)]


def test_reset_loop(guest):
    def script(command, calls):
        if command == "query-blockstats":
            yield RESET

    reason, _, calls, _ = guest(script)
    assert (reason, calls["query-blockstats"]) == ("restarts", 3)


def test_no_answer_to_any_press(guest):
    reason, shot, calls, _ = guest()
    # once when it goes quiet, then at the interval
    assert reason == "no_signal" and calls["system_powerdown"] >= 3
    assert shot == b"%d" % (calls["system_powerdown"] + 1)
    # one that never goes quiet gets the presses too
    reason, _, calls, _ = guest(reads=lambda n: n * 100)
    assert reason == "too_slow" and calls["system_powerdown"] >= 5


@pytest.mark.parametrize("controller", recovery_vm.CONTROLLERS)
def test_windows_command_line(monkeypatch, controller):
    def args(kvm, windows):
        monkeypatch.setattr(recovery_vm, "kvm", lambda: kvm)
        disk = recovery_vm.Disk("x", 512, login=False, sure=False, windows=windows)
        return recovery_vm.boot_args(disk, "bios", controller, 60)

    def values(command, name):
        return [command[i + 1] for i, a in enumerate(command) if a == name]

    # no emulation, whatever happened to /dev/kvm since the check
    for kvm in (True, False):
        command = args(kvm, True)
        assert values(command, "-accel") == ["kvm"]
        assert (
            values(command, "-machine") == ["q35,hpet=off"]
            and "-no-shutdown" in command
        )
        assert values(command, "-m") == ["4096"] and f"--as={8 << 30}" in command
        assert "hv-crash" in values(command, "-cpu")[0]
        assert values(command, "-nic") == ["none"] and "-sandbox" in command
    for kvm, accel in ((True, ["kvm"]), (False, [])):
        command = args(kvm, False)
        assert values(command, "-accel") == [*accel, "tcg,tb-size=256"]
        assert values(command, "-cpu") == ["max"] and values(command, "-m") == ["2048"]
        assert "-machine" not in command and "-no-shutdown" not in command
