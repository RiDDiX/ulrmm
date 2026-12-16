# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Short-lived Linux key holder, shared by local API and verification workers.

The process receives the secret on an anonymous pipe. Only the service uid in
the same network namespace can use the abstract Unix socket. No Redis, DB,
environment, argv, swap or file contains the session key.
"""

import ctypes
import os
import resource
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path


class Locked(OSError):
    pass


def _address(key):
    return "\0ulrmm-unlock-" + str(os.geteuid()) + "-" + str(key)


def _trusted(sock):
    peer = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    return struct.unpack("3i", peer)[1] == os.geteuid()


def access(key, *, revoke=False, check=False):
    with socket.socket(socket.AF_UNIX) as sock:
        try:
            sock.settimeout(2)
            sock.connect(_address(key))
            if not _trusted(sock):
                raise Locked
            sock.sendall(b"L" if revoke else b"?" if check else b"K")
            result = bytearray(1 if revoke or check else 32)
            try:
                if sock.recv_into(result, len(result), socket.MSG_WAITALL) != len(
                    result
                ):
                    raise Locked
            except OSError:
                result[:] = bytes(len(result))
                raise
            if (check or revoke) and result != b"1":
                raise Locked
            return result
        except ConnectionRefusedError as exc:
            if revoke:
                return
            raise Locked("Unlock this backup key first.") from exc
        except OSError as exc:
            raise Locked("Unlock this backup key first.") from exc


def start(key, secret, seconds):
    if not 1 <= seconds <= 900 or len(secret) != 32:
        raise ValueError("Invalid unlock session")
    # The caller proved the passphrase; a new session replaces an open one.
    access(key, revoke=True)
    # Start an isolated interpreter even when the caller runs under uWSGI.
    proc = subprocess.Popen(
        [
            str(Path(sys.prefix) / "bin/python"),
            "-I",
            "-S",
            __file__,
            str(key),
            str(seconds),
        ],
        bufsize=0,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        proc.stdin.write(secret)
        proc.stdin.close()
        if proc.stdout.read(1) != b"1":
            proc.wait(timeout=2)
            raise Locked("Key already open or protected memory unavailable.")
    finally:
        proc.stdout.close()


def _serve(key, seconds):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    lib = ctypes.CDLL(None, use_errno=True)
    buf = (ctypes.c_ubyte * 32)()
    if lib.prctl(4, 0, 0, 0, 0) or lib.mlock(buf, 32):
        return
    try:
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(_address(key))
            server.listen(8)
            if os.readv(0, [buf]) != 32:
                return
            until = time.monotonic() + seconds
            os.write(1, b"1")
            while time.monotonic() < until:
                server.settimeout(max(0.001, until - time.monotonic()))
                try:
                    peer, _ = server.accept()
                except TimeoutError:
                    return
                with peer:
                    if not _trusted(peer):
                        continue
                    peer.settimeout(max(0.001, min(1, until - time.monotonic())))
                    try:
                        op = peer.recv(1)
                        if op == b"L":
                            ctypes.memset(buf, 0, 32)
                            server.close()
                            peer.sendall(b"1")
                            return
                        if op in (b"K", b"?") and time.monotonic() < until:
                            peer.sendall(buf if op == b"K" else b"1")
                    except OSError:
                        continue
    finally:
        ctypes.memset(buf, 0, 32)
        lib.munlock(buf, 32)


if __name__ == "__main__":
    _serve(sys.argv[1], int(sys.argv[2]))
