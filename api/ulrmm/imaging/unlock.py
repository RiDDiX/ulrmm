# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Short-lived Linux key holder, shared by local API and verification workers.

The process receives the secret on an anonymous pipe. Its Unix socket lies in a
private folder of the service uid, which the API and worker containers share. No
Redis, DB, environment, argv, swap or file contains the session key.
"""

import ctypes
import fcntl
import hmac
import os
import resource
import socket
import stat
import struct
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path


class Locked(OSError):
    pass


def _folder():
    from django.conf import settings

    root = Path(settings.ISO_DIR).parent / "unlock"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        raise Locked("The folder of the key sessions must be private.")
    return root


def _connect(sock, key):
    # through the folder's descriptor: a socket path holds at most 107 bytes
    fd = os.open(_folder(), os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        sock.settimeout(2)
        sock.connect(f"/proc/self/fd/{fd}/{key}.sock")
    finally:
        os.close(fd)


def _trusted(sock):
    peer = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    return struct.unpack("3i", peer)[1] == os.geteuid()


def access(key, *, revoke=False, check=False):
    with socket.socket(socket.AF_UNIX) as sock:
        try:
            _connect(sock, key)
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
        except (ConnectionRefusedError, FileNotFoundError) as exc:
            if revoke:
                return
            raise Locked("Unlock this backup key first.") from exc
        except OSError as exc:
            raise Locked("Unlock this backup key first.") from exc


def _extend(key, secret, seconds):
    """Moves the end of an open session, so its readers see no gap."""
    # one send: the holder's receive does not wait for a second one
    order = bytearray(b"E" + seconds.to_bytes(2, "big") + secret)
    with socket.socket(socket.AF_UNIX) as sock:
        try:
            _connect(sock, key)
            if not _trusted(sock):
                return False
            sock.sendall(order)
            return sock.recv(1) == b"1"
        except OSError:
            return False
        finally:
            order[:] = bytes(len(order))


def start(key, secret, seconds):
    if not 1 <= seconds <= 900 or len(secret) != 32:
        raise ValueError("Invalid unlock session")
    with _alone(key):
        # The caller proved the passphrase; a new session replaces an open one.
        if not _extend(key, secret, seconds):
            access(key, revoke=True)
            _spawn(key, secret, seconds)


def stop(key):
    """Ends the session, also one that is opening at this moment."""
    with _alone(key):
        access(key, revoke=True)


@contextmanager
def _alone(key):
    # One change at a time: a second starter would take the address of the first
    # holder, which could then not be revoked.
    fd = os.open(
        _folder() / f"{key}.lock",
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _spawn(key, secret, seconds):
    folder = _folder()
    name = f"{key}.sock"
    # what an ended holder left behind
    (folder / name).unlink(missing_ok=True)
    # Start an isolated interpreter even when the caller runs under uWSGI.
    proc = subprocess.Popen(
        [
            str(Path(sys.prefix) / "bin/python"),
            "-I",
            "-S",
            __file__,
            name,
            str(seconds),
        ],
        cwd=folder,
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


def _serve(name, seconds):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    lib = ctypes.CDLL(None, use_errno=True)
    buf = (ctypes.c_ubyte * 32)()
    if lib.prctl(4, 0, 0, 0, 0) or lib.mlock(buf, 32):
        return
    try:
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(name)
            # a full queue refuses readers at once, which looks like a locked key
            server.listen(128)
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
                        if op == b"E":
                            new = bytearray(34)
                            try:
                                if peer.recv_into(
                                    new, 34, socket.MSG_WAITALL
                                ) == 34 and hmac.compare_digest(
                                    memoryview(new)[2:], buf
                                ):
                                    until = time.monotonic() + min(
                                        900, int.from_bytes(new[:2], "big")
                                    )
                                    peer.sendall(b"1")
                            finally:
                                new[:] = bytes(34)
                            continue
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
