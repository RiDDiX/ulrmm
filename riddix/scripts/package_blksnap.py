#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Verify a signed, uncompressed DKMS module and write a reproducible MOK kit."""

import argparse
import hashlib
import io
import re
import ssl
import subprocess
import tarfile
import tempfile
from pathlib import Path


def checked(*args):
    return subprocess.check_output(args, timeout=30, stdin=subprocess.DEVNULL).strip()


def package(module, publisher, fingerprint, kernel, output):
    if module.stat().st_size > 128 << 20 or publisher.stat().st_size > 65536:
        raise ValueError("Unexpected module or publisher size")
    cert = publisher.read_bytes()
    if hashlib.sha256(cert).hexdigest() != fingerprint.lower():
        raise ValueError("Publisher fingerprint mismatch")
    raw = module.read_bytes()
    marker = b"~Module signature appended~\n"
    end = len(raw) - len(marker) - 12
    if (
        end <= 4
        or not raw.startswith(b"\x7fELF")
        or not raw.endswith(marker)
        or raw[end : end + 8] != bytes([0, 0, 2, 0, 0, 0, 0, 0])
    ):
        raise ValueError("Expected an uncompressed module with a PKCS#7 signature")
    size = int.from_bytes(raw[end + 8 : end + 12], "big")
    if not 0 < size < end:
        raise ValueError("Invalid signature length")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        staged = root / "blksnap.ko"
        staged.write_bytes(raw)
        if (
            checked("modinfo", "-F", "name", staged) != b"blksnap"
            or not re.fullmatch(r"[a-zA-Z0-9._+-]{1,128}", kernel)
            or not checked("modinfo", "-F", "vermagic", staged).startswith(
                kernel.encode() + b" "
            )
        ):
            raise ValueError("Module name or target kernel mismatch")
        (root / "unsigned").write_bytes(raw[: end - size])
        (root / "signature").write_bytes(raw[end - size : end])
        (root / "leaf.pem").write_text(ssl.DER_cert_to_PEM_cert(cert))
        checked(
            "openssl",
            "cms",
            "-verify",
            "-binary",
            "-inform",
            "DER",
            "-in",
            root / "signature",
            "-content",
            root / "unsigned",
            "-nointern",
            "-certfile",
            root / "leaf.pem",
            "-noverify",
            "-out",
            "/dev/null",
        )
    entries = {
        "blksnap.ko": raw,
        "publisher.der": cert,
        "kernel-release": (kernel + "\n").encode(),
    }
    entries["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n"
        for name, data in entries.items()
    ).encode()
    with tarfile.open(output, "x", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", type=Path)
    parser.add_argument("publisher", type=Path)
    parser.add_argument("fingerprint", help="Enrolled SHA-256 pin of the DER publisher")
    parser.add_argument("kernel", help="Exact target kernel release")
    parser.add_argument("output", type=Path)
    package(**vars(parser.parse_args()))
