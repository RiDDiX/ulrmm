# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Bounded local signing tools. Never put private credentials on a command line."""

import contextlib
import hashlib
import os
import re
import struct
import subprocess
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.serialization import pkcs7
from django.conf import settings

from . import signing_pki as pki
from .signing_pki import Refused, check

PE = {".exe", ".dll", ".sys", ".cat", ".msi", ".cab"}
TRAILER = b"~Module signature appended~\n"
LIMIT = 512 << 20


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def run(args, *, env=None, timeout=180, cwd=None):
    try:
        subprocess.run(
            args,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            umask=0o077,
            timeout=timeout,
            env=env,
        )
    except FileNotFoundError:
        raise Refused("Required signing tool is not installed.") from None
    except (OSError, subprocess.SubprocessError):
        raise Refused("Signing tool or signature verification failed.") from None


@contextlib.contextmanager
def memory(value):
    # Linux signing worker. A read-only /proc fd path for tools without stdin support.
    fd = os.memfd_create("signing", os.MFD_CLOEXEC)
    with os.fdopen(fd, "wb") as file:
        file.write(value)
        file.flush()
        yield f"/proc/{os.getpid()}/fd/{fd}"


def verify_pe(path, row):
    args = ["osslsigncode", "verify", "-in", path]
    with contextlib.ExitStack() as stack:
        if row.chain:
            chain = pki.certificates(row)
            args += [
                "-CAfile",
                stack.enter_context(memory(chain[-1].public_bytes(ser.Encoding.PEM))),
                "-require-leaf-hash",
                "sha256:" + pki.fingerprint(chain[0]),
            ]
        tsa_ca = getattr(settings, "SIGNING_TSA_CA", None)
        if tsa_ca:
            args += ["-TSA-CAfile", tsa_ca]
        run(args)


def timestamped(row, path, sign):
    for url in row.options.get("tsa") or [""]:
        path.unlink(missing_ok=True)
        try:
            sign(url)
            verify_pe(path, row)
            return url
        except Refused:
            path.unlink(missing_ok=True)
    raise Refused("Authenticode signing, timestamp or verification failed.")


def authenticode(row, source, path):
    with contextlib.ExitStack() as stack:

        def mem(data):
            return stack.enter_context(memory(data))

        args = [
            "osslsigncode",
            "sign",
            "-h",
            "sha256",
            "-certs",
            mem(row.chain.encode()),
        ]
        values = pki.credentials(row)
        env = None
        if row.kind in (pki.HSM, pki.CERTUM):
            # The operator chooses an alias. Shared library paths come from host settings.
            devices = getattr(settings, "SIGNING_PKCS11_DEVICES", {})
            check(
                row.options["device"] in devices,
                "PKCS#11 device is not configured on this worker.",
            )
            engines, module = devices[row.options["device"]]
            # Resolve the "pkcs11" engine by ID. osslsigncode 2.5 treats
            # an explicit engine library filename as an engine ID as well.
            env = dict(os.environ, OPENSSL_ENGINES=engines)
            args += [
                "-pkcs11module",
                module,
                "-key",
                values["uri"],
                "-readpass",
                mem(values["pin"].encode()),
            ]
        else:
            password = os.urandom(24).hex().encode()
            key = pki.private(row).private_bytes(
                ser.Encoding.PEM,
                ser.PrivateFormat.PKCS8,
                ser.BestAvailableEncryption(password),
            )
            args += ["-key", mem(key), "-readpass", mem(password)]
        return timestamped(
            row,
            path,
            lambda url: run(
                args + (["-ts", url] if url else []) + ["-in", source, "-out", path],
                env=env,
            ),
        )


def module(row, source, path):
    check(row.kind in (pki.LOCAL, pki.INTERNAL) and source.stat().st_size <= 128 << 20)
    data = source.read_bytes()
    check(
        data[:4] == b"\x7fELF" and not data.endswith(TRAILER),
        "Supply an unsigned ELF kernel module.",
    )
    cert = pki.certificates(row)[0]
    options = [
        pkcs7.PKCS7Options.Binary,
        pkcs7.PKCS7Options.DetachedSignature,
        pkcs7.PKCS7Options.NoAttributes,
        pkcs7.PKCS7Options.NoCerts,
    ]
    sig = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(data)
        .add_signer(cert, pki.private(row), hashes.SHA256())
        .sign(ser.Encoding.DER, options)
    )
    with path.open("xb") as f:
        f.write(data)
        f.write(sig)
        f.write(struct.pack(">BBBx4xI", 0, 0, 2, len(sig)))
        f.write(TRAILER)
    verify_module(row, path)


def verify_module(row, path):
    check(path.stat().st_size <= 129 << 20)
    raw = path.read_bytes()
    end = len(raw) - len(TRAILER) - 12
    check(
        end > 4
        and raw.endswith(TRAILER)
        and raw[end : end + 8] == bytes([0, 0, 2, 0, 0, 0, 0, 0])
    )
    n = int.from_bytes(raw[end + 8 : end + 12], "big")
    check(0 < n < end)
    leaf = pki.certificates(row)[0]
    with memory(raw[: end - n]) as data, memory(
        raw[end - n : end]
    ) as signature, memory(leaf.public_bytes(ser.Encoding.PEM)) as cert:
        # Force the exact provisioned signer. No embedded certificate can override it.
        run(
            [
                "openssl",
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                signature,
                "-content",
                data,
                "-nointern",
                "-certfile",
                cert,
                "-noverify",
                "-out",
                os.devnull,
            ]
        )


def cab(source, folder):
    # Microsoft expects one subdirectory per package and no root-level files.
    driver = folder / "driver"
    driver.mkdir(mode=0o700)
    found = set()
    with zipfile.ZipFile(source) as bundle:
        items = bundle.infolist()
        check(1 <= len(items) <= 128 and sum(i.file_size for i in items) <= LIMIT)
        for i in items:
            name = i.filename
            check(
                re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}", name)
                and name.lower() not in found
                and (i.external_attr >> 28) != 10
                and not i.flag_bits & 1,
                "Supply a flat driver ZIP with ordinary files.",
            )
            found.add(name.lower())
            (driver / name).write_bytes(bundle.read(i))
    check(
        {".sys", ".inf", ".cat", ".pdb"} <= {Path(n).suffix for n in found},
        "CAB requires SYS, INF, CAT and PDB.",
    )
    path = folder / "submission.cab"
    run(["gcab", "-c", "-z", path, "driver"], cwd=folder)
    with path.open("rb") as f:
        check(f.read(4) == b"MSCF")
    return path
