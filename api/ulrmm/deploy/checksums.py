# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Expected SHA-256 of a mirror download, read from the mirror's sums file."""

import os
import re
from urllib.parse import unquote, urlparse

import requests

from . import tasks

MAX_BYTES = 1024 * 1024
_GNU = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")
_BSD = re.compile(r"^SHA256 \((.+)\) = ([0-9a-fA-F]{64})$")
_VERSION = re.compile(r"\d+(?:\.\d+)+")


def _name(path: str) -> str:
    return os.path.basename(unquote(path).replace("\\", "/"))


def _sums(url: str, sha256_url: str) -> dict:
    """{file name: SHA-256} of a sums file."""
    if urlparse(sha256_url).scheme != "https" or urlparse(url).scheme != "https":
        raise ValueError("Only https URLs can be used for checksums")
    buf = b""
    try:
        with tasks._open(sha256_url, 0) as r:
            r.raise_for_status()
            for chunk in r.iter_content(65536):
                buf += chunk
                if len(buf) > MAX_BYTES:
                    break
    except requests.RequestException as e:
        raise ValueError(f"The sums file could not be fetched: {e}") from e
    out = {}
    for line in buf[:MAX_BYTES].decode("utf-8", "replace").splitlines():
        if m := _GNU.match(line.strip()):
            digest, name = m.groups()
        elif m := _BSD.match(line.strip()):
            name, digest = m.groups()
        else:
            continue
        out.setdefault(_name(name), digest.lower())
    return out


def expected_sha256(url: str, sha256_url: str) -> str:
    want = _name(urlparse(url).path)
    sums = _sums(url, sha256_url)
    if want not in sums:
        raise ValueError(f"no checksum for {want} in the sums file")
    return sums[want]


def current(url: str, sha256_url: str) -> tuple[str, str]:
    """(url, SHA-256) of a catalogue image. Publishers remove a point release
    once the next one is out; then the newest file of the same edition and
    major version that the sums file lists takes its place."""
    want = _name(urlparse(url).path)
    sums = _sums(url, sha256_url)
    if want in sums:
        return url, sums[want]
    if m := _VERSION.search(want):
        major = m[0].partition(".")[0]
        same = re.compile(
            re.escape(want[: m.start()])
            + rf"({major}(?:\.\d+)+)"
            + re.escape(want[m.end() :])
        )
        found = [
            (tuple(int(n) for n in hit[1].split(".")), name)
            for name in sums
            if (hit := same.fullmatch(name))
        ]
        if found:
            name = max(found)[1]
            return url.rpartition("/")[0] + "/" + name, sums[name]
    raise ValueError(f"no checksum for {want} in the sums file")
