# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Configuration bundles for the recovery clients. Tokens stay out of URLs and job metadata."""

import gzip
import io
import json
import re
import stat
import tempfile
import zipfile
from pathlib import Path

from django.conf import settings
from django.http import FileResponse, HttpResponse, StreamingHttpResponse

from deploy import iso

from .browse import require, safe


def assets():
    return Path(
        getattr(
            settings,
            "RECOVERY_MEDIA_DIR",
            Path(settings.ISO_DIR).parent / "recovery-media",
        )
    )


def package(file):
    require(file.size <= 128 << 20, "Driver bundle exceeds 128 MiB.")
    names = set()
    inf = False
    total = 0
    with zipfile.ZipFile(file) as z:
        for item in z.infolist():
            name = safe(item.filename.rstrip("/")).casefold()
            mode = item.external_attr >> 16
            total += item.file_size
            require(
                name
                # on Windows ":" and "\\" are path syntax
                and not re.search(r"[\\:\x00-\x1f]", name)
                and name not in names
                and not stat.S_ISLNK(mode)
                and len(names) < 4096
                and total <= 512 << 20
                and not item.flag_bits & 1,
                "Unsafe driver bundle.",
            )
            inf |= name.endswith(".inf")
            names.add(name)
        require(inf and z.testzip() is None, "Supply a ZIP with an INF driver package.")
    file.seek(0)


def linux(config):
    base = assets() / "recovery.iso"
    require(base.is_file(), "Linux recovery base not built on this server.")
    out = tempfile.TemporaryFile()
    try:
        iso.inject(str(base), out, [("/ULRMM/CONFIG.JSON", config)])
        out.seek(0)
        return FileResponse(out, as_attachment=True, filename="ulrmm-recovery.iso")
    except Exception:
        out.close()
        raise


def winpe(config):
    root = assets()
    require(
        (root / "recovery.exe").is_file(), "Install the Windows recovery client first."
    )
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in [
            ("overlay/ulrmm/recovery.exe", (root / "recovery.exe").read_bytes()),
            ("overlay/ulrmm/config.json", config),
            (
                "overlay/Windows/System32/startnet.cmd",
                b"@echo off\r\nwpeinit\r\nX:\\ulrmm\\recovery.exe -config X:\\ulrmm\\config.json\r\n",
            ),
            ("build.cmd", BUILD_CMD.replace("\n", "\r\n").encode("ascii")),
        ]:
            info = zipfile.ZipInfo(name)
            z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    out.seek(0)
    return FileResponse(out, as_attachment=True, filename="ulrmm-winpe.zip")


BUILD_CMD = r"""@echo off
setlocal
cd /d "%~dp0"
where copype.cmd >nul || exit /b 2
where MakeWinPEMedia.cmd >nul || exit /b 2
if exist work exit /b 3
if not exist overlay\ulrmm\config.json exit /b 4
if not exist overlay\ulrmm\recovery.exe exit /b 4
call copype amd64 "%CD%\work" || exit /b 5
Dism /Mount-Image /ImageFile:"%CD%\work\media\sources\boot.wim" /Index:1 /MountDir:"%CD%\work\mount" || exit /b 6
xcopy overlay work\mount /E /H /Y /I || goto discard
Dism /Unmount-Image /MountDir:"%CD%\work\mount" /Commit /CheckIntegrity || goto discard
call MakeWinPEMedia /ISO "%CD%\work" "%CD%\ulrmm-winpe.iso" || exit /b 8
exit /b 0
:discard
Dism /Unmount-Image /MountDir:"%CD%\work\mount" /Discard
exit /b 7
"""


def configuration(profile, secret, session=False):
    return json.dumps(
        dict(
            server=profile.options["server"],
            pin=profile.options["pin"],
            profile=str(profile.pk),
            session=session,
            token=secret,
        ),
        sort_keys=True,
    ).encode()


def script(profile, ticket):
    url = profile.options["server"] + "/imaging/recovery/media/" + str(profile.pk) + "/"
    lines = ["#!ipxe", "dhcp"]
    for cmd, part in (("kernel", "kernel"), ("initrd", "initrd")):
        lines.extend(
            [
                "params",
                f"param --header X-Recovery-Session {ticket}",
                f"{cmd} --name {part} {url}{part}/##params"
                + (
                    " initrd=initrd console=tty0 console=ttyS0"
                    if cmd == "kernel"
                    else ""
                ),
            ]
        )
    lines.append("boot")
    resp = HttpResponse("\n".join(lines) + "\n", content_type="text/plain")
    resp["Content-Disposition"] = 'attachment; filename="recovery.ipxe"'
    return resp


def initrd(profile, ticket):
    # The kernel accepts concatenated compressed newc archives.
    def record(name, data, mode):
        path = name.encode() + b"\0"
        values = (1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(path), 0)
        raw = b"070701" + b"".join(b"%08x" % v for v in values) + path
        return raw + bytes(-len(raw) % 4) + data + bytes(-len(data) % 4)

    # iPXE must know the end of the image even on a persistent connection.
    path = assets() / "initrd"
    cfg = configuration(profile, ticket, True)
    overlay = gzip.compress(
        record("config.json", cfg, 0o100600) + record("TRAILER!!!", b"", 0), mtime=0
    )

    def chunks():
        with path.open("rb") as f:
            while data := f.read(1 << 20):
                yield data
        yield overlay

    response = StreamingHttpResponse(chunks(), content_type="application/octet-stream")
    response["Content-Length"] = path.stat().st_size + len(overlay)
    return response
