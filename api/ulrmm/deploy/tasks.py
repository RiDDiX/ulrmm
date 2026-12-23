# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import asyncio
import contextlib
import datetime as dt
import glob
import hashlib
import ipaddress
import itertools
import os
import shutil
import socket
import time
from urllib.parse import urlparse

import requests
from celery.signals import worker_ready
from django.conf import settings
from django.core.cache import cache
from django.utils import timezone as djangotime

from agents.models import Agent
from packages.utils import UPLOAD_HEADROOM, remove_stale_uploads
from ulrmm.celery import app
from ulrmm.constants import ONLINE_AGENTS, AgentPlat

from .models import BaseIso, SecurityEvent

SECURITY_EVENT_DAYS = 90
# the largest base image an upload or a URL download may write; Windows 11
# media runs past 8 GiB
MAX_DOWNLOAD = 14 * 1024**3
ISO_JOB_TTL = 24 * 3600
NO_USB = (
    "The MBR and GPT of the base image are not carried over: boot the result as a "
    "CD/DVD or virtual media, or write it to USB with Rufus or Ventoy."
)
USB_MBR = (
    "The image keeps the MBR of the base image but not its GPT. A USB stick with a "
    "plain copy (dd) starts in BIOS and UEFI mode; where a firmware refuses it, "
    "use Rufus or Ventoy."
)
DL_DEAD = 240
_STARTED = time.time()


def _online(pk: int):
    agent = Agent.objects.filter(pk=pk).only(*ONLINE_AGENTS, "site").first()
    return agent if agent and agent.is_online else None


@app.task
def enrolled_laps_task(pk: int) -> str:
    """LAPS rotation soon after enrollment; an agent that is not online yet
    is left to the hourly laps_rotate_task."""
    from laps.tasks import rotate_agent_task

    if _online(pk) is None:
        return "not online"
    return rotate_agent_task(pk)


@app.task
def enrolled_keys_task(pk: int) -> str:
    """BitLocker recovery keys of a freshly enrolled Windows agent; the
    nightly collect_recovery_keys_task covers it otherwise."""
    from encryption.utils import COLLECT_TIMEOUT, collect_payload, parse_collect, store

    agent = _online(pk)
    if agent is None or agent.plat != AgentPlat.WINDOWS:
        return "skipped"
    out = asyncio.run(
        agent.nats_cmd(collect_payload(AgentPlat.WINDOWS), timeout=COLLECT_TIMEOUT + 10)
    )
    rep = parse_collect(AgentPlat.WINDOWS, out)
    store(agent, rep)
    return rep.error or "ok"


@app.task
def prune_security_events() -> int:
    """Security events older than 90 days."""
    cutoff = djangotime.now() - dt.timedelta(days=SECURITY_EVENT_DAYS)
    deleted, _ = SecurityEvent.objects.filter(last_seen__lt=cutoff).delete()
    return deleted


@app.task
def promote_command_keys() -> str:
    from .signing import promote_command_keys as promote

    return promote()


def iso_job_key(job_id: str) -> str:
    return f"iso:job:{job_id}"


def iso_job_new(job_id: str, **fields) -> None:
    cache.set(iso_job_key(job_id), fields, ISO_JOB_TTL)


def iso_job_set(job_id: str, **fields) -> bool:
    """False when the job was discarded; its record does not come back."""
    rec = cache.get(iso_job_key(job_id))
    if rec is None:
        return False
    rec.update(fields)
    cache.set(iso_job_key(job_id), rec, ISO_JOB_TTL)
    return True


class Discarded(Exception):
    pass


def need_space(size: int = 0) -> None:
    """Images share the disk with the database; a full disk stops the server."""
    free = shutil.disk_usage(iso_dir()).free
    if free < size + UPLOAD_HEADROOM:
        raise ValueError(
            f"Not enough free space: the image needs {_gib(size + UPLOAD_HEADROOM)} "
            f"with headroom, the server has {_gib(free)} free"
        )


def _gib(size: int) -> str:
    return f"{size / (1 << 30):.1f} GiB"


def iso_path(filename: str) -> str:
    return os.path.join(settings.ISO_DIR, filename)


def iso_dir() -> str:
    path = settings.ISO_DIR
    if not os.path.isdir(path):
        os.makedirs(path, exist_ok=True)
        # nginx (www-data) reads the images through X-Accel
        os.chmod(path, 0o755)
    return path


def iso_uploads_dir() -> str:
    path = os.path.join(iso_dir(), ".uploads")
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def _inspect(row: BaseIso, sha: str | None = None) -> str:
    """Returns "ready", or "gone" when the row was deleted meanwhile."""
    from . import iso

    rows = BaseIso.objects.filter(pk=row.pk)
    path = iso_path(row.filename)
    if rows.update(status=BaseIso.Status.INSPECTING, error=""):
        # a fresh download brings its own checked hash, any other file must
        # still be the one that was recorded
        known = "" if sha else (row.sha256 or row.expected_sha256).lower()
        sha = sha or iso.sha256_of(path)
        if known and sha.lower() != known:
            raise ValueError(
                f"The file changed on the disk: SHA-256 {sha}, recorded {known}"
            )
        info = iso.inspect(path)
        done = {
            "sha256": sha,
            "size": info.get("size") or os.path.getsize(path),
            "label": (info.get("label") or "")[:32],
            "os": info.get("os") or "",
            "bios": bool(info.get("bios")),
            "efi": bool(info.get("efi")),
            "udf": bool(info.get("udf")),
            "status": BaseIso.Status.READY,
            "error": "",
        }
        if rows.update(**done):
            for name, value in done.items():
                setattr(row, name, value)
            return "ready"
    _drop_orphan(row.filename)
    return "gone"


def _drop_orphan(filename: str) -> None:
    # nobody else would remove the file of a deleted row; a new row may own it again
    # shortcut: a row registered between this check and the remove loses its file, lock by file name if that shows
    if not BaseIso.objects.filter(filename=filename).exists():
        with contextlib.suppress(FileNotFoundError):
            os.remove(iso_path(filename))


def _fail(row: BaseIso, e: Exception) -> None:
    row.status = BaseIso.Status.ERROR
    row.error = (str(e) or e.__class__.__name__)[:500]
    BaseIso.objects.filter(pk=row.pk).update(status=row.status, error=row.error)


@app.task
def inspect_base_iso(pk: int) -> str:
    """Hash and inspect a base image, then mark it ready."""
    row = BaseIso.objects.filter(pk=pk).first()
    if row is None:
        return "gone"
    try:
        return _inspect(row)
    except Exception as e:
        _fail(row, e)
        return "error"


def dl_key(pk) -> str:
    return f"iso:dl:{pk}"


def dl_progress(pk) -> dict | None:
    return cache.get(dl_key(pk))


def dl_set(pk, **fields) -> None:
    rec = cache.get(dl_key(pk)) or {}
    rec.update(fields, at=time.time())
    cache.set(dl_key(pk), rec, ISO_JOB_TTL)


def dl_cancel(pk) -> None:
    """The running task stops at its next chunk. One that is queued, or gone
    without a word for longer than its network timeouts, is ended here."""
    cache.set(f"iso:dl:cancel:{pk}", 1, 3600)
    if time.time() - (dl_progress(pk) or {}).get("at", 0) > DL_DEAD:
        BaseIso.objects.filter(pk=pk, status=BaseIso.Status.DOWNLOADING).update(
            status=BaseIso.Status.ERROR, error="cancelled"
        )
        cache.delete(f"iso:dl:lock:{pk}")
        dl_set(pk, status="error", error="cancelled")


def dl_reset(pk) -> None:
    """An old cancel or progress record must not reach a new download."""
    cache.delete_many([f"iso:dl:cancel:{pk}", dl_key(pk)])


@worker_ready.connect
def interrupted_isos(**kwargs) -> None:
    """A killed worker leaves its images live and locked; Retry resumes the part."""
    # shortcut: assumes one worker node, a starting node would fail another node's running downloads; key the locks by node before adding a second worker host
    St = BaseIso.Status
    live = (St.DOWNLOADING, St.VERIFYING, St.INSPECTING)
    pks = list(BaseIso.objects.filter(status__in=live).values_list("pk", flat=True))
    BaseIso.objects.filter(pk__in=pks, status__in=live).update(
        status=St.ERROR, error="interrupted"
    )
    for pk in pks:
        cache.delete(f"iso:dl:lock:{pk}")
        dl_set(pk, status="error", error="interrupted")
    # builds leave their file; one newer than this process is running again
    for path in glob.glob(os.path.join(settings.ISO_DIR, "jobs", "*.iso")):
        with contextlib.suppress(OSError):
            if os.path.getmtime(path) < _STARTED:
                os.remove(path)
                job_id = os.path.splitext(os.path.basename(path))[0]
                iso_job_set(job_id, state="error", text="Failed", error="interrupted")


def url_host(url: str) -> str | None:
    """Host the request connects to. Refuse a URL that urlparse and urllib3
    read differently (a backslash before @)."""
    from urllib3.util import parse_url

    if "\\" in url:
        raise ValueError("the url contains a backslash")
    try:
        ours = urlparse(url).hostname
        theirs = parse_url(url).host
    except ValueError:
        raise ValueError("the url cannot be parsed")
    theirs = theirs.strip("[]").lower() if theirs else None
    if ours != theirs:
        raise ValueError("the url names two different hosts")
    return ours


def _check_host(hostname: str | None) -> str:
    """The first address of a host that resolves to public addresses only."""
    if not hostname:
        raise ValueError("the url has no host")
    try:
        infos = socket.getaddrinfo(hostname, 443)
    except socket.gaierror:
        raise ValueError("the host does not resolve")
    for info in infos:
        if not ipaddress.ip_address(info[4][0].split("%")[0]).is_global:
            raise ValueError("the host resolves to a private address")
    # shortcut: only the first address is tried, no fallback to the next one
    # (a dead v6 route fails the fetch); try each address if mirrors hit it
    return infos[0][4][0]


class _Pinned(requests.adapters.HTTPAdapter):
    """Connects to a checked address, TLS still verifies the host name."""

    def __init__(self, host: str):
        self.host = host
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        kwargs.update(server_hostname=self.host, assert_hostname=self.host)
        super().init_poolmanager(*args, **kwargs)


def _fetch(url: str, ip: str, headers: dict, timeout=30):
    """GET url from ip without a second lookup that could rebind the host."""
    u = urlparse(url)
    addr = f"[{ip}]" if ":" in ip else ip
    s = requests.Session()
    s.mount("https://", _Pinned(u.hostname))
    return s.get(
        u._replace(netloc=addr + (f":{u.port}" if u.port else "")).geturl(),
        stream=True,
        timeout=timeout,
        headers={**headers, "Host": u.netloc.rpartition("@")[2]},
        allow_redirects=False,
    )


def _open(url: str, have: int, validator: str = ""):
    """GET url with https and public-host checks on every redirect hop."""
    for _ in range(6):
        if urlparse(url).scheme != "https":
            raise ValueError("a redirect left https")
        ip = _check_host(url_host(url))
        headers = {"Range": f"bytes={have}-", "If-Range": validator} if have else {}
        r = _fetch(url, ip, headers)
        if r.status_code in (301, 302, 303, 307, 308):
            url = requests.compat.urljoin(url, r.headers.get("Location", ""))
            r.close()
            continue
        return r
    raise ValueError("too many redirects")


def _drop_part(part: str) -> None:
    for p in (part, part + ".validator"):
        if os.path.isfile(p):
            os.remove(p)


def _range_start(r) -> int:
    start = (r.headers.get("Content-Range") or "").removeprefix("bytes ")
    start = start.partition("-")[0]
    return int(start) if start.isdigit() else -1


@app.task
def download_base_iso(pk: int) -> str:
    """Fetch source_url (https only, public hosts, size capped, resumable)
    into ISO_DIR, verify the checksum, then inspect."""
    from . import iso

    row = BaseIso.objects.filter(pk=pk).first()
    if row is None:
        return "gone"
    if row.status != BaseIso.Status.DOWNLOADING:
        return "cancelled"
    if not cache.add(f"iso:dl:lock:{pk}", 1, ISO_JOB_TTL):
        return "busy"
    # a cancel must see this task while it still connects
    dl_set(pk, status="downloading", error="")
    dest = iso_path(row.filename)
    part = dest + ".part"
    cancel_key = f"iso:dl:cancel:{pk}"
    try:
        if urlparse(row.source_url).scheme != "https":
            raise ValueError("only https downloads are allowed")
        have = os.path.getsize(part) if os.path.exists(part) else 0
        try:
            with open(part + ".validator") as f:
                validator = f.read().strip()
        except OSError:
            validator = ""
        # without a validator the server cannot tell us the file changed
        if have and not validator:
            _drop_part(part)
            have = 0
        r = _open(row.source_url, have, validator)
        if have and getattr(r, "status_code", 200) == 206 and _range_start(r) != have:
            r.close()
            _drop_part(part)
            have = 0
            r = _open(row.source_url, 0)
        with r:
            if getattr(r, "status_code", 200) == 416:
                _drop_part(part)
                raise ValueError("the partial file was stale, retry")
            r.raise_for_status()
            resumed = have > 0 and getattr(r, "status_code", 200) == 206
            if not resumed:
                have = 0
                # stale bytes must not outlive the old validator
                _drop_part(part)
                etag = r.headers.get("ETag") or ""
                # If-Range needs a strong validator, a weak ETag never matches
                if not etag or etag.startswith("W/"):
                    etag = r.headers.get("Last-Modified") or ""
                if etag:
                    with open(part + ".validator", "w") as f:
                        f.write(etag)
            length = int(r.headers.get("Content-Length") or 0)
            total = 0
            if resumed:
                tail = (r.headers.get("Content-Range") or "").rpartition("/")[2]
                total = (
                    int(tail) if tail.isdigit() else (have + length if length else 0)
                )
            elif length:
                total = length
            if total > MAX_DOWNLOAD:
                raise ValueError("the file is larger than the 14 GiB limit")
            need_space(max(total - have, 0))
            done = have
            t0, b0 = time.monotonic(), done
            speed, last = 0.0, 0.0

            def report(status="downloading"):
                pct = round(done / total * 100, 1) if total else 0.0
                eta = round((total - done) / speed) if speed > 0 and total else None
                dl_set(
                    pk,
                    status=status,
                    progressPercent=pct,
                    downloadedBytes=done,
                    totalBytes=total,
                    speedBytesPerSec=round(speed),
                    etaSeconds=eta,
                    error="",
                )

            report()
            with open(part, "ab" if resumed else "wb") as f:
                for chunk in r.iter_content(1024 * 1024):
                    if cache.get(cancel_key):
                        cache.delete(cancel_key)
                        row.status = BaseIso.Status.ERROR
                        row.error = "cancelled"
                        row.save(update_fields=["status", "error"])
                        dl_set(pk, status="error", error="cancelled")
                        return "cancelled"
                    done += len(chunk)
                    if done > MAX_DOWNLOAD:
                        f.close()
                        _drop_part(part)
                        raise ValueError("the file is larger than the 14 GiB limit")
                    f.write(chunk)
                    now = time.monotonic()
                    if now - t0 >= 1:
                        speed = (done - b0) / (now - t0)
                        if now - t0 >= 2:
                            t0, b0 = now, done
                    if now - last >= 0.5:
                        last = now
                        report()
                        need_space()
            report()
        if total and done != total:
            raise ValueError("the download ended early")
        os.replace(part, dest)
        _drop_part(part)
        row.status = BaseIso.Status.VERIFYING
        row.error = ""
        if not BaseIso.objects.filter(pk=pk).update(status=row.status, error=""):
            _drop_orphan(row.filename)
            return "gone"
        dl_set(pk, status="verifying", progressPercent=100.0, etaSeconds=None)
        vlast = [0.0]

        def verify_cb(n, size):
            now = time.monotonic()
            if now - vlast[0] >= 0.5:
                vlast[0] = now
                dl_set(pk, verifiedBytes=n, totalBytes=size)

        sha = iso.sha256_of(dest, progress=verify_cb)
        # a second request may have added the hash while this one downloaded
        want = BaseIso.objects.filter(pk=pk).values_list("expected_sha256", flat=True)
        if not want:
            _drop_orphan(row.filename)
            return "gone"
        want = want[0].strip().lower()
        if want and want != sha.lower():
            os.remove(dest)
            raise ValueError("SHA-256 mismatch")
        if _inspect(row, sha) == "gone":
            return "gone"
        dl_set(pk, status="ready", progressPercent=100.0, etaSeconds=None, error="")
    except Exception as e:
        _fail(row, e)
        dl_set(pk, status="error", error=str(e)[:500])
        return "error"
    finally:
        cache.delete(f"iso:dl:lock:{pk}")
    return "ready"


@app.task
def build_iso_task(job_id: str, body: dict, username: str) -> str:
    """Build the ISO of one job into ISO_DIR/jobs/<job_id>.iso, then move it
    into the library as a built image."""
    from accounts.models import User

    from . import iso, iso_layout
    from .iso_views import _claim, _taken, iso_name, render_for

    jobs = os.path.join(iso_dir(), "jobs")
    os.makedirs(jobs, exist_ok=True)
    out = os.path.join(jobs, f"{job_id}.iso")

    def step(**fields):
        if not iso_job_set(job_id, **fields):
            raise Discarded()

    try:
        # from here on a dead worker leaves this file, see interrupted_isos
        open(out, "wb").close()
        step(state="running", pct=0, text="Rendering")
        user = User.objects.get(username=username)
        deployment, target_id, _clean, files, family = render_for(user, body)
        base = BaseIso.objects.get(pk=body.get("base"))
        base_path = iso_path(base.filename)
        agent = iso_layout.agent_payload(deployment, family, target_id)
        layout = iso_layout.full(
            target_id, deployment, files, agent, base=iso.inspect(base_path)
        )
        need_space(base.size)
        last = [-1]

        def progress(done, total):
            pct = int(85 * done / total) if total else 0
            if pct != last[0]:
                last[0] = pct
                step(pct=pct, text="Writing the image")
                # another build or download may fill the disk meanwhile
                need_space()

        with open(out, "w+b") as f:
            res = iso.inject(
                base_path, f, layout.files, edits=layout.edits, progress=progress
            )
        if layout.edits and not res["edited"]:
            raise ValueError(
                "No known boot menu was found in the base image, the installer "
                "would not start by itself. Use a seed ISO or another image"
            )
        info = iso.inspect(out)
        step(pct=95, text="Checking the image")
        # client and site names can be long, a file name has 255 bytes. The
        # row is made before the move: its unique filename settles two builds
        # that finish at the same moment
        stem = iso_name(deployment, target_id)[:200]
        label = layout.label or base.label
        for n in itertools.count(1):
            name = f"{stem}.iso" if n == 1 else f"{stem}-{n}.iso"
            if _taken(name):
                continue
            row = _claim(
                name,
                kind=BaseIso.Kind.BUILT,
                status=BaseIso.Status.READY,
                size=res["size"],
                sha256=res["sha256"],
                label=(info.get("label") or label)[:32],
                os=info.get("os") or base.os,
                bios=bool(info.get("bios")),
                efi=bool(info.get("efi")),
                udf=bool(info.get("udf")),
                built_by=username,
                target=target_id,
                deployment=deployment,
                provenance={
                    "base": base.filename,
                    "base_sha256": base.sha256,
                    "base_url": base.source_url,
                    "agent": agent[0] if agent else "",
                    "agent_version": settings.LATEST_AGENT_VER if agent else "",
                    "agent_sha256": (
                        hashlib.sha256(agent[1]).hexdigest() if agent else ""
                    ),
                    "server_version": settings.ULRMM_VERSION,
                    "enroll_until": (
                        deployment.expiry.isoformat() if deployment.expiry else ""
                    ),
                },
            )
            if row is not None:
                break
        dest = iso_path(name)
        try:
            os.replace(out, dest)
            os.chmod(dest, 0o644)
            step(
                state="done",
                pct=100,
                text="Done",
                name=name,
                size=res["size"],
                sha256=res["sha256"],
                label=label,
                notes=layout.notes
                + (
                    []
                    if res.get("mbr_kept", True)
                    else [USB_MBR if res.get("usb") else NO_USB]
                ),
                path=dest,
                iso=row.pk,
            )
        except BaseException:
            row.delete()
            with contextlib.suppress(FileNotFoundError):
                os.remove(dest)
            raise
    except Discarded:
        return "discarded"
    except Exception as e:
        iso_job_set(job_id, state="error", text="Failed", error=str(e)[:500])
        return "error"
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.remove(out)
    return "done"


@app.task
def prune_iso_jobs() -> int:
    """Unfinished build leftovers and staged ISO uploads older than 24 hours."""
    cutoff = time.time() - ISO_JOB_TTL
    n = 0
    for path in glob.glob(os.path.join(settings.ISO_DIR, "jobs", "*.iso")):
        try:
            if os.path.getmtime(path) < cutoff:
                os.remove(path)
                n += 1
        except OSError:
            pass
    return n + remove_stale_uploads(os.path.join(settings.ISO_DIR, ".uploads"))
