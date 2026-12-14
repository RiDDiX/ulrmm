#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Writes /settings/local_settings.py for the compose stack from the
environment, the way install.sh and the install_lib ensure_* helpers do.
An existing file gets the keys it lacks appended. Of the values it has, only
the ones derived from the names (NAMED) follow .env on every start, like the
nginx sites do; the others are never rewritten (a new pepper or field key
would lock agents and columns out)."""

import ast
import base64
import ipaddress
import json
import os
import secrets
import string
import sys
import tempfile
from pathlib import Path

PATH = "/settings/local_settings.py"
TOKEN_FILE = "/mesh-data/ulrmm-logintokenkey"
ALNUM = string.ascii_letters + string.digits
NAMED = ("ALLOWED_HOSTS", "CORS_ORIGIN_WHITELIST", "MESH_SITE", "ULRMM_AGENT_PUBIP_URL")


def rand(n: int) -> str:
    return "".join(secrets.choice(ALNUM) for _ in range(n))


def b64() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def env(name: str, default: str | None = None) -> str:
    val = os.environ.get(name, default)
    if val is None or val == "":
        sys.exit(f"render_settings: {name} is not set")
    return val


def s(val: str) -> str:
    return json.dumps(val)


def entries() -> list[tuple[str, str]]:
    ip = os.environ.get("SERVER_IP", "")
    if ip:
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            sys.exit(f"render_settings: SERVER_IP {ip!r} is not an IPv4 address")
        # the rule of ip_ok in install_lib.sh
        if addr.packed[0] in (0, 127) or addr.packed[0] >= 224 or addr.is_link_local:
            sys.exit(
                f"render_settings: SERVER_IP {ip} is not an address clients can reach "
                "(0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 and 224.0.0.0 and above are not)"
            )
        # IP mode: API on 443, dashboard on 8443, MeshCentral on 4443
        api, app, mesh = ip, f"{ip}:8443", f"{ip}:4443"
    else:
        api, app, mesh = env("API_DOMAIN"), env("APP_DOMAIN"), env("MESH_DOMAIN")
    with open(TOKEN_FILE) as fh:
        token_key = fh.read().strip()
    db = (
        "{\n"
        "    'default': {\n"
        "        'ENGINE': 'django.db.backends.postgresql',\n"
        "        'NAME': 'ulrmm',\n"
        "        'USER': 'ulrmm',\n"
        f"        'PASSWORD': {s(env('POSTGRES_PASSWORD'))},\n"
        "        'HOST': 'db',\n"
        "        'PORT': '5432',\n"
        "    }\n"
        "}"
    )
    out = [
        ("SECRET_KEY", s(rand(80))),
        ("DEBUG", "False"),
        ("ALLOWED_HOSTS", f"[{s(api)}]"),
        ("ADMIN_URL", s(rand(70) + "/")),
        ("CORS_ORIGIN_WHITELIST", f"[{s('https://' + app)}]"),
        ("DATABASES", db),
        ("REDIS_HOST", s("redis")),
        ("REDIS_PASSWORD", s(env("REDIS_PASSWORD"))),
        ("NATS_SERVER_PASSWORD", s(secrets.token_hex(32))),
        ("ENROLL_SIGNING_KEY", s(b64())),
        ("FIELD_ENCRYPTION_KEYS", f"[{s(b64())}]"),
        ("AGENT_TOKEN_PEPPERS", f"[{s(b64())}]"),
        ("MESH_USERNAME", s(env("MESH_USERNAME", "ulrmm-mesh"))),
        ("MESH_SITE", s("https://" + mesh)),
        ("MESH_TOKEN_KEY", s(token_key)),
        ("MESH_HOST", s("mesh")),
        ("ULRMM_CONF_DIR", s("/conf")),
        ("ULRMM_NATS_RELOAD", "False"),
        ("ULRMM_DISABLE_WEB_TERMINAL", "True"),
        ("ULRMM_GIT_URL", s("")),
        ("ULRMM_SCRIPTS_GIT_URL", s(env("ULRMM_SCRIPTS_REPO"))),
        ("ULRMM_AGENT_GIT_URL", s(env("ULRMM_AGENT_REPO"))),
        ("ULRMM_AGENT_PUBIP_URL", s(f"https://{api}/pubip")),
        # IMAGING_VOLUME in .env picks what compose mounts there
        ("ULRMM_IMAGING_ROOT", s("/rmmimages")),
        # nats-api takes the backup blocks on the compose network
        ("ULRMM_IMAGING_INGEST_LISTEN", s("0.0.0.0:9236")),
        # where Django checks that listener; 0.0.0.0 is the api container itself
        ("ULRMM_IMAGING_INGEST_PROBE", s("natsapi:9236")),
        ("ULRMM_DOCKER", "True"),
        ("CERT_FILE", s("/certs/fullchain.pem")),
        ("KEY_FILE", s("/certs/privkey.pem")),
    ]
    if ip or env("ULRMM_TLS", "own") == "selfsigned":
        out.append(("ULRMM_INSECURE", "True"))
    out.append(("ADMIN_ENABLED", "False"))
    return out


def write_settings(path: Path, text: str) -> None:
    fh = tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False)
    try:
        with fh:
            fh.write(text)
        os.replace(fh.name, path)
    finally:
        Path(fh.name).unlink(missing_ok=True)


def main() -> None:
    path = Path(PATH)
    text = (
        path.read_text()
        if path.exists()
        else (
            "# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid\n"
            "# SPDX-License-Identifier: FSL-1.1-ALv2\n"
        )
    )
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        sys.exit(
            f"render_settings: {PATH} line {e.lineno}: {e.msg}. Django cannot import it either, fix it by hand"
        )
    assignments = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    assignments[target.id] = stmt
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.value
        ):
            assignments[stmt.target.id] = stmt

    added, updated, edits = [], [], []
    previous_mesh = None
    for key, literal in entries():
        if key not in assignments:
            text += f"\n{key} = {literal}\n"
            added.append(key)
            continue
        if key not in NAMED:
            continue
        stmt = assignments[key]
        node = stmt.value
        if isinstance(stmt, ast.Assign) and len(stmt.targets) != 1:
            sys.exit(f"render_settings: put {key} in its own assignment in {PATH}")
        if key in ("ALLOWED_HOSTS", "CORS_ORIGIN_WHITELIST"):
            if not isinstance(node, ast.List):
                print(
                    f"render_settings: WARNING: {key} in {PATH} is not a list, left as is",
                    file=sys.stderr,
                )
                continue
            if node.elts:
                # The first entry is generated. Keep aliases and comments verbatim.
                node = node.elts[0]
                literal = s(ast.literal_eval(literal)[0])
        try:
            old = ast.literal_eval(node)
        except (ValueError, SyntaxError):
            # computed by the operator, e.g. from os.environ
            print(
                f"render_settings: WARNING: {key} in {PATH} is not a literal, left as is",
                file=sys.stderr,
            )
            continue
        if key == "ALLOWED_HOSTS" and isinstance(old, str):
            try:
                ipaddress.IPv4Address(old)
                was_ip = True
            except ValueError:
                was_ip = False
            if was_ip != bool(os.environ.get("SERVER_IP")):
                sys.exit(
                    "render_settings: cannot switch an existing stack between DNS and IP mode"
                )
        if old == ast.literal_eval(literal):
            continue
        if key == "MESH_SITE" and old:
            previous_mesh = old
        edits.append(
            (
                node.lineno,
                node.col_offset,
                node.end_lineno,
                node.end_col_offset,
                literal,
            )
        )
        updated.append(f"{key} to {literal}")

    # AST columns count UTF-8 bytes. Apply edits backwards to keep offsets valid.
    lines = text.encode().splitlines(keepends=True)
    for start, col, end, end_col, literal in sorted(edits, reverse=True):
        lines[start - 1 : end] = [
            lines[start - 1][:col] + literal.encode() + lines[end - 1][end_col:]
        ]
    if previous_mesh:
        # Keep the comparison values across failed init runs, including later renames.
        pending = path.with_suffix(".mesh-renames")
        names = pending.read_text().splitlines() if pending.exists() else []
        if previous_mesh not in names:
            write_settings(pending, "\n".join([*names, previous_mesh]) + "\n")
    if added or updated or not path.exists():
        write_settings(path, b"".join(lines).decode())
    os.chmod(path, 0o600)
    parts = [", ".join(added)] if added else []
    parts += [f"updated {u}" for u in updated]
    print(f"render_settings: {PATH} " + ("; ".join(parts) or "unchanged"))


if __name__ == "__main__":
    main()
