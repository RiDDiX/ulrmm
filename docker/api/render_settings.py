#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Writes /settings/local_settings.py for the compose stack from the
environment, the way install.sh and the install_lib ensure_* helpers do.
An existing file only gets the keys it lacks appended; values are never
rewritten (a new pepper or field key would lock agents and columns out)."""

import base64
import ipaddress
import json
import os
import re
import secrets
import string
import sys

PATH = "/settings/local_settings.py"
TOKEN_FILE = "/mesh-data/ulrmm-logintokenkey"
ALNUM = string.ascii_letters + string.digits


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
        ("ULRMM_DOCKER", "True"),
        ("CERT_FILE", s("/certs/fullchain.pem")),
        ("KEY_FILE", s("/certs/privkey.pem")),
    ]
    if ip or env("ULRMM_TLS", "own") == "selfsigned":
        out.append(("ULRMM_INSECURE", "True"))
    out.append(("ADMIN_ENABLED", "False"))
    return out


def main() -> None:
    existing = ""
    if os.path.exists(PATH):
        with open(PATH) as fh:
            existing = fh.read()
    else:
        with open(PATH, "w") as fh:
            fh.write(
                "# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid\n"
                "# SPDX-License-Identifier: FSL-1.1-ALv2\n"
            )
    os.chmod(PATH, 0o600)
    added = []
    with open(PATH, "a") as fh:
        for key, literal in entries():
            if re.search(rf"^{key}\s*=", existing, re.M):
                continue
            fh.write(f"\n{key} = {literal}\n")
            added.append(key)
    print(f"render_settings: {PATH} " + (", ".join(added) or "unchanged"))


if __name__ == "__main__":
    main()
