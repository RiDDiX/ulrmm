#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""python3 -m unittest riddix/scripts/test_render_settings.py (or run this file)."""

import importlib.util
import io
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[2] / "docker" / "api" / "render_settings.py"
_spec = importlib.util.spec_from_file_location("render_settings", SCRIPT)
render_settings = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(render_settings)

BASE_ENV = {
    "POSTGRES_PASSWORD": "pg",
    "REDIS_PASSWORD": "rd",
    "ULRMM_SCRIPTS_REPO": "https://git.example.com/scripts.git",
    "ULRMM_AGENT_REPO": "https://git.example.com/agent.git",
}
NAMES = {
    "API_DOMAIN": "api.example.com",
    "APP_DOMAIN": "rmm.example.com",
    "MESH_DOMAIN": "mesh.example.com",
}
KEYS = [
    "SECRET_KEY",
    "DEBUG",
    "ALLOWED_HOSTS",
    "ADMIN_URL",
    "CORS_ORIGIN_WHITELIST",
    "DATABASES",
    "REDIS_HOST",
    "REDIS_PASSWORD",
    "NATS_SERVER_PASSWORD",
    "ENROLL_SIGNING_KEY",
    "FIELD_ENCRYPTION_KEYS",
    "AGENT_TOKEN_PEPPERS",
    "MESH_USERNAME",
    "MESH_SITE",
    "MESH_TOKEN_KEY",
    "MESH_HOST",
    "ULRMM_CONF_DIR",
    "ULRMM_NATS_RELOAD",
    "ULRMM_DISABLE_WEB_TERMINAL",
    "ULRMM_GIT_URL",
    "ULRMM_SCRIPTS_GIT_URL",
    "ULRMM_AGENT_GIT_URL",
    "ULRMM_AGENT_PUBIP_URL",
    "ULRMM_IMAGING_ROOT",
    "ULRMM_IMAGING_INGEST_LISTEN",
    "ULRMM_IMAGING_INGEST_PROBE",
    "ULRMM_DOCKER",
    "CERT_FILE",
    "KEY_FILE",
    "ADMIN_ENABLED",
]


class TestRenderSettings(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        token = Path(tmp.name) / "tokenkey"
        token.write_text("tokkey\n")
        patcher = mock.patch.object(render_settings, "TOKEN_FILE", str(token))
        patcher.start()
        self.addCleanup(patcher.stop)

    def render(self, **extra):
        with mock.patch.dict(os.environ, {**BASE_ENV, **extra}, clear=True):
            return render_settings.entries()

    def test_names_output_is_unchanged(self):
        for extra in ({}, {"SERVER_IP": ""}):
            out = self.render(**NAMES, **extra)
            self.assertEqual([k for k, _ in out], KEYS)
            got = dict(out)
            self.assertEqual(got["ALLOWED_HOSTS"], '["api.example.com"]')
            self.assertEqual(
                got["CORS_ORIGIN_WHITELIST"], '["https://rmm.example.com"]'
            )
            self.assertEqual(got["MESH_SITE"], '"https://mesh.example.com"')
            self.assertEqual(
                got["ULRMM_AGENT_PUBIP_URL"], '"https://api.example.com/pubip"'
            )
            self.assertEqual(got["MESH_TOKEN_KEY"], '"tokkey"')
            self.assertEqual(got["CERT_FILE"], '"/certs/fullchain.pem"')
            self.assertEqual(got["KEY_FILE"], '"/certs/privkey.pem"')
        out = self.render(**NAMES, ULRMM_TLS="selfsigned")
        self.assertEqual(
            [k for k, _ in out], KEYS[:-1] + ["ULRMM_INSECURE", "ADMIN_ENABLED"]
        )
        self.assertEqual(dict(out)["ULRMM_INSECURE"], "True")

    def test_names_are_required_without_server_ip(self):
        with self.assertRaises(SystemExit):
            self.render(API_DOMAIN="api.example.com", APP_DOMAIN="rmm.example.com")

    def test_ip_mode(self):
        # the compose defaults may hand the IP in as the names too
        for extra in ({}, {"API_DOMAIN": "10.1.2.3", "ULRMM_TLS": "own"}):
            out = self.render(SERVER_IP="10.1.2.3", **extra)
            self.assertEqual(
                [k for k, _ in out], KEYS[:-1] + ["ULRMM_INSECURE", "ADMIN_ENABLED"]
            )
            got = dict(out)
            self.assertEqual(got["ALLOWED_HOSTS"], '["10.1.2.3"]')
            self.assertEqual(got["CORS_ORIGIN_WHITELIST"], '["https://10.1.2.3:8443"]')
            self.assertEqual(got["MESH_SITE"], '"https://10.1.2.3:4443"')
            self.assertEqual(got["ULRMM_AGENT_PUBIP_URL"], '"https://10.1.2.3/pubip"')
            self.assertEqual(got["ULRMM_INSECURE"], "True")
            self.assertEqual(got["CERT_FILE"], '"/certs/fullchain.pem"')
            self.assertEqual(got["KEY_FILE"], '"/certs/privkey.pem"')

    def test_ip_mode_needs_ipv4(self):
        for bad in ("10.1.2", "010.1.2.3", "fe80::1", "rmm.lan", "10.1.2.3:443"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit) as e:
                self.render(SERVER_IP=bad, **NAMES)
            self.assertIn("is not an IPv4 address", str(e.exception))

    def test_ip_mode_needs_a_reachable_address(self):
        # the ranges ip_ok refuses in install_lib.sh
        for bad in ("0.0.0.0", "0.1.2.3", "127.0.0.1", "127.9.9.9", "169.254.1.1",
                    "224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit) as e:
                self.render(SERVER_IP=bad, **NAMES)
            self.assertIn(f"SERVER_IP {bad} is not an address clients can reach", str(e.exception))
        for good in ("1.2.3.4", "100.64.0.1", "169.253.1.1", "172.17.0.1", "223.255.255.254"):
            with self.subTest(good=good):
                self.assertEqual(dict(self.render(SERVER_IP=good))["ALLOWED_HOSTS"], f'["{good}"]')

    def test_names_follow_env_secrets_stay(self):
        path = Path(self.tmp) / "local_settings.py"
        with mock.patch.object(render_settings, "PATH", str(path)):
            self.main(**NAMES)
            first = path.read_text()
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            # own keys and a multi-line value written by hand
            path.write_text(
                first.replace('ALLOWED_HOSTS = ["api.example.com"]', 'ALLOWED_HOSTS = [\n    "api.example.com",\n]')
                + "\nOWN = 1\n"
            )
            self.assertTrue(self.main(**NAMES).endswith(" unchanged\n"))
            out = self.main(API_DOMAIN="api.ex.org", APP_DOMAIN="rmm.ex.org", MESH_DOMAIN="mesh.ex.org")
            self.assertIn('updated ALLOWED_HOSTS to "api.ex.org"', out)
            self.assertIn('updated CORS_ORIGIN_WHITELIST to "https://rmm.ex.org"', out)
            self.assertIn('updated MESH_SITE to "https://mesh.ex.org"', out)
            self.assertIn('updated ULRMM_AGENT_PUBIP_URL to "https://api.ex.org/pubip"', out)
            text = path.read_text()
            for name in NAMES.values():
                self.assertNotIn(name, text)
            self.assertIn("\nOWN = 1\n", text)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            # generated once: secrets and the rest keep their first values
            for key in set(KEYS) - set(render_settings.NAMED):
                line = re.search(rf"^{key} = .*$", first, re.M).group(0)
                self.assertIn(line, text, key)

    def test_aliases_comments_and_adjacent_statements_survive_rename(self):
        path = Path(self.tmp) / "local_settings.py"
        path.write_text(
            'LABEL = "é"; ALLOWED_HOSTS = [\n  "api.example.com", # primary\n'
            '  "images.vpn.example.com",\n]; OTHER = True  # keep\n'
            'CORS_ORIGIN_WHITELIST = ["https://rmm.example.com", "https://extra.lan"]\n'
        )
        original = path.read_text()
        with mock.patch.object(render_settings, "PATH", str(path)):
            self.main(**NAMES)
            self.assertTrue(path.read_text().startswith(original))
            self.main(**{**NAMES, "API_DOMAIN": "api.new.lan", "APP_DOMAIN": "app.new.lan"})
            self.assertTrue(path.read_text().startswith(
                original.replace("api.example.com", "api.new.lan").replace("rmm.example.com", "app.new.lan")
            ))

    def test_mode_switch_fails_before_writing(self):
        path = Path(self.tmp) / "local_settings.py"
        ip = {"SERVER_IP": "10.1.2.3"}
        with mock.patch.object(render_settings, "PATH", str(path)):
            for first, second in ((NAMES, ip), (ip, NAMES)):
                self.main(**first)
                before = path.read_bytes()
                with self.assertRaisesRegex(SystemExit, "cannot switch"):
                    self.main(**second)
                self.assertEqual(path.read_bytes(), before)
                self.assertFalse(path.with_suffix(".mesh-renames").exists())
                path.unlink()

    def test_mesh_rename_survives_init_retries(self):
        path = Path(self.tmp) / "local_settings.py"
        with mock.patch.object(render_settings, "PATH", str(path)):
            self.main(**NAMES)
            pending = path.with_suffix(".mesh-renames")
            self.assertFalse(pending.exists())
            for host in ("mesh.second.lan", "mesh.second.lan", "mesh.third.lan"):
                self.main(**{**NAMES, "MESH_DOMAIN": host})
            self.assertEqual(pending.read_text().splitlines(), ["https://mesh.example.com", "https://mesh.second.lan"])

    def test_syntax_error_names_file_and_line(self):
        path = Path(self.tmp) / "local_settings.py"
        path.write_text('DEBUG = False\nOWN = "x\n')
        with mock.patch.object(render_settings, "PATH", str(path)):
            with self.assertRaisesRegex(SystemExit, rf"^render_settings: {re.escape(str(path))} line 2: "):
                self.main(**NAMES)
        self.assertEqual(path.read_text(), 'DEBUG = False\nOWN = "x\n')

    def test_computed_named_keys_are_left_as_is(self):
        path = Path(self.tmp) / "local_settings.py"
        hand = (
            "import os\n"
            'MESH_SITE = os.environ["MESH_SITE"]\n'
            'ALLOWED_HOSTS = os.environ["HOSTS"].split()\n'
            'CORS_ORIGIN_WHITELIST = ["https://rmm.old.lan"]\n'
        )
        path.write_text(hand)
        with mock.patch.object(render_settings, "PATH", str(path)), mock.patch(
            "sys.stderr", new_callable=io.StringIO
        ) as err:
            out = self.main(**NAMES)
        self.assertIn("MESH_SITE in", err.getvalue())
        self.assertIn("is not a literal, left as is", err.getvalue())
        self.assertIn("ALLOWED_HOSTS in", err.getvalue())
        self.assertIn('updated CORS_ORIGIN_WHITELIST to "https://rmm.example.com"', out)
        text = path.read_text()
        self.assertTrue(text.startswith(hand.replace("rmm.old.lan", "rmm.example.com")))
        self.assertIn("\nSECRET_KEY = ", text)

    def main(self, **extra):
        with mock.patch.dict(os.environ, {**BASE_ENV, **extra}, clear=True), mock.patch(
            "sys.stdout", new_callable=io.StringIO
        ) as out:
            render_settings.main()
        return out.getvalue()


if __name__ == "__main__":
    unittest.main()
