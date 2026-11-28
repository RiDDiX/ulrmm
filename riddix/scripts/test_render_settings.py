#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""python3 -m unittest riddix/scripts/test_render_settings.py (or run this file)."""

import importlib.util
import os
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
    "ULRMM_DOCKER",
    "CERT_FILE",
    "KEY_FILE",
    "ADMIN_ENABLED",
]


class TestRenderSettings(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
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


if __name__ == "__main__":
    unittest.main()
