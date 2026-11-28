# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from unittest.mock import patch

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase, override_settings

from ulrmm.helpers import agent_ver, get_certs
from ulrmm.test import ULRMMTestCase
from ulrmm.util_settings import csrf_cookie_domain, get_root_domain


class TestVersionFile(SimpleTestCase):
    def test_version_comes_from_the_version_file(self):
        self.assertTrue(settings.VERSION_FILE.is_file())
        self.assertEqual(
            settings.ULRMM_VERSION, settings.VERSION_FILE.read_text().strip()
        )
        for ver in (settings.ULRMM_VERSION, settings.LATEST_AGENT_VER):
            self.assertRegex(ver, r"^[1-9]\d*\.\d{2}\.\d{2}\.\d{4}$")


class TestRootDomain(SimpleTestCase):
    def test_public_and_lan_names(self):
        for host, root in (
            ("api.example.com", "example.com"),
            ("api.example.co.uk", "example.co.uk"),
            ("api.rmm.home.arpa", "rmm.home.arpa"),
            ("api.rmm.lan", "rmm.lan"),
            ("api.rmm.internal", "rmm.internal"),
            ("api.test.local", "test.local"),
            ("10.1.2.3", "10.1.2.3"),
            ("192.168.178.3", "192.168.178.3"),
        ):
            self.assertEqual(get_root_domain(host), root, host)

    def test_csrf_cookie_is_host_only_for_an_ip(self):
        self.assertIsNone(csrf_cookie_domain("10.1.2.3"))
        self.assertEqual(csrf_cookie_domain("api.example.com"), "example.com")
        self.assertEqual(csrf_cookie_domain("api.rmm.lan"), "rmm.lan")
        # no dotted quad: names that only look numeric stay names
        self.assertEqual(csrf_cookie_domain("api.10.1.2.3.nip.io"), "nip.io")
        self.assertEqual(
            settings.CSRF_COOKIE_DOMAIN, get_root_domain(settings.ALLOWED_HOSTS[0])
        )


class TestGetCerts(SimpleTestCase):
    def test_configured_pair_wins(self):
        with override_settings(
            ALLOWED_HOSTS=["10.1.2.3"], CERT_FILE="/c.pem", KEY_FILE="/k.pem"
        ):
            self.assertEqual(get_certs(), ("/c.pem", "/k.pem"))

    def test_ip_never_falls_back_to_letsencrypt(self):
        with override_settings(ALLOWED_HOSTS=["10.1.2.3"], CERT_FILE="", KEY_FILE=""):
            with self.assertRaisesMessage(ImproperlyConfigured, "CERT_FILE"):
                get_certs()
        with override_settings(
            ALLOWED_HOSTS=["api.example.com"], CERT_FILE="", KEY_FILE=""
        ):
            self.assertEqual(
                get_certs(),
                (
                    "/etc/letsencrypt/live/example.com/fullchain.pem",
                    "/etc/letsencrypt/live/example.com/privkey.pem",
                ),
            )


class TestAgentVer(SimpleTestCase):
    def test_dated_order(self):
        ordered = [
            "1.30.09.2026",
            "5.30.09.2026",
            "1.01.10.2026",
            "12.01.10.2026",
            "1.02.10.2026",
            "1.01.01.2027",
        ]
        for lower, higher in zip(ordered, ordered[1:]):
            self.assertLess(agent_ver(lower), agent_ver(higher), (lower, higher))

    def test_legacy_sorts_below_dated(self):
        self.assertLess(agent_ver("2.12.0"), agent_ver("1.23.09.2026"))
        self.assertLess(agent_ver("99.0.0"), agent_ver("1.01.01.2026"))
        # dated versions still pass the old >= 2.x checks
        for threshold in ("1.3.0", "1.6.0", "2.6.0", "2.10.0", "2.11.0"):
            self.assertGreater(agent_ver("1.02.10.2026"), agent_ver(threshold))
        self.assertLess(agent_ver("2.10.0"), agent_ver("2.11.0"))

    def test_spelling_and_garbage(self):
        self.assertEqual(agent_ver("1.23.09.2026"), agent_ver("v1.23.9.2026"))
        self.assertLess(agent_ver("v5.23.09.2026"), agent_ver("v1.24.09.2026"))
        self.assertEqual(agent_ver("not a version"), agent_ver(""))
        self.assertLess(agent_ver(None), agent_ver("0.0.1"))


class TestListPlaceholders(ULRMMTestCase):
    def test_list_items_are_quoted_like_strings(self):
        from ulrmm.constants import ScriptShell
        from ulrmm.utils import replace_arg_db_values

        def value(v, shell):
            with patch("ulrmm.utils.get_db_value", return_value=v):
                return replace_arg_db_values("client.x", shell=shell)

        self.assertEqual(value(["a", "it's"], ScriptShell.POWERSHELL), "'a,it''s'")
        self.assertEqual(value(["a&calc"], ScriptShell.CMD), "")
        self.assertEqual(value(['say "hi"'], ScriptShell.CMD), "")
        self.assertEqual(value(["a", "b"], ScriptShell.CMD), "'a,b'")
        # json always holds a quote, cmd gets nothing
        self.assertEqual(value({"k": "v"}, ScriptShell.CMD), "")
        self.assertEqual(
            value({"k": "it's"}, ScriptShell.POWERSHELL), "'{\"k\": \"it''s\"}'"
        )
