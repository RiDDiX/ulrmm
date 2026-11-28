# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Classic install methods: sha256 pins from the local dist directory."""

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from django.conf import settings
from django.test import override_settings
from model_bakery import baker

from agents.utils import (
    generate_linux_install,
    install_artifact_sha256,
    render_linux_install,
)
from ulrmm.agent_ident import agent_artifact
from ulrmm.test import ULRMMTestCase

VER = settings.LATEST_AGENT_VER


class TestInstallPins(ULRMMTestCase):
    def setUp(self):
        self.authenticate()
        self.site = baker.make("clients.Site")
        self.dist = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dist, ignore_errors=True)
        self.exe = self.dist / agent_artifact(VER, "windows", "amd64")
        self.exe.write_bytes(b"MZ setup")
        self.sha = hashlib.sha256(b"MZ setup").hexdigest()

    @patch("agents.models.self_built_sha256", return_value="cd" * 32)
    def test_sha_with_self_built_agents_url(self, remote):
        with override_settings(
            AGENTS_DIST_DIR=str(self.dist),
            SELF_BUILT_AGENTS_URL="https://api.example.test/agentdist",
        ):
            self.assertEqual(install_artifact_sha256("windows", "amd64"), self.sha)
            remote.assert_not_called()
            # no local file: hashed from that URL like an agent update
            self.assertEqual(install_artifact_sha256("linux", "amd64"), "cd" * 32)
            name = agent_artifact(VER, "linux", "amd64")
            remote.assert_called_once_with(
                f"https://api.example.test/agentdist/{name}", VER
            )
            self.assertEqual(install_artifact_sha256("windows", "sparc"), "")
        with override_settings(AGENTS_DIST_DIR=str(self.dist)):
            self.assertEqual(install_artifact_sha256("linux", "amd64"), "")
        self.assertEqual(remote.call_count, 1)

    def _post(self, **body):
        data = {
            "installMethod": "powershell",
            "client": self.site.client_id,
            "site": self.site.pk,
            "expires": 24,
            "agenttype": "server",
            "plat": "windows",
            "goarch": "amd64",
            "api": "https://api.example.test",
            "rdp": 1,
            "ping": 0,
            "power": 0,
            **body,
        }
        return self.client.post("/agents/installer/", data, format="json")

    def _powershell(self, status=200) -> str:
        r = self._post()
        self.assertEqual(r.status_code, status)
        return r.content.decode()

    def test_powershell_checks_the_download(self):
        with override_settings(
            AGENTS_DIST_DIR=str(self.dist),
            SELF_BUILT_AGENTS_URL="https://api.example.test/agentdist",
        ):
            text = self._powershell()
        self.assertIn(f"$sha256 = '{self.sha}'", text)
        self.assertIn("$enroll = ''", text)
        self.assertIn("Get-FileHash -Algorithm SHA256", text)
        self.assertRegex(text, r"\$auth = '[0-9a-f]{64}'")
        self.assertIn("Write-Secret $authFile $auth", text)
        self.assertIn("'-auth-file'", text)
        self.assertNotIn("'--auth'", text)
        self.assertIn("$cert = ''\n", text)
        self.assertNotRegex(text, r"[a-z0-9]+change\b")

        # no local build: nothing to compare with, no installer and no token
        self.exe.unlink()
        tokens = self.site.installertokens.count()
        with override_settings(AGENTS_DIST_DIR=str(self.dist)):
            self.assertIn("agent build cannot be read", self._powershell(400))
        self.assertEqual(self.site.installertokens.count(), tokens)

    @patch("agents.utils.mesh_installer_sha256", return_value="ef" * 32)
    @patch("agents.utils.get_mesh_ws_url", return_value="ws://mesh")
    @patch("agents.utils.get_mesh_device_id", new_callable=AsyncMock)
    def test_every_method_needs_the_build_it_downloads(self, mesh_id, _ws, _sha):
        self.setup_coresettings()
        mesh_id.return_value = "MESHID"
        sha = hashlib.sha256(b"build").hexdigest()
        for method, plat, goarch in (
            ("powershell", "windows", "arm64"),
            ("manual", "windows", "386"),
            ("bash", "linux", "arm64"),
            ("bash", "linux", "arm"),
            ("mac", "darwin", "arm64"),
            ("mac", "darwin", "amd64"),
            ("freebsd", "freebsd", "arm64"),
        ):
            body = {"installMethod": method, "plat": plat, "goarch": goarch}
            name = agent_artifact(VER, plat, goarch)
            with self.subTest(method=method, goarch=goarch), override_settings(
                AGENTS_DIST_DIR=str(self.dist), SELF_BUILT_AGENTS_URL=""
            ):
                tokens = self.site.installertokens.count()
                r = self._post(**body)
                self.assertEqual(r.status_code, 400)
                self.assertIn("agent build cannot be read", r.data)
                self.assertEqual(self.site.installertokens.count(), tokens)

                (self.dist / name).write_bytes(b"build")
                r = self._post(**body)
                self.assertEqual(r.status_code, 200)
                text = (
                    b"".join(r.streaming_content) if r.streaming else r.content
                ).decode()
                # the checked build is the one the method downloads and pins
                self.assertIn(f"/agentdist/{name}", text)
                if method != "manual":
                    self.assertIn(sha, text)

        # a method downloads the build of its own platform only
        for method, plat in (("bash", "darwin"), ("mac", "linux"), ("manual", "linux")):
            r = self._post(installMethod=method, plat=plat, goarch="arm64")
            self.assertEqual(r.status_code, 400, method)
            self.assertIn("agents only", r.data)

    @patch("agents.utils.mesh_installer_sha256", return_value="ef" * 32)
    @patch("agents.utils.get_mesh_ws_url", return_value="ws://mesh")
    @patch("agents.utils.get_mesh_device_id", new_callable=AsyncMock)
    def test_classic_bash_script_checks_the_mesh_agent(self, mesh_id, _ws, mesh_sha):
        self.setup_coresettings()
        mesh_id.return_value = "MESHID"
        resp = generate_linux_install(
            client="1",
            site="2",
            agent_type="server",
            arch="arm64",
            token="t",
            api="https://api.example.test",
            download_url="https://api.example.test/agentdist/a",
        )
        text = b"".join(resp.streaming_content).decode()
        self.assertIn(f"meshSha256='{'ef' * 32}'", text)
        kwargs = mesh_sha.call_args.kwargs
        self.assertEqual(
            (str(kwargs["ident"]), kwargs["plat"], kwargs["mesh_device_id"]),
            ("26", "linux", "MESHID"),
        )

    def test_classic_bash_script_keeps_its_mode(self):
        text = render_linux_install(
            download_url="https://api.example.test/agentdist/a",
            sha256="ab" * 32,
            mesh_url="https://mesh.example.test/meshagents?id=1",
            client="1",
            site="2",
            agent_type="server",
            token="t",
            api="https://api.example.test",
        )
        for line in ("enrollJWS=''", "agentBuilds=''", "localBinary=''", "token='t'"):
            self.assertIn(line, text)
        self.assertNotRegex(text, r"[A-Za-z0-9]+Change'")
        self.assertIn(
            'installArgs=(-m install -api "$apiURL" -client-id "$clientID"', text
        )
        self.assertIn('-agent-type "$agentType" -auth-file "$authFile")', text)
        self.assertNotIn('-auth "$token"', text)
        self.assertIn("serverCert=''\n", text)
        # the script still deletes itself, it holds the token
        self.assertRegex(text, re.compile(r"^  self_delete$", re.M))
        r = subprocess.run(
            ["bash", "-n"], input=text, capture_output=True, text=True, timeout=30
        )
        self.assertEqual(r.returncode, 0, r.stderr)


def _script_function(text: str, name: str) -> str:
    return re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.S | re.M).group(0)


@pytest.mark.parametrize(
    "shell,script,svc,files,absent,keep_calls,calls",
    [
        (
            "bash",
            "LINUX_AGENT_SCRIPT",
            'agentSvcFile="$T/svc" agentSvcName=agent.service healBase="$T/heal"',
            [
                "agent.conf.kek",
                "agent.conf.kek.cred",
                "svc",
                "heal.timer",
                "heal.service",
                "dir/selfheal/agent",
                "dir/keepawake.json",
            ],
            "agent.conf.kek.host.cred",
            [],
            [
                "systemctl daemon-reload",
                "systemctl enable --now agent.service",
                "systemctl enable --now heal.timer",
            ],
        ),
        (
            "sh",
            "FREEBSD_AGENT_SCRIPT",
            'rcScript="$T/svc" rcName=agent healCron="$T/heal" meshDir="$T/mesh"'
            ' meshBin="$T/mesh/meshagent" meshRc="$T/meshrc"',
            [
                "agent.conf.kek",
                "svc",
                "dir/selfheal/agent",
                "mesh/meshagent",
                "mesh/meshagent.msh",
                "meshrc",
            ],
            "heal",
            ["service meshagent onestop"],
            [
                "service agent onestop",
                "remove_mesh",
                "sysrc agent_enable=YES",
                "service agent start",
                "sysrc meshagent_enable=YES",
                "service meshagent start",
            ],
        ),
    ],
)
def test_reinstall_keeps_the_old_agent_until_enrolled(
    tmp_path, shell, script, svc, files, absent, keep_calls, calls
):
    if not shutil.which(shell):
        pytest.skip(f"needs {shell}")
    text = Path(getattr(settings, script)).read_text()
    success = 'trap - EXIT\nrm -rf "$oldAgent"\n'
    assert 'die "the agent install failed (see above)"\nfi\n' + success in text
    assert re.search(r"^keep_agent\nremove_agent$", text, re.M)
    files = ["bin/agent", "agent.conf", "agent.pem", *files]
    runner = (
        'T=$1\ndie() { echo "ERROR: $*" >&2; exit 1; }\n'
        'systemctl() { echo "systemctl $*" >>"$T/calls"; }\n'
        'sysrc() { echo "sysrc $*" >>"$T/calls"; }\n'
        'service() { echo "service $*" >>"$T/calls"; }\n'
        'remove_mesh() { echo remove_mesh >>"$T/calls"; }\n'
        'agentBin="$T/bin/agent" agentConf="$T/agent.conf" serverCertFile="$T/agent.pem"'
        f' agentDir="$T/dir" {svc}\n'
        "oldAgent='' keptAll=false\n"
        + "".join(
            _script_function(text, f)
            for f in ("kept_units", "kept_files", "keep_agent", "restore_agent")
        )
        + "keep_agent\n"
        # remove_agent, then the new agent writes all of it and fails or enrolls
        + f"for f in {' '.join([*files, absent, 'dir/extra'])}; do\n"
        + '  mkdir -p "$(dirname "$T/$f")" && echo "new $f" >"$T/$f"\ndone\n'
        + '[ "$2" != term ] || kill -TERM $$\n'
        + '[ "$2" = ok ] || die "the agent install failed"\n'
        + success
    )

    def run(mode, old=True):
        t = tmp_path / mode
        (t / "tmp").mkdir(parents=True)
        if old:
            for name in files:
                (t / name).parent.mkdir(parents=True, exist_ok=True)
                (t / name).write_bytes(f"old {name}\n".encode() + b"\x00\xff")
            (t / "agent.conf").chmod(0o600)
        r = subprocess.run(
            [shell, "-c", runner, shell, str(t), mode],
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, "TMPDIR": str(t / "tmp")},
        )
        log = t / "calls"
        assert list((t / "tmp").iterdir()) == [], r.stderr
        # no backup left behind
        assert list(t.glob(".dir-old.*")) == [], r.stderr
        return t, r, log.read_text().splitlines() if log.exists() else []

    t, r, ran = run("failed")
    assert r.returncode == 1 and "Restoring the previous agent" in r.stderr
    for name in files:
        assert (t / name).read_bytes() == f"old {name}\n".encode() + b"\x00\xff", name
    assert (t / "agent.conf").stat().st_mode & 0o777 == 0o600
    # what only the new agent wrote is gone
    assert not (t / absent).exists() and not (t / "dir/extra").exists()
    assert ran == keep_calls + calls

    # Ctrl-C or kill during the install: the EXIT trap still puts it back
    t, r, ran = run("term")
    assert r.returncode in (143, -15) and "Restoring the previous agent" in r.stderr
    for name in files:
        assert (t / name).read_bytes() == f"old {name}\n".encode() + b"\x00\xff", name

    t, r, ran = run("ok")
    assert r.returncode == 0, r.stderr
    for name in files:
        assert (t / name).read_text() == f"new {name}\n", name
    assert ran == keep_calls

    t, r, ran = run("fresh", old=False)
    assert r.returncode == 1 and "Restoring" not in r.stderr and ran == []
