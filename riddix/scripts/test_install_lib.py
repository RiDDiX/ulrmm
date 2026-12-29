# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Parts of install_lib.sh and restore.sh run on their own, sudo is a stand-in
that runs the command."""

import grp
import hashlib
import os
import pwd
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LIB = REPO / "riddix" / "scripts" / "install_lib.sh"
RESTORE = REPO / "restore.sh"
INSTALL = REPO / "install.sh"
UPDATE = REPO / "update.sh"
FIREWALL = REPO / "riddix" / "scripts" / "firewall.sh"
DOCKER = REPO / "docker"
TROUBLESHOOT = REPO / "troubleshoot_server.sh"


def function(path: Path, name: str) -> str:
    return re.search(
        rf"^{name}\(\) [{{(]\n.*?^[}})]\n", path.read_text(), re.S | re.M
    ).group(0)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        shim = self.root / "bin"
        shim.mkdir()
        (shim / "sudo").write_text('#!/bin/sh\nexec "$@"\n')
        (shim / "sudo").chmod(0o755)
        self.env = dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}")

    def bash(self, script, *args, input="", **env):
        return subprocess.run(
            ["bash", "-c", 'lib_die() { echo "DIE $*"; exit 1; }\n' + script]
            + ["bash", *args],
            env=dict(self.env, **env),
            input=input,
            capture_output=True,
            text=True,
            timeout=60,
        )


class TestLetsencryptPerms(Base):
    @unittest.skipUnless(os.geteuid() == 0, "chown needs root")
    def test_root_owns_the_tree_the_group_reads_the_keys(self):
        le = self.root / "le"
        arch, live = le / "archive" / "ex.com", le / "live" / "ex.com"
        hooks = le / "renewal-hooks" / "deploy"
        for d in (arch, live, hooks):
            d.mkdir(parents=True)
        for d in (le / "archive", le / "live"):
            d.chmod(0o700)
        (arch / "privkey1.pem").write_text("key")
        (arch / "privkey1.pem").chmod(0o600)
        (arch / "fullchain1.pem").write_text("cert")
        (arch / "fullchain1.pem").chmod(0o644)
        (live / "privkey.pem").symlink_to("../../archive/ex.com/privkey1.pem")
        (hooks / "planted.sh").write_text("#!/bin/sh\n")
        for p in le.rglob("*"):
            os.lchown(p, 65534, 65534)

        for _ in range(2):  # update.sh runs it on every update
            r = self.bash(
                function(LIB, "letsencrypt_perms") + 'letsencrypt_perms "$1" "$2"',
                str(le),
                "daemon",
            )
            self.assertEqual(r.returncode, 0, r.stderr)

        gid = grp.getgrnam("daemon").gr_gid
        for p in [le, *le.rglob("*")]:
            st = os.lstat(p)
            self.assertEqual(st.st_uid, 0, p)
            rel = p.relative_to(le).parts
            want = gid if rel and rel[0] in ("live", "archive") else 0
            self.assertEqual(st.st_gid, want, p)
        mode = lambda p: stat.S_IMODE(os.stat(p).st_mode)  # noqa: E731
        self.assertEqual(mode(arch / "privkey1.pem"), 0o640)
        self.assertEqual(mode(arch / "fullchain1.pem"), 0o644)
        self.assertEqual(mode(le / "live"), 0o751)
        self.assertEqual(mode(le / "archive"), 0o751)

    @unittest.skipUnless(os.geteuid() == 0, "chown needs root")
    def test_own_key_outside_live_and_archive_keeps_the_tree(self):
        le = self.root / "le"
        mine = le / "mine"
        mine.mkdir(parents=True)
        (mine / "key.pem").write_text("key")
        (mine / "key.pem").chmod(0o600)
        os.chown(mine / "key.pem", 65534, 65534)
        r = self.bash(
            'lib_warn() { echo "$*" >&2; }\n'
            + function(LIB, "letsencrypt_perms")
            + 'letsencrypt_perms "$1" daemon "$1/mine/key.pem"',
            str(le),
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("outside live/ and archive/", r.stderr)
        self.assertEqual(os.stat(mine / "key.pem").st_uid, 65534)

    def test_key_outside_the_tree_changes_nothing(self):
        log = self.root / "sudo.log"
        sudo = '#!/bin/sh\necho "$*" >>"$SUDO_LOG"\n'
        (self.root / "bin" / "sudo").write_text(sudo)
        le = str(self.root / "le")
        os.mkdir(le)
        script = function(LIB, "letsencrypt_perms")
        script += 'letsencrypt_perms "$1" daemon "$2"'
        r = self.bash(script, le, "/etc/ssl/ulrmm/key.pem", SUDO_LOG=str(log))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(log.exists())
        # no KEY_FILE: the Let's Encrypt install, update.sh fixes its tree
        r = self.bash(script, le, "", SUDO_LOG=str(log))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("chown -R root:root", log.read_text())

    def test_missing_directory_is_left_alone(self):
        r = self.bash(
            function(LIB, "letsencrypt_perms") + 'letsencrypt_perms "$1" daemon',
            str(self.root / "none"),
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.root / "none").exists())


@unittest.skipUnless(shutil.which("gpg"), "needs gpg")
class TestFetchAptKey(Base):
    def setUp(self):
        super().setUp()
        home = self.root / "gnupg"
        home.mkdir(mode=0o700)
        self.env["GNUPGHOME"] = str(home)
        self.fprs = []
        for name in ("one", "two"):
            subprocess.run(
                ["gpg", "--batch", "--passphrase", "", "--quick-gen-key", name]
                + ["ed25519", "sign", "never"],
                env=self.env,
                check=True,
                capture_output=True,
            )
            out = subprocess.run(
                ["gpg", "--with-colons", "--fingerprint", name],
                env=self.env,
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            self.fprs.append(re.search(r"^fpr:+([0-9A-F]+):", out, re.M).group(1))

    def fetch(self, names, allowed):
        served = self.root / "served.asc"
        served.write_bytes(
            subprocess.run(
                ["gpg", "--armor", "--export", *names],
                env=self.env,
                check=True,
                capture_output=True,
            ).stdout
        )
        ring = self.root / "ring.gpg"
        ring.unlink(missing_ok=True)
        curl = 'curl() { while [ $# -gt 1 ]; do [ "$1" = -o ] && o=$2; shift; done; cp "$SERVED" "$o"; }\n'
        r = self.bash(
            'lib_warn() { echo "$*" >&2; }\n'
            + curl
            + function(LIB, "fetch_apt_key")
            + 'fetch_apt_key https://example.invalid/key "$1" "$2"',
            allowed,
            str(ring),
            SERVED=str(served),
        )
        return r.returncode, ring.exists()

    def test_only_the_pinned_keys_are_written(self):
        one, two = self.fprs
        self.assertEqual(self.fetch(["one"], one), (0, True))
        self.assertEqual(self.fetch(["one", "two"], f"{two} {one}"), (0, True))
        self.assertEqual(self.fetch(["one"], two), (1, False))
        # a key slipped in next to the real one
        self.assertEqual(self.fetch(["one", "two"], one), (1, False))
        self.assertEqual(self.fetch([], one), (1, False))


class TestPgCreateDb(Base):
    def test_database_and_role_only_when_missing(self):
        r = self.bash(
            "sudo() { cat; }\n"
            + function(LIB, "pg_create_db")
            + "pg_create_db db1 role1 pw1",
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        sql = r.stdout
        self.assertNotRegex(sql, r"(?m)^CREATE ")
        self.assertIn(
            "WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'db1')\\gexec",
            sql,
        )
        self.assertIn(
            "WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'role1')\\gexec",
            sql,
        )
        self.assertIn("ALTER USER role1 WITH PASSWORD 'pw1';", sql)


class TestEnsureImagingRoot(Base):
    def run_step(self, settings, sudo='sudo() { "$@"; }\n'):
        ls = self.root / "local_settings.py"
        ls.write_text(settings)
        r = self.bash(
            sudo
            + 'lib_warn() { echo "$*" >&2; }\n'
            + function(LIB, "ls_get")
            + function(LIB, "ls_set")
            + function(LIB, "ensure_imaging_root")
            + "ensure_imaging_root",
            local_settings=str(ls),
            USER=pwd.getpwuid(os.getuid()).pw_name,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        return r, ls.read_text()

    @unittest.skipIf(os.path.lexists("/rmmimages"), "/rmmimages exists here")
    def test_missing_key_gets_the_default_folder(self):
        r, text = self.run_step('DEBUG = False\n', sudo='sudo() { echo "SUDO $*"; }\n')
        self.assertIn('\nULRMM_IMAGING_ROOT = "/rmmimages"\n', text)
        self.assertIn("SUDO install -d -m 0700 -o ", r.stdout)
        self.assertIn(" /rmmimages\n", r.stdout)
        self.assertIn(" /dev/null /rmmimages/.ulrmm-images\n", r.stdout)

    def test_own_value_is_kept_and_a_missing_folder_only_warns(self):
        mine = self.root / "disk" / "images"
        line = f'ULRMM_IMAGING_ROOT = "{mine}"\n'
        r, text = self.run_step(line)
        self.assertEqual(text, line)
        # the disk may only be unmounted: creating the folder would hide that
        self.assertFalse(mine.exists())
        self.assertIn("is missing", r.stderr)
        mine.mkdir(parents=True, mode=0o700)
        r, _ = self.run_step(line)
        self.assertEqual(r.stderr, "")
        # empty: imaging turned off by the admin, nothing is created
        r, text = self.run_step('ULRMM_IMAGING_ROOT = ""\n')
        self.assertEqual(text, 'ULRMM_IMAGING_ROOT = ""\n')
        self.assertEqual(r.stderr, "")

    def test_open_folder_only_warns(self):
        mine = self.root / "images"
        mine.mkdir(mode=0o755)
        mine.chmod(0o755)
        r, _ = self.run_step(f'ULRMM_IMAGING_ROOT = "{mine}"\n')
        self.assertIn(f"sudo chmod 0700 {mine}", r.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(mine).st_mode), 0o755)
        # an existing folder gets no marker, only the server writes one there
        self.assertFalse((mine / ".ulrmm-images").exists())
        mine.chmod(0o700)
        link = self.root / "link"
        link.symlink_to(mine)
        r, _ = self.run_step(f'ULRMM_IMAGING_ROOT = "{link}"\n')
        self.assertIn("is not a directory", r.stderr)


class TestBuildAgentsStep(Base):
    # only builtins and these functions: a makensis on this host must not count
    STUBS = (
        'PATH="$NOPATH"\n'
        'lib_info() { echo "$*" >&2; }\n'
        'lib_warn() { echo "$*" >&2; }\n'
        'sudo() { "$@"; }\n'
        "mkdir() { :; }\n"
        "chown() { :; }\n"
        'uname() { echo "$UNAME_M"; }\n'
        'ls_get() { case $1 in ULRMM_WIN_PACKER) printf %s "$LS_PACKER" ;;\n'
        '  ULRMM_SIGN_WIN_PFX) printf %s "$LS_PFX" ;; esac; return 0; }\n'
        'env() { echo "ENV $1"; shift; "$@"; }\n'
        'apt-get() { echo "APT $*"; case " $* " in\n'
        '  *" update "*) [ "$UPDATE_OK" = 1 ]; return ;;\n'
        '  *" nsis "*) [ "$APT_OK" = 1 ] || return 1; makensis() { :; } ;;\n'
        '  *" osslsigncode "*) [ "$OSSL_OK" = 1 ] || return 1; osslsigncode() { :; } ;;\n'
        "esac; }\n"
        'bash() { echo "BUILD $*"; }\n'
    )
    APT = "APT -o DPkg::Lock::Timeout=300"

    def step(
        self,
        windows_in_dist=False,
        apt_ok=False,
        update_ok=None,
        ossl_ok=True,
        have="",
        uname="x86_64",
        **env,
    ):
        root = self.root / "agents"
        (root / "dist").mkdir(parents=True, exist_ok=True)
        (root / "dist" / "ulrmm-agent-v1.13.11.2026-linux-amd64").write_text("x")
        if windows_in_dist:
            (root / "dist" / "ulrmm-agent-v1.13.11.2026-windows-amd64.exe").write_text(
                "x"
            )
        (self.root / "nopath").mkdir(exist_ok=True)
        # tools already on the host
        present = "".join(f"{t}() {{ :; }}\n" for t in have.split())
        return self.bash(
            self.STUBS
            + present
            + function(LIB, "build_agents_step")
            + "build_agents_step",
            AGENT_ROOT=str(root),
            NOPATH=str(self.root / "nopath"),
            APT_OK="1" if apt_ok else "0",
            UPDATE_OK="1" if (apt_ok if update_ok is None else update_ok) else "0",
            OSSL_OK="1" if ossl_ok else "0",
            UNAME_M=uname,
            USER="u",
            LS_PACKER=env.pop("LS_PACKER", ""),
            LS_PFX=env.pop("LS_PFX", ""),
            ULRMM_SIGN_WIN_PFX=env.pop("ULRMM_SIGN_WIN_PFX", ""),
            **env,
        )

    def test_nsis_is_installed_on_every_architecture(self):
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                r = self.step(apt_ok=True, uname=arch)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f"{self.APT} update -qq", r.stdout)
                self.assertIn(f"{self.APT} install -y -qq nsis\n", r.stdout)
                self.assertIn(f"{self.APT} install -y -qq osslsigncode", r.stdout)
                # every apt-get call runs without questions
                self.assertEqual(
                    r.stdout.count("ENV DEBIAN_FRONTEND=noninteractive"),
                    r.stdout.count("APT "),
                )
                self.assertIn("BUILD /rmm/riddix/agents/build_agents.sh", r.stdout)
                self.assertEqual(r.stderr.count("WARNING"), 0, r.stderr)

    def test_failed_update_still_installs_nsis(self):
        r = self.step(windows_in_dist=True, apt_ok=True, update_ok=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WARNING: apt-get update failed", r.stderr)
        self.assertIn(f"{self.APT} install -y -qq nsis\n", r.stdout)
        self.assertNotIn("makensis is missing", r.stderr)
        self.assertIn("BUILD /rmm/riddix/agents/build_agents.sh", r.stdout)

    def test_osslsigncode_is_optional(self):
        r = self.step(windows_in_dist=True, apt_ok=True, ossl_ok=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr.count("WARNING"), 1, r.stderr)
        self.assertIn("WARNING: osslsigncode could not be installed", r.stderr)
        self.assertIn("BUILD /rmm/riddix/agents/build_agents.sh", r.stdout)

    def test_only_the_missing_tool_is_installed(self):
        # without signing a missing osslsigncode alone runs no apt
        r = self.step(have="makensis")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("APT", r.stdout)
        self.assertEqual(r.stderr, "Building agents (this can take a few minutes)...\n")
        self.assertIn("BUILD", r.stdout)
        for env in ({"ULRMM_SIGN_WIN_PFX": "/k.pfx"}, {"LS_PFX": "/k.pfx"}):
            with self.subTest(**env):
                r = self.step(have="makensis", **env)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("install -y -qq nsis", r.stdout)
                self.assertIn(f"{self.APT} install -y -qq osslsigncode", r.stdout)
                r = self.step(have="makensis osslsigncode", **env)
                self.assertNotIn("APT", r.stdout)
        r = self.step(windows_in_dist=True, have="osslsigncode", apt_ok=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"{self.APT} install -y -qq nsis\n", r.stdout)
        self.assertNotIn("install -y -qq osslsigncode", r.stdout)
        r = self.step(have="makensis osslsigncode")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("APT", r.stdout)
        self.assertIn("BUILD", r.stdout)

    def test_info_line_names_what_is_installed(self):
        info = "Installing {} for the Windows installer..."
        for have, env, tools in (
            ("", {}, "nsis and osslsigncode"),
            ("osslsigncode", {}, "nsis"),
            ("makensis", {"ULRMM_SIGN_WIN_PFX": "/k.pfx"}, "osslsigncode"),
        ):
            with self.subTest(have=have):
                r = self.step(apt_ok=True, have=have, **env)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(info.format(tools) + "\n", r.stderr)
                self.assertEqual(r.stderr.count("Installing"), 1, r.stderr)

    def test_missing_makensis_fails_where_windows_agents_were_published(self):
        r = self.step(windows_in_dist=True)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("WARNING: nsis could not be installed.", r.stderr)
        self.assertIn("ERROR: makensis is missing", r.stderr)
        self.assertNotIn("ULRMM_WIN_PACKER", r.stderr)
        self.assertNotIn("BUILD", r.stdout)

    def test_missing_makensis_warns_on_a_host_without_windows_agents(self):
        r = self.step()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WARNING: makensis is missing", r.stderr)
        self.assertIn("BUILD", r.stdout)

    def test_old_packer_setting_still_installs_nsis(self):
        for env in ({"ULRMM_WIN_PACKER": "inno"}, {"LS_PACKER": "inno"}):
            with self.subTest(**env):
                r = self.step(windows_in_dist=True, apt_ok=True, **env)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f"{self.APT} install -y -qq nsis\n", r.stdout)
                self.assertIn("BUILD", r.stdout)


@unittest.skipUnless(shutil.which("git"), "needs git")
class TestCloneOrFetch(Base):
    def git(self, *args):
        subprocess.run(["git", *args], check=True, capture_output=True, env=self.env)

    def test_second_run_moves_the_clone_to_the_branch(self):
        src, dest = self.root / "src", self.root / "dest"
        self.env.update(
            GIT_AUTHOR_NAME="t",
            GIT_AUTHOR_EMAIL="t@t",
            GIT_COMMITTER_NAME="t",
            GIT_COMMITTER_EMAIL="t@t",
        )
        self.git("init", "-q", "-b", "main", str(src))
        self.git("-C", str(src), "commit", "-q", "--allow-empty", "-m", "a")
        script = (
            function(LIB, "url_host")
            + function(LIB, "git_auth")
            + function(LIB, "clone_or_fetch")
            + 'clone_or_fetch "$1" main "$2" && git -C "$2" rev-parse HEAD'
        )
        first = self.bash(script, str(src), str(dest), GIT_URL=str(src))
        self.assertEqual(first.returncode, 0, first.stderr)
        self.git("-C", str(src), "commit", "-q", "--allow-empty", "-m", "b")
        (dest / "left.txt").write_text("untracked")
        second = self.bash(script, str(src), str(dest), GIT_URL=str(src))
        self.assertEqual(second.returncode, 0, second.stderr)
        head = subprocess.run(
            ["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True
        ).stdout
        self.assertEqual(second.stdout, head)
        self.assertNotEqual(first.stdout, head)


class TestTexts(Base):
    def render(self, call):
        r = self.bash(f'. "{LIB}"\n{call}')
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_anonymous_posts_get_a_small_body_cap(self):
        conf = self.render(
            "rmm_nginx_conf api.example.com rmm.example.com /c/cert.pem /c/key.pem"
        )
        self.assertIn("\n    client_max_body_size 300M;\n", conf)
        blocks = re.findall(
            r"^    location ~ (\S+) \{\n(.*?)^    \}\n", conf, re.S | re.M
        )
        capped = [(p, b) for p, b in blocks if "client_max_body_size 64k;" in b]
        self.assertEqual(len(capped), 1, blocks)
        pattern, body = capped[0]
        self.assertIn("        uwsgi_pass  ulrmm;\n", body)
        agent = "aB3_-" * 8
        for uri in (
            "/v2/login/",
            "/v2/checkcreds/",
            "/_allauth/browser/v1/auth/provider/redirect/",
            "/accounts/oidc/1/login/callback/",
            "/core/status/",
            "/core/v2/status/",
            f"/api/v3/{agent}/token/grant/",
            f"/api/v3/{agent}/token/refresh/",
            f"/api/v3/{agent}/recover/",
        ):
            self.assertTrue(re.search(pattern, uri), uri)
        for uri in (
            "/api/v3/newagent/",
            "/api/v3/software/",
            f"/api/v3/{agent}/config/",
            "/scripts/upload/",
            "/accounts/users/",
        ):
            self.assertFalse(re.search(pattern, uri), uri)

    def test_imaging_chunks_are_buffered_before_uwsgi(self):
        conf = self.render(
            "rmm_nginx_conf api.example.com rmm.example.com /c/cert.pem /c/key.pem"
        )
        body = conf.split("location ^~ /imaging/transfers/ {\n", 1)[1].split("    }")[0]
        self.assertIn("client_body_buffer_size 4m;", body)
        self.assertNotIn("uwsgi_request_buffering", conf)
        # a verification read or a slow seal answer past 60 s is no 504
        self.assertIn("uwsgi_read_timeout 300s;", body)

    def test_signing_uploads_fit_the_limit_of_the_application(self):
        conf = self.render(
            "rmm_nginx_conf api.example.com rmm.example.com /c/cert.pem /c/key.pem"
        )
        pattern, body = re.search(
            r"location ~ (\^/imaging/signing/\S+) \{\n(.*?)\n    \}", conf, re.S
        ).groups()
        for action in ("sign", "test"):
            self.assertTrue(re.search(pattern, f"/imaging/signing/{action}/"))
        self.assertFalse(re.search(pattern, "/imaging/signing/create/"))
        tools = REPO / "api/ulrmm/imaging/signing_tools.py"
        limit = re.search(r"^LIMIT = (\d+) << 20$", tools.read_text(), re.M).group(1)
        size = re.search(r"client_max_body_size (\d+)m;", body).group(1)
        self.assertGreater(int(size), int(limit))
        for line in ("uwsgi_pass  ulrmm;", "uwsgi_read_timeout 300s;"):
            self.assertIn(f"        {line}", body)

    def test_imaging_ingest_streams_to_nats_api(self):
        conf = self.render(
            "rmm_nginx_conf api.example.com rmm.example.com /c/cert.pem /c/key.pem"
        )
        body = conf.split("location ^~ /imaging/ingest/ {\n", 1)[1].split("    }")[0]
        for line in (
            "client_max_body_size 4m;",
            "proxy_request_buffering off;",
            "proxy_http_version 1.1;",
            "proxy_set_header Host $host;",
            "proxy_set_header X-Forwarded-Proto $scheme;",
            "proxy_read_timeout 120s;",
            "proxy_send_timeout 120s;",
            "proxy_pass http://unix:/rmm/api/ulrmm/ingest.sock:;",
        ):
            self.assertIn(f"        {line}\n", body)
        # nginx reaches the socket through the group, as it reaches ulrmm.sock
        for unit in ("rmm", "nats-api"):
            self.assertIn("Group=www-data\n", self.render(f"unit_text {unit}"), unit)

    def test_recovery_files_leave_through_an_internal_location(self):
        conf = self.render(
            "rmm_nginx_conf api.example.com rmm.example.com /c/cert.pem /c/key.pem"
        )
        body = conf.split("location /private/recovery/ {\n", 1)[1].split("    }")[0]
        for line in (
            "internal;",
            "alias /rmm/api/ulrmm/ulrmm/private/recovery/;",
            "default_type application/octet-stream;",
            'add_header "Access-Control-Allow-Origin" "https://rmm.example.com";',
            "add_header X-Content-Type-Options nosniff always;",
        ):
            self.assertIn(f"        {line}\n", body)
        # the api reaches the www-data group of the nginx workers
        self.assertIn("user www-data;", self.render("nginx_conf_text"))
        dockerfile = (DOCKER / "Dockerfile").read_text()
        self.assertIn("useradd -u 1000 -G www-data ", dockerfile)

    def test_docker_sites_name_services_not_sockets(self):
        entry = (DOCKER / "nginx" / "entrypoint.sh").read_text()
        render = re.search(r"^render\(\) \{\n.*?^\}\n", entry, re.S | re.M).group(0)
        conf = self.render(
            render + "render rmm_nginx_conf api.example.com rmm.example.com /c/cert.pem /c/key.pem"
        )
        self.assertNotIn("unix:", conf)
        self.assertIn("proxy_pass http://natsapi:9236;", conf)

    def test_logrotate_takes_the_django_debug_logs(self):
        text = self.render("logrotate_text")
        m = re.search(
            r"^(\S.*) \{\n(.*?)^\}\n", text.split("/var/log/celery", 1)[1], re.S | re.M
        )
        self.assertIn("/rmm/api/ulrmm/ulrmm/private/log/*_debug.log", m.group(1))
        self.assertIn("    copytruncate\n", m.group(2))


class TestRestore(Base):
    def test_unpack_refuses_links(self):
        for name, link in (("plain", False), ("linked", True)):
            src = self.root / f"{name}-src"
            (src / "certs" / "custom").mkdir(parents=True)
            (src / "certs" / "custom" / "cert").write_text("c")
            if link:
                (src / "certs" / "custom" / "key").symlink_to("/etc/shadow")
            archive = self.root / f"{name}.tar"
            with tarfile.open(archive, "w") as tar:
                tar.add(src, arcname=".")
            out = self.root / f"{name}-out"
            out.mkdir()
            r = self.bash(
                function(RESTORE, "unpack_backup") + 'unpack_backup "$1" "$2"',
                str(archive),
                str(out),
            )
            if link:
                self.assertEqual(r.returncode, 1)
                self.assertIn("has links or special files", r.stdout)
            else:
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_loaded_database_is_kept_only_with_resume(self):
        psql = 'psql() { if [ "$1" = -tA ]; then echo 1; else echo LOADED >&2; fi; }\ngzip() { :; }\nlib_info() { :; }\n'
        script = psql + function(RESTORE, "load_dump") + "load_dump dump db role pw"
        r = self.bash(script, resume="false")
        self.assertEqual(r.returncode, 1)
        self.assertIn("already has tables", r.stdout)
        r = self.bash(script, resume="true")
        self.assertEqual((r.returncode, r.stdout), (0, ""))
        self.assertNotIn("LOADED", r.stderr)
        r = self.bash(script.replace("echo 1;", ":;"), resume="false")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("LOADED", r.stderr)

    def test_restored_domains_must_be_host_names(self):
        text = RESTORE.read_text()
        start = text.index("for v in API FRONTEND MESHDOMAIN; do\n")
        loop = text[start : text.index("\ndone\n", start) + 6]
        valid = re.search(r"^valid_name\(\) .*\n", text, re.M).group(0)
        script = "lib_warn() { :; }\n" + valid + loop
        ok = self.bash(script, API="api.ex.com", FRONTEND="rmm.ex.com", MESHDOMAIN="")
        self.assertEqual(ok.returncode, 0, ok.stdout)
        bad = self.bash(
            script, API="api.ex.com", FRONTEND="x; return 403", MESHDOMAIN="m"
        )
        self.assertEqual(bad.returncode, 1)
        self.assertIn("FRONTEND", bad.stdout)

    def test_restore_reads_the_database_install_writes(self):
        text = RESTORE.read_text()
        reader = text[text.index("import ast, sys\n") :]
        reader = reader[: reader.index("\nEOF\n")]
        check = re.search(r'^if ! grep -qE "(.*)" "\$backup_settings"', text, re.M)
        pattern = check.group(1).replace('\\"', '"')
        block = INSTALL.read_text()
        block = block[block.index("DATABASES = {\n") :]
        block = block[: block.index("\n}\n") + 3]
        written = block.replace("${pgusername}", "u1").replace("${pgpw}", "p1")
        older = 'DATABASES = {"default": {"NAME": "ulrmm", "USER": "u2", "PASSWORD": "p2"}}\n'
        other = 'DATABASES = {"default": dict(NAME="x", USER="u", PASSWORD="p")}\n'
        for settings, want in ((written, "u1\np1\n"), (older, "u2\np2\n"), (other, "")):
            path = Path(self.tmp.name) / "local_settings.py"
            path.write_text(settings)
            r = subprocess.run(
                ["python3", "-I", "-c", reader, str(path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.stdout, want, settings)
            found = subprocess.run(["grep", "-qE", pattern, str(path)]).returncode == 0
            self.assertEqual(found, bool(want), settings)


class TestInstallNames(Base):
    def test_host_names(self):
        script = function(LIB, "host_name_ok") + (
            'for n in "$@"; do host_name_ok "$n" && echo "ok $n" || echo "no $n"; done'
        )
        good = ["api.example.com", "rmm.example.co.uk", "xn--bcher-kva.example"]
        good += ["a-b.example.org", "a" * 63 + ".example.com"]
        bad = ["10.10.20.204", "1.2.3", "a.123", ".a.b", "a..b.c", "-a.b.c"]
        bad += ["a-.b.c", "a.b.c.", "", "a" * 64 + ".example.com", "example"]
        bad += ["Api.example.com", "a_b.example.com", "x." * 125 + "example.com"]
        r = self.bash(script, *good, *bad)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout.splitlines(),
            [f"ok {n}" for n in good] + [f"no {n}" for n in bad],
        )

    def test_ip_addresses_get_the_lan_recipe(self):
        script = (
            'lib_warn() { echo "$*"; }\n'
            + function(LIB, "host_name_ok")
            + function(INSTALL, "name_ok")
            + 'name_ok "$1"'
        )
        for ip in ("10.10.20.204", "fd00::1"):
            r = self.bash(script, ip)
            self.assertEqual(r.returncode, 1, ip)
            self.assertIn("not IP addresses", r.stdout)
            self.assertIn("api.rmm.lan", r.stdout)
            self.assertIn("--insecure", r.stdout)
        r = self.bash(script, "api.rmm.lan")
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    def test_names_fit_under_the_root(self):
        script = function(INSTALL, "names_fit") + 'names_fit "$@"'
        api, rmm, mesh = "api.ex.com", "rmm.ex.com", "mesh.ex.com"
        for args, why in (
            (("ex.com", "true", api, rmm, mesh), ""),
            (("ex.com", "true", api, "rmm.other.com", mesh), "not a name under"),
            (("ex.com", "true", api, "ex.com", mesh), "not a name under"),
            (("ex.com", "true", api, "rmmex.com", mesh), "not a name under"),
            (("ex.com", "true", "a.b.ex.com", rmm, mesh), "more than one label"),
            (("ex.com", "false", "a.b.ex.com", rmm, mesh), ""),
            (("ex.com", "true", api, rmm, api), "have to differ"),
            (("ex.com", "false", api, rmm, rmm), "have to differ"),
        ):
            r = self.bash(script, *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            if why:
                self.assertIn(why, r.stdout, args)
            else:
                self.assertEqual(r.stdout, "", args)

    def test_prompt_stops_at_the_end_of_input(self):
        prompt = re.search(
            r"^prompt_until\(\) \{.*?^\}\n", INSTALL.read_text(), re.S | re.M
        ).group(0)
        script = prompt + 'no() { false; }\nx=""\nprompt_until x Name no\necho after'
        r = self.bash(script, input="one\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("DIE no input", r.stdout)
        self.assertNotIn("after", r.stdout)

    def test_checks_and_questions_come_before_the_host_changes(self):
        text = INSTALL.read_text()
        first_change = min(
            text.index(s)
            for s in (
                "sudo apt ",
                "sudo systemctl restart systemd-journald",
                "\nfix_cloud_init\n",
                '|| add_hosts "$backenddomain"',
            )
        )
        for check in (
            "trap 'exit 130' INT\n",
            "trap 'exit 143' TERM\n",
            '[ "$EUID" -ne 0 ] ||',
            'case "${LANG:-}" in',
            "[ ! -d /rmm/api ] ||",
            "|| ask_names\n",
            "prompt_until cert_mode ",
            'misfit=$(names_fit "$rootdomain"',
            'while [ ! -f "$own_key" ]; do',
            'host_ips | grep -qxF "$server_ip"',
        ):
            self.assertLess(text.index(check), first_change, check)
        self.assertNotIn("--no-bootstrap", text + LIB.read_text())


def between(path: Path, start: str, end: str) -> str:
    text = path.read_text()
    i = text.index(start)
    return text[i : text.index(end, i)]


IP = "10.0.0.5"


class TestIpMode(Base):
    def lib(self, script, *args, input="", **env):
        return self.bash(f'. "{LIB}"\n' + script, *args, input=input, **env)

    def test_ip_ok(self):
        good = [IP, "192.168.178.3", "172.17.0.1", "1.2.3.4", "100.64.0.1"]
        good += ["223.255.255.254", "10.0.0.0", "8.8.8.8"]
        bad = ["0.0.0.0", "0.1.2.3", "127.0.0.1", "127.1.2.3", "169.254.1.1"]
        bad += ["224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255"]
        bad += ["256.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.04", "::1"]
        bad += ["fd00::1", "api.example.com", f"{IP}:8443", "", f" {IP}", "1.2.3.a"]
        r = self.lib(
            'for n in "$@"; do ip_ok "$n" && echo "ok $n" || echo "no $n"; done',
            *good,
            *bad,
        )
        self.assertEqual(
            r.stdout.splitlines(),
            [f"ok {n}" for n in good] + [f"no {n}" for n in bad],
        )

    def install_args(self, *args):
        script = (
            between(INSTALL, "non_interactive=false\n", "# shellcheck source=")
            + f'. "{LIB}"\n'
            + between(INSTALL, "usage() {", "# host checks and questions")
            + 'echo "ip=$server_ip insecure=$insecure"'
        )
        return self.bash(script, *args)

    def test_ip_excludes_names_and_own_certificates(self):
        pw = self.root / "pw"
        pw.write_text("secret")
        ni = ["--non-interactive", "--email", "a@ex.com", "--admin-user", "admin"]
        ni += ["--admin-password-file", str(pw)]
        r = self.install_args("--ip", IP, *ni)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"ip={IP} insecure=true", r.stdout)
        for extra in (
            ["--backend-domain", "api.ex.com"],
            ["--root-domain", "ex.com"],
            ["--use-own-cert"],
            ["--cert", "/c.pem"],
        ):
            r = self.install_args("--ip", IP, *extra)
            self.assertEqual(r.returncode, 1, extra)
            self.assertIn("--ip takes no", r.stderr)
        for ip in ("127.0.0.1", "api.ex.com", f"{IP}:443", "fd00::1"):
            r = self.install_args(f"--ip={ip}")
            self.assertEqual(r.returncode, 1, ip)
            self.assertIn("not an IPv4 address clients can reach", r.stderr)
        r = self.install_args(*ni)
        self.assertEqual(r.returncode, 1)
        self.assertIn("--backend-domain (or --ip)", r.stderr)

    def test_first_name_prompt_offers_ip_mode(self):
        script = (
            function(INSTALL, "name_ok")
            + function(INSTALL, "backend_ok")
            + "non_interactive=false use_own_cert=false frontenddomain='' meshdomain='' rootdomain=''\n"
            + '"$@"; echo "rc=$? ip=$server_ip"'
        )
        r = self.lib(script, "backend_ok", IP, input="y\n")
        self.assertIn("Use IP mode instead?", r.stderr)
        self.assertIn(f"rc=0 ip={IP}", r.stdout)
        # no: the recipe for names, asked again
        r = self.lib(script, "backend_ok", IP, input="n\n")
        self.assertIn("rc=1 ip=\n", r.stdout)
        self.assertIn("api.rmm.lan", r.stderr)
        r = self.lib(script, "backend_ok", "api.ex.com")
        self.assertEqual((r.stdout, r.stderr), ("rc=0 ip=\n", ""))
        for v in ("non_interactive=true", "use_own_cert=true", "meshdomain=m.ex.com"):
            r = self.lib(v + "\n" + script.replace('"$@";', f'{v}; "$@";'), "backend_ok", IP, input="y\n")
            self.assertNotIn("Use IP mode", r.stderr, v)
            self.assertIn("rc=1 ip=\n", r.stdout, v)

    def test_address_has_to_be_on_this_host(self):
        block = between(INSTALL, 'if [ -n "$server_ip" ]; then\n  host_ips', "\nprompt_until letsemail")
        script = "host_ips() { printf '127.0.0.1\\n10.0.0.5\\n'; }\nserver_ip=$1\n" + block
        script += '\necho "$insecure $backenddomain $frontenddomain $meshdomain $mesh_host $mesh_port"'
        r = self.lib(script, IP)
        self.assertEqual(r.stdout, f"true {IP} {IP}:8443 {IP}:4443 {IP} 4443\n", r.stderr)
        r = self.lib(script, "10.0.0.50")
        self.assertEqual(r.returncode, 1)
        self.assertIn("not an address of this server. Its IPv4 addresses: 127.0.0.1 10.0.0.5", r.stderr)
        r = self.lib(script.replace("server_ip=$1", "server_ip=''; meshdomain=mesh.ex.com"))
        self.assertEqual(r.stdout.split()[-2:], ["mesh.ex.com", "443"])

    def test_default_output_is_unchanged(self):
        # sha256 of these renders before IP mode existed, plus the recovery and
        # signing locations and the natsauth cache; any change to a default
        # install's nginx sites or MeshCentral config shows up here
        sites = (
            # the curve list follows the host's OpenSSL
            "nginx_ecdh_curve() { echo X25519:prime256v1:secp384r1; }\n"
            "nginx_to_https api.example.com\n"
            "rmm_nginx_conf api.example.com rmm.example.com /c/cert.pem /c/key.pem\n"
            "mesh_nginx_conf mesh.example.com /c/cert.pem /c/key.pem\n"
            "frontend_nginx_conf rmm.example.com api.example.com mesh.example.com /c/cert.pem /c/key.pem\n"
        )
        r = self.lib(sites)
        self.assertEqual(
            hashlib.sha256(r.stdout.encode()).hexdigest(),
            "26a6449601b1ff4ef3d396baa7dcc415c0bb0e1de05f89abc9be78a14e7ec99c",
        )
        jq = re.search(r"^jq -n --arg mesh .*?^}'", INSTALL.read_text(), re.S | re.M)
        r = self.bash(
            "mesh_host=mesh.example.com mesh_port=443 MESHPGUSER=u MESHPGPWD=p\n"
            + jq.group(0)
        )
        self.assertEqual(
            hashlib.sha256(r.stdout.encode()).hexdigest(),
            "188f645793d3ca76659b92b300f7792445728718352e32ce56a3974f8c6a76cb",
            r.stderr,
        )
        r = self.bash(f"mesh_host={IP} mesh_port=4443 MESHPGUSER=u MESHPGPWD=p\n" + jq.group(0))
        self.assertIn(f'"cert": "{IP}"', r.stdout)
        self.assertIn('"aliasPort": 4443', r.stdout)
        self.assertIn(f'"certUrl": "https://{IP}:4443/"', r.stdout)

    def test_ip_mode_sites(self):
        rmm = self.lib(f"rmm_nginx_conf {IP} {IP}:8443 /c/cert.pem /c/key.pem").stdout
        mesh = self.lib(f"mesh_nginx_conf {IP}:4443 /c/cert.pem /c/key.pem").stdout
        web = self.lib(f"frontend_nginx_conf {IP}:8443 {IP} {IP}:4443 /c/cert.pem /c/key.pem").stdout
        for conf, port in ((rmm, 443), (mesh, 4443), (web, 8443)):
            self.assertIn(f"\n    listen {port} ssl", conf)
            self.assertIn(f"\n    listen [::]:{port} ssl default_server;\n", conf)
            self.assertIn("\n    server_name _;\n", conf)
            # redirects name the address, never the Host a client sent
            self.assertIn(f"error_page 497 =301 https://{IP}:{port}$request_uri;", conf)
            self.assertNotIn("https://$host", conf)
            self.assertNotIn("https://$server_name", conf)
            self.assertNotIn(f"server_name {IP}", conf)
            self.assertNotIn("listen 443 ssl;", conf)
        self.assertIn("listen 443 ssl reuseport default_server;", rmm)
        # one plain http server, it sends everything to the dashboard
        self.assertEqual((rmm + mesh + web).count("listen 80"), 1)
        self.assertIn("listen 80 default_server;", web)
        self.assertIn(f"return 301 https://{IP}:8443$request_uri;", web)
        # only a browser goes from https://<ip>/ to the dashboard, tools get the API's answer
        api_root = rmm[rmm.index("    location = / {\n") :]
        api_root = api_root[: api_root.index("\n    }\n") + 7]
        self.assertEqual(
            api_root,
            "    location = / {\n"
            '        if ($http_accept ~* "text/html") {\n'
            f"            return 302 https://{IP}:8443/;\n"
            "        }\n"
            + rmm[rmm.index("    location / {\n") + 17 : rmm.index("    }\n", rmm.index("    location / {\n")) + 6],
        )
        self.assertIn(f'"Access-Control-Allow-Origin" "https://{IP}:8443"', rmm)
        self.assertIn("location ~ ^/natsws {", rmm)
        self.assertIn("ssl_verify_client optional_no_ca;", rmm)
        self.assertIn("proxy_set_header Host $http_host;", mesh)
        self.assertIn(f"connect-src 'self' https://{IP} wss://{IP};", web)
        self.assertIn(f"frame-src 'self' https://{IP}:4443 https://{IP} blob:;", web)

    def test_certificate_names_the_address_and_keeps_its_key(self):
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        pub = f'openssl pkey -in "{key}" -pubout'
        script = f'ip_cert "$1" "{cert}" "{key}" 2>/dev/null || exit 9\n{pub}\n'
        script += f'for a in "$@"; do cert_has_ip "{cert}" "$a" && echo "has $a"; done; true'
        first = self.lib(script, IP, "10.0.0.50", "0.0.5")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn(f"has {IP}\n", first.stdout)
        self.assertNotIn("has 10.0.0.50", first.stdout)
        r = subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-noout", "-subject", "-enddate"],
            capture_output=True,
            text=True,
        )
        self.assertIn("CN", r.stdout)
        self.assertIn(IP, r.stdout)
        self.assertGreater(int(r.stdout.rsplit(" ", 2)[-2]), 2030)
        self.assert_leaf(cert)
        second = self.lib(script, "10.0.0.6")
        self.assertIn("has 10.0.0.6", second.stdout)
        # same key, the agents' pins hold
        self.assertEqual(first.stdout.split("has")[0], second.stdout.split("has")[0])

    def assert_leaf(self, cert):
        r = subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-noout", "-ext", "basicConstraints,keyUsage,extendedKeyUsage"],
            capture_output=True,
            text=True,
        )
        # a server certificate, not a CA: importing it trusts only this server
        self.assertEqual(
            [line.strip() for line in r.stdout.splitlines()],
            [
                "X509v3 Basic Constraints: critical",
                "CA:FALSE",
                "X509v3 Key Usage: critical",
                "Digital Signature, Key Encipherment",
                "X509v3 Extended Key Usage:",
                "TLS Web Server Authentication",
            ],
            r.stderr,
        )
        # still its own trust anchor, as agents (-cert) and curl --cacert use it
        r = subprocess.run(["openssl", "verify", "-CAfile", str(cert), str(cert)], capture_output=True, text=True)
        self.assertEqual(r.stdout, f"{cert}: OK\n", r.stderr)

    def test_names_certificate_is_a_leaf_too(self):
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        r = self.lib(
            f'self_cert -newkey rsa:2048 -nodes -keyout "{key}" -out "{cert}" -subj /CN=ex.com '
            '-addext "subjectAltName=DNS:ex.com,DNS:*.ex.com" 2>/dev/null'
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_leaf(cert)
        original_cert = cert.read_bytes()
        original_key = key.read_bytes()
        ensure = f'ensure_names_cert "{cert}" "{key}" ex.com "$@"'
        r = self.lib(ensure, "api.ex.com", "app.ex.com", "mesh.ex.com")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(cert.read_bytes(), original_cert)
        r = self.lib(ensure, "api.sub.ex.com", "app.ex.com", "mesh.ex.com")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("trust the replacement", r.stderr)
        self.assertNotEqual(cert.read_bytes(), original_cert)
        self.assertEqual(key.read_bytes(), original_key)
        renewed = cert.read_bytes()
        r = self.lib(ensure, "api.sub.ex.com", "app.ex.com", "mesh.ex.com")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(cert.read_bytes(), renewed)
        for path in (INSTALL, DOCKER / "nginx" / "entrypoint.sh"):
            self.assertIn("ensure_names_cert ", path.read_text())

    def test_names_certificate_key_and_own_certificates(self):
        cert, key, other = self.root / "cert.pem", self.root / "key.pem", self.root / "other.pem"
        names = ("api.ex.com", "app.ex.com", "mesh.ex.com")
        ensure = f'ensure_names_cert "{cert}" "{key}" ex.com "$@" || exit 9\necho "issued=$NAMES_CERT_ISSUED"'
        pub = ["openssl", "pkey", "-pubout", "-in"]

        def run(*cmd):
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout

        # first run creates key and certificate, the second reuses both
        r = self.lib(ensure, *names)
        self.assertEqual(r.stdout, "issued=true\n", r.stderr)
        original_key = key.read_bytes()
        r = self.lib(ensure, *names)
        self.assertEqual((r.stdout, r.stderr), ("issued=false\n", ""))
        # a certificate of another key is reissued for the pinned key
        run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(other))
        r = self.lib(f'self_cert -key "{other}" -out "{cert}" -subj /CN=ex.com '
                     '-addext "subjectAltName=DNS:ex.com,DNS:*.ex.com" 2>/dev/null')
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.lib(ensure, *names)
        self.assertEqual(r.stdout, "issued=true\n", r.stderr)
        self.assertEqual(key.read_bytes(), original_key)
        self.assertEqual(run("openssl", "x509", "-noout", "-pubkey", "-in", str(cert)), run(*pub, str(key)))
        # a CA-issued certificate is never replaced, even without the names
        ca_key, ca = self.root / "ca.key", self.root / "ca.pem"
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca),
            "-days", "1", "-subj", "/CN=Test CA")
        csr, ext = self.root / "leaf.csr", self.root / "ext.cnf"
        ext.write_text("subjectAltName=DNS:ex.com,DNS:*.ex.com\n")
        run("openssl", "req", "-new", "-key", str(key), "-out", str(csr), "-subj", "/CN=ex.com")
        run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key), "-CAcreateserial",
            "-days", "1", "-extfile", str(ext), "-out", str(cert))
        own = cert.read_bytes()
        r = self.lib(ensure, *names)
        self.assertEqual((r.stdout, r.stderr), ("issued=false\n", ""))
        r = self.lib(ensure, "api.sub.ex.com", "app.ex.com", "mesh.ex.com")
        self.assertEqual(r.stdout, "issued=false\n", r.stderr)
        self.assertIn("does not cover api.sub.ex.com", r.stderr)
        self.assertIn("not self-signed, so it is left as is", r.stderr)
        self.assertEqual(cert.read_bytes(), own)
        key.write_bytes(other.read_bytes())
        r = self.lib(ensure, *names)
        self.assertEqual(r.stdout, "issued=false\n", r.stderr)
        self.assertIn(f"does not belong to {key}", r.stderr)
        self.assertEqual(cert.read_bytes(), own)

    def test_names_san_adds_deeper_names(self):
        r = self.lib("names_san ex.com api.ex.com app.sub.ex.com ex.com mesh.sub.ex.com app.sub.ex.com")
        self.assertEqual(r.stdout, "DNS:ex.com,DNS:*.ex.com,DNS:api.ex.com,DNS:app.sub.ex.com,DNS:mesh.sub.ex.com")

    def test_api_cors_ok(self):
        shim = self.root / "bin" / "curl"
        shim.write_text(
            '#!/bin/sh\necho "$*" >>"$CURL_LOG"\n'
            'case "$*" in *"/core/health/") echo "${HEALTH_STATUS:-200}"; exit 0;; esac\n'
            'printf "HTTP/1.1 %s\\r\\n%s\\r\\n\\r\\n" "${OPTIONS_STATUS:-200}" "$CURL_HDR"\n'
        )
        shim.chmod(0o755)
        log = self.root / "curl.log"
        script = 'sleep() { :; }\napi_cors_ok "$@" && echo yes || echo no'
        ok = "access-control-allow-origin: https://rmm.ex.com"
        r = self.lib(script, "api.ex.com", "rmm.ex.com", "/cert.pem", CURL_LOG=str(log), CURL_HDR=ok)
        self.assertEqual(r.stdout, "yes\n", r.stderr)
        args = log.read_text()
        self.assertEqual(args.count("\n"), 2)
        self.assertIn("--max-time 5 ", args)
        for part in ("-X OPTIONS", "--cacert /cert.pem", "--resolve api.ex.com:443:127.0.0.1", "Origin: https://rmm.ex.com",
                     "Access-Control-Request-Method: POST", "https://api.ex.com/v2/checkcreds/"):
            self.assertIn(part, args)
        self.assertIn("https://api.ex.com/core/health/", args)
        log.unlink()
        for hdr in ("access-control-allow-origin: https://evil.ex.com", "", "x-" + ok):
            r = self.lib(script, "api.ex.com", "rmm.ex.com", "", CURL_LOG=str(log), CURL_HDR=hdr)
            self.assertEqual(r.stdout, "no\n", hdr)
        args = log.read_text()
        self.assertEqual(args.count("\n"), 18)
        self.assertNotIn("--cacert", args)
        for overrides in ({"HEALTH_STATUS": "400"}, {"HEALTH_STATUS": "302"}, {"OPTIONS_STATUS": "403"}):
            r = self.lib(script, "api.ex.com", "rmm.ex.com", "", CURL_LOG=str(log), CURL_HDR=ok, **overrides)
            self.assertEqual(r.stdout, "no\n", overrides)
        # IP mode: straight to the address, no --resolve
        log.unlink()
        r = self.lib(script, IP, f"{IP}:8443", "/cert.pem", CURL_LOG=str(log),
                     CURL_HDR=f"Access-Control-Allow-Origin: https://{IP}:8443")
        self.assertEqual(r.stdout, "yes\n")
        self.assertNotIn("--resolve", log.read_text())

    def test_update_keeps_ip_mode(self):
        sites = self.root / "sites"
        sites.mkdir()
        for name in ("rmm", "meshcentral", "frontend"):
            (sites / f"{name}.conf").write_text("    ssl_certificate /c/cert.pem;\n    ssl_certificate_key /c/key.pem;\n")
        block = between(UPDATE, "  local API FRONTEND MESHDOMAIN ip_mode=false\n", "  if [ ${#NGINX_REFRESHED[@]}")
        block = re.sub(r"\n  if grep -q manage_etc_hosts.*?\n  fi\n", "\n", block, flags=re.S)
        script = (
            function(LIB, "refresh_site").replace("/etc/nginx/sites-available", str(sites))
            + 'manage() { case $2 in api) echo "$API_VALUE" ;; *) echo "name-$2" ;; esac; }\n'
            + 'add_hosts() { echo "add_hosts $*"; }\ndeploy_web() { echo "deploy_web $1"; }\nwarn() { :; }\n'
            + "run() {\n" + block + '  echo "refreshed ${#NGINX_REFRESHED[@]}"\n}\nrun\nrun\n'
        )
        r = self.lib(script, API_VALUE=IP)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("add_hosts", r.stdout)
        self.assertEqual(r.stdout.count(f"deploy_web {IP}\n"), 2)
        # the second run changes nothing
        self.assertIn("refreshed 3\n", r.stdout)
        self.assertTrue(r.stdout.endswith("refreshed 0\n"), r.stdout)
        self.assertIn("listen 8443 ssl default_server;", (sites / "frontend.conf").read_text())
        self.assertIn("listen 4443 ssl default_server;", (sites / "meshcentral.conf").read_text())
        self.assertIn("server_name _;", (sites / "rmm.conf").read_text())
        r = self.lib(script, API_VALUE="api.ex.com")
        self.assertIn("add_hosts api.ex.com name-webdomain name-meshdomain", r.stdout)
        self.assertIn("server_name api.ex.com;", (sites / "rmm.conf").read_text())

    def test_restore_needs_the_backup_address(self):
        settings = self.root / "local_settings.py"
        block = between(RESTORE, "# IP mode: agents are pinned", "\nshopt -s nullglob")
        script = f"host_ips() {{ printf '127.0.0.1\\n{IP}\\n'; }}\nbackup_settings={settings}\n" + block + "echo ok"
        for hosts, rc in (([IP], 0), (["10.0.0.6"], 1), (["api.ex.com"], 0)):
            settings.write_text(f'SECRET_KEY = "x"\nALLOWED_HOSTS = [\'{hosts[0]}\']\n')
            r = self.lib(script)
            self.assertEqual(r.returncode, rc, hosts)
        # ALLOWED_HOSTS over several lines
        settings.write_text('SECRET_KEY = "x"\nALLOWED_HOSTS = [\n    "10.0.0.6",\n]\nDEBUG = False\n')
        self.assertEqual(self.lib(script).returncode, 1)
        settings.write_text(f'ALLOWED_HOSTS = [\n    "{IP}",\n]\n')
        self.assertEqual(self.lib(script).stdout, "ok\n")
        settings.write_text("ALLOWED_HOSTS = ['10.0.0.6']\n")
        r = self.lib(script)
        self.assertIn(
            "this backup is in IP mode for 10.0.0.6; agents are pinned to that address and its "
            "certificate; give this host 10.0.0.6 and run restore.sh again",
            r.stderr,
        )

    def test_restore_takes_the_ip_mode_sites(self):
        text = RESTORE.read_text()
        start = text.index("API=$(manage get_config api)\nip_mode=false")
        block = text[start : text.index("\ndone\n", start) + 6]
        block = block.replace("CERT_PUB_KEY=$(manage get_config certfile)\n", "").replace(
            "CERT_PRIV_KEY=$(manage get_config keyfile)\n", ""
        )
        hosts = between(RESTORE, "missing=()\n[ \"$ip_mode\" = true ] ||", "\nif [ ${#missing[@]}")
        valid = re.search(r"^valid_name\(\) .*\n", text, re.M).group(0)
        script = valid + 'manage() { case $2 in api) echo "$API_VALUE" ;; *) echo "x:1" ;; esac; }\n'
        script += function(RESTORE, "need_ip") + f"host_ips() {{ printf '127.0.0.1\\n{IP}\\n'; }}\n"
        script += "line=''\n" + block + hosts + '\necho "$FRONTEND $MESHDOMAIN missing=${missing[*]}"'
        r = self.lib(script, API_VALUE=IP)
        self.assertEqual(r.stdout, f"{IP}:8443 {IP}:4443 missing=\n", r.stderr)
        # the restored database names an address this host does not have
        r = self.lib(script, API_VALUE="10.0.0.6")
        self.assertEqual(r.returncode, 1)
        self.assertIn("this backup is in IP mode for 10.0.0.6; agents are pinned", r.stderr)
        r = self.lib(script, API_VALUE="api.ex.com")
        self.assertEqual(r.returncode, 1)
        self.assertIn("FRONTEND 'x:1' from the restored settings is not a host name", r.stderr)

    def test_firewall_opens_the_ip_mode_ports(self):
        settings = self.root / "local_settings.py"
        script = f'. "{FIREWALL}"\nssh_ports() {{ echo 22; }}\nread_conf\nrender\nip_mode_ports | head -1'
        env = dict(local_settings=str(settings), FW_CONF=str(self.root / "none"))
        settings.write_text("ALLOWED_HOSTS = ['api.ex.com']\n")
        r = self.bash(script, **env)
        ports = re.findall(r"tcp dport (\S+) accept", r.stdout)
        self.assertEqual(ports, ["22", "80", "443", "21115-21117"], r.stderr)
        settings.write_text(f'ALLOWED_HOSTS = ["{IP}"]\n')
        r = self.bash(script, **env)
        ports = re.findall(r"tcp dport (\S+) accept", r.stdout)
        self.assertEqual(ports, ["22", "80", "443", "8443", "4443", "21115-21117"], r.stderr)
        # check() probes the dashboard port
        self.assertTrue(r.stdout.endswith("\n8443\n"))
        settings.write_text(f'DEBUG = False\nALLOWED_HOSTS = [\n    "{IP}",\n]\n')
        r = self.bash(script, **env)
        self.assertIn("tcp dport 8443 accept", r.stdout, r.stderr)
        settings.write_text("ALLOWED_HOSTS = [\n    'api.ex.com',\n]\n")
        r = self.bash(script, **env)
        self.assertNotIn("8443", r.stdout, r.stderr)

    def troubleshoot(self, settings_text, cert_ip=IP, host_ip=IP, closed=""):
        """the IP branch of troubleshoot_server.sh and everything after it,
        with ip, openssl s_client and the ports stubbed"""
        settings, cert, key = self.root / "local_settings.py", self.root / "cert.pem", self.root / "key.pem"
        settings.write_text(settings_text)
        r = self.lib(f'ip_cert "{cert_ip}" "{cert}" "{key}" 2>/dev/null')
        self.assertEqual(r.returncode, 0, r.stderr)
        shim = self.root / "bin"
        (shim / "ip").write_text(f"#!/bin/sh\necho '2: eth0    inet {host_ip}/24 brd 10.0.0.255 scope global eth0'\n")
        (shim / "openssl").write_text(
            f'#!/bin/sh\nif [ "$1" = s_client ]; then cat "{cert}"; exit 0; fi\nexec {shutil.which("openssl")} "$@"\n'
        )
        for f in ("ip", "openssl"):
            (shim / f).chmod(0o755)
        text = TROUBLESHOOT.read_text().replace("/rmm/api/ulrmm/ulrmm/local_settings.py", str(settings))
        script = (
            "GREEN=G: RED=B: YELLOW=N: NC=''\n"
            + f"LOG={self.root / 'check.log'}\n"
            + function(TROUBLESHOOT, "say")
            + "good() { say \"$GREEN\" \"$*\"; }\nbad() { say \"$RED\" \"$*\"; }\nnote() { say \"$YELLOW\" \"$*\"; }\n"
            + "check_services() { echo services; }\nsave_logs() { echo logs; }\n"
            + 'port_open() { case " $CLOSED " in *" $2 "*) return 1 ;; esac; }\n'
            + text[text.index("# --- IP mode") :]
        )
        return subprocess.run(
            ["bash", "-c", script],
            env=dict(self.env, CLOSED=closed),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_troubleshoot_ip_mode(self):
        multi = f'DEBUG = False\nALLOWED_HOSTS = [\n    "{IP}",\n]\n'
        r = self.troubleshoot(multi)
        # no DNS questions: the branch ends before the name prompts
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("no input, stopped.", r.stdout + r.stderr)
        self.assertNotIn("B:", r.stdout)
        self.assertIn(f"G:IP mode: API https://{IP}, dashboard https://{IP}:8443", r.stdout)
        self.assertIn(f"G:{IP} is an address of this server.", r.stdout)
        for port in (443, 8443, 4443):
            self.assertIn(f"G:Port {port} on {IP} answers.", r.stdout)
        self.assertIn(f"G:The certificate names IP:{IP}.", r.stdout)
        self.assertIn("G:The certificate is valid until", r.stdout)
        self.assertTrue(r.stdout.endswith("logs\n"), r.stdout)

        r = self.troubleshoot(multi, cert_ip="10.0.0.50", host_ip="10.0.0.6", closed="4443")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"B:{IP} is not an address of this server.", r.stdout)
        self.assertIn(f"B:Port 4443 on {IP} does not answer.", r.stdout)
        self.assertIn(f"B:The certificate does not name IP:{IP}", r.stdout)

        # names: the branch is skipped, the DNS questions come
        r = self.troubleshoot("ALLOWED_HOSTS = [\n    'api.ex.com',\n]\n")
        self.assertNotIn("IP mode", r.stdout)
        self.assertIn("no input, stopped.", r.stdout + r.stderr)


@unittest.skipUnless(
    shutil.which("docker")
    and subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0,
    "needs docker compose",
)
class TestDockerCompose(Base):
    def config(self, env_text, *files):
        envf = self.root / "env"
        envf.write_text(env_text)
        args = [a for f in files for a in ("-f", f)]
        return subprocess.run(
            ["docker", "compose", "--env-file", str(envf), *args, "config"],
            cwd=DOCKER,
            env={k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG")},
            capture_output=True,
            text=True,
            timeout=60,
        )

    def env_file(self, **values):
        text = (DOCKER / ".env.example").read_text()
        values = dict(dict.fromkeys(("ADMIN_PASSWORD", "POSTGRES_PASSWORD", "REDIS_PASSWORD"), "pw"), **values)
        values.update(MESH_DB_PASSWORD="pw", MESH_PASSWORD="pw", ULRMM_VERSION="1.0.0")
        for k, v in values.items():
            text = re.sub(rf"^#?{k}=.*$", f"{k}={v}", text, flags=re.M)
        return text

    def test_default_env_renders_the_names(self):
        r = self.config(self.env_file(), "compose.yml")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("SERVER_IP", r.stdout)
        self.assertNotIn("8443", r.stdout)
        self.assertIn("API_DOMAIN: api.example.com\n", r.stdout)
        self.assertIn("MESH_DOMAIN: mesh.example.com\n", r.stdout)
        self.assertIn("          - rmm.example.com\n", r.stdout)
        self.assertEqual(re.findall(r'published: "(\d+)"', r.stdout), ["80", "443"])

    def test_ip_env_with_the_overlay(self):
        names = dict.fromkeys(("API_DOMAIN", "APP_DOMAIN", "MESH_DOMAIN", "ROOT_DOMAIN"), "")
        r = self.config(self.env_file(SERVER_IP=IP, **names), "compose.yml", "compose.ip.yml")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"SERVER_IP: {IP}\n", r.stdout)
        self.assertIn(f"APP_DOMAIN: {IP}:8443\n", r.stdout)
        self.assertIn(f"MESH_DOMAIN: {IP}:4443\n", r.stdout)
        self.assertIn("ULRMM_TLS: selfsigned\n", r.stdout)
        self.assertNotIn("api.example.com", r.stdout)
        self.assertEqual(re.findall(r'published: "(\d+)"', r.stdout), ["80", "443", "8443", "4443"])
        # moved ports of the base file do not move the API off 443
        r = self.config(self.env_file(SERVER_IP=IP, HTTP_PORT="8080", HTTPS_PORT="9443", **names), "compose.yml", "compose.ip.yml")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(re.findall(r'published: "(\d+)"', r.stdout), ["80", "443", "8443", "4443"])
        self.assertEqual(re.findall(r"target: (\d+)", r.stdout), ["80", "443", "8443", "4443"])
        r = self.config(self.env_file(**names), "compose.yml")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("or SERVER_IP with compose.ip.yml", r.stderr)

    def test_kvm_overlay_reaches_only_the_worker(self):
        r = self.config(self.env_file(KVM_GID="104"), "compose.yml", "compose.kvm.yml")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.count("source: /dev/kvm"), 1)
        celery = r.stdout.split("\n  celery:\n")[1].split("\n  celerybeat:\n")[0]
        self.assertIn("source: /dev/kvm", celery)
        self.assertIn('    group_add:\n      - "104"\n', celery)
        r = self.config(self.env_file(), "compose.yml", "compose.kvm.yml")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("needs KVM_GID in .env", r.stderr)

    def test_mesh_bans_the_address_not_the_network_of_the_api(self):
        entry = (DOCKER / "mesh" / "entrypoint.sh").read_text()
        jq = re.search(r"^jq -n --arg mesh .*?^}'", entry, re.S | re.M).group(0)
        r = self.bash(
            "mesh_host=mesh.example.com mesh_port=443 MESH_DB_PASSWORD=p\n"
            + jq
            + " | jq -c .settings.maxInvalidLogin"
        )
        self.assertEqual(
            r.stdout, '{"time":5,"count":5,"coolofftime":30,"blocking":"ip"}\n', r.stderr
        )


class TestLetsencryptWildcard(Base):
    def run_certbot(self, rc, answers):
        log = self.root / "certbot.log"
        (self.root / "bin" / "certbot").write_text(
            '#!/bin/sh\necho "$*" >>"$CERTBOT_LOG"\nexit "$CERTBOT_RC"\n'
        )
        (self.root / "bin" / "certbot").chmod(0o755)
        script = function(LIB, "letsencrypt_wildcard")
        r = self.bash(
            script + "letsencrypt_wildcard ex.com a@ex.com",
            input=answers,
            CERTBOT_LOG=str(log),
            CERTBOT_RC=str(rc),
        )
        return r, log.read_text().splitlines()

    def test_success(self):
        r, calls = self.run_certbot(0, "")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(calls), 1)
        self.assertIn("-d *.ex.com", calls[0])
        self.assertNotIn("--no-bootstrap", calls[0])

    def test_failure_asks_before_the_next_try(self):
        for answers in ("n\n", "\n", ""):
            r, calls = self.run_certbot(1, answers)
            self.assertEqual(r.returncode, 1, answers)
            self.assertIn("DIE certbot got no certificate", r.stdout)
            # the host is not installed yet, a plain re-run works
            self.assertIn("run install.sh again", r.stdout)
            self.assertNotIn("snapshot", r.stdout)
            self.assertIn("--insecure", r.stdout)
            self.assertEqual(len(calls), 1, answers)
            (self.root / "certbot.log").unlink()

    def test_at_most_five_tries(self):
        r, calls = self.run_certbot(1, "y\n" * 10)
        self.assertEqual(r.returncode, 1)
        self.assertIn("DIE certbot got no certificate", r.stdout)
        self.assertEqual(len(calls), 5)

    def test_a_signal_ends_the_install(self):
        r, calls = self.run_certbot(130, "y\n" * 10)
        self.assertEqual(r.returncode, 130)
        self.assertNotIn("DIE", r.stdout)
        self.assertEqual(len(calls), 1)


class TestNatsapiSources(unittest.TestCase):
    """The installed update.sh, not the target's, picks the files nats-api is
    built from; these are the ones every updater in the field ships."""

    SHIPPED = (
        "main.go go.mod go.sum natsapi VERSION "
        "riddix/scripts/go_toolchain.sh riddix/scripts/build_natsapi.sh"
    ).split()

    def test_update_sh_lists_the_shipped_files(self):
        text = UPDATE.read_text().replace("\\\n", " ")
        lists = re.findall(r'src\.tar"(?: "\$TARGET_COMMIT")? (main\.go.*)', text)
        self.assertEqual(len(lists), 2, lists)
        for found in lists:
            self.assertEqual(found.split(), self.SHIPPED)

    def test_go_code_stays_inside_the_shipped_files(self):
        module = re.search(r"^module (\S+)", (REPO / "go.mod").read_text(), re.M)
        module = module.group(1)
        files = list(REPO.glob("*.go")) + list((REPO / "natsapi").rglob("*.go"))
        imports = set()
        for f in files:
            if f.name.endswith("_test.go"):
                continue
            if f.parent == REPO:
                self.assertIn(f.name, self.SHIPPED)
            imports.update(re.findall(rf'"{re.escape(module)}/([^"]+)"', f.read_text()))
        for path in imports:
            self.assertTrue(
                any(path == s or path.startswith(s + "/") for s in self.SHIPPED), path
            )
        self.assertIn("natsapi/ingest", imports)


if __name__ == "__main__":
    unittest.main()
