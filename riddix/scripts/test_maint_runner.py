# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""riddix/scripts/maint_runner.sh with stand-ins for update.sh and backup.sh,
and the order of the steps in update.sh."""

import fcntl
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RUNNER = REPO / "riddix" / "scripts" / "maint_runner.sh"
UPDATE = REPO / "update.sh"
BACKUP = REPO / "backup.sh"


class TestMaintRunner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.maint, rmm = root / "maint", root / "rmm"
        self.maint.mkdir()
        rmm.mkdir()
        (rmm / "update.sh").write_text('umask\necho "args $*"\n')
        # the real backup.sh up to its own umask
        text = BACKUP.read_text()
        head = text[: text.index("\numask 077\n") + len("\numask 077\n")]
        (rmm / "backup.sh").write_text(head + "umask\nexit 3\n")
        (rmm / "backup.sh").chmod(0o755)
        self.runner = root / "maint_runner.sh"
        self.runner.write_text(RUNNER.read_text().replace("/rmm/", f"{rmm}/"))
        self.env = dict(os.environ, MAINT_DIR=str(self.maint), HOME=str(root))

    def start(self, action):
        (self.maint / "request").write_text(action)
        p = subprocess.Popen(["bash", str(self.runner)], env=self.env)
        self.addCleanup(p.kill)
        return p

    def state(self, action):
        return json.loads((self.maint / f"{action}.state.json").read_text())

    def test_update_runs_under_022_and_the_request_is_gone(self):
        self.assertEqual(self.start("update").wait(timeout=30), 0)
        self.assertFalse((self.maint / "request").exists())
        self.assertEqual((self.maint / "update.log").read_text(), "0022\nargs --yes\n")
        st = self.state("update")
        self.assertEqual(
            (st["action"], st["state"], st["exit_code"]), ("update", "done", 0)
        )
        self.assertLessEqual(st["started"], st["finished"])

    def test_backup_keeps_its_own_umask_077(self):
        self.start("backup").wait(timeout=30)
        self.assertEqual((self.maint / "backup.log").read_text(), "0077\n")
        st = self.state("backup")
        self.assertEqual((st["state"], st["exit_code"]), ("failed", 3))
        self.assertFalse((self.maint / ".backup.state.json").exists())

    def test_a_held_lock_makes_the_runner_wait(self):
        with open(self.maint / "lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            p = self.start("update")
            with self.assertRaises(subprocess.TimeoutExpired):
                p.wait(timeout=1)
            self.assertTrue((self.maint / "request").exists())
            self.assertFalse((self.maint / "update.state.json").exists())
            fcntl.flock(lock, fcntl.LOCK_UN)
            self.assertEqual(p.wait(timeout=30), 0)
        self.assertFalse((self.maint / "request").exists())
        self.assertEqual(self.state("update")["state"], "done")


class TestUpdateOrder(unittest.TestCase):
    def test_everything_that_can_fail_runs_before_the_stop(self):
        text = UPDATE.read_text()
        main = text[text.index("\nmain() {") :]
        stop = main.index('    sudo systemctl stop "$s"\n')
        for step in (
            '|| sudo apt install -y jq || die "could not install jq."',
            "    install_python || die",
            'install_nats_server "$NATS_SERVER_VER"',
            'setup_node || die "could not install NodeJS."',
            'mesh_reinstall "$LATEST_MESH_VER"',
            "if ! sudo nginx -t; then",
        ):
            self.assertLess(main.index(step), stop, step)
        self.assertLess(stop, main.index("TREE_REPLACED=true"))
        self.assertNotIn("apt remove -y nodejs", text)

    def test_on_exit_starts_a_meshcentral_the_update_stopped(self):
        text = UPDATE.read_text()
        body = text[: text.rindex('main "$@"; exit')]
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, MAINT_DIR=os.path.join(tmp, "none"))
            for flag, started in (("true", True), ("false", False)):
                script = (
                    body
                    + 'sudo() { echo "sudo $*"; }\n'
                    + f"MESH_STOPPED={flag}\ntrap on_exit EXIT\nexit 1\n"
                )
                r = subprocess.run(
                    ["bash", "-c", script],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(
                    "sudo systemctl start meshcentral" in r.stdout, started, r.stdout
                )

    def test_git_rollback_after_a_signed_release(self):
        # the release replaced the files of 1 with 2 and left HEAD at 1
        text = UPDATE.read_text()
        body = text[: text.rindex('main "$@"; exit')]
        with tempfile.TemporaryDirectory() as tmp:
            rmm, copy = Path(tmp, "rmm"), Path(tmp, "maint", "rollback", "2")
            private = rmm / "api/ulrmm/ulrmm/private"
            private.mkdir(parents=True)
            copy.mkdir(parents=True)
            git = ["git", "-C", str(rmm), "-c", "user.name=t", "-c", "user.email=t@t"]
            subprocess.run(["git", "init", "-q", "-b", "main", str(rmm)], check=True)
            heads = {}
            for v in ("1", "3"):
                (rmm / "VERSION").write_text(v)
                (rmm / f"only{v}").write_text(v)
                subprocess.run([*git, "add", "VERSION", f"only{v}"], check=True)
                subprocess.run([*git, "commit", "-qm", v], check=True)
                heads[v] = subprocess.run(
                    [*git, "rev-parse", "HEAD"], check=True, capture_output=True
                ).stdout.decode()
            (copy / "VERSION").write_text("2")
            (copy / "only2").write_text("2")
            (private / "key").write_text("k")
            body = re.sub(r"(?<!\w)/(var/www/)?rmm\b", str(rmm), body)
            script = (
                body
                + 'sudo() { echo "sudo $*"; }\nmanage() { :; }\n'
                + "GIT_BRANCH=main TREE_REPLACED=true\n"
                + f"PREV_COMMIT={heads['1'].strip()} ROLLBACK_DIR='{copy}'\n"
                + "trap on_exit EXIT\nexit 1\n"
            )
            r = subprocess.run(
                ["bash", "-c", script],
                env=dict(os.environ, MAINT_DIR=os.path.join(tmp, "maint")),
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertEqual((rmm / "VERSION").read_text(), "2", r.stderr)
            self.assertEqual(sorted(p.name for p in rmm.glob("only*")), ["only2"])
            self.assertEqual((private / "key").read_text(), "k")
            head = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True)
            self.assertEqual(head.stdout.decode(), heads["1"])
            self.assertIn("ROLLED BACK", r.stdout)
            self.assertIn("sudo systemctl start rmm", r.stdout)

    def test_meshcentral_is_installed_again_for_new_pins_only(self):
        text = UPDATE.read_text()
        body = text[: text.rindex('main "$@"; exit')]
        lib = f". '{REPO}/riddix/scripts/install_lib.sh'\n"
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp, "package.json")
            body = body.replace("/meshcentral/", f"{tmp}/")

            def run(cmd):
                return subprocess.run(
                    ["bash", "-c", body + lib + cmd],
                    env=dict(os.environ, MAINT_DIR=os.path.join(tmp, "none")),
                    capture_output=True,
                    text=True,
                    timeout=30,
                )

            self.assertNotEqual(run("mesh_package_current 1.3.3").returncode, 0)
            rendered = run("mesh_package_json 1.3.3").stdout
            pkg.write_text(rendered)
            self.assertEqual(run("mesh_package_current 1.3.3").returncode, 0)
            self.assertNotEqual(run("mesh_package_current 1.3.4").returncode, 0)

            # npm sorts and indents the file, MeshCentral adds modules to it
            data = json.loads(rendered)
            data["dependencies"]["modern-syslog"] = "1.2.0"
            pkg.write_text(json.dumps(data, indent=2, sort_keys=True))
            self.assertEqual(run("mesh_package_current 1.3.3").returncode, 0)

            for key, name in (("dependencies", "pg"), ("overrides", "node-forge")):
                for value in ("0.0.1", None):
                    old = json.loads(rendered)
                    old[key][name] = value
                    if value is None:
                        del old[key][name]
                    pkg.write_text(json.dumps(old))
                    self.assertNotEqual(
                        run("mesh_package_current 1.3.3").returncode, 0, old
                    )


if __name__ == "__main__":
    unittest.main()
