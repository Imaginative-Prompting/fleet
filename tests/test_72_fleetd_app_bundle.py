"""Tests for the signed Fleetd.app supervisor bundle and staged LaunchAgent plist."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import json
import os
import plistlib
import signal
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = REPO_ROOT / "tools" / "launchd" / "build-fleetd-app.sh"
INSTALL_FLEETD = REPO_ROOT / "tools" / "launchd" / "install-fleetd.py"
STAGED_PLIST = REPO_ROOT / "tools" / "launchd" / "com.imaginativeprompting.fleetd.plist"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class FleetdAppBundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory(prefix="fleetd-bundle-test-")
        cls.app = Path(cls._td.name) / "Fleetd.app"
        subprocess.run(
            ["/bin/zsh", str(BUILD_SCRIPT), "--ad-hoc", "--out", str(cls.app)],
            check=True,
            capture_output=True,
            text=True,
        )
        cls.exe = cls.app / "Contents" / "MacOS" / "Fleetd"

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def test_01_bundle_structure_plist_and_codesign(self) -> None:
        self.assertTrue(self.exe.is_file(), f"missing launcher binary {self.exe}")
        info = plistlib.loads((self.app / "Contents" / "Info.plist").read_bytes())
        self.assertEqual(info["CFBundleIdentifier"], "com.imaginativeprompting.fleetd")
        self.assertEqual(info["CFBundleExecutable"], "Fleetd")
        self.assertTrue(info["LSUIElement"])
        self.assertIn("NSDocumentsFolderUsageDescription", info)

        ver = subprocess.run(
            ["codesign", "--verify", "--deep", "--strict", str(self.app)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ver.returncode, 0, ver.stderr)

        dv = subprocess.run(["codesign", "-dvvv", str(self.app)], capture_output=True, text=True)
        meta = dv.stderr + dv.stdout
        self.assertIn("Identifier=com.imaginativeprompting.fleetd", meta)
        self.assertIn("runtime", meta)
        self.assertIn("CDHash=", meta)

    def test_02_staged_launchagent_plist_valid_and_sets_nofile_8192(self) -> None:
        tpl_bytes = STAGED_PLIST.read_bytes()
        self.assertNotIn(b"/Users/", tpl_bytes, "Template plist must not hardcode a user home path")
        tpl = plistlib.loads(tpl_bytes)
        self.assertEqual(tpl["Label"], "com.imaginativeprompting.fleetd")
        self.assertEqual(tpl["AssociatedBundleIdentifiers"], ["com.imaginativeprompting.fleetd"])
        self.assertEqual(tpl["SoftResourceLimits"]["NumberOfFiles"], 8192)
        self.assertEqual(tpl["HardResourceLimits"]["NumberOfFiles"], 8192)

        rendered = subprocess.run(
            ["/usr/bin/env", "python3", str(INSTALL_FLEETD)],
            check=True,
            capture_output=True,
        ).stdout
        pl = plistlib.loads(rendered)
        self.assertEqual(pl["Label"], "com.imaginativeprompting.fleetd")
        self.assertEqual(pl["AssociatedBundleIdentifiers"], ["com.imaginativeprompting.fleetd"])
        self.assertEqual(pl["ProgramArguments"][0], str(Path.home() / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd"))
        self.assertEqual(pl["ProgramArguments"][1:], ["-m", "fleetd.server", "7399"])
        self.assertEqual(pl["SoftResourceLimits"]["NumberOfFiles"], 8192)
        self.assertEqual(pl["HardResourceLimits"]["NumberOfFiles"], 8192)
        self.assertEqual(pl["WorkingDirectory"], str(Path.home()))
        chdir_val = pl["EnvironmentVariables"]["FLEETD_CHDIR"]
        self.assertTrue(os.path.isabs(chdir_val), f"FLEETD_CHDIR must be absolute: {chdir_val}")
        self.assertEqual(pl["EnvironmentVariables"]["PYTHONPATH"], chdir_val)
        git_common = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--git-common-dir"],
            capture_output=True,
            text=True,
        )
        if git_common.returncode == 0 and git_common.stdout.strip():
            common_dir = Path(git_common.stdout.strip())
            if not common_dir.is_absolute():
                common_dir = (REPO_ROOT / common_dir).resolve()
            primary_checkout = common_dir.parent.resolve()
            self.assertIn(
                Path(chdir_val).resolve(),
                {REPO_ROOT.resolve(), primary_checkout},
                f"FLEETD_CHDIR={chdir_val} matched neither worktree {REPO_ROOT} nor primary checkout {primary_checkout}",
            )

    def test_03_supervisor_stays_parent_raises_nofile_respects_chdir_and_forwards_sigterm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_real = os.path.realpath(td)
            env = {**os.environ, "FLEETD_CHDIR": td_real}
            # 1. Verify parent PID attribution, RLIMIT_NOFILE >= 8192, FLEETD_CHDIR, and exit code passthrough
            code = (
                "import json, os, resource, sys; "
                "soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE); "
                "print(json.dumps({'pid': os.getpid(), 'ppid': os.getppid(), 'cwd': os.getcwd(), 'nofile_soft': soft})); "
                "sys.exit(7)"
            )
            p = subprocess.Popen([str(self.exe), "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            out, err = p.communicate(timeout=10)
            self.assertEqual(p.returncode, 7, f"stderr={err}")
            info = json.loads(out.strip())
            self.assertEqual(info["ppid"], p.pid, "Fleetd must stay alive as parent so TCC attributes Fleetd.app as responsible process")
            self.assertEqual(os.path.realpath(info["cwd"]), td_real)
            self.assertGreaterEqual(info["nofile_soft"], 8192)

            # 2. Verify SIGTERM is cleanly forwarded to the child and does not orphan it
            child_pid_file = Path(td_real) / "child.pid"
            sleep_code = (
                f"import os, signal, time; "
                f"open({str(child_pid_file)!r}, 'w').write(str(os.getpid())); "
                "signal.signal(signal.SIGTERM, lambda *_: exit(0)); "
                "time.sleep(30)"
            )
            p2 = subprocess.Popen([str(self.exe), "-c", sleep_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            deadline = time.monotonic() + 5.0
            while not child_pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(child_pid_file.exists(), "child did not start")
            cpid = int(child_pid_file.read_text().strip())
            p2.send_signal(signal.SIGTERM)
            _, _ = p2.communicate(timeout=5)
            self.assertEqual(p2.returncode, 0)
            # Confirm child is gone
            with self.assertRaises(ProcessLookupError):
                os.kill(cpid, 0)

    def test_04_isolated_fleetd_server_runs_under_fleetd_app_and_serves_http_200(self) -> None:
        port = _free_port()
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            env = {
                **os.environ,
                "FLEET_STATE_DIR": td,
                "FLEETD_CHDIR": str(REPO_ROOT),
                "PYTHONPATH": str(REPO_ROOT),
            }
            p = subprocess.Popen(
                [str(self.exe), "-m", "fleetd.server", str(port)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
            err = ""
            try:
                ok = False
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as r:
                            if r.status == 200:
                                ok = True
                                break
                    except Exception:
                        time.sleep(0.15)
                self.assertTrue(ok, f"isolated fleetd on :{port} failed to answer /health")
            finally:
                try:
                    p.send_signal(signal.SIGTERM)
                    _, err = p.communicate(timeout=10)
                except Exception:
                    pass
                tests._bootstrap.stop_process_group(p, timeout=4.0)
            tests._bootstrap.assert_no_state_worker_for_state_dir(td)
            self.assertIn("nofile soft=8192", err)


if __name__ == "__main__":
    unittest.main()
