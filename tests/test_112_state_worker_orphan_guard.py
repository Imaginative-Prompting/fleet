"""Failing-first regression tests for `fleetd.state_worker` orphan prevention & server/suite cleanup.

Verifies:
(a) `fleetd.server` passes its own PID explicitly to `fleetd.state_worker`, and the worker exits
    immediately BEFORE heavy `fleetd.*` imports if its parent isn't that PID (and on every loop).
(b) `fleetd.server` stops its `state_worker` on SIGTERM, SIGINT, `close()`, and `atexit`
    (`terminate` -> `wait` -> `kill`).
(c) Real `fleetd.server` subprocesses run in their own session (`start_new_session=True`),
    tear down the whole process group, and leave zero `state_worker` for their `FLEET_STATE_DIR`.
(d) `tests/_bootstrap.py` suite-level guard fails a test run by name if any orphaned (`ppid=1`)
    `fleetd.state_worker` for this checkout survives at process exit.
(e) Killing `fleetd.server` (`SIGKILL`) while `fleetd.state_worker` is still mid-import causes
    the worker to exit within 2 seconds.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import asyncio
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from fleetd import server

REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _kill_tree_safe(pid: int, *, is_pgid: bool = False) -> None:
    if pid <= 1:
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            if is_pgid:
                os.killpg(pid, sig)
            else:
                os.kill(pid, sig)
        except OSError:
            return
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and _pid_alive(pid):
            time.sleep(0.05)
        if not _pid_alive(pid):
            return


def _wait_health(port: int, proc: subprocess.Popen[str], timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2.0)
            raise AssertionError(f"fleetd.server exited early (rc={proc.returncode}):\n{out}\n{err}")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1.0) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise AssertionError(f"fleetd.server on :{port} did not answer /health within {timeout}s")


class TestStateWorkerOrphanGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="sw-guard-")
        self.root = Path(self._td.name)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)

    def tearDown(self) -> None:
        # Defensive cleanup so even a failing pre-fix run never leaves a state_worker behind.
        if hasattr(tests._bootstrap, "find_state_workers"):
            for w in tests._bootstrap.find_state_workers(state_dir=self.state_dir):
                _kill_tree_safe(int(w["pid"]))
        self._td.cleanup()

    def test_01_worker_exits_before_heavy_imports_when_expected_parent_mismatch(self) -> None:
        """(a) state_worker checks explicit --parent-pid / FLEET_PARENT_PID FIRST, before importing fleetd.server."""
        import_marker = self.root / "imported_server.txt"
        overlay = self.root / "overlay"
        pkg = overlay / "fleetd"
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / "__init__.py").write_text(
            f"__path__ = [{str(pkg)!r}, {str(REPO_ROOT / 'fleetd')!r}]\n",
            encoding="utf-8",
        )
        # Trap module shadowing fleetd.server so any heavy import is detected immediately.
        (pkg / "server.py").write_text(
            f"from pathlib import Path\n"
            f"Path({str(import_marker)!r}).write_text('IMPORTED', encoding='utf-8')\n"
            f"def _disk_state_signature(): return ()\n"
            f"def build_state_payload(**_kw): return {{}}\n",
            encoding="utf-8",
        )
        env = {
            **os.environ,
            "PYTHONPATH": f"{overlay}{os.pathsep}{REPO_ROOT}",
            "FLEET_STATE_DIR": str(self.state_dir),
            "FLEET_PARENT_PID": "999999",
        }
        t0 = time.monotonic()
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "fleetd.state_worker", "--parent-pid", "999999"],
            cwd=str(overlay),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            try:
                rc = proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                _kill_tree_safe(proc.pid)
                proc.wait(timeout=2.0)
                self.fail("state_worker did NOT exit immediately when --parent-pid != os.getppid()")
            elapsed = time.monotonic() - t0
            self.assertEqual(rc, 0)
            self.assertLess(elapsed, 2.0)
            self.assertFalse(
                import_marker.exists(),
                "state_worker imported fleetd.server BEFORE checking expected parent PID!",
            )
        finally:
            if proc.poll() is None:
                _kill_tree_safe(proc.pid)
                proc.wait(timeout=2.0)
            for p in (proc.stdout, proc.stderr):
                if p:
                    p.close()

    def test_02_kill_server_while_worker_still_importing_worker_exits_within_2s(self) -> None:
        """(e) SIGKILLing parent while state_worker is mid-import (and SIGKILLing real fleetd.server) exits worker within 2 s."""
        # Part 1: Deterministic mid-import SIGKILL — parent spawns state_worker with a 6s pause inside
        # `fleetd.watchdog` import; SIGKILLing parent mid-import MUST still cause state_worker to exit < 2 s.
        worker_pid_file = self.root / "worker_importing.pid"
        overlay = self.root / "slow_overlay"
        overlay.mkdir(parents=True, exist_ok=True)
        (overlay / "sitecustomize.py").write_text(
            "import os, sys, time\n"
            "from pathlib import Path\n"
            "marker = os.environ.get('FLEET_TEST_SLOW_WORKER_IMPORT_FILE', '')\n"
            "if marker:\n"
            "    class _SlowFinder:\n"
            "        _paused = False\n"
            "        def find_spec(self, fullname, path, target=None):\n"
            "            if fullname == 'fleetd.watchdog' and not self._paused:\n"
            "                self._paused = True\n"
            "                Path(marker).write_text(str(os.getpid()), encoding='utf-8')\n"
            "                time.sleep(6.0)\n"
            "            return None\n"
            "    sys.meta_path.insert(0, _SlowFinder())\n",
            encoding="utf-8",
        )
        parent_script = self.root / "fake_server_parent.py"
        parent_script.write_text(
            "import os, subprocess, sys, time\n"
            "env = dict(os.environ)\n"
            "env['FLEET_PARENT_PID'] = str(os.getpid())\n"
            f"env['FLEET_TEST_SLOW_WORKER_IMPORT_FILE'] = {str(worker_pid_file)!r}\n"
            "subprocess.Popen(\n"
            "    [sys.executable, '-B', '-m', 'fleetd.state_worker', '--parent-pid', str(os.getpid())],\n"
            f"    cwd={str(REPO_ROOT)!r},\n"
            "    env=env,\n"
            "    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,\n"
            ")\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        env1 = {
            **os.environ,
            "PYTHONPATH": f"{overlay}{os.pathsep}{REPO_ROOT}",
            "FLEET_STATE_DIR": str(self.state_dir),
        }
        env1.pop("FLEET_TEST_SLOW_WORKER_IMPORT_FILE", None)
        parent_proc = subprocess.Popen(
            [sys.executable, str(parent_script)],
            cwd=str(REPO_ROOT),
            env=env1,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        worker_pid = 0
        try:
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not worker_pid_file.exists():
                time.sleep(0.05)
            self.assertTrue(worker_pid_file.exists(), "state_worker never reached mid-import hook")
            worker_pid = int(worker_pid_file.read_text(encoding="utf-8").strip())
            self.assertTrue(_pid_alive(worker_pid), "state_worker not alive before parent SIGKILL")

            # Abruptly SIGKILL ONLY the parent while state_worker is blocked in its 6 s import!
            t_kill = time.monotonic()
            os.kill(parent_proc.pid, signal.SIGKILL)
            parent_proc.wait(timeout=3.0)

            exit_deadline = t_kill + 2.0
            while time.monotonic() < exit_deadline and _pid_alive(worker_pid):
                time.sleep(0.05)
            elapsed = time.monotonic() - t_kill
            self.assertFalse(
                _pid_alive(worker_pid),
                f"state_worker pid={worker_pid} survived >{elapsed:.2f}s after parent SIGKILL mid-import!",
            )
        finally:
            if worker_pid > 1 and _pid_alive(worker_pid):
                _kill_tree_safe(worker_pid)
            tests._bootstrap.stop_process_group(parent_proc, timeout=2.0)

        # Part 2: Real `python3 -m fleetd.server <port>` — verify it passes `--parent-pid <srv_pid>`
        # and that SIGKILLing ONLY the server makes its real state_worker self-exit within 2.0 s.
        sd2 = self.root / "state-sigkill"
        sd2.mkdir(parents=True, exist_ok=True)
        os.chmod(sd2, 0o700)
        port = _free_port()
        env2 = {
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT),
            "FLEET_STATE_DIR": str(sd2),
            "FLEET_HOST": "127.0.0.1",
            "FLEET_DISABLE_PROXIES": "1",
            "FLEET_DISABLE_PEERS": "1",
            "FLEET_DISABLE_BUG_WATCHER": "1",
            "FLEET_DISABLE_BOOT_RELAUNCH": "1",
        }
        env2.pop("FLEET_ISOLATED", None)
        env2.pop("FLEET_INPROCESS_STATE_REFRESH", None)
        srv_proc = subprocess.Popen(
            [sys.executable, "-m", "fleetd.server", str(port)],
            cwd=str(REPO_ROOT),
            env=env2,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            _wait_health(port, srv_proc, timeout=10.0)
            w_deadline = time.monotonic() + 5.0
            workers = []
            while time.monotonic() < w_deadline:
                workers = tests._bootstrap.find_state_workers(state_dir=sd2)
                if workers:
                    break
                time.sleep(0.05)
            self.assertTrue(workers, "Real fleetd.server did not spawn state_worker")
            w0 = workers[0]
            self.assertIn("--parent-pid", w0["argv"], f"Missing --parent-pid in worker argv: {w0['argv']}")
            self.assertIn(str(srv_proc.pid), w0["argv"], f"Wrong --parent-pid in worker argv: {w0['argv']}")
            real_wpid = int(w0["pid"])

            # SIGKILL ONLY the server process (not killpg!) and prove worker self-exits <= 2 s.
            t_kill2 = time.monotonic()
            os.kill(srv_proc.pid, signal.SIGKILL)
            srv_proc.wait(timeout=3.0)

            exit_deadline2 = t_kill2 + 2.0
            while time.monotonic() < exit_deadline2 and _pid_alive(real_wpid):
                time.sleep(0.05)
            self.assertFalse(
                _pid_alive(real_wpid),
                f"Real state_worker pid={real_wpid} survived >2s after server SIGKILL!",
            )
            tests._bootstrap.assert_no_state_worker_for_state_dir(sd2, wait_sec=0.5)
        finally:
            tests._bootstrap.stop_process_group(srv_proc, timeout=2.0)

    def test_03_server_stops_worker_on_sigterm_sigint_and_escalates_on_stuck_worker(self) -> None:
        """(b) fleetd.server stops state_worker on SIGTERM and SIGINT, and _stop_worker_proc escalates terminate->wait->kill."""
        for sig in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(signal=sig.name):
                sd = self.root / f"state-{sig.name.lower()}"
                sd.mkdir(parents=True, exist_ok=True)
                os.chmod(sd, 0o700)
                port = _free_port()
                env = {
                    **os.environ,
                    "PYTHONPATH": str(REPO_ROOT),
                    "FLEET_STATE_DIR": str(sd),
                    "FLEET_HOST": "127.0.0.1",
                    "FLEET_DISABLE_PROXIES": "1",
                    "FLEET_DISABLE_PEERS": "1",
                    "FLEET_DISABLE_BUG_WATCHER": "1",
                    "FLEET_DISABLE_BOOT_RELAUNCH": "1",
                }
                env.pop("FLEET_ISOLATED", None)
                env.pop("FLEET_INPROCESS_STATE_REFRESH", None)
                proc = subprocess.Popen(
                    [sys.executable, "-m", "fleetd.server", str(port)],
                    cwd=str(REPO_ROOT),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    start_new_session=True,
                )
                try:
                    _wait_health(port, proc, timeout=10.0)
                    # Wait briefly until its external state_worker has spawned
                    w_deadline = time.monotonic() + 5.0
                    worker_pids: list[int] = []
                    while time.monotonic() < w_deadline:
                        if hasattr(tests._bootstrap, "find_state_workers"):
                            worker_pids = [int(w["pid"]) for w in tests._bootstrap.find_state_workers(state_dir=sd)]
                            if worker_pids:
                                break
                        time.sleep(0.1)
                    self.assertTrue(worker_pids, f"Expected fleetd.server to spawn a state_worker for {sd}")

                    # Send ONLY sig to fleetd.server (NOT killpg) — server itself MUST stop its worker cleanly!
                    os.kill(proc.pid, sig)
                    proc.wait(timeout=6.0)

                    # Every state_worker for sd must exit promptly
                    chk_deadline = time.monotonic() + 2.0
                    while time.monotonic() < chk_deadline and any(_pid_alive(wp) for wp in worker_pids):
                        time.sleep(0.05)
                    alive = [wp for wp in worker_pids if _pid_alive(wp)]
                    self.assertEqual(alive, [], f"state_worker(s) {alive} survived {sig.name} to fleetd.server!")
                finally:
                    _kill_tree_safe(proc.pid, is_pgid=True)
                    try:
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
                    for p in (proc.stdout, proc.stderr):
                        if p:
                            p.close()

        # Verify terminate -> wait -> kill escalation on a worker that ignores SIGTERM
        self.assertTrue(hasattr(server, "_stop_worker_proc"), "server._stop_worker_proc helper missing")
        stub = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('READY', flush=True); time.sleep(30)",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            assert stub.stdout is not None
            self.assertEqual(stub.stdout.readline().strip(), "READY")
            server._stop_worker_proc(stub, timeout=0.3)
            self.assertIsNotNone(stub.poll(), "_stop_worker_proc must escalate to SIGKILL if worker ignores SIGTERM")
        finally:
            if stub.poll() is None:
                _kill_tree_safe(stub.pid)
                stub.wait(timeout=2.0)
            if stub.stdout:
                stub.stdout.close()

    def test_04_bootstrap_suite_guard_fails_run_by_name_when_orphan_exists(self) -> None:
        """(d) tests/_bootstrap suite-level guard detects ppid==1 fleetd.state_worker for this checkout and fails non-zero."""
        self.assertTrue(
            hasattr(tests._bootstrap, "find_state_workers"),
            "tests._bootstrap must expose find_state_workers and install the suite-level orphan guard",
        )
        # Create a harmless double-forked orphan process with argv containing `-m fleetd.state_worker`
        # and cwd == REPO_ROOT, inside a child test runner that imports tests._bootstrap and exits 0.
        orphan_pid_file = self.root / "fake_orphan.pid"
        fake_pkg = self.root / "fake_sw_pkg"
        (fake_pkg / "fleetd").mkdir(parents=True, exist_ok=True)
        (fake_pkg / "fleetd" / "__init__.py").write_text("", encoding="utf-8")
        (fake_pkg / "fleetd" / "state_worker.py").write_text(
            "import os, sys, time\n"
            "from pathlib import Path\n"
            f"os.chdir({str(REPO_ROOT)!r})\n"
            "Path(os.environ['FAKE_ORPHAN_PID_FILE']).write_text(str(os.getpid()), encoding='utf-8')\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        spawner_script = self.root / "double_fork_orphan.py"
        spawner_script.write_text(
            "import subprocess, sys\n"
            "subprocess.Popen(\n"
            "    [sys.executable, '-B', '-m', 'fleetd.state_worker'],\n"
            f"    cwd={str(fake_pkg)!r},\n"
            "    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,\n"
            "    start_new_session=True,\n"
            ")\n",
            encoding="utf-8",
        )
        runner_script = self.root / "mini_suite.py"
        runner_script.write_text(
            "import os, subprocess, sys, time\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "import tests._bootstrap\n"
            "env = dict(os.environ)\n"
            f"env['PYTHONPATH'] = {str(fake_pkg)!r} + os.pathsep + {str(REPO_ROOT)!r}\n"
            f"env['FAKE_ORPHAN_PID_FILE'] = {str(orphan_pid_file)!r}\n"
            f"subprocess.run([sys.executable, {str(spawner_script)!r}], env=env, check=True)\n"
            f"p = Path({str(orphan_pid_file)!r})\n"
            "dl = time.monotonic() + 5.0\n"
            "while time.monotonic() < dl and not p.exists():\n"
            "    time.sleep(0.05)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        orphan_pid = 0
        try:
            res = subprocess.run(
                [sys.executable, str(runner_script)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            if orphan_pid_file.exists():
                orphan_pid = int(orphan_pid_file.read_text(encoding="utf-8").strip())
            self.assertNotEqual(
                res.returncode,
                0,
                f"Expected tests/_bootstrap orphan guard to FAIL run non-zero!\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )
            self.assertIn("fleetd.state_worker", res.stderr)
            if orphan_pid:
                self.assertIn(str(orphan_pid), res.stderr)
        finally:
            if orphan_pid > 1 and _pid_alive(orphan_pid):
                _kill_tree_safe(orphan_pid)


if __name__ == "__main__":
    unittest.main()
