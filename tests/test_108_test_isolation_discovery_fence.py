"""Failing-first regression test for test-mode discovery fence, socket fence, and caller identity.

Proves that under the shared test bootstrap (`tests._bootstrap`):
1. `mcp_server._caller_identity()` returns a fixed test caller name (never walking ppid/live sessions).
2. Live-session discovery (Claude profile scan, Codex/AGY open-file discovery, and socket paths)
   reads ONLY from roots inside `FLEET_TEST_ROOT`.
3. With a real-looking live Claude session + listening AF_UNIX socket present ONLY outside `FLEET_TEST_ROOT`,
   `approve_proposal` and `send_message` to that session reach nothing and NEVER call `socket.connect`
   on any path outside `FLEET_TEST_ROOT`.
4. Test-local sessions strictly inside `FLEET_TEST_ROOT` continue working normally.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
import tests._bootstrap  # noqa: E402,F401


class TestIsolationDiscoveryFence(unittest.TestCase):
    def setUp(self) -> None:
        # Import the shared test bootstrap (fails before bootstrap exists!)
        import tests._bootstrap as _bootstrap

        self._bootstrap = _bootstrap
        self._test_root = _bootstrap.TEST_ROOT
        self._td = tempfile.TemporaryDirectory(prefix="fence-")
        self._state_dir = Path(self._td.name) / "state"
        self._state_dir.mkdir(parents=True, exist_ok=True)
        self._prev_env = {
            k: os.environ.get(k)
            for k in (
                "FLEET_STATE_DIR",
                "FLEET_SESSION_NAME",
                "FLEET_ISOLATED",
                "FLEET_DISABLE_LIVE_DISCOVERY",
            )
        }
        os.environ["FLEET_STATE_DIR"] = str(self._state_dir)
        os.environ.pop("FLEET_SESSION_NAME", None)
        os.environ.pop("FLEET_ISOLATED", None)
        os.environ.pop("FLEET_DISABLE_LIVE_DISCOVERY", None)

        # Explicitly create a directory OUTSIDE FLEET_TEST_ROOT to simulate real ~/.claude & live sockets
        self._outside_dir = Path(tempfile.mkdtemp(prefix="ext-live-", dir="/tmp")).resolve()
        self.assertFalse(
            str(self._outside_dir).startswith(os.path.realpath(str(self._test_root)) + os.sep),
            "Test setup bug: _outside_dir must be strictly outside FLEET_TEST_ROOT",
        )
        self._server_socks: list[socket.socket] = []

    def tearDown(self) -> None:
        for s in self._server_socks:
            try:
                s.close()
            except OSError:
                pass
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._td.cleanup()
        shutil.rmtree(self._outside_dir, ignore_errors=True)

    def _start_uds_listener(self, sock_path: Path, received: list[bytes]) -> socket.socket:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(4)
        srv.settimeout(0.2)
        self._server_socks.append(srv)

        def _accept_loop() -> None:
            while True:
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(0.5)
                    data = conn.recv(8192)
                    received.append(data)
                    conn.sendall(b'{"ok": true}\n')
                except OSError:
                    pass
                finally:
                    conn.close()

        t = threading.Thread(target=_accept_loop, daemon=True)
        t.start()
        return srv

    def _seed_claude_session(self, profile_dir: Path, name: str, sock_path: Path) -> None:
        sdir = profile_dir / "sessions"
        sdir.mkdir(parents=True, exist_ok=True)
        pid = os.getpid()
        digest = hashlib.sha256(str(sock_path).lower().encode("utf-8")).hexdigest()
        (sdir / f"{pid}.{digest}.key").write_text(json.dumps({"peerToken": "tok-peer-secret"}), encoding="utf-8")
        (sdir / f"{pid}.json").write_text(
            json.dumps(
                {
                    "pid": pid,
                    "sessionId": "11111111-2222-3333-4444-555555555555",
                    "name": name,
                    "cwd": str(profile_dir),
                    "status": "idle",
                    "messagingSocketPath": str(sock_path),
                }
            ),
            encoding="utf-8",
        )

    def test_outside_live_session_is_never_discovered_or_connected_to(self) -> None:
        from fleetd import config, mcp_server, messaging, spawner

        # 1. _caller_identity returns fixed test name under bootstrap (never walks ppid / live sessions)
        self.assertEqual(mcp_server._caller_identity(), os.environ["FLEET_TEST_CALLER"])

        # 2. Seed a real-looking live Claude session + real listening UDS socket OUTSIDE TEST_ROOT
        ext_profile = self._outside_dir / "claude-ext"
        ext_sock = self._outside_dir / "live-ext.sock"
        ext_received: list[bytes] = []
        self._start_uds_listener(ext_sock, ext_received)
        self._seed_claude_session(ext_profile, "demo-lead-real", ext_sock)

        # Even if accounts.json explicitly points at the external Claude profile, test fence must exclude it!
        config.save_accounts(
            [
                {
                    "id": "claude-1",
                    "label": "External Real",
                    "cli": "claude",
                    "config_dir": str(ext_profile),
                    "is_default": True,
                    "enabled": True,
                }
            ]
        )

        # Record EVERY socket.connect() call in this process
        connected_unix_paths: list[str] = []
        real_connect = socket.socket.connect

        def _spy_connect(sock_self: socket.socket, address) -> None:
            if sock_self.family == socket.AF_UNIX and isinstance(address, (str, bytes)):
                connected_unix_paths.append(address.decode("utf-8", errors="replace") if isinstance(address, bytes) else address)
            return real_connect(sock_self, address)

        real_test_root = os.path.realpath(str(self._test_root))

        with mock.patch.object(socket.socket, "connect", _spy_connect):
            # Discovery must NOT see the external Claude session
            discovered = messaging._discover_claude_sessions()
            self.assertEqual(discovered, [], f"External Claude session leaked into discovery: {discovered}")
            self.assertIsNone(messaging.find_session("demo-lead-real"))

            # send_message to the external live session name must fail with not-found and touch 0 external sockets
            with self.assertRaises(ValueError):
                messaging.send_message("demo-lead-real", "hello from test", sender="owner")

            # propose_spawn + approve_proposal with requested_by = external live session must NOT message it
            tok = config.get_or_create_auth_token()
            prop = spawner.propose_spawn(
                requested_by="demo-lead-real",
                reason="regression test",
                items=[
                    {
                        "name": "fake-worker-1",
                        "cli": "claude",
                        "cwd": str(self._state_dir),
                        "prompt": "noop",
                    }
                ],
            )
            with mock.patch.object(
                spawner,
                "spawn_session",
                return_value={"ok": True, "name": "fake-worker-1", "cli": "claude", "account": "claude-1"},
            ):
                spawner.approve_proposal(prop["id"], owner_token=tok, skip_iterm=True)

            # Direct low-level socket helpers MUST also refuse any socket outside TEST_ROOT before connect()!
            with self.assertRaises(PermissionError):
                messaging._sock_call(ext_sock, {"op": "status"})
            with self.assertRaises(PermissionError):
                messaging._send_claude_uds(str(ext_sock), "tok-peer-secret", "sid", "msg", "owner")

        self.assertEqual(ext_received, [], f"External UDS listener received unexpected message: {ext_received}")
        outside_connects = [
            p for p in connected_unix_paths if not os.path.realpath(p).startswith(real_test_root + os.sep)
        ]
        self.assertEqual(outside_connects, [], f"Socket connect attempted outside TEST_ROOT: {outside_connects}")

    def test_codex_and_agy_discovery_ignore_paths_outside_test_root(self) -> None:
        from fleetd import messaging

        # Create real-looking Codex rollout and AGY presence lock OUTSIDE TEST_ROOT
        ext_codex_rollout = (
            self._outside_dir
            / ".codex"
            / "sessions"
            / "2026"
            / "12"
            / "18"
            / "rollout-2026-12-18-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.jsonl"
        )
        ext_codex_rollout.parent.mkdir(parents=True, exist_ok=True)
        ext_codex_rollout.write_text('{"type":"event_msg"}\n', encoding="utf-8")

        ext_agy_lock = self._outside_dir / ".gemini" / "antigravity-cli" / "presence" / "12345678-1234-1234-1234-123456789abc.lock"
        ext_agy_lock.parent.mkdir(parents=True, exist_ok=True)
        ext_agy_lock.write_text("", encoding="utf-8")

        lsof_out = f"p9001\nn{ext_codex_rollout}\np9002\nn{ext_agy_lock}\n"
        messaging._OPEN_CLI_SESS_CACHE.update({"key": None, "at": 0.0, "data": {}})
        with mock.patch.object(messaging.subprocess, "run", return_value=mock.Mock(stdout=lsof_out, returncode=0)):
            found = messaging._discover_open_cli_sessions(
                [("codex-seat", "codex", [9001]), ("agy-seat", "agy", [9002])]
            )
        self.assertEqual(found, {}, f"External Codex/AGY files leaked into discovery: {found}")

    def test_inside_test_root_claude_session_still_works(self) -> None:
        from fleetd import config, messaging

        # A Claude session strictly INSIDE FLEET_TEST_ROOT works normally!
        in_profile = Path(self._td.name) / "claude-local"
        in_sock = Path(self._td.name) / "local-uds.sock"
        in_received: list[bytes] = []
        self._start_uds_listener(in_sock, in_received)
        self._seed_claude_session(in_profile, "inside-seat", in_sock)

        config.save_accounts(
            [
                {
                    "id": "claude-1",
                    "label": "Local Test",
                    "cli": "claude",
                    "config_dir": str(in_profile),
                    "is_default": True,
                    "enabled": True,
                }
            ]
        )
        found = messaging.find_session("inside-seat")
        self.assertIsNotNone(found)
        res = messaging.send_message("inside-seat", "hello inside", sender="owner")
        self.assertEqual(res.get("delivered_via"), "claude-uds")
        self.assertEqual(len(in_received), 1)
        self.assertIn(b"hello inside", in_received[0])

    def test_every_test_module_imports_bootstrap_before_fleetd(self) -> None:
        import ast

        tests_dir = REPO_ROOT / "tests"
        missing: list[str] = []
        late: list[str] = []
        for p in sorted(tests_dir.glob("test_*.py")):
            tree = ast.parse(p.read_text(encoding="utf-8"))
            boot_line: int | None = None
            first_fleetd_line: int | None = None
            for stmt in tree.body:
                if isinstance(stmt, ast.Import):
                    for alias in stmt.names:
                        if alias.name == "tests._bootstrap" and boot_line is None:
                            boot_line = stmt.lineno
                        if (alias.name == "fleetd" or alias.name.startswith("fleetd.")) and first_fleetd_line is None:
                            first_fleetd_line = stmt.lineno
                elif isinstance(stmt, ast.ImportFrom):
                    mod = stmt.module or ""
                    if (mod == "tests" and any(a.name == "_bootstrap" for a in stmt.names)) or mod == "tests._bootstrap":
                        if boot_line is None:
                            boot_line = stmt.lineno
                    if (mod == "fleetd" or mod.startswith("fleetd.")) and first_fleetd_line is None:
                        first_fleetd_line = stmt.lineno
            if boot_line is None:
                missing.append(p.name)
            elif first_fleetd_line is not None and boot_line > first_fleetd_line:
                late.append(p.name)
        self.assertEqual(missing, [], f"Test files missing tests._bootstrap import: {missing}")
        self.assertEqual(late, [], f"Test files importing fleetd before tests._bootstrap: {late}")


if __name__ == "__main__":
    unittest.main()
