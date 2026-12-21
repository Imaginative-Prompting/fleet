"""Failing-first tests for Item (3): `fleet seats relaunch <name>` + HTTP API
(`POST /api/seats/{name}/relaunch` and `/api/sessions/{name}/relaunch`),
reusing the ghost backstop's in-place relaunch path while keeping CLI, account,
role, cwd, model, effort, and session id, plus strict caller (WHO) and readiness (WHEN) gates.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import asyncio
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_FLEET = REPO_ROOT / "bin" / "fleet"

from fleetd import config, pins, server  # noqa: E402


def _load_bin_fleet():
    loader = importlib.machinery.SourceFileLoader("bin_fleet_mod_120", str(BIN_FLEET))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _http_post(url: str, body: dict, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    raw = json.dumps(body).encode("utf-8")
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=raw, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            txt = exc.read().decode("utf-8", errors="replace")
        finally:
            exc.close()
        try:
            data = json.loads(txt)
        except Exception:
            data = {"raw": txt}
        return exc.code, data


class SeatsRelaunchTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-seat-relaunch-")
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.state = self.root / "state"
        self.home.mkdir(parents=True, exist_ok=True)
        self.state.mkdir(parents=True, exist_ok=True)
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.home),
                "FLEET_STATE_DIR": str(self.state),
                "FLEET_ISOLATED": "1",
                "FLEET_NO_DAEMON": "1",
                "FLEET_TEST_ROOT": str(self.root),
            },
            clear=False,
        )
        self._env_patch.start()
        config.ensure_dirs()
        self.cwd = str(self.root / "workspace")
        Path(self.cwd).mkdir(parents=True, exist_ok=True)
        self.sess_dir = self.state / "sessions"
        self.sess_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()

    def _write_seat_meta(self, name: str, **overrides) -> Path:
        meta = {
            "name": name,
            "cli": "codex",
            "account": "codex-2",
            "role": "director",
            "cwd": self.cwd,
            "model": "gpt-5.4",
            "effort": "high",
            "session_id": "019d0000-1111-7222-8333-444444444444",
            "host_pid": 90001,
            "child_pid": 90002,
            "tty": None,
            "state": "idle",
            "queue_len": 0,
            "input_empty": True,
            "human_typing": False,
            **overrides,
        }
        p = self.sess_dir / f"{name}.json"
        p.write_text(json.dumps(meta), encoding="utf-8")
        return p

    def test_relaunch_seat_in_place_preserves_all_fields_from_ghost_backstop_path(self) -> None:
        self._write_seat_meta(
            "worker-alpha",
            cli="codex",
            account="codex-2",
            role="director",
            model="stale-meta-model",
            effort="medium",
            session_id="019d0000-aaaa-7bbb-8ccc-dddddddddddd",
        )
        captured: dict = {}

        def _fake_argv(pid: int) -> tuple[str, list[str]]:
            if pid == 90002:
                return (
                    "/opt/homebrew/bin/codex",
                    [
                        "/opt/homebrew/bin/codex",
                        "resume",
                        "019d0000-aaaa-7bbb-8ccc-dddddddddddd",
                        "-m",
                        "gpt-5.4-codex",
                        "-c",
                        'model_reasoning_effort="xhigh"',
                    ],
                )
            return ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.pty_host"])

        def _fake_relaunch(**kwargs):
            captured.update(kwargs)
            return {"ok": True, "name": kwargs["name"], "pid": 91000}

        res = pins.relaunch_seat_in_place(
            "worker-alpha",
            owner_token=config.get_or_create_auth_token(),
            state_dir=self.state,
            argv_fn=_fake_argv,
            relaunch_fn=_fake_relaunch,
            list_pids_fn=lambda: [90001, 90002],
            bsdinfo_fn=lambda p: {
                90001: {"pid": 90001, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python"},
                90002: {"pid": 90002, "ppid": 90001, "uid": os.getuid(), "status": 2, "comm": "codex"},
            }.get(p),
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["seat"], "worker-alpha")
        self.assertEqual(captured["name"], "worker-alpha")
        self.assertEqual(captured["migrate_from"], "worker-alpha")
        self.assertEqual(captured["cli"], "codex")
        self.assertEqual(captured["account"], "codex-2")
        self.assertEqual(captured["role"], "director")
        self.assertEqual(captured["cwd"], self.cwd)
        self.assertEqual(captured["model"], "gpt-5.4-codex")
        self.assertEqual(captured["effort"], "xhigh")
        self.assertEqual(captured["resume_id"], "019d0000-aaaa-7bbb-8ccc-dddddddddddd")
        self.assertTrue(captured["headless"])
        self.assertFalse(captured["confirm_remote_restart"])

    def test_relaunch_seat_in_place_falls_back_to_manifest_for_model_effort_and_tags(self) -> None:
        self._write_seat_meta(
            "worker-manifest",
            cli="claude",
            account="claude-2",
            role="director",
            model="",
            effort="",
            session_id="",
        )
        (self.state / "manifest.json").write_text(
            json.dumps(
                {
                    "sessions": [
                        {
                            "name": "worker-manifest",
                            "cli": "claude",
                            "account": "claude-2",
                            "role": "worker",
                            "cwd": self.cwd,
                            "model": "claude-opus-4-6",
                            "effort": "high",
                            "capability_tier": "opus",
                            "needs_tags": ["needs:research"],
                            "session_id": "stale-manifest-sid",
                            "launch_mode": "headless",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        captured: dict = {}

        def _fake_relaunch(**kwargs):
            captured.update(kwargs)
            return {"ok": True, "name": kwargs["name"]}

        with mock.patch(
            "fleetd.messaging.find_exact_session",
            return_value={
                "name": "worker-manifest",
                "cli": "claude",
                "account": "claude-2",
                "role": "worker",
                "cwd": self.cwd,
                "session_id": "live-current-sid-999",
                "tty": None,
            },
        ):
            res = pins.relaunch_seat_in_place(
                "worker-manifest",
                owner_token=config.get_or_create_auth_token(),
                state_dir=self.state,
                argv_fn=lambda _p: ("", []),
                relaunch_fn=_fake_relaunch,
                list_pids_fn=lambda: [],
            )
        self.assertTrue(res["ok"])
        self.assertEqual(captured["role"], "director")
        self.assertEqual(captured["model"], "claude-opus-4-6")
        self.assertEqual(captured["effort"], "high")
        self.assertEqual(captured["capability_tier"], "opus")
        self.assertEqual(captured["needs_tags"], ["needs:research"])
        self.assertEqual(captured["resume_id"], "live-current-sid-999")
        self.assertTrue(captured["headless"])

    def test_relaunch_seat_in_place_refuses_unknown_seat_and_bad_token(self) -> None:
        with self.assertRaises(ValueError):
            pins.relaunch_seat_in_place(
                "nonexistent-seat",
                owner_token=config.get_or_create_auth_token(),
                state_dir=self.state,
            )
        self._write_seat_meta("worker-beta")
        with self.assertRaises(PermissionError):
            pins.relaunch_seat_in_place(
                "worker-beta",
                owner_token="wrong-token",
                state_dir=self.state,
            )

    def test_when_refuses_busy_nonempty_input_and_nonhelper_children_and_supports_wait_idle_and_force(self) -> None:
        tok = config.get_or_create_auth_token()
        relaunches: list[dict] = []

        def _relaunch(**kw):
            relaunches.append(dict(kw))
            return {"ok": True, "name": kw["name"]}

        # 1. Working / mid-turn seat -> SeatBusyError (0 kills)
        p_busy = self._write_seat_meta("busy-seat", state="working")
        with self.assertRaises(pins.SeatBusyError) as ctx1:
            pins.relaunch_seat_in_place(
                "busy-seat", owner_token=tok, state_dir=self.state, relaunch_fn=_relaunch, list_pids_fn=lambda: []
            )
        self.assertIn("idle", str(ctx1.exception).lower())
        self.assertEqual(relaunches, [])

        # 2. Idle seat with non-empty input box -> SeatBusyError (0 kills)
        self._write_seat_meta("draft-seat", state="idle", input_empty=False)
        with self.assertRaises(pins.SeatBusyError) as ctx2:
            pins.relaunch_seat_in_place(
                "draft-seat", owner_token=tok, state_dir=self.state, relaunch_fn=_relaunch, list_pids_fn=lambda: []
            )
        self.assertIn("input", str(ctx2.exception).lower())
        self.assertEqual(relaunches, [])

        # 3. Idle seat with non-helper child process (e.g. gpu.py) -> SeatBusyError (0 kills)
        self._write_seat_meta("child-seat", state="idle", input_empty=True, host_pid=93001, child_pid=93002)
        bsd_child = {
            93001: {"pid": 93001, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python"},
            93002: {"pid": 93002, "ppid": 93001, "uid": os.getuid(), "status": 2, "comm": "codex"},
            93003: {"pid": 93003, "ppid": 93002, "uid": os.getuid(), "status": 2, "comm": "Python"},
        }
        argv_child = {
            93001: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.pty_host"]),
            93002: ("/opt/homebrew/bin/codex", ["codex"]),
            93003: ("/opt/homebrew/bin/python3", ["python3", "tools/gpu.py", "run"]),
        }
        with self.assertRaises(pins.SeatBusyError) as ctx3:
            pins.relaunch_seat_in_place(
                "child-seat",
                owner_token=tok,
                state_dir=self.state,
                relaunch_fn=_relaunch,
                list_pids_fn=lambda: [93001, 93002, 93003],
                bsdinfo_fn=lambda p: bsd_child.get(p),
                argv_fn=lambda p: argv_child.get(p, ("", [])),
            )
        self.assertIn("child", str(ctx3.exception).lower())
        self.assertEqual(relaunches, [])

        # Helper-only child (fleetd.mcp_server) IS allowed!
        argv_helper = dict(argv_child)
        argv_helper[93003] = ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.mcp_server"])
        res_ok = pins.relaunch_seat_in_place(
            "child-seat",
            owner_token=tok,
            state_dir=self.state,
            relaunch_fn=_relaunch,
            list_pids_fn=lambda: [93001, 93002, 93003],
            bsdinfo_fn=lambda p: bsd_child.get(p),
            argv_fn=lambda p: argv_helper.get(p, ("", [])),
        )
        self.assertTrue(res_ok["ok"])
        self.assertEqual(len(relaunches), 1)

        # 4. --wait-idle waits while busy and succeeds as soon as seat turns idle with empty input!
        polls = {"n": 0}

        def _fake_sleep(_sec: float) -> None:
            polls["n"] += 1
            if polls["n"] >= 2:
                d = json.loads(p_busy.read_text(encoding="utf-8"))
                d["state"] = "idle"
                d["input_empty"] = True
                p_busy.write_text(json.dumps(d), encoding="utf-8")

        res_waited = pins.relaunch_seat_in_place(
            "busy-seat",
            owner_token=tok,
            state_dir=self.state,
            wait_idle_sec=5.0,
            poll_interval_sec=0.01,
            sleep_fn=_fake_sleep,
            relaunch_fn=_relaunch,
            list_pids_fn=lambda: [],
        )
        self.assertTrue(res_waited["ok"])
        self.assertGreaterEqual(polls["n"], 2)
        self.assertEqual(len(relaunches), 2)

        # 5. force=True overrides busy check
        self._write_seat_meta("still-busy", state="working", input_empty=False)
        res_force = pins.relaunch_seat_in_place(
            "still-busy",
            owner_token=tok,
            state_dir=self.state,
            force=True,
            relaunch_fn=_relaunch,
            list_pids_fn=lambda: [],
        )
        self.assertTrue(res_force["ok"])
        self.assertEqual(len(relaunches), 3)

    def test_http_api_who_and_when_gates_and_cli(self) -> None:
        self._write_seat_meta(
            "worker-gamma",
            cli="claude",
            account="claude-2",
            role="worker",
            model="claude-opus-4-6",
            effort="high",
            session_id="11111111-2222-3333-4444-555555555555",
            state="idle",
            input_empty=True,
        )
        self._write_seat_meta(
            "worker-busy",
            cli="claude",
            account="claude-2",
            role="worker",
            state="working",
            input_empty=True,
        )
        self._write_seat_meta(
            "worker-busy-cli",
            cli="claude",
            account="claude-2",
            role="worker",
            state="working",
            input_empty=True,
        )
        relaunch_calls: list[dict] = []

        def _fake_spawn(**kw):
            relaunch_calls.append(dict(kw))
            return {"ok": True, "name": kw["name"]}

        async def _run() -> None:
            with (
                mock.patch.object(server, "build_state_payload", return_value={"sessions": [], "briefs": [], "system": {}, "accounts": []}),
                mock.patch.object(pins, "list_all_pids", return_value=[]),
                mock.patch("fleetd.spawner.spawn_session", side_effect=_fake_spawn),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                tok = config.get_or_create_auth_token()
                base = f"http://127.0.0.1:{port}"
                hdrs = {"Authorization": f"Bearer {tok}"}

                try:
                    # (A) WHO: Agent-origin request via header, body, OR kernel loopback peer -> 403, ZERO kills!
                    for extra_hdrs, body in (
                        ({**hdrs, "X-Fleet-Caller-Kind": "agent"}, {}),
                        (hdrs, {"caller_kind": "agent"}),
                        (hdrs, {"sender_cwd": self.cwd}),
                        ({**hdrs, "X-Fleet-Caller-Kind": "agent"}, {"dry_run": True}),
                        ({**hdrs, "X-Fleet-Caller-Kind": "agent"}, {"force": True, "confirm_force": True}),
                    ):
                        st_a, b_a = await asyncio.to_thread(
                            _http_post, f"{base}/api/seats/worker-gamma/relaunch", body, extra_hdrs
                        )
                        self.assertEqual(st_a, 403, msg=f"Agent caller must get 403: {b_a}")
                        self.assertIn("owner", str(b_a.get("error") or "").lower())

                    # Even with spoofed Origin header on loopback, kernel-verified agent peer gets 403!
                    with mock.patch.object(
                        server,
                        "classify_loopback_peer",
                        return_value={"outcome": "agent", "kind": "unmanaged_cli", "label": "unmanaged claude session, project x, pid 8800", "reason": "peer process tree matches 'claude'"},
                    ):
                        st_k, b_k = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/seats/worker-gamma/relaunch",
                            {},
                            {
                                "Origin": f"http://127.0.0.1:{port}",
                                "Sec-Fetch-Site": "same-origin",
                            },
                        )
                        self.assertEqual(st_k, 403, msg=b_k)
                        self.assertIn("owner", str(b_k.get("error") or "").lower())

                    self.assertEqual(relaunch_calls, [], "No refused agent request may kill/relaunch any seat")

                    # (B) WHEN: Busy seat returns 409 with structured detail fields and ZERO kills!
                    st_busy, b_busy = await asyncio.to_thread(
                        _http_post, f"{base}/api/seats/worker-busy/relaunch", {}, hdrs
                    )
                    self.assertEqual(st_busy, 409, msg=b_busy)
                    self.assertTrue(b_busy.get("busy"))
                    self.assertIn("idle", str(b_busy.get("reason") or b_busy.get("error") or "").lower())
                    det = b_busy.get("detail") or {}
                    for key in ("state", "queue_len", "human_typing", "input_empty", "blocking_children"):
                        self.assertIn(key, det, f"409 busy detail must preserve {key}: {det}")
                    self.assertEqual(det["state"], "working")
                    self.assertEqual(relaunch_calls, [])

                    # (B) WHEN: wait_idle timeout on busy seat still returns 409 and ZERO kills!
                    st_wt, b_wt = await asyncio.to_thread(
                        _http_post, f"{base}/api/seats/worker-busy/relaunch", {"wait_idle": 0.05}, hdrs
                    )
                    self.assertEqual(st_wt, 409, msg=b_wt)
                    self.assertTrue(b_wt.get("busy"))
                    self.assertEqual(relaunch_calls, [])

                    # (B) WHEN: Non-Deck non-human-TTY caller trying force=True -> 403!
                    st_nf, b_nf = await asyncio.to_thread(
                        _http_post,
                        f"{base}/api/seats/worker-busy/relaunch",
                        {"force": True, "confirm_force": True},
                        hdrs,
                    )
                    self.assertEqual(st_nf, 403, msg=b_nf)
                    self.assertEqual(b_nf.get("reason"), "force_owner_required")
                    self.assertEqual(relaunch_calls, [])

                    # (B) WHEN: Deck force without confirm_force -> 409 confirm_required; with confirm_force -> 200!
                    deck_hdrs = {
                        "Origin": f"http://127.0.0.1:{port}",
                        "Sec-Fetch-Site": "same-origin",
                    }
                    st_nc, b_nc = await asyncio.to_thread(
                        _http_post, f"{base}/api/seats/worker-busy/relaunch", {"force": True}, deck_hdrs
                    )
                    self.assertEqual(st_nc, 409, msg=b_nc)
                    self.assertTrue(b_nc.get("confirm_required"))
                    self.assertEqual(relaunch_calls, [])

                    st_fc, b_fc = await asyncio.to_thread(
                        _http_post,
                        f"{base}/api/seats/worker-busy/relaunch",
                        {"force": True, "confirm_force": True},
                        deck_hdrs,
                    )
                    self.assertEqual(st_fc, 200, msg=b_fc)
                    self.assertEqual(len(relaunch_calls), 1)

                    # Allowed Fleet non-agent caller on idle seat -> 200 via /api/seats and alias /api/sessions
                    st1, b1 = await asyncio.to_thread(
                        _http_post, f"{base}/api/seats/worker-gamma/relaunch", {}, hdrs
                    )
                    self.assertEqual(st1, 200, msg=b1)
                    self.assertEqual(b1["seat"], "worker-gamma")

                    st2, b2 = await asyncio.to_thread(
                        _http_post, f"{base}/api/sessions/worker-gamma/relaunch", {"dry_run": True}, hdrs
                    )
                    self.assertEqual(st2, 200, msg=b2)

                    # Missing seat -> 404
                    st3, _ = await asyncio.to_thread(
                        _http_post, f"{base}/api/seats/missing-seat/relaunch", {}, hdrs
                    )
                    self.assertEqual(st3, 404)

                    # CLI from agent seat (real is_agent_caller / CLAUDECODE=1) -> refused exit 2, ZERO kills!
                    before_cli = len(relaunch_calls)
                    agent_env = dict(os.environ)
                    agent_env["PYTHONPATH"] = str(REPO_ROOT)
                    agent_env["FLEET_NO_DAEMON"] = ""
                    agent_env["FLEET_PORT"] = str(port)
                    agent_env["FLEET_OWNER_TOKEN"] = tok
                    agent_env["CLAUDECODE"] = "1"
                    r_ag = await asyncio.to_thread(
                        subprocess.run,
                        [sys.executable, str(BIN_FLEET), "seats", "relaunch", "worker-gamma", "--json"],
                        capture_output=True,
                        text=True,
                        env=agent_env,
                        timeout=15,
                    )
                    self.assertEqual(r_ag.returncode, 2, msg=r_ag.stdout + r_ag.stderr)
                    self.assertIn("owner", r_ag.stderr.lower())
                    self.assertEqual(len(relaunch_calls), before_cli)

                    # CLI --force WITHOUT a human TTY (even when not an agent) -> refused exit 2!
                    bf_mod = _load_bin_fleet()
                    fake_stdin = io.StringIO("")
                    fake_stdout = io.StringIO()
                    fake_stderr = io.StringIO()
                    with (
                        mock.patch.object(bf_mod, "is_agent_caller", return_value=(False, None)),
                        mock.patch.object(sys, "stdin", fake_stdin),
                        mock.patch.object(sys, "stdout", fake_stdout),
                        mock.patch.object(sys, "stderr", fake_stderr),
                        mock.patch.object(sys, "argv", ["fleet", "seats", "relaunch", "worker-busy", "--force"]),
                    ):
                        with self.assertRaises(SystemExit) as se:
                            bf_mod.main()
                        self.assertEqual(se.exception.code, 2)
                    self.assertIn("TTY", fake_stderr.getvalue())

                    # CLI from verified human TTY (non-agent + isatty=True) -> succeeds via daemon!
                    class _FakeTTY(io.StringIO):
                        def isatty(self) -> bool:
                            return True

                    tty_in = _FakeTTY("")
                    tty_out = _FakeTTY()
                    tty_err = io.StringIO()
                    with (
                        mock.patch.dict(
                            os.environ,
                            {"FLEET_NO_DAEMON": "", "FLEET_PORT": str(port), "FLEET_OWNER_TOKEN": tok},
                            clear=False,
                        ),
                        mock.patch.object(bf_mod, "is_agent_caller", return_value=(False, None)),
                        mock.patch.object(sys, "stdin", tty_in),
                        mock.patch.object(sys, "stdout", tty_out),
                        mock.patch.object(sys, "stderr", tty_err),
                        mock.patch.object(
                            sys,
                            "argv",
                            ["fleet", "seats", "relaunch", "worker-busy-cli", "--force", "--json"],
                        ),
                    ):
                        rc_tty = await asyncio.to_thread(bf_mod.main)
                    self.assertEqual(rc_tty, 0, msg=tty_out.getvalue() + tty_err.getvalue())
                    self.assertTrue(json.loads(tty_out.getvalue())["ok"])
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_remote_relaunch_requires_passkey_stepup(self) -> None:
        self._write_seat_meta("worker-remote")
        tailnet_host = "studio.tail00000.ts.net"
        origin = f"https://{tailnet_host}"

        async def _run() -> None:
            with (
                mock.patch.object(server, "build_state_payload", return_value={"sessions": [], "briefs": [], "system": {}, "accounts": []}),
                mock.patch.object(server, "_active_https_dns", return_value=tailnet_host),
                mock.patch.object(server, "is_tailscale_serve_process", return_value=(True, 1111, "/Applications/Tailscale.app")),
                mock.patch.object(
                    server,
                    "verify_tailscale_serve_request",
                    return_value={"ok": True, "status": 200, "login": "owner@example.com", "device": {"stable_id": "nPHONE1"}},
                ),
                mock.patch.object(server, "has_registered_passkeys", return_value=True),
                mock.patch.object(server, "check_passkey_rp_match", return_value={"matched": True, "has_keys": True}),
                mock.patch.object(pins, "relaunch_seat_in_place") as m_relaunch,
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                base = f"http://127.0.0.1:{port}"
                try:
                    st, body = await asyncio.to_thread(
                        _http_post,
                        f"{base}/api/seats/worker-remote/relaunch",
                        {},
                        {
                            "Host": tailnet_host,
                            "Origin": origin,
                            "Sec-Fetch-Site": "same-origin",
                            "Tailscale-User-Login": "owner@example.com",
                            "X-Forwarded-For": "100.65.1.20",
                            "X-Forwarded-Proto": "https",
                        },
                    )
                    self.assertEqual(st, 428, msg=body)
                    self.assertTrue(body.get("passkey_required"))
                    self.assertEqual(body.get("action"), "relaunch-seat")
                    m_relaunch.assert_not_called()
                finally:
                    await srv.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
