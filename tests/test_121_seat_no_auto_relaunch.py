"""Failing-first tests for Item (2): per-seat `no_auto_relaunch`, default ON for `chief-of-staff`.

Verifies:
1. Default ON for `chief-of-staff` (supervisor role) and default OFF for regular seats.
2. Per-seat toggle persisted atomically (0600) in `manifest.json` (+ `sessions/<name>.json` if present),
   surviving `pty_host` session-file rewrites, `relaunch_seat_in_place`, and `spawn_session`.
3. Ghost backstop honors `manifest.json` `no_auto_relaunch` even when `sessions/<name>.json` omits it.
4. `list_all_sessions` / `/api/state` / `sanitize_deck_state_payload` surface boolean `no_auto_relaunch`.
5. `POST /api/seats/{name}/no-auto-relaunch` (alias `/api/sessions/{name}/no-auto-relaunch`) + CLI
   `fleet seats no-auto-relaunch <name> [on|off|default|status] [--json]`, remote 428 passkey step-up,
   and agent refusal when trying to disable `no_auto_relaunch` on `chief-of-staff`.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import asyncio
import errno
import importlib.machinery
import importlib.util
import io
import json
import os
import stat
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

from fleetd import config, pins, server, spawner  # noqa: E402


def _load_bin_fleet():
    loader = importlib.machinery.SourceFileLoader("bin_fleet_mod_121", str(BIN_FLEET))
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


class SeatNoAutoRelaunchTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-no-auto-relaunch-")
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
        pins.reset_runtime_caches()
        self.cwd = str(self.root / "workspace")
        Path(self.cwd).mkdir(parents=True, exist_ok=True)
        self.sess_dir = self.state / "sessions"
        self.sess_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        pins.reset_runtime_caches()
        self._env_patch.stop()
        self._tmp.cleanup()

    def _write_seat(self, name: str, *, role: str = "worker", in_manifest: bool = True, **extra) -> Path:
        meta = {
            "name": name,
            "cli": "codex",
            "account": "codex",
            "role": role,
            "cwd": self.cwd,
            "tty": None,
            "host_pid": 81001,
            "child_pid": 81002,
            "state": "idle",
            "queue_len": 0,
            **extra,
        }
        p = self.sess_dir / f"{name}.json"
        p.write_text(json.dumps(meta), encoding="utf-8")
        if in_manifest:
            man_path = self.state / "manifest.json"
            cur = config.read_json(man_path, {"sessions": []}) or {"sessions": []}
            cur["sessions"] = [
                s for s in (cur.get("sessions") or []) if str(s.get("name") or "").lower() != name.lower()
            ]
            cur["sessions"].append(
                {
                    "name": name,
                    "cli": meta["cli"],
                    "account": meta["account"],
                    "role": role,
                    "cwd": self.cwd,
                    "status": "active",
                }
            )
            config.write_json_atomic(man_path, cur, mode=0o600)
        return p

    def test_01_defaults_on_for_chief_and_off_for_regular_seats(self) -> None:
        val_chief, src_chief = pins.seat_no_auto_relaunch({"name": "chief-of-staff", "role": "director"})
        self.assertTrue(val_chief)
        self.assertEqual(src_chief, "supervisor_default")

        val_sup, src_sup = pins.seat_no_auto_relaunch({"name": "lead-sup", "role": "supervisor"})
        self.assertTrue(val_sup)
        self.assertEqual(src_sup, "supervisor_default")

        val_worker, src_worker = pins.seat_no_auto_relaunch({"name": "worker-alpha", "role": "worker"})
        self.assertFalse(val_worker)
        self.assertEqual(src_worker, "")

    def test_02_persist_survives_pty_host_rewrite_and_blocks_ghost_backstop(self) -> None:
        sess_path = self._write_seat("worker-guard", host_pid=82100, child_pid=82101)
        res = pins.set_seat_no_auto_relaunch("worker-guard", True, state_dir=self.state)
        self.assertTrue(res["ok"])
        self.assertTrue(res["no_auto_relaunch"])
        self.assertEqual(res["source"], "no_auto_relaunch")

        # manifest.json keeps 0600 permissions
        mode = stat.S_IMODE(os.stat(self.state / "manifest.json").st_mode)
        self.assertEqual(mode, 0o600)

        # Simulate pty_host._record_meta() overwriting sessions/worker-guard.json WITHOUT no_auto_relaunch
        raw_meta = json.loads(sess_path.read_text(encoding="utf-8"))
        raw_meta.pop("no_auto_relaunch", None)
        sess_path.write_text(json.dumps(raw_meta), encoding="utf-8")

        # Ghost backstop MUST still see manifest.json's no_auto_relaunch=True and refuse to auto-relaunch!
        healthy_bin = self.root / "healthy-host"
        healthy_bin.write_bytes(b"ok")
        os.chmod(healthy_bin, 0o755)
        bsd_map = {
            82100: {"pid": 82100, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python"},
            82101: {"pid": 82101, "ppid": 82100, "uid": os.getuid(), "status": 2, "comm": "codex"},
        }
        relaunches: list[dict] = []
        notices: list[tuple[str, str]] = []
        with mock.patch.object(os, "kill", side_effect=lambda _p, _s: None):
            r1 = pins.sweep_fleet_pins(
                state_dir=self.state,
                target_coalitions={992001},
                list_pids_fn=lambda: [82100, 82101],
                coalition_fn=lambda _p: 992001,
                pidpath_fn=lambda p: (None, errno.ENOENT) if p == 82101 else (str(healthy_bin), 0),
                bsdinfo_fn=lambda p: bsd_map.get(p),
                argv_fn=lambda _p: ("", []),
                handle_ghost_backstop=True,
                relaunch_fn=lambda **kw: relaunches.append(kw) or {"ok": True},
                notify_fn=lambda to, m: notices.append((to, m)),
            )
        self.assertEqual(relaunches, [], "manifest.json no_auto_relaunch=True must block ghost auto-relaunch")
        self.assertIn("worker-guard", r1["ghost_seats"])

        # Now turn no_auto_relaunch OFF -> ghost backstop auto-relaunches cleanly!
        res_off = pins.set_seat_no_auto_relaunch("worker-guard", False, state_dir=self.state)
        self.assertFalse(res_off["no_auto_relaunch"])
        pins.reset_runtime_caches()
        with mock.patch.object(os, "kill", side_effect=lambda _p, _s: None):
            pins.sweep_fleet_pins(
                state_dir=self.state,
                target_coalitions={992001},
                list_pids_fn=lambda: [82100, 82101],
                coalition_fn=lambda _p: 992001,
                pidpath_fn=lambda p: (None, errno.ENOENT) if p == 82101 else (str(healthy_bin), 0),
                bsdinfo_fn=lambda p: bsd_map.get(p),
                argv_fn=lambda _p: ("", []),
                handle_ghost_backstop=True,
                relaunch_fn=lambda **kw: relaunches.append(kw) or {"ok": True},
                notify_fn=lambda to, m: notices.append((to, m)),
            )
        self.assertEqual(len(relaunches), 1)
        self.assertEqual(relaunches[0]["name"], "worker-guard")

    def test_03_spawn_preserves_flag_and_defaults_chief_on(self) -> None:
        tok = config.get_or_create_auth_token()
        # New chief-of-staff defaults no_auto_relaunch=True in manifest.json
        with mock.patch.object(spawner, "_preflight_target_account", return_value=None):
            spawner.spawn_session(
                name="chief-of-staff",
                cli="claude",
                account="claude-1",
                cwd=self.cwd,
                role="director",
                owner_token=tok,
                skip_iterm=True,
            )
            spawner.spawn_session(
                name="worker-pinned",
                cli="codex",
                account="codex",
                cwd=self.cwd,
                role="worker",
                no_auto_relaunch=True,
                owner_token=tok,
                skip_iterm=True,
            )
        man = config.read_json(self.state / "manifest.json", {}) or {}
        by_name = {s["name"]: s for s in (man.get("sessions") or [])}
        self.assertTrue(by_name["chief-of-staff"].get("no_auto_relaunch"))
        self.assertTrue(by_name["worker-pinned"].get("no_auto_relaunch"))

        # In-place relaunch params carry no_auto_relaunch forward
        self._write_seat("worker-pinned", in_manifest=False)
        dry = pins.relaunch_seat_in_place("worker-pinned", owner_token=tok, state_dir=self.state, dry_run=True)
        self.assertTrue(dry["params"].get("no_auto_relaunch"))

        # Chief reset to default (None) stays ON
        self._write_seat("chief-of-staff", role="director", in_manifest=False)
        pins.set_seat_no_auto_relaunch("chief-of-staff", False, state_dir=self.state)
        self.assertFalse(pins.get_seat_no_auto_relaunch("chief-of-staff", state_dir=self.state)["no_auto_relaunch"])
        r_def = pins.set_seat_no_auto_relaunch("chief-of-staff", None, state_dir=self.state)
        self.assertTrue(r_def["no_auto_relaunch"])
        self.assertEqual(r_def["source"], "supervisor_default")

        # Unknown seat raises ValueError
        with self.assertRaises(ValueError):
            pins.set_seat_no_auto_relaunch("no-such-seat", True, state_dir=self.state)

    def test_04_http_api_cli_remote_stepup_and_agent_write_refusal(self) -> None:
        self._write_seat("worker-api")
        self._write_seat("worker-self")
        self._write_seat("chief-of-staff", role="director")

        # Deck sanitization keeps boolean no_auto_relaunch intact
        san = server.sanitize_deck_state_payload(
            {
                "sessions": [
                    {"name": "chief-of-staff", "cli": "claude", "state": "idle", "no_auto_relaunch": True},
                    {"name": "worker-api", "cli": "codex", "state": "idle", "no_auto_relaunch": False},
                ]
            }
        )
        self.assertTrue(san["sessions"][0]["no_auto_relaunch"])
        self.assertFalse(san["sessions"][1]["no_auto_relaunch"])

        tailnet_host = "studio.tail00000.ts.net"
        origin = f"https://{tailnet_host}"

        async def _run() -> None:
            with mock.patch.object(
                server,
                "build_state_payload",
                return_value={"sessions": [], "briefs": [], "system": {}, "accounts": []},
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                tok = config.get_or_create_auth_token()
                base = f"http://127.0.0.1:{port}"
                hdrs = {"Authorization": f"Bearer {tok}"}
                try:
                    # 1. Owner toggle ON via /api/seats/{name}/no-auto-relaunch
                    st1, b1 = await asyncio.to_thread(
                        _http_post, f"{base}/api/seats/worker-api/no-auto-relaunch", {"enabled": True}, hdrs
                    )
                    self.assertEqual(st1, 200, msg=b1)
                    self.assertTrue(b1["no_auto_relaunch"])

                    # 2. Owner toggle OFF via alias /api/sessions/{name}/no-auto-relaunch
                    st2, b2 = await asyncio.to_thread(
                        _http_post, f"{base}/api/sessions/worker-api/no-auto-relaunch", {"enabled": False}, hdrs
                    )
                    self.assertEqual(st2, 200, msg=b2)
                    self.assertFalse(b2["no_auto_relaunch"])

                    # 3. Missing seat -> 404
                    st3, _ = await asyncio.to_thread(
                        _http_post, f"{base}/api/seats/unknown-seat/no-auto-relaunch", {"enabled": True}, hdrs
                    )
                    self.assertEqual(st3, 404)

                    # 4. EVERY agent-origin write (on, off, default) for ANY seat (worker, self, or chief) -> 403 & nothing changed!
                    for target_seat in ("worker-api", "worker-self", "chief-of-staff"):
                        before_state = pins.get_seat_no_auto_relaunch(target_seat, state_dir=self.state)["no_auto_relaunch"]
                        for payload in ({"enabled": True}, {"enabled": False}, {"enabled": None}):
                            st_ag, b_ag = await asyncio.to_thread(
                                _http_post,
                                f"{base}/api/seats/{target_seat}/no-auto-relaunch",
                                payload,
                                {**hdrs, "X-Fleet-Caller-Kind": "agent"},
                            )
                            self.assertEqual(
                                st_ag,
                                403,
                                msg=f"Agent write {payload} on {target_seat} must return 403, got {st_ag} {b_ag}",
                            )
                            after_state = pins.get_seat_no_auto_relaunch(target_seat, state_dir=self.state)["no_auto_relaunch"]
                            self.assertEqual(after_state, before_state)

                    # Even with spoofed Origin header on loopback, kernel-verified agent peer gets 403!
                    with mock.patch.object(
                        server,
                        "classify_loopback_peer",
                        return_value={"outcome": "agent", "kind": "unmanaged_cli", "label": "unmanaged claude session, project x, pid 8800", "reason": "peer process tree matches 'claude'"},
                    ):
                        st_k, b_k = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/seats/worker-self/no-auto-relaunch",
                            {"enabled": True},
                            {
                                "Origin": f"http://127.0.0.1:{port}",
                                "Sec-Fetch-Site": "same-origin",
                            },
                        )
                        self.assertEqual(st_k, 403, msg=b_k)
                        self.assertFalse(
                            pins.get_seat_no_auto_relaunch("worker-self", state_dir=self.state)["no_auto_relaunch"]
                        )

                        # Agent POST /api/sessions/spawn with explicit no_auto_relaunch=True -> 403!
                        st_sp, b_sp = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/sessions/spawn",
                            {
                                "name": "agent-spawned-optout",
                                "cli": "codex",
                                "cwd": self.cwd,
                                "no_auto_relaunch": True,
                            },
                            {**hdrs, "X-Fleet-Caller-Kind": "agent"},
                        )
                        self.assertEqual(st_sp, 403, msg=b_sp)

                    # 5. Remote Tailscale caller without passkey step-up -> 428
                    with (
                        mock.patch.object(server, "_active_https_dns", return_value=tailnet_host),
                        mock.patch.object(server, "is_tailscale_serve_process", return_value=(True, 1111, "/Applications/Tailscale.app")),
                        mock.patch.object(
                            server,
                            "verify_tailscale_serve_request",
                            return_value={"ok": True, "status": 200, "login": "owner@example.com", "device": {"stable_id": "nPHONE1"}},
                        ),
                        mock.patch.object(server, "has_registered_passkeys", return_value=True),
                        mock.patch.object(server, "check_passkey_rp_match", return_value={"matched": True, "has_keys": True}),
                    ):
                        st5, b5 = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/seats/worker-api/no-auto-relaunch",
                            {"enabled": True},
                            {
                                "Host": tailnet_host,
                                "Origin": origin,
                                "Sec-Fetch-Site": "same-origin",
                                "Tailscale-User-Login": "owner@example.com",
                                "X-Forwarded-For": "100.65.1.20",
                                "X-Forwarded-Proto": "https",
                            },
                        )
                        self.assertEqual(st5, 428, msg=b5)
                        self.assertEqual(b5.get("action"), "seat-no-auto-relaunch")

                    # 6. Non-agent owner CLI `fleet seats no-auto-relaunch worker-api on --json` succeeds via daemon
                    bf_mod = _load_bin_fleet()
                    out_buf = io.StringIO()
                    err_buf = io.StringIO()
                    with (
                        mock.patch.dict(
                            os.environ,
                            {"FLEET_NO_DAEMON": "", "FLEET_PORT": str(port), "FLEET_OWNER_TOKEN": tok},
                            clear=False,
                        ),
                        mock.patch.object(bf_mod, "is_agent_caller", return_value=(False, None)),
                        mock.patch.object(sys, "stdout", out_buf),
                        mock.patch.object(sys, "stderr", err_buf),
                        mock.patch.object(
                            sys,
                            "argv",
                            ["fleet", "seats", "no-auto-relaunch", "worker-api", "on", "--json"],
                        ),
                    ):
                        rc_on = await asyncio.to_thread(bf_mod.main)
                    self.assertEqual(rc_on, 0, msg=out_buf.getvalue() + err_buf.getvalue())
                    self.assertTrue(json.loads(out_buf.getvalue())["no_auto_relaunch"])

                    # 7. Agent CLI: `status` read stays OPEN (exit 0), while EVERY write (`on`/`off`/`default`)
                    #    on another seat OR on itself, AND `fleet spawn --no-auto-relaunch`, are REFUSED (exit 2)!
                    agent_env = dict(os.environ)
                    agent_env["PYTHONPATH"] = str(REPO_ROOT)
                    agent_env["FLEET_NO_DAEMON"] = ""
                    agent_env["FLEET_PORT"] = str(port)
                    agent_env["FLEET_OWNER_TOKEN"] = tok
                    agent_env["CLAUDECODE"] = "1"
                    agent_env["FLEET_SESSION_NAME"] = "worker-self"

                    r_st = await asyncio.to_thread(
                        subprocess.run,
                        [sys.executable, str(BIN_FLEET), "seats", "no-auto-relaunch", "worker-api", "status", "--json"],
                        capture_output=True,
                        text=True,
                        env=agent_env,
                        timeout=15,
                    )
                    self.assertEqual(r_st.returncode, 0, msg=r_st.stdout + r_st.stderr)
                    self.assertTrue(json.loads(r_st.stdout)["no_auto_relaunch"])

                    for target_seat in ("worker-api", "worker-self", "chief-of-staff"):
                        before_val = pins.get_seat_no_auto_relaunch(target_seat, state_dir=self.state)["no_auto_relaunch"]
                        for mode in ("on", "off", "default"):
                            r_ag = await asyncio.to_thread(
                                subprocess.run,
                                [sys.executable, str(BIN_FLEET), "seats", "no-auto-relaunch", target_seat, mode],
                                capture_output=True,
                                text=True,
                                env=agent_env,
                                timeout=15,
                            )
                            self.assertEqual(
                                r_ag.returncode,
                                2,
                                msg=f"Agent CLI {target_seat} {mode} must exit 2: {r_ag.stdout}\n{r_ag.stderr}",
                            )
                            self.assertEqual(
                                pins.get_seat_no_auto_relaunch(target_seat, state_dir=self.state)["no_auto_relaunch"],
                                before_val,
                            )

                    r_sp_ag = await asyncio.to_thread(
                        subprocess.run,
                        [
                            sys.executable,
                            str(BIN_FLEET),
                            "spawn",
                            "agent-optout",
                            "--cli",
                            "codex",
                            "--cwd",
                            self.cwd,
                            "--no-auto-relaunch",
                            "--dry-run",
                        ],
                        capture_output=True,
                        text=True,
                        env=agent_env,
                        timeout=15,
                    )
                    self.assertEqual(r_sp_ag.returncode, 2, msg=r_sp_ag.stdout + r_sp_ag.stderr)
                finally:
                    await srv.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
