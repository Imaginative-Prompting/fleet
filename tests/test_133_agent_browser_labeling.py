"""Failing-first design tests for Reload 7.3: kernel process check & peer labeling for agent browsers.

Tests the contract in `docs/reload-73-browser-agent-labeling.md`:
1. A simulated orphaned seat (unmanaged AI CLI process) reaching `chief-of-staff` (or a named seat)
   through a loopback browser (`Origin` + `Sec-Fetch-Site`) succeeds (200) and arrives as a LABELED
   peer message (`sender == "unmanaged <cli> session, project <basename>, pid <n>"`), NEVER bare as
   owner and NEVER recorded in `owner_sends.json`.
2. A managed-seat browser's owner `/send` arrives labeled with the managed seat's name, and Fleet's
   own `agent_browser` (Chrome for Testing under launchd) arrives labeled `"agent-browser (pid <n>)"`.
3. Every owner-only route refuses agent browsers with 403 even with `Origin` + `Sec-Fetch-Site`:
   - `GET /api/sessions/<name>/messages` and `/messages/events`
   - `GET /api/fs/list` and `/api/fs/thumb`
   - `POST /api/sessions/<name>/send-files`
   - `POST /api/briefs/<id>/resolve` (claiming owner)
4. Direct non-browser agent `/send` claiming owner still gets `403 owner_sender_spoof`.
5. The owner's own loopback browser (Safari / Google Chrome / Arc under launchd) and remote Tailscale
   Serve owner remain 100% unchanged (200 on `/messages`, bare `"owner"` `/send`, recorded in `owner_sends`).
"""
from __future__ import annotations

import tests._bootstrap  # noqa: F401 - must be imported before fleetd.*

import asyncio
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from fleetd import briefs, config, owner, security, server, spawner


def _http_req(
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if raw is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=raw, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            ctype = str(resp.headers.get("Content-Type") or "")
            if "application/json" in ctype:
                return resp.status, json.loads(resp.read().decode("utf-8"))
            return resp.status, {"raw": resp.read(256).decode("utf-8", errors="replace")}
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, {"raw": text}


class TestAgentBrowserLabelingDesign(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-r73-design-")
        self.root = Path(self._td.name)
        self.sd = self.root / "state"
        self.sd.mkdir(parents=True, exist_ok=True)
        os.chmod(self.sd, 0o700)
        self.claude_home = self.root / "claude-home"
        self.claude_home.mkdir(parents=True, exist_ok=True)
        self.work_dir = self.root / "allowroot"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        (self.work_dir / "note.txt").write_text("owner doc\n", encoding="utf-8")

        self._orig_env = {
            k: os.environ.get(k)
            for k in (
                "FLEET_STATE_DIR",
                "FLEET_ISOLATED",
                "FLEET_DISABLE_LIVE_DISCOVERY",
                "FLEET_INPROCESS_STATE_REFRESH",
            )
        }
        os.environ["FLEET_STATE_DIR"] = str(self.sd)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_DISABLE_LIVE_DISCOVERY"] = "1"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
        config.ensure_dirs()
        self.tok = config.get_or_create_auth_token()

        self.sid = "73222222-2222-3333-4444-555555555555"
        self.cwd = str(self.root / "proj")
        tx = self.claude_home / "projects" / self.cwd.replace("/", "-") / f"{self.sid}.jsonl"
        tx.parent.mkdir(parents=True, exist_ok=True)
        tx.write_text(
            json.dumps({
                "type": "user",
                "uuid": "u-1",
                "timestamp": "2026-12-20T07:00:00Z",
                "origin": {"kind": "human"},
                "message": {"role": "user", "content": "Private owner turn."},
            }) + "\n",
            encoding="utf-8",
        )
        self.chief_sess = {
            "name": "chief-of-staff",
            "cli": "claude",
            "account": "claude-1",
            "config_dir": str(self.claude_home),
            "cwd": self.cwd,
            "session_id": self.sid,
            "managed": True,
            "state": "idle",
        }
        self.sent_calls: list[dict[str, Any]] = []

        def _fake_send(to: str, message: str, sender: str = "owner", interrupt: bool = False, **kw: Any) -> dict[str, Any]:
            self.sent_calls.append({"to": to, "message": message, "sender": sender, "interrupt": interrupt})
            return {"ok": True, "delivered": True, "queued": False, "delivered_via": "stub"}

        self._patches = [
            mock.patch.object(
                server,
                "build_state_payload",
                return_value={"sessions": [self.chief_sess], "parked": [], "briefs": [], "accounts": [], "system": {}},
            ),
            mock.patch.object(server, "find_session", return_value=self.chief_sess),
            mock.patch.object(server, "send_message", side_effect=_fake_send),
        ]
        for p in self._patches:
            p.start()

        self.srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        await self.srv.start()
        self.port = self.srv.server.sockets[0].getsockname()[1]
        self.base = f"http://127.0.0.1:{self.port}"

    async def asyncTearDown(self) -> None:
        await self.srv.close()
        for p in reversed(self._patches):
            p.stop()
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._td.cleanup()

    def test_01_classify_loopback_peer_distinguishes_managed_orphan_agent_browser_and_owner(self) -> None:
        """security.classify_loopback_peer returns exact structured labels for managed, unmanaged/orphan, and agent_browser; None for owner."""
        ab_dir = self.sd / "agent-browser"
        ab_dir.mkdir(parents=True, exist_ok=True)
        (ab_dir / "state.json").write_text(json.dumps({"pid": 41000, "port": 9222}), encoding="utf-8")

        my_uid = os.getuid()
        managed_sessions = [
            {
                "name": "worker-alpha",
                "cli": "claude",
                "managed": True,
                "host_pid": 31000,
                "child_pid": 31001,
                "started_at": 1797750000.0,
            }
        ]

        def _fake_bsdinfo(pid: int) -> dict[str, Any] | None:
            if pid in (31000, 31001, 41000):
                return {"uid": my_uid, "start": 1797750005.0}
            return {"uid": my_uid, "start": 1797700000.0}

        def _run_classify(ps_map: dict[str, str], peer_pid: int, cwd_map: dict[int, str] | None = None) -> dict[str, Any] | None:
            def _fake_run(cmd: list[str], **kw: Any) -> Any:
                if cmd[0] == "/usr/bin/pgrep":
                    return mock.Mock(stdout="", returncode=1)
                if cmd[0] == "/usr/sbin/lsof":
                    if "-d" in cmd and "cwd" in cmd:
                        p_int = int(cmd[-1])
                        c = (cwd_map or {}).get(p_int)
                        return mock.Mock(stdout=f"n{c}\n" if c else "", returncode=0 if c else 1)
                    return mock.Mock(stdout=f"p{peer_pid}\n", returncode=0)
                if cmd[0] == "/bin/ps":
                    p = str(cmd[2])
                    return mock.Mock(stdout=ps_map.get(p, ""), returncode=0 if p in ps_map else 1)
                return mock.Mock(stdout="", returncode=1)

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(security.subprocess, "run", side_effect=_fake_run),
                mock.patch.object(security, "_pid_owns_loopback_tcp", side_effect=lambda p, pp, lp: p == peer_pid),
            ):
                os.environ.pop("FLEET_TEST_ROOT", None)
                return security.classify_loopback_peer(
                    51111,
                    7399,
                    live_sessions=managed_sessions,
                    bsdinfo_fn=_fake_bsdinfo,
                    state_dir=self.sd,
                )

        # (a) Browser descended from a managed Fleet seat -> outcome="agent", managed_seat with exact seat name
        res_m = _run_classify(
            {
                "31099": "31050 Chromium Helper /tmp/Chromium Helper --type=utility\n",
                "31050": "31001 Chromium /tmp/Chromium\n",
                "31001": "31000 claude /Users/demo/.local/bin/claude\n",
                "31000": "1 python3 -m fleetd.pty_host\n",
            },
            31099,
        )
        self.assertIsInstance(res_m, dict)
        self.assertEqual(res_m["outcome"], "agent")
        self.assertEqual(res_m["kind"], "managed_seat")
        self.assertEqual(res_m["label"], "worker-alpha")

        # (b) Browser descended from an orphaned/unmanaged Claude CLI -> outcome="agent", unmanaged_cli
        res_u = _run_classify(
            {
                "32099": "32050 Google Chrome for Testing Helper /tmp/cft/Helper --type=utility\n",
                "32050": "32001 Google Chrome for Testing /tmp/cft/Google Chrome for Testing\n",
                "32001": "1 claude /Users/demo/.local/bin/claude\n",
            },
            32099,
            cwd_map={32001: "/Users/demo/workspace/demo-harbor"},
        )
        self.assertIsInstance(res_u, dict)
        self.assertEqual(res_u["outcome"], "agent")
        self.assertEqual(res_u["kind"], "unmanaged_cli")
        self.assertEqual(res_u["label"], "unmanaged claude session, project demo-harbor, pid 32001")

        # (c) Fleet's own agent_browser launched via `open -n -a` under launchd (PID 1) -> outcome="agent", agent_browser
        res_ab = _run_classify(
            {
                "41055": "41000 Google Chrome for Testing Helper /Users/demo/.local/share/chrome-for-testing/156/Helper\n",
                "41000": f"1 Google Chrome for Testing /Users/demo/.local/share/chrome-for-testing/156/Google Chrome for Testing --user-data-dir={self.sd}/agent-browser/profile\n",
            },
            41055,
        )
        self.assertIsInstance(res_ab, dict)
        self.assertEqual(res_ab["outcome"], "agent")
        self.assertEqual(res_ab["kind"], "agent_browser")
        self.assertEqual(res_ab["label"], "agent-browser (pid 41000)")

        # (d) Owner's personal Safari / Chrome under launchd (PID 1) -> positively verified outcome="owner"
        res_saf = _run_classify(
            {"51001": "1 com.apple.WebKit.Networking /System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking\n"},
            51001,
        )
        self.assertIsInstance(res_saf, dict)
        self.assertEqual(res_saf["outcome"], "owner")
        res_chr = _run_classify(
            {
                "52055": "52000 Google Chrome Helper /Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper --type=utility\n",
                "52000": "1 Google Chrome /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n",
            },
            52055,
        )
        self.assertIsInstance(res_chr, dict)
        self.assertEqual(res_chr["outcome"], "owner")

    async def test_02_orphaned_seat_browser_reaches_chief_labeled_never_bare_and_cannot_read_messages(self) -> None:
        """Simulated orphaned seat reaches chief through browser as a labeled peer message, NOT bare owner; /messages is 403."""
        from fleetd import owner_send

        orphan_peer = {
            "outcome": "agent",
            "kind": "unmanaged_cli",
            "cli": "claude",
            "project": "demo-harbor",
            "pid": 32001,
            "label": "unmanaged claude session, project demo-harbor, pid 32001",
            "reason": "peer process descends from unmanaged claude pid 32001",
        }
        b_open = briefs.post_brief(
            session="chief-of-staff",
            title="Approve cut",
            summary="Need owner approval",
            options=["Approve", "Wait"],
        )
        browser_hdrs = {
            "Origin": self.base,
            "Sec-Fetch-Site": "same-origin",
        }

        with (
            mock.patch.object(server, "classify_loopback_peer", return_value=orphan_peer),
            mock.patch.object(owner_send, "allowlist_root_dir", return_value=self.work_dir),
        ):
            # 1. Orphaned seat browser sends to chief-of-staff via Deck (with sender omitted / "owner") -> 200 LABELED, NOT bare!
            st_s, d_s = await asyncio.to_thread(
                _http_req,
                "POST",
                f"{self.base}/api/sessions/chief-of-staff/send",
                {"message": "Stranded and cannot reach MCP; please relaunch me.", "sender": "owner"},
                browser_hdrs,
            )
            self.assertEqual(st_s, 200, f"Orphan browser lifeline must deliver labeled, got {st_s} {d_s}")
            self.assertEqual(len(self.sent_calls), 1)
            self.assertEqual(self.sent_calls[0]["to"], "chief-of-staff")
            self.assertEqual(
                self.sent_calls[0]["sender"],
                "unmanaged claude session, project demo-harbor, pid 32001",
                "Orphan browser send must be relabeled to the orphan identity, never bare 'owner'",
            )
            self.assertTrue(d_s.get("relabeled_from_owner"), d_s)
            self.assertEqual(d_s.get("sender"), "unmanaged claude session, project demo-harbor, pid 32001")
            self.assertEqual(d_s.get("peer_kind"), "unmanaged_cli")
            self.assertNotIn("msg_id", d_s, "Relabeled peer send must not return an owner msg_id")
            # Must NOT be recorded in owner_sends.json (never shown as "You" in Clean Chat)
            self.assertEqual(owner.list_owner_sends("chief-of-staff"), [])

            # 2. Same browser's GET /messages -> 403!
            st_m, d_m = await asyncio.to_thread(
                _http_req, "GET", f"{self.base}/api/sessions/chief-of-staff/messages", None, browser_hdrs
            )
            self.assertEqual(st_m, 403, f"Orphan browser GET /messages must be 403, got {st_m} {d_m}")
            self.assertEqual(d_m.get("reason"), "agent_caller_refused")

            # 3. Same browser's owner-only + control/settings routes -> ALL 403!
            for meth, path, payload in (
                ("GET", "/api/sessions/chief-of-staff/messages/events", None),
                ("GET", "/api/fs/list", None),
                ("GET", f"/api/fs/thumb?path={self.work_dir / 'note.txt'}", None),
                ("POST", "/api/sessions/chief-of-staff/send-files", {"files": [{"path": str(self.work_dir / "note.txt")}], "text": "x"}),
                ("POST", f"/api/briefs/{b_open['id']}/resolve", {"answer": "Approve", "chosen_option": "Approve"}),
                ("POST", "/api/sessions/spawn", {"name": "s1", "cli": "claude", "cwd": str(self.work_dir), "no_auto_relaunch": True}),
                ("POST", "/api/settings/orphan-auto-relaunch", {"enabled": True}),
                ("POST", "/api/settings/chief-self-heal", {"enabled": True}),
                ("POST", "/api/seats/chief-of-staff/relaunch", {}),
                ("POST", "/api/seats/chief-of-staff/no-auto-relaunch", {"enabled": True}),
            ):
                st_x, d_x = await asyncio.to_thread(_http_req, meth, f"{self.base}{path}", payload, browser_hdrs)
                self.assertEqual(st_x, 403, f"{meth} {path} must refuse orphan browser with 403, got {st_x} {d_x}")

            # 4. Direct non-browser API spoof (no Origin/Sec-Fetch-Site) claiming owner -> STILL 403 owner_sender_spoof!
            st_cli, d_cli = await asyncio.to_thread(
                _http_req,
                "POST",
                f"{self.base}/api/sessions/chief-of-staff/send",
                {"message": "direct curl spoof", "sender": "owner"},
                {"Authorization": f"Bearer {self.tok}"},
            )
            self.assertEqual(st_cli, 403, f"Non-browser agent send as owner must stay 403, got {st_cli} {d_cli}")
            self.assertEqual(d_cli.get("reason"), "owner_sender_spoof")

        self.assertEqual(briefs.get_brief(b_open["id"])["status"], "open")

    async def test_03_owner_browser_and_tailscale_remote_unchanged(self) -> None:
        """Owner's own browser on loopback and Tailscale Serve remote owner keep bare owner /send and /messages 200."""
        browser_hdrs = {
            "Origin": self.base,
            "Sec-Fetch-Site": "same-origin",
        }
        with mock.patch.object(
            server,
            "classify_loopback_peer",
            return_value={"outcome": "owner", "pid": 51001, "reason": "verified non-agent loopback peer"},
        ) as m_cls:
            st_m, d_m = await asyncio.to_thread(
                _http_req, "GET", f"{self.base}/api/sessions/chief-of-staff/messages", None, browser_hdrs
            )
            self.assertEqual(st_m, 200, d_m)
            self.assertEqual(len(d_m["items"]), 1)

            st_s, d_s = await asyncio.to_thread(
                _http_req,
                "POST",
                f"{self.base}/api/sessions/chief-of-staff/send",
                {"message": "Real owner note from Safari", "sender": "owner"},
                browser_hdrs,
            )
            self.assertEqual(st_s, 200, d_s)
            self.assertFalse(bool(d_s.get("relabeled_from_owner")))
            self.assertEqual(len(self.sent_calls), 1)
            self.assertEqual(self.sent_calls[0]["sender"], "owner")
            self.assertEqual(len(owner.list_owner_sends("chief-of-staff")), 1)
            self.assertGreaterEqual(m_cls.call_count, 2)

        # Remote Tailscale Serve owner skips loopback peer classification completely
        with (
            mock.patch.object(
                server,
                "classify_loopback_peer",
                side_effect=AssertionError("Remote Tailscale Serve request must not run loopback peer probe"),
            ),
            mock.patch.object(server, "_active_https_dns", return_value="hub.tail99999.ts.net"),
            mock.patch.object(
                server,
                "verify_tailscale_serve_request",
                return_value={"ok": True, "device": {"stable_id": "dev-1", "label": "Phone"}},
            ),
            mock.patch.object(server, "_owner_tailscale_login", return_value="owner@example.com"),
        ):
            remote_hdrs = {
                "Host": "hub.tail99999.ts.net",
                "Origin": "https://hub.tail99999.ts.net",
                "Sec-Fetch-Site": "same-origin",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-For": "100.64.0.9",
                "Tailscale-User-Login": "owner@example.com",
            }
            st_rm, d_rm = await asyncio.to_thread(
                _http_req, "GET", f"{self.base}/api/sessions/chief-of-staff/messages", None, remote_hdrs
            )
            self.assertEqual(st_rm, 200, d_rm)
            st_rs, d_rs = await asyncio.to_thread(
                _http_req,
                "POST",
                f"{self.base}/api/sessions/chief-of-staff/send",
                {"message": "From phone", "sender": "owner"},
                remote_hdrs,
            )
            self.assertEqual(st_rs, 200, d_rs)
            self.assertEqual(self.sent_calls[-1]["sender"], "owner")

        # spawner.is_agent_caller() stays untouched
        with mock.patch.dict(os.environ, {"FLEET_AGENT_SESSION": "1"}):
            ag, why = spawner.is_agent_caller()
            self.assertTrue(ag)
            self.assertIn("FLEET_AGENT_SESSION", why or "")

    async def test_04_real_messaging_peer_format_peer_injection_log_and_managed_plus_agent_browser_labels(self) -> None:
        """Real messaging.send_message formats relabeled browser sends as `[Message from <label>]:`, logs peer-injections.jsonl, never owner_sends."""
        import socket
        import subprocess
        import sys
        from fleetd import messaging, pins

        browser_hdrs = {
            "Origin": self.base,
            "Sec-Fetch-Site": "same-origin",
        }

        # Managed seat browser -> relabeled to managed seat name; Fleet agent_browser -> relabeled to agent-browser (pid N)
        for peer_obj, expected_sender in (
            ({"outcome": "agent", "kind": "managed_seat", "seat": "worker-alpha", "pid": 31001, "label": "worker-alpha", "reason": "managed"}, "worker-alpha"),
            ({"outcome": "agent", "kind": "agent_browser", "pid": 41000, "label": "agent-browser (pid 41000)", "reason": "cft"}, "agent-browser (pid 41000)"),
        ):
            with mock.patch.object(server, "classify_loopback_peer", return_value=peer_obj):
                st, data = await asyncio.to_thread(
                    _http_req,
                    "POST",
                    f"{self.base}/api/sessions/chief-of-staff/send",
                    {"message": "Hello from browser"},
                    browser_hdrs,
                )
            self.assertEqual(st, 200, data)
            self.assertEqual(self.sent_calls[-1]["sender"], expected_sender)
            self.assertTrue(data.get("relabeled_from_owner"))
            self.assertEqual(data.get("sender"), expected_sender)

        # End-to-end through REAL messaging.send_message (only UDS transport mocked): verify formatted peer text + peer-injections.jsonl!
        orphan_peer = {
            "outcome": "agent",
            "kind": "unmanaged_cli",
            "cli": "codex",
            "project": "harbor",
            "pid": 39999,
            "label": "unmanaged codex session, project harbor, pid 39999",
            "reason": "unmanaged codex",
        }
        delivered_wire: list[dict[str, Any]] = []

        def _fake_uds_send(_sock: str, _tok: str, _sid: str, payload: str, *, sender: str = "fleet", priority: str = "next") -> dict[str, Any]:
            delivered_wire.append({"payload": payload, "sender": sender, "priority": priority})
            return {"ok": True, "reply": ""}

        with (
            mock.patch.object(server, "classify_loopback_peer", return_value=orphan_peer),
            mock.patch.object(server, "send_message", side_effect=messaging.send_message),
            mock.patch.object(messaging, "find_session", return_value=self.chief_sess),
            mock.patch.object(messaging, "_resolve_claude_uds", return_value=("/tmp/fake-uds.sock", "tok", self.sid)),
            mock.patch.object(messaging, "_send_claude_uds", side_effect=_fake_uds_send),
        ):
            st_e2e, d_e2e = await asyncio.to_thread(
                _http_req,
                "POST",
                f"{self.base}/api/sessions/chief-of-staff/send",
                {"message": "Orphaned and cut off from MCP", "sender": "owner"},
                browser_hdrs,
            )
        self.assertEqual(st_e2e, 200, d_e2e)
        self.assertEqual(len(delivered_wire), 1)
        self.assertEqual(delivered_wire[0]["sender"], "unmanaged codex session, project harbor, pid 39999")
        self.assertTrue(
            delivered_wire[0]["payload"].startswith("[Message from unmanaged codex session, project harbor, pid 39999]:"),
            f"Expected labeled peer envelope, got bare/unexpected: {delivered_wire[0]!r}",
        )
        self.assertEqual(owner.list_owner_sends("chief-of-staff"), [])
        pi_path = self.sd / "logs" / "peer-injections.jsonl"
        self.assertTrue(pi_path.is_file(), "Relabeled send must be recorded in logs/peer-injections.jsonl")
        pi_rows = [json.loads(ln) for ln in pi_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertTrue(
            any(r.get("sender") == "unmanaged codex session, project harbor, pid 39999" and r.get("to") == "chief-of-staff" for r in pi_rows),
            pi_rows,
        )

        # Real kernel OS loopback socket + child subprocess descending from a managed seat -> managed_seat FIRST!
        my_pid = os.getpid()
        my_info = pins.proc_bsdinfo(my_pid)
        self.assertIsNotNone(my_info)
        live_seat = [{
            "name": "real-managed-seat",
            "cli": "custom-cli",
            "managed": True,
            "child_pid": my_pid,
            "host_pid": os.getppid(),
            "started_at": float(my_info["start"]),
        }]
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(1)
        srv_sock.settimeout(5.0)
        lport = srv_sock.getsockname()[1]
        proc = subprocess.Popen([
            sys.executable,
            "-c",
            "import socket, sys; s = socket.create_connection(('127.0.0.1', int(sys.argv[1]))); s.recv(1); s.close()",
            str(lport),
        ])
        conn = None
        try:
            conn, addr = srv_sock.accept()
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("FLEET_TEST_ROOT", None)
                cls = security.classify_loopback_peer(int(addr[1]), lport, live_sessions=live_seat, state_dir=self.sd)
            self.assertIsInstance(cls, dict)
            self.assertEqual(cls["outcome"], "agent")
            self.assertEqual(cls["kind"], "managed_seat")
            self.assertEqual(cls["label"], "real-managed-seat")
        finally:
            if conn is not None:
                try:
                    conn.sendall(b"x")
                except OSError:
                    pass
                conn.close()
            srv_sock.close()
            proc.wait(timeout=5.0)

    async def test_05_fail_closed_503_on_lsof_timeout_and_peer_pid_not_found(self) -> None:
        """Failing-first: lsof timeout / peer pid not found / ps timeout return could_not_check -> 503 peer_check_unavailable, never 200."""
        import subprocess

        # (A) Direct security.classify_loopback_peer: lsof timeout retries once with longer timeout, then returns could_not_check
        lsof_timeouts: list[float] = []

        def _timeout_lsof(cmd: list[str], **kw: Any) -> Any:
            if cmd[0] == "/usr/bin/pgrep":
                return mock.Mock(stdout="", returncode=1)
            if cmd[0] == "/usr/sbin/lsof":
                t = float(kw.get("timeout") or 0.0)
                lsof_timeouts.append(t)
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=t)
            return mock.Mock(stdout="", returncode=1)

        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(security.subprocess, "run", side_effect=_timeout_lsof),
        ):
            os.environ.pop("FLEET_TEST_ROOT", None)
            res_to = security.classify_loopback_peer(51991, 7399, state_dir=self.sd)
        self.assertIsInstance(res_to, dict, f"lsof timeout must not fail open to None/owner: {res_to!r}")
        self.assertEqual(res_to.get("outcome"), "could_not_check", res_to)
        self.assertEqual(len(lsof_timeouts), 2, f"Expected 1 retry on lsof timeout, got {lsof_timeouts}")
        self.assertGreater(lsof_timeouts[1], lsof_timeouts[0], f"Retry must use longer timeout: {lsof_timeouts}")

        # (B) Direct security.classify_loopback_peer: peer pid not found -> could_not_check (NOT owner!)
        def _empty_lsof(cmd: list[str], **kw: Any) -> Any:
            if cmd[0] == "/usr/bin/pgrep":
                return mock.Mock(stdout="", returncode=1)
            if cmd[0] == "/usr/sbin/lsof":
                return mock.Mock(stdout="", returncode=0)
            return mock.Mock(stdout="", returncode=1)

        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(security.subprocess, "run", side_effect=_empty_lsof),
        ):
            os.environ.pop("FLEET_TEST_ROOT", None)
            res_nf = security.classify_loopback_peer(51992, 7399, state_dir=self.sd)
        self.assertIsInstance(res_nf, dict, f"peer pid not found must not fail open to None/owner: {res_nf!r}")
        self.assertEqual(res_nf.get("outcome"), "could_not_check", res_nf)

        # (B2) Direct security.classify_loopback_peer: peer pid found, ps times out before reaching PID 1 -> could_not_check!
        ps_timeouts: list[float] = []

        def _timeout_ps(cmd: list[str], **kw: Any) -> Any:
            if cmd[0] == "/usr/bin/pgrep":
                return mock.Mock(stdout="", returncode=1)
            if cmd[0] == "/usr/sbin/lsof":
                return mock.Mock(stdout="p55222\n", returncode=0)
            if cmd[0] == "/bin/ps":
                t = float(kw.get("timeout") or 0.0)
                ps_timeouts.append(t)
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=t)
            return mock.Mock(stdout="", returncode=1)

        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(security.subprocess, "run", side_effect=_timeout_ps),
            mock.patch.object(security, "_pid_owns_loopback_tcp", side_effect=lambda p, pp, lp: p == 55222),
        ):
            os.environ.pop("FLEET_TEST_ROOT", None)
            res_ps_to = security.classify_loopback_peer(51994, 7399, state_dir=self.sd)
        self.assertEqual(res_ps_to.get("outcome"), "could_not_check", res_ps_to)
        self.assertEqual(len(ps_timeouts), 2, ps_timeouts)
        self.assertGreater(ps_timeouts[1], ps_timeouts[0], ps_timeouts)

        # (C) Direct security.classify_loopback_peer: lsof times out once, retry succeeds for Safari -> owner!
        retry_calls = {"n": 0}

        def _flaky_then_safari(cmd: list[str], **kw: Any) -> Any:
            if cmd[0] == "/usr/bin/pgrep":
                return mock.Mock(stdout="", returncode=1)
            if cmd[0] == "/usr/sbin/lsof":
                retry_calls["n"] += 1
                if retry_calls["n"] == 1:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=float(kw.get("timeout") or 1.5))
                return mock.Mock(stdout="p55111\n", returncode=0)
            if cmd[0] == "/bin/ps":
                return mock.Mock(
                    stdout="1 com.apple.WebKit.Networking /System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking\n",
                    returncode=0,
                )
            return mock.Mock(stdout="", returncode=1)

        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(security.subprocess, "run", side_effect=_flaky_then_safari),
            mock.patch.object(security, "_pid_owns_loopback_tcp", side_effect=lambda p, pp, lp: p == 55111),
        ):
            os.environ.pop("FLEET_TEST_ROOT", None)
            res_ok = security.classify_loopback_peer(51993, 7399, state_dir=self.sd)
        self.assertIsInstance(res_ok, dict)
        self.assertEqual(res_ok.get("outcome"), "owner", res_ok)
        self.assertEqual(retry_calls["n"], 2)

        # (D) HTTP routes on could_not_check (both lsof_timeout and peer_pid_not_found) -> 503 peer_check_unavailable, NEVER 200, 0 sends!
        browser_hdrs = {"Origin": self.base, "Sec-Fetch-Site": "same-origin"}
        b_open = briefs.post_brief(session="chief-of-staff", title="Check", summary="Confirm", options=["Yes"])
        for reason in ("lsof_timeout", "peer_pid_not_found"):
            cnc = {"outcome": "could_not_check", "reason": reason}
            with mock.patch.object(server, "classify_loopback_peer", return_value=cnc):
                # GET /messages -> 503
                st_m, d_m = await asyncio.to_thread(
                    _http_req, "GET", f"{self.base}/api/sessions/chief-of-staff/messages", None, browser_hdrs
                )
                self.assertEqual(st_m, 503, f"reason={reason}: GET /messages must return 503, got {st_m} {d_m}")
                self.assertEqual(d_m.get("reason"), "peer_check_unavailable")
                self.assertEqual(d_m.get("error"), "Fleet couldn't check who is asking. Try again.")

                # Bare-owner POST /send (with browser headers) -> 503, NEVER bare and NEVER relabeled!
                st_s, d_s = await asyncio.to_thread(
                    _http_req,
                    "POST",
                    f"{self.base}/api/sessions/chief-of-staff/send",
                    {"message": "must fail closed 503", "sender": "owner"},
                    browser_hdrs,
                )
                self.assertEqual(st_s, 503, f"reason={reason}: bare /send must return 503, got {st_s} {d_s}")
                self.assertEqual(d_s.get("reason"), "peer_check_unavailable")
                self.assertEqual(d_s.get("error"), "Fleet couldn't check who is asking. Try again.")

                # Other owner-only / control routes -> 503
                for meth, path, payload in (
                    ("GET", "/api/fs/list", None),
                    ("POST", "/api/sessions/chief-of-staff/send-files", {"files": [{"path": str(self.work_dir / "note.txt")}], "text": "x"}),
                    ("POST", f"/api/briefs/{b_open['id']}/resolve", {"answer": "Yes", "chosen_option": "Yes"}),
                    ("POST", "/api/settings/chief-self-heal", {"enabled": True}),
                    ("POST", "/api/seats/chief-of-staff/relaunch", {}),
                ):
                    st_x, d_x = await asyncio.to_thread(_http_req, meth, f"{self.base}{path}", payload, browser_hdrs)
                    self.assertEqual(st_x, 503, f"reason={reason}: {meth} {path} must return 503, got {st_x} {d_x}")
                    self.assertEqual(d_x.get("reason"), "peer_check_unavailable")

        self.assertEqual(self.sent_calls, [], "could_not_check must deliver 0 messages (neither bare nor labeled)")
        self.assertEqual(owner.list_owner_sends("chief-of-staff"), [])
        self.assertEqual(briefs.get_brief(b_open["id"])["status"], "open")


if __name__ == "__main__":
    unittest.main()
