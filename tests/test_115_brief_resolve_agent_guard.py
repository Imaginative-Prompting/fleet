"""Failing-first tests for agent-origin 403 guard on POST /api/briefs/{id}/resolve.

Verifies:
1. Local agents (via X-Fleet-Caller-Kind, caller_kind, sender_cwd, or kernel is_loopback_peer_agent)
   can NEVER resolve a brief recorded or delivered as the owner (refused 403, 0 deliveries, brief stays open).
2. Legitimate MCP `fleet_resolve_brief` sends `resolved_by=<caller>` + `X-Fleet-Caller-Kind: agent` with
   `deliver=False`, so it records the agent's real name (never `"owner"`).
3. Real Deck resolves (local loopback browser & remote Tailscale) still succeed and record `resolved_by="owner"`.
4. `passkey_required` brief step-up path (428 without proof -> 200 with proof) is completely unchanged.
5. `spawner.is_agent_caller()` is never weakened.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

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

from fleetd import briefs, config, mcp_server, server, spawner


def _http_post(url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(body).encode("utf-8")
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=raw, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, {"raw": text}


class TestBriefResolveAgentGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="brief-guard-")
        self.state_dir = Path(self._td.name) / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self._prev_state = os.environ.get("FLEET_STATE_DIR")
        self._prev_port = os.environ.get("FLEET_PORT")
        self._prev_no_daemon = os.environ.get("FLEET_NO_DAEMON")
        os.environ["FLEET_STATE_DIR"] = str(self.state_dir)

    def tearDown(self) -> None:
        for k, prev in (
            ("FLEET_STATE_DIR", self._prev_state),
            ("FLEET_PORT", self._prev_port),
            ("FLEET_NO_DAEMON", self._prev_no_daemon),
        ):
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev
        self._td.cleanup()

    def test_01_agent_origin_resolve_refused_403_and_deck_plus_passkey_still_work(self) -> None:
        tok = config.get_or_create_auth_token()
        b_open = briefs.post_brief(
            session="worker-a",
            title="Need a call on release cut",
            summary="Should we cut tonight or tomorrow?",
            options=["Cut tonight", "Wait"],
        )
        b_deck = briefs.post_brief(
            session="worker-b",
            title="Approve design tweak",
            summary="Ready for owner approval.",
            options=["Approve", "Revise"],
        )
        b_pk = briefs.post_brief(
            session="worker-c",
            title="Sensitive production action",
            summary="Requires Face ID confirmation.",
            options=["Confirm"],
            passkey_required=True,
        )
        sent_calls: list[tuple[str, str, str, bool]] = []

        def _fake_send(target: str, message: str, sender: str = "owner", interrupt: bool = False) -> dict[str, Any]:
            sent_calls.append((target, message, sender, interrupt))
            return {"ok": True, "delivered": True, "queued": False, "delivered_via": "claude-uds"}

        async def _run() -> None:
            with (
                mock.patch.object(server, "build_state_payload", return_value={"sessions": [], "briefs": [], "system": {}, "accounts": []}),
                mock.patch.object(server, "find_session", return_value={"name": "worker-a", "cli": "claude"}),
                mock.patch.object(server, "send_message", side_effect=_fake_send),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                base = f"http://127.0.0.1:{port}"
                try:
                    # 1. All agent-origin spoof variants against b_open -> 403, 0 deliveries, brief stays open
                    spoof_cases: list[tuple[str, dict[str, Any], dict[str, str]]] = [
                        ("header default resolved_by", {"answer": "Cut tonight"}, {"X-Fleet-Caller-Kind": "agent"}),
                        ("body caller_kind owner", {"caller_kind": "agent", "resolved_by": "owner", "answer": "Cut tonight"}, {}),
                        ("sender_cwd human", {"sender_cwd": "/tmp/work", "resolved_by": "human", "answer": "Cut tonight"}, {}),
                        ("header spoof ui source", {"resolved_by": "fleet-deck", "answer": "Cut tonight"}, {"X-Fleet-Caller-Kind": "agent"}),
                        ("header non-owner resolver but owner sender delivery", {"resolved_by": "worker-a", "answer": "Cut tonight", "deliver": True}, {"X-Fleet-Caller-Kind": "agent"}),
                    ]
                    for label, payload, hdrs in spoof_cases:
                        st, resp = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/briefs/{b_open['id']}/resolve",
                            payload,
                            {"Authorization": f"Bearer {tok}", **hdrs},
                        )
                        self.assertEqual(st, 403, f"{label}: expected 403, got {st} {resp}")
                        self.assertEqual(resp.get("reason"), "owner_resolve_spoof", f"{label}: {resp}")

                    # 2. Loopback peer detected as agent via kernel probe (no X-Fleet-Caller-Kind header) -> 403
                    with mock.patch.object(
                        server,
                        "classify_loopback_peer",
                        return_value={"outcome": "agent", "kind": "unmanaged_cli", "label": "unmanaged mcp session, project unknown, pid 7777", "reason": "peer process is fleetd.mcp_server"},
                    ):
                        st_k, resp_k = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/briefs/{b_open['id']}/resolve",
                            {"answer": "Cut tonight"},
                            {"Authorization": f"Bearer {tok}"},
                        )
                    self.assertEqual(st_k, 403, f"kernel peer agent expected 403, got {st_k} {resp_k}")
                    self.assertEqual(resp_k.get("reason"), "owner_resolve_spoof")
                    self.assertEqual(len(sent_calls), 0, "Refused agent resolves must never deliver messages")
                    self.assertEqual(briefs.get_brief(b_open["id"])["status"], "open")

                    # 3. Legitimate MCP `fleet_resolve_brief` dismisses with agent's own name (NEVER "owner")
                    with (
                        mock.patch.dict(os.environ, {"FLEET_PORT": str(port), "FLEET_NO_DAEMON": ""}),
                        mock.patch.object(
                            server,
                            "classify_loopback_peer",
                            return_value={"outcome": "agent", "kind": "unmanaged_cli", "label": "unmanaged mcp session, project unknown, pid 7777", "reason": "peer process is fleetd.mcp_server"},
                        ),
                    ):
                        os.environ.pop("FLEET_NO_DAEMON", None)
                        mcp_res = await asyncio.to_thread(
                            mcp_server.handle_tool_call,
                            "fleet_resolve_brief",
                            {"brief_id": b_open["id"], "resolution_note": "Resolved directly"},
                        )
                    self.assertTrue(mcp_res.get("ok"), mcp_res)
                    self.assertEqual(mcp_res["brief"]["status"], "resolved")
                    self.assertEqual(mcp_res["brief"]["resolved_by"], "fleet-test-caller")
                    self.assertEqual(len(sent_calls), 0)

                    # 4a. Agent-launched browser / spoofed Origin+Sec-Fetch-Site on loopback -> 403 (never skips probe!)
                    with mock.patch.object(
                        server,
                        "classify_loopback_peer",
                        return_value={"outcome": "agent", "kind": "agent_browser", "label": "agent-browser (pid 41000)", "reason": "peer process is Chrome for Testing (agent browser)"},
                    ):
                        st_ab, resp_ab = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/briefs/{b_deck['id']}/resolve",
                            {"answer": "Spoofed via agent browser", "chosen_option": "Approve"},
                            {"Origin": base, "Sec-Fetch-Site": "same-origin"},
                        )
                    self.assertEqual(st_ab, 403, resp_ab)
                    self.assertEqual(resp_ab.get("reason"), "owner_resolve_spoof")
                    self.assertEqual(briefs.get_brief(b_deck["id"])["status"], "open")
                    self.assertEqual(len(sent_calls), 0)

                    # 4b. Real owner Deck browser resolve on loopback (non-agent peer) works & records resolved_by="owner"
                    with mock.patch.object(
                        server,
                        "classify_loopback_peer",
                        return_value={"outcome": "owner", "pid": 51001, "reason": "verified non-agent loopback peer"},
                    ) as m_owner_probe:
                        st_d, resp_d = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/briefs/{b_deck['id']}/resolve",
                            {"answer": "Looks good", "chosen_option": "Approve"},
                            {"Origin": base, "Sec-Fetch-Site": "same-origin"},
                        )
                    self.assertEqual(st_d, 200, resp_d)
                    self.assertEqual(m_owner_probe.call_count, 1)
                    self.assertEqual(resp_d["brief"]["status"], "resolved")
                    self.assertEqual(resp_d["brief"]["resolved_by"], "owner")
                    self.assertEqual(len(sent_calls), 1)
                    self.assertEqual(sent_calls[0][2], "owner")

                    # 5. Passkey-required brief: local agent gets 403; remote browser gets 428 passkey_required; with proof -> 200
                    st_pka, resp_pka = await asyncio.to_thread(
                        _http_post,
                        f"{base}/api/briefs/{b_pk['id']}/resolve",
                        {"answer": "Confirm"},
                        {"Authorization": f"Bearer {tok}", "X-Fleet-Caller-Kind": "agent"},
                    )
                    self.assertEqual(st_pka, 403, resp_pka)
                    self.assertEqual(briefs.get_brief(b_pk["id"])["status"], "open")

                    with (
                        mock.patch.object(server, "has_registered_passkeys", return_value=True),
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
                        st_428, resp_428 = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/briefs/{b_pk['id']}/resolve",
                            {"answer": "Confirm"},
                            remote_hdrs,
                        )
                        self.assertEqual(st_428, 428, resp_428)
                        self.assertTrue(resp_428.get("passkey_required"))
                        self.assertEqual(briefs.get_brief(b_pk["id"])["status"], "open")

                        with mock.patch.object(server, "consume_step_up_proof", return_value=True):
                            st_200, resp_200 = await asyncio.to_thread(
                                _http_post,
                                f"{base}/api/briefs/{b_pk['id']}/resolve",
                                {"answer": "Confirm"},
                                {**remote_hdrs, "X-Fleet-StepUp-Proof": "proof-token-ok"},
                            )
                        self.assertEqual(st_200, 200, resp_200)
                        self.assertEqual(resp_200["brief"]["status"], "resolved")
                        self.assertEqual(resp_200["brief"]["resolved_by"], "owner")
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_02_local_fallback_agent_resolve_refuses_owner_and_is_agent_caller_intact(self) -> None:
        b = briefs.post_brief(session="worker-z", title="Check", summary="Question")
        with mock.patch.dict(os.environ, {"FLEET_NO_DAEMON": "1"}):
            with self.assertRaises(PermissionError):
                briefs.resolve_brief_via_daemon_or_local(b["id"], resolved_by="owner", agent_origin=True)
            with self.assertRaises(PermissionError):
                briefs.resolve_brief_via_daemon_or_local(b["id"], resolved_by="", agent_origin=True)
        with mock.patch.dict(os.environ, {"FLEET_AGENT_SESSION": "1"}):
            is_ag, why = spawner.is_agent_caller()
            self.assertTrue(is_ag)
            self.assertIn("FLEET_AGENT_SESSION", why or "")


if __name__ == "__main__":
    unittest.main()
