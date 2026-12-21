"""Failing-first tests for Item 4: Vault in the Deck (agent-mode-on, audit + verify, installed hint, structured approvals, zero values/names)."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import asyncio
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import config, server, vault
from fleetd.owner import local_owner_username

_TEST_LOCAL_USER = local_owner_username().capitalize() if local_owner_username() != "owner" else "Owner"


class TestVaultDeckTab(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-vault-deck-")
        self._state_dir = Path(self._tmp.name)
        self._prev_env = {
            k: os.environ.get(k)
            for k in (
                "FLEET_STATE_DIR",
                "FLEET_ISOLATED",
                "FLEET_INPROCESS_STATE_REFRESH",
                "FLEET_VAULT_BIN",
                "FLEET_VAULT_NO_NOTIFY",
            )
        }
        os.environ["FLEET_STATE_DIR"] = str(self._state_dir)
        os.environ["FLEET_ISOLATED"] = "0"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
        os.environ["FLEET_VAULT_NO_NOTIFY"] = "1"
        vault.invalidate_vault_cache()

        # Fake stub `vault` CLI binary exercising Vault's exact 18 Dec JSON contracts (zero touch to live Vault!)
        self._stub_state_file = self._state_dir / "stub_vault_state.json"
        self._stub_state_file.write_text(
            json.dumps(
                {
                    "frozen": False,
                    "agent_mode_on": False,
                    "has_prior_delegates": True,
                    "pending_am_id": None,
                    "audit_ok": True,
                }
            ),
            encoding="utf-8",
        )
        self._stub_bin = self._state_dir / "fake-vault"
        self._stub_bin.write_text(
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path

sf = Path({json.dumps(str(self._stub_state_file))})
st = json.loads(sf.read_text(encoding="utf-8"))
args = sys.argv[1:]

def emit(obj, code=0):
    print(json.dumps(obj))
    raise SystemExit(code)

if args[:1] == ["status"]:
    emit({{"ok": True, "data": {{"agentMode": st["agent_mode_on"], "frozen": st["frozen"], "keys": 2}}}})

if args[:1] == ["policy"]:
    emit({{"ok": True, "data": {{
        "agentMode": {{
            "on": st["agent_mode_on"],
            "delegates": {{"demo-director": ["app-a"]}},
            "capPerHour": 5,
            "changedBy": "{_TEST_LOCAL_USER} (iPhone, Face ID)",
            "changedAt": "2026-12-18T12:00:00Z",
        }},
        "frozen": ({{"by": "{_TEST_LOCAL_USER}", "reason": "Manual stop"}} if st["frozen"] else None),
    }}}})

if args[:1] == ["ls"]:
    emit({{"ok": True, "data": [
        {{"id": "k-1", "name": "STRIPE_KEY", "project": "app-a", "provider": "Stripe", "hint": "****4242", "value": "sk_live_" + "FAKE_EXAMPLE_NEVER_APPEAR_123456"}},
        {{"id": "k-2", "name": "OPENAI_KEY", "project": "app-b", "provider": "OpenAI", "hint": "****9999"}},
    ]}})

if args[:1] == ["approvals"]:
    items = [
        {{
            "id": "ap-struct-1",
            "kind": "push",
            "requestedBy": "deploy-worker",
            "createdAt": "2026-12-18T14:00:00Z",
            "status": "pending",
            "summary": "Reworded line one the owner signs\\nSecond batched line kept verbatim",
            "details": [
                {{"op": "push", "keys": ["app-a/STRIPE_KEY"], "project": "app-a", "destination": "vercel-prod"}},
                {{"op": "revoke", "grantId": "gr-abc12345", "session": "old-worker", "actions": ["use"], "keys": ["app-a/STRIPE_KEY"]}},
            ],
            "phoneOK": True,
        }},
        {{
            "id": "ap-job-1",
            "kind": "service",
            "requestedBy": "ops-worker",
            "createdAt": "2026-12-18T13:55:00Z",
            "status": "pending",
            "summary": "Allow nightly-sync background job (runs sync-worker --prod)",
            "details": [
                {{"op": "service-add", "job": "nightly-sync", "label": "Nightly Sync", "command": "sync-worker --prod", "keys": ["app-a/STRIPE_KEY"]}},
            ],
            "phoneOK": True,
        }},
        {{
            "id": "ap-hist-old",
            "kind": "grant",
            "requestedBy": "old-worker",
            "createdAt": "2026-12-10T10:00:00Z",
            "decidedAt": "2026-12-10T10:01:00Z",
            "decidedBy": "{_TEST_LOCAL_USER} (iPhone, Face ID)",
            "status": "done",
            "summary": "Let old-worker use app-b/OPENAI_KEY for 1h",
            "details": None,
            "phoneOK": True,
        }},
    ]
    if st.get("pending_am_id"):
        items.append({{
            "id": st["pending_am_id"],
            "kind": "agent-mode",
            "requestedBy": "fleet-deck",
            "createdAt": "2026-12-18T14:05:00Z",
            "status": "pending",
            "summary": "Turn Agent Mode back on with previous delegates and hourly cap",
            "details": [{{"op": "agent-mode-on", "delegates": {{"demo-director": ["app-a"]}}, "capPerHour": 5}}],
            "phoneOK": True,
        }})
    emit({{"ok": True, "data": items}})

if args[:1] == ["due"]:
    emit({{"ok": True, "data": []}})

if args[:1] == ["digest"]:
    emit({{"ok": True, "message": "1 decision today", "data": {{"auto": [], "delegated": [], "decided": [], "firstUse": [], "alerts": [], "agentMode": []}}}})

if args[:1] == ["alerts"]:
    emit({{"ok": True, "data": []}})

if args[:1] == ["audit"] and "--verify" in args:
    if st.get("audit_ok", True):
        emit({{"ok": True, "message": "Audit chain intact (2 entries)."}})
    emit({{"ok": False, "error": "Hash mismatch at seq 2"}}, code=1)

if args[:1] == ["audit"]:
    # Oldest first (matching real `vault audit -n 50 --json`)
    emit({{"ok": True, "data": [
        {{
            "seq": 1,
            "ts": "2026-12-18T10:00:00Z",
            "actor": "demo-worker",
            "action": "grant.request",
            "result": "ok",
            "prev": "0000",
            "mac": "aaaa",
            "keys": ["STRIPE_KEY"],
            "destination": "vercel-prod",
            "detail": "ran /Users/demo/Documents/deploy.sh with " + "sk_live_" + "FAKE_EXAMPLE_TOKEN_999999",
        }},
        {{
            "seq": 2,
            "ts": "2026-12-18T11:00:00Z",
            "actor": "owner",
            "action": "approval.approve",
            "result": "ok",
            "prev": "aaaa",
            "mac": "bbbb",
            "keys": ["OPENAI_KEY"],
        }},
    ]}})

if args[:2] == ["agent-mode", "on"]:
    if st["frozen"]:
        emit({{"ok": False, "error": "Vault is frozen. Unfreeze first."}}, code=1)
    if st["agent_mode_on"]:
        emit({{"ok": True, "message": "Agent mode is already on.", "raw_debug": "/Users/owner/private 100.64.9.9", "secretValue": "sk_live_LEAK_999999"}}, code=0)
    if not st["has_prior_delegates"]:
        emit({{"ok": False, "error": "No earlier delegates. Name a delegate with: vault agent-mode on --delegate <session>"}}, code=1)
    if not st.get("pending_am_id"):
        st["pending_am_id"] = "ap-agentmode-77"
        sf.write_text(json.dumps(st), encoding="utf-8")
    # Real Vault exits 0 with --json when queued!
    emit({{"ok": True, "pending": st["pending_am_id"], "message": "Confirm with Face ID to turn Agent Mode on.", "raw_debug": "/Users/owner/private 100.64.9.9", "secretValue": "sk_live_LEAK_999999"}}, code=0)

if args[:2] == ["agent-mode", "off"]:
    st["agent_mode_on"] = False
    st["pending_am_id"] = None
    sf.write_text(json.dumps(st), encoding="utf-8")
    emit({{"ok": True, "message": "Agent mode is OFF.", "raw_debug": "/Users/owner/private 100.64.9.9"}}, code=0)

if args[:1] == ["freeze"]:
    st["frozen"] = True
    st["agent_mode_on"] = False
    sf.write_text(json.dumps(st), encoding="utf-8")
    emit({{"ok": True, "message": "Vault is frozen.", "raw_debug": "/Users/owner/private 100.64.9.9"}}, code=0)

if args[:1] == ["unfreeze"]:
    emit({{"ok": True, "pending": "ap-unfreeze-99", "message": "Confirm with Face ID to unfreeze Vault.", "raw_debug": "/Users/owner/private 100.64.9.9"}}, code=0)

if args[:1] == ["approve"]:
    emit({{"ok": True, "status": "done", "message": "Approved ap-struct-1 for /Users/owner/private.", "raw_debug": "100.64.9.9", "secretValue": "sk_live_LEAK_999999"}}, code=0)

if args[:1] == ["deny"]:
    emit({{"ok": True, "status": "denied", "message": "Denied ap-struct-1.", "raw_debug": "/Users/owner/private 100.64.9.9"}}, code=0)

emit({{"ok": False, "error": f"Unknown fake vault args: {{args}}"}}, code=1)
""",
            encoding="utf-8",
        )
        self._stub_bin.chmod(self._stub_bin.stat().st_mode | stat.S_IXUSR)
        os.environ["FLEET_VAULT_BIN"] = str(self._stub_bin)

        # Seed a passkey so remote passkey checks are active
        config.write_json_atomic(
            self._state_dir / "passkeys.json",
            [{"id": "pk-1", "label": "iPhone Face ID", "public_key_pem": "DUMMY", "sign_count": 1, "created_at": time.time()}],
            mode=0o600,
        )

        self.srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        await self.srv.start()
        assert self.srv.server is not None and self.srv.server.sockets
        self.port = int(self.srv.server.sockets[0].getsockname()[1])

    async def asyncTearDown(self) -> None:
        await self.srv.close()
        vault.invalidate_vault_cache()
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    async def _raw_http(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        *,
        timeout: float = 15.0,
    ) -> tuple[int, dict[str, Any]]:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            hdrs = dict(headers or {})
            hdrs.setdefault("Host", f"127.0.0.1:{self.port}")
            if body:
                hdrs.setdefault("Content-Length", str(len(body)))
            hdrs.setdefault("Connection", "close")
            lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
            await writer.drain()
            try:
                status_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            except asyncio.TimeoutError:
                self.fail(f"_raw_http timed out after {timeout:.1f}s waiting for status line on {method} {path}")
            self.assertTrue(status_line, f"_raw_http got empty status line on {method} {path}")
            code = int(status_line.decode("latin-1").split(" ", 2)[1])
            while True:
                try:
                    ln = await asyncio.wait_for(reader.readline(), timeout=timeout)
                except asyncio.TimeoutError:
                    self.fail(f"_raw_http timed out after {timeout:.1f}s reading headers on {method} {path}")
                if not ln or ln in (b"\r\n", b"\n"):
                    break
            try:
                raw = await asyncio.wait_for(reader.read(), timeout=timeout)
            except asyncio.TimeoutError:
                self.fail(f"_raw_http timed out after {timeout:.1f}s reading body on {method} {path}")
            return code, (json.loads(raw.decode("utf-8")) if raw.strip() else {})
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def test_get_api_vault_audit_verify_structured_approvals_zero_values_and_no_owner_name(self) -> None:
        """GET /api/vault exposes installed=True, audit (newest-first, scrubbed), audit_verified, structured headlines, zero values, and owner label."""
        code, body = await self._raw_http("GET", "/api/vault")
        self.assertEqual(code, 200)
        self.assertTrue(body.get("installed"))
        self.assertTrue(body.get("available"))

        # 1. Keys: metadata only, NEVER any secret value even if upstream accidentally emitted one!
        raw_blob = json.dumps(body)
        self.assertNotIn("sk_live_", raw_blob)
        self.assertNotIn("FAKE_EXAMPLE_NEVER_APPEAR", raw_blob)
        self.assertNotIn("/Users/demo", raw_blob)
        if local_owner_username() != "owner":
            self.assertNotIn(_TEST_LOCAL_USER, raw_blob)
        self.assertEqual([k["name"] for k in body["keys"]], ["STRIPE_KEY", "OPENAI_KEY"])
        self.assertNotIn("value", body["keys"][0])

        # 2. Structured `details[]` approval rendering (batched push+revoke, background job, AND legacy details=null fallback)
        ap0 = body["approvals"][0]
        self.assertEqual(ap0["id"], "ap-struct-1")
        self.assertIn("app-a/STRIPE_KEY", ap0["headline"])
        self.assertIn("vercel-prod", ap0["headline"])
        self.assertIn("+1 more", ap0["headline"])
        self.assertIn("app-a/STRIPE_KEY", ap0["target"])
        self.assertIn("vercel-prod", ap0["target"])
        self.assertEqual(ap0["grant_id"], "gr-abc12345")
        # Full multi-line summary preserved verbatim for Face ID proof display!
        self.assertEqual(ap0["summary"], "Reworded line one the owner signs\nSecond batched line kept verbatim")
        self.assertIsInstance(ap0["details"], list)
        self.assertEqual(len(ap0["details"]), 2)

        ap1 = body["approvals"][1]
        self.assertEqual(ap1["id"], "ap-job-1")
        self.assertIn("Nightly Sync", ap1["headline"])
        self.assertIn("sync-worker --prod", ap1["target"])

        # 3. Legacy decidedBy normalized away from personal name to "owner (iPhone, Face ID)" + regex fallback for details=None
        hist0 = body["history"][0]
        self.assertEqual(hist0["decidedBy"], "owner (iPhone, Face ID)")
        self.assertIn("app-b/OPENAI_KEY", hist0["headline"])
        self.assertEqual(body["agent_mode"]["changedBy"], "owner (iPhone, Face ID)")

        # 4. Audit log: newest-first, prev/mac omitted, detail scrubbed & flagged via has_detail
        audit_list = body.get("audit")
        self.assertIsInstance(audit_list, list)
        self.assertEqual([a["seq"] for a in audit_list], [2, 1])
        self.assertTrue(audit_list[1]["has_detail"])
        self.assertFalse(audit_list[0]["has_detail"])
        self.assertNotIn("prev", audit_list[0])
        self.assertNotIn("mac", audit_list[0])
        self.assertEqual(body.get("audit_verified"), {"ok": True, "message": "Audit chain intact (2 entries)."})

        # 5. Lazy GET /api/vault/audit?limit=50&verify=1 endpoint (used by Deck Vault tab)
        c_aud, r_aud = await self._raw_http("GET", "/api/vault/audit?limit=50&verify=1")
        self.assertEqual(c_aud, 200, r_aud)
        self.assertTrue(r_aud["ok"])
        self.assertTrue(r_aud["installed"])
        self.assertTrue(r_aud["available"])
        self.assertEqual([a["seq"] for a in r_aud["entries"]], [2, 1])
        self.assertEqual(r_aud["verified"], {"ok": True, "message": "Audit chain intact (2 entries)."})
        self.assertNotIn("sk_live_", json.dumps(r_aud))
        self.assertNotIn("/Users/demo", json.dumps(r_aud))

        # Tampered chain surfaces ok=False with reason
        self._stub_state_file.write_text(
            json.dumps({"frozen": False, "agent_mode_on": False, "has_prior_delegates": True, "pending_am_id": None, "audit_ok": False}),
            encoding="utf-8",
        )
        c_bad, r_bad = await self._raw_http("GET", "/api/vault/audit?limit=50&verify=1")
        self.assertEqual(c_bad, 200)
        self.assertFalse(r_bad["verified"]["ok"])
        self.assertIn("Hash mismatch", r_bad["verified"]["message"])

    async def test_vault_not_installed_exposes_installed_false_and_install_hint(self) -> None:
        """When Vault CLI is absent, GET /api/vault returns installed=False, available=False, and install_hint."""
        vault.invalidate_vault_cache()
        with patch.dict(os.environ, {"FLEET_VAULT_BIN": str(self._state_dir / "missing-vault-bin")}):
            code, body = await self._raw_http("GET", "/api/vault")
        self.assertEqual(code, 200)
        self.assertFalse(body.get("installed"))
        self.assertFalse(body.get("available"))
        self.assertTrue(str(body.get("install_hint") or "").strip())
        self.assertEqual(body.get("audit"), [])

    async def test_agent_mode_on_queues_approval_id_and_handles_already_on_frozen_and_unconfigured(self) -> None:
        """POST /api/vault/agent-mode-on checks `pending` (not exit code), returns approval_id & pending, idempotent on double-tap."""
        local_hdrs = {
            "Host": f"127.0.0.1:{self.port}",
            "Origin": f"http://127.0.0.1:{self.port}",
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
        }
        # 1. Queue agent-mode-on -> returns 200 with pending == approval_id == ap-agentmode-77
        c1, r1 = await self._raw_http("POST", "/api/vault/agent-mode-on", local_hdrs, b"{}")
        self.assertEqual(c1, 200, r1)
        self.assertTrue(r1["ok"])
        self.assertTrue(r1["queued"])
        self.assertEqual(r1["pending"], "ap-agentmode-77")
        self.assertEqual(r1["approval_id"], "ap-agentmode-77")

        # 2. Double-tap returns the same approval id (idempotent)
        c2, r2 = await self._raw_http("POST", "/api/vault/agent-mode-on", local_hdrs, b"{}")
        self.assertEqual(c2, 200)
        self.assertEqual(r2["approval_id"], "ap-agentmode-77")

        # 3. Unfreeze ALSO exposes approval_id alongside pending
        cu, ru = await self._raw_http("POST", "/api/vault/unfreeze", local_hdrs, b"{}")
        self.assertEqual(cu, 200)
        self.assertEqual(ru["pending"], "ap-unfreeze-99")
        self.assertEqual(ru["approval_id"], "ap-unfreeze-99")

        # 4. Freeze and agent-mode-off stay one-tap (even from remote, NO 428 passkey step-up!)
        remote_hdrs = {
            "Host": "fixture.test.ts.net",
            "Tailscale-User-Login": "owner@example.test",
            "X-Forwarded-For": "100.77.88.99",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "fixture.test.ts.net",
            "Origin": "https://fixture.test.ts.net",
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
        }
        with (
            patch.object(server, "verify_tailscale_serve_request", return_value={"ok": True, "device": {"stable_id": "iphone-1"}}),
            patch.object(server, "_owner_tailscale_login", return_value="owner@example.test"),
            patch.object(server, "_active_https_dns", return_value="fixture.test.ts.net"),
        ):
            cf, rf = await self._raw_http("POST", "/api/vault/freeze", remote_hdrs, b"{}")
            self.assertEqual(cf, 200, rf)
            self.assertTrue(rf["vault"]["frozen"])

            # Agent-mode-on while frozen -> 400 with Vault's error text
            cam_fr, ram_fr = await self._raw_http("POST", "/api/vault/agent-mode-on", remote_hdrs, b"{}")
            self.assertEqual(cam_fr, 400)
            self.assertIn("frozen", ram_fr.get("error", "").lower())

            # Agent-mode-off stays one-tap (200, no 428)
            c_off, r_off = await self._raw_http("POST", "/api/vault/agent-mode-off", remote_hdrs, b"{}")
            self.assertEqual(c_off, 200, r_off)

            # Remote approve WITHOUT proof still requires passkey step-up (428)!
            c_ap, r_ap = await self._raw_http("POST", "/api/vault/approvals/ap-struct-1/approve", remote_hdrs, b"{}")
            self.assertEqual(c_ap, 428)
            self.assertTrue(r_ap.get("passkey_required"))

        # 5. Already on -> ok=True, queued=False, pending=None
        self._stub_state_file.write_text(
            json.dumps({"frozen": False, "agent_mode_on": True, "has_prior_delegates": True, "pending_am_id": None}),
            encoding="utf-8",
        )
        c_on, r_on = await self._raw_http("POST", "/api/vault/agent-mode-on", local_hdrs, b"{}")
        self.assertEqual(c_on, 200)
        self.assertTrue(r_on["ok"])
        self.assertFalse(r_on["queued"])
        self.assertIsNone(r_on["approval_id"])

        # 6. Never configured (no earlier delegates) -> 400 with Vault's guidance text
        self._stub_state_file.write_text(
            json.dumps({"frozen": False, "agent_mode_on": False, "has_prior_delegates": False, "pending_am_id": None}),
            encoding="utf-8",
        )
        c_nc, r_nc = await self._raw_http("POST", "/api/vault/agent-mode-on", local_hdrs, b"{}")
        self.assertEqual(c_nc, 400)
        self.assertIn("delegate", r_nc.get("error", "").lower())

    async def test_vault_post_routes_omit_raw_result_and_scrub_messages(self) -> None:
        """Follow-up 2: Vault POST routes must NEVER return raw Vault `result` or leak private paths/IPs/secret keys."""
        local_hdrs = {
            "Host": f"127.0.0.1:{self.port}",
            "Origin": f"http://127.0.0.1:{self.port}",
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
        }
        endpoints = [
            "/api/vault/agent-mode-on",
            "/api/vault/agent-mode-off",
            "/api/vault/freeze",
            "/api/vault/unfreeze",
            "/api/vault/approvals/ap-struct-1/approve",
            "/api/vault/approvals/ap-struct-1/deny",
        ]
        for ep in endpoints:
            code, body = await self._raw_http("POST", ep, local_hdrs, b"{}")
            self.assertEqual(code, 200, f"{ep} failed: {code} {body}")
            self.assertNotIn("result", body, f"{ep} leaked raw Vault 'result' key: {body}")
            blob = json.dumps(body)
            for forbidden in ("raw_debug", "secretValue", "sk_live_LEAK_999999", "/Users/", "100.64.9.9"):
                self.assertNotIn(forbidden, blob, f"{ep} leaked {forbidden!r} in response: {blob}")


if __name__ == "__main__":
    unittest.main()
