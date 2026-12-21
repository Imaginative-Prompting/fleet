"""End-to-end remote phone flow verification on `next` side port using throwaway stub PTY seats only.

Covers:
1. Remote Deck auth (401 unauthenticated; 200 HTML + sliding Secure cookie + sanitized /api/state with owner cookie + X-Forwarded-* headers).
2. Throwaway PTY seat send -> peek -> park -> reopen over HTTP as a remote client (zero live CLIs or ~/.ip-fleet touches).
3. Brief resolve with passkey_required=True returns 428 without proof on remote requests and rejects simulated WebAuthn assertions.
4. Vault approve/deny returns 428 without proof and 403 on simulated bound proofs.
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
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import config, server, spawner

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestNextPhoneFlowsE2E(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._state_dir = Path(self._tmp.name) / "state"
        self._state_dir.mkdir(mode=0o700)
        os.chmod(self._state_dir, 0o700)
        self._cwd = Path(self._tmp.name) / "proj"
        self._cwd.mkdir()

        # Tiny pure-Python stub interactive CLI that echoes lines read from stdin
        self._stub_cli = Path(self._tmp.name) / "stub-cli.py"
        self._stub_cli.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "print('STUB_READY>', flush=True)\n"
            "for line in sys.stdin:\n"
            "    s = line.strip()\n"
            "    if s:\n"
            "        print(f'ECHO:{s}', flush=True)\n",
            encoding="utf-8",
        )
        self._stub_cli.chmod(self._stub_cli.stat().st_mode | stat.S_IXUSR)

        self._saved = {
            k: os.environ.get(k)
            for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_NO_DAEMON", "FLEET_PORT", "FLEET_VAULT_NO_NOTIFY")
        }
        os.environ["FLEET_STATE_DIR"] = str(self._state_dir)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_NO_DAEMON"] = "1"
        os.environ["FLEET_VAULT_NO_NOTIFY"] = "1"
        self._procs: list[subprocess.Popen[Any]] = []

    def tearDown(self) -> None:
        for proc in self._procs:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=3.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def _spawn_throwaway_pty(self, name: str, session_id: str) -> subprocess.Popen[Any]:
        """Launch a real `fleetd.pty_host` process inside the isolated temp state dir with our stub CLI."""
        config.ensure_dirs()
        cmd = [
            sys.executable,
            "-m",
            "fleetd.pty_host",
            "--name",
            name,
            "--cli",
            "codex",
            "--account",
            "codex",
            "--role",
            "worker",
            "--cwd",
            str(self._cwd),
            "--",
            sys.executable,
            str(self._stub_cli),
        ]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        env["FLEET_STATE_DIR"] = str(self._state_dir)
        proc = subprocess.Popen(
            cmd,
            cwd=str(self._cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self._procs.append(proc)

        # Wait for session JSON + UDS socket to appear
        sfile = self._state_dir / "sessions" / f"{name}.json"
        sock = self._state_dir / "socks" / f"{name}.sock"
        deadline = time.time() + 8.0
        while time.time() < deadline:
            if sfile.exists() and sock.exists():
                break
            time.sleep(0.1)
        self.assertTrue(sfile.exists(), "throwaway pty_host session json did not appear")
        self.assertTrue(sock.exists(), "throwaway pty_host sock did not appear")

        # Record manifest entry with resume session_id so park/reopen round-trip cleanly
        man_path = self._state_dir / "manifest.json"
        man = config.read_json(man_path, {"sessions": []}) or {"sessions": []}
        entries = [e for e in (man.get("sessions") or []) if str(e.get("name") or "").lower() != name.lower()]
        entries.append(
            {
                "name": name,
                "cli": "codex",
                "account": "codex",
                "role": "worker",
                "cwd": str(self._cwd),
                "project": "proj",
                "session_id": session_id,
                "status": "active",
                "created_at": time.time(),
            }
        )
        config.write_json_atomic(man_path, {"sessions": entries}, mode=0o600)
        # Wait briefly for stub readiness banner
        time.sleep(0.35)
        return proc

    def test_remote_phone_flows_end_to_end(self) -> None:
        tok = config.get_or_create_auth_token()
        # Register a dummy ES256 passkey record so remote passkey step-up is enforced (428 without proof)
        config.write_json_atomic(
            self._state_dir / "passkeys.json",
            [
                {
                    "id": "pk-phone-test-1",
                    "label": "Test iPhone Face ID",
                    "public_key_pem": "-----BEGIN PUBLIC KEY-----\nDUMMY\n-----END PUBLIC KEY-----\n",
                    "sign_count": 1,
                    "created_at": time.time() - 3600,
                }
            ],
            mode=0o600,
        )

        # Launch a real throwaway PTY seat in our isolated temp dir
        self._spawn_throwaway_pty("throwaway-phone", "11111111-2222-3333-4444-555555555555")

        # Fake reopen launcher that starts a fresh stub PTY host with the same name (zero real CLIs)
        def _fake_reopen_spawn(**kw: Any) -> dict[str, Any]:
            nm = str(kw["name"])
            self._spawn_throwaway_pty(nm, str(kw.get("resume_id") or "11111111-2222-3333-4444-555555555555"))
            return {"ok": True, "name": nm, "launch_mode": "headless", "verified_alive": True}

        remote_base_hdrs = {
            "X-Forwarded-For": "100.77.88.99",
            "X-Forwarded-Proto": "https",
        }
        authed_remote_hdrs = {
            **remote_base_hdrs,
            "Cookie": f"fleet_auth={tok}",
        }

        async def _run() -> None:
            srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
            await srv.start()
            port = srv.server.sockets[0].getsockname()[1]

            def _req(
                method: str,
                path: str,
                body: dict[str, Any] | None = None,
                hdrs: dict[str, str] | None = None,
            ) -> tuple[int, dict[str, str], bytes]:
                data = json.dumps(body).encode("utf-8") if body is not None else None
                h = dict(hdrs or {})
                if data is not None:
                    h.setdefault("Content-Type", "application/json")
                req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=h, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=10.0) as r:
                        return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
                except urllib.error.HTTPError as e:
                    return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()

            try:
                # 1. Unauthenticated remote client -> 401 on API
                st_unauth, _, _ = await asyncio.to_thread(_req, "GET", "/api/state", None, remote_base_hdrs)
                self.assertEqual(st_unauth, 401)

                # 2. Authenticated remote phone client loads Deck HTML + gets Secure sliding cookie + sanitized /api/state
                st_html, hdr_html, html_bytes = await asyncio.to_thread(_req, "GET", "/", None, authed_remote_hdrs)
                self.assertEqual(st_html, 200)
                self.assertIn(b"Fleet", html_bytes)
                self.assertIn("fleet_auth=", hdr_html.get("set-cookie", ""))
                self.assertIn("Secure", hdr_html.get("set-cookie", ""))

                st_state, _, state_bytes = await asyncio.to_thread(_req, "GET", "/api/state", None, authed_remote_hdrs)
                self.assertEqual(st_state, 200)
                st_json = json.loads(state_bytes.decode("utf-8"))
                self.assertNotIn("demo", st_json)
                self.assertNotIn("project_catalog", st_json)
                self.assertNotIn(str(self._state_dir), state_bytes.decode("utf-8"))
                self.assertIn("throwaway-phone", [s["name"] for s in st_json["sessions"]])

                # Remote ?scope=internal MUST fail-closed to sanitized payload
                st_int, _, int_bytes = await asyncio.to_thread(
                    _req, "GET", "/api/state?scope=internal", None, {**authed_remote_hdrs, "Authorization": f"Bearer {tok}"}
                )
                self.assertEqual(st_int, 200)
                int_json = json.loads(int_bytes.decode("utf-8"))
                self.assertNotIn("cwd", int_json["sessions"][0])

                # 3. Remote SEND -> PEEK on throwaway PTY seat
                st_send, _, send_bytes = await asyncio.to_thread(
                    _req,
                    "POST",
                    "/api/sessions/throwaway-phone/send",
                    {"message": "PING_FROM_PHONE_42", "sender": "owner"},
                    authed_remote_hdrs,
                )
                self.assertEqual(st_send, 200, send_bytes.decode("utf-8"))
                send_res = json.loads(send_bytes.decode("utf-8"))
                self.assertTrue(send_res["ok"])
                self.assertTrue(send_res["delivered"])
                self.assertIsNotNone(send_res.get("delivered_at"))

                # Poll peek briefly for stub CLI echo
                seen_echo = False
                for _ in range(20):
                    st_pk, _, pk_bytes = await asyncio.to_thread(
                        _req, "GET", "/api/sessions/throwaway-phone/peek?lines=40", None, authed_remote_hdrs
                    )
                    self.assertEqual(st_pk, 200)
                    pk_json = json.loads(pk_bytes.decode("utf-8"))
                    joined = "\n".join(pk_json.get("lines") or [])
                    if "ECHO:" in joined and "PING_FROM_PHONE_42" in joined:
                        seen_echo = True
                        break
                    await asyncio.sleep(0.15)
                self.assertTrue(seen_echo, f"Expected echoed phone message in peek, got: {pk_json}")

                # 4. Remote PARK -> verify parked -> REOPEN throwaway seat
                st_park, _, park_bytes = await asyncio.to_thread(
                    _req,
                    "POST",
                    "/api/sessions/throwaway-phone/park",
                    {"force": True},
                    authed_remote_hdrs,
                )
                self.assertEqual(st_park, 200, park_bytes.decode("utf-8"))
                park_res = json.loads(park_bytes.decode("utf-8"))
                self.assertTrue(park_res["ok"])
                self.assertEqual(park_res["status"], "parked")
                self.assertEqual(park_res["session_id"], "11111111-2222-3333-4444-555555555555")

                with patch.object(spawner, "spawn_session", side_effect=_fake_reopen_spawn):
                    st_reop, _, reop_bytes = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/sessions/throwaway-phone/reopen",
                        {"headless": True},
                        authed_remote_hdrs,
                    )
                self.assertEqual(st_reop, 200, reop_bytes.decode("utf-8"))
                reop_res = json.loads(reop_bytes.decode("utf-8"))
                self.assertTrue(reop_res["ok"])

                # Verify reopened throwaway seat answers peek again
                st_pk2, _, pk2_bytes = await asyncio.to_thread(
                    _req, "GET", "/api/sessions/throwaway-phone/peek?lines=20", None, authed_remote_hdrs
                )
                self.assertEqual(st_pk2, 200, pk2_bytes.decode("utf-8"))

                # 5. Remote brief resolve with passkey_required=True -> 428 without proof; simulated proof rejected!
                st_pb, _, pb_bytes = await asyncio.to_thread(
                    _req,
                    "POST",
                    "/api/briefs",
                    {
                        "session": "throwaway-phone",
                        "title": "Confirm production deploy",
                        "summary": "Requires Face ID step-up",
                        "kind": "question",
                        "passkey_required": True,
                    },
                    authed_remote_hdrs,
                )
                self.assertEqual(st_pb, 200, pb_bytes.decode("utf-8"))
                bid = json.loads(pb_bytes.decode("utf-8"))["brief"]["id"]

                st_res428, _, res428_bytes = await asyncio.to_thread(
                    _req,
                    "POST",
                    f"/api/briefs/{bid}/resolve",
                    {"answer": "Ship it"},
                    authed_remote_hdrs,
                )
                self.assertEqual(st_res428, 428, res428_bytes.decode("utf-8"))
                self.assertTrue(json.loads(res428_bytes.decode("utf-8")).get("passkey_required"))

                st_sim_assert, _, sim_assert_bytes = await asyncio.to_thread(
                    _req,
                    "POST",
                    "/api/webauthn/assert/verify",
                    {"credential": {"id": "pk-phone-test-1", "simulated": True}},
                    authed_remote_hdrs,
                )
                self.assertEqual(st_sim_assert, 400, sim_assert_bytes.decode("utf-8"))

                # 6. Remote Vault approve & deny refused without proof (428) and refused on simulated bound proof (403)
                st_v428, _, v428_bytes = await asyncio.to_thread(
                    _req,
                    "POST",
                    "/api/vault/approvals/ap-phone-test/approve",
                    {},
                    authed_remote_hdrs,
                )
                self.assertEqual(st_v428, 428, v428_bytes.decode("utf-8"))
                self.assertTrue(json.loads(v428_bytes.decode("utf-8")).get("passkey_required"))

                st_vd428, _, vd428_bytes = await asyncio.to_thread(
                    _req,
                    "POST",
                    "/api/vault/approvals/ap-phone-test/deny",
                    {},
                    authed_remote_hdrs,
                )
                self.assertEqual(st_vd428, 428, vd428_bytes.decode("utf-8"))

                st_v403, _, v403_bytes = await asyncio.to_thread(
                    _req,
                    "POST",
                    "/api/vault/approvals/ap-phone-test/approve",
                    {
                        "proof": {
                            "action": "approve",
                            "approvalId": "ap-phone-test",
                            "summarySha256": "deadbeef",
                            "nonce": "n1",
                            "simulated": True,
                        }
                    },
                    authed_remote_hdrs,
                )
                self.assertEqual(st_v403, 403, v403_bytes.decode("utf-8"))
            finally:
                await srv.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
