"""Failing-first tests for read-only `GET /api/vault/passkeys` Vault passkey trust status."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import asyncio
import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from fleetd import config, demo_backend, demo_store, server, vault, webauthn


class TestVaultPasskeysTrust(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-vpk-")
        self.root = Path(self._td.name)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(mode=0o700)
        self._prev_state = os.environ.get("FLEET_STATE_DIR")
        self._prev_vbin = os.environ.get("FLEET_VAULT_BIN")
        os.environ["FLEET_STATE_DIR"] = str(self.state_dir)
        vault.invalidate_vault_cache()

    def tearDown(self) -> None:
        vault.invalidate_vault_cache()
        if self._prev_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._prev_state
        if self._prev_vbin is None:
            os.environ.pop("FLEET_VAULT_BIN", None)
        else:
            os.environ["FLEET_VAULT_BIN"] = self._prev_vbin
        self._td.cleanup()

    def _seed_fleet_passkeys(self, items: list[dict]) -> None:
        webauthn.save_passkeys(items)

    def _make_fake_vault(self, script_body: str) -> Path:
        vbin = self.root / "fake-vault"
        vbin.write_text("#!/bin/bash\n" + script_body, encoding="utf-8")
        vbin.chmod(0o755)
        os.environ["FLEET_VAULT_BIN"] = str(vbin)
        return vbin

    def test_01_matching_id_and_rpid_trusted_host_change_untrusted_and_local_or_legacy_omitted(self) -> None:
        self._seed_fleet_passkeys([
            {
                "id": "cred-trusted-01",
                "label": "iPhone Face ID",
                "rp_id": "studio.example.test",
                "public_key_pem": "-----BEGIN PUBLIC KEY-----\nSECRET_PUB\n-----END PUBLIC KEY-----\n",
                "sign_count": 7,
                "created_at": 1700000100.0,
                "last_used_at": 1700000150.0,
            },
            {
                "id": "cred-untrusted-02",
                "label": "iPad Touch ID",
                "rp_id": "studio.example.test",
                "public_key_pem": "-----BEGIN PUBLIC KEY-----\nPUB2\n-----END PUBLIC KEY-----\n",
                "sign_count": 1,
                "created_at": 1700000200.0,
                "last_used_at": 1700000200.0,
            },
            {
                "id": "cred-host-moved-03",
                "label": "Renamed Host Phone",
                "rp_id": "new-studio.example.test",
                "public_key_pem": "-----BEGIN PUBLIC KEY-----\nPUB3\n-----END PUBLIC KEY-----\n",
                "sign_count": 3,
                "created_at": 1700000300.0,
                "last_used_at": 1700000300.0,
            },
            # Loopback, localhost, and legacy pre-rp_id passkeys MUST be excluded
            {"id": "cred-local-04", "label": "Localhost", "rp_id": "localhost", "created_at": 1700000400.0},
            {"id": "cred-loopv4-05", "label": "LoopV4", "rp_id": "127.0.0.1", "created_at": 1700000500.0},
            {"id": "cred-loopv6-06", "label": "LoopV6", "rp_id": "::1", "created_at": 1700000600.0},
            {"id": "cred-sublocal-07", "label": "SubLocal", "rp_id": "deck.localhost", "created_at": 1700000700.0},
            {"id": "cred-legacy-08", "label": "Legacy No RP", "created_at": 1700000800.0},
        ])

        vault_resp = {
            "ok": True,
            "data": [
                {
                    "credentialId": "cred-trusted-01",
                    "label": "iPhone Face ID",
                    "rpId": "STUDIO.EXAMPLE.TEST.",
                    "trustedAt": "2026-11-20T15:12:55Z",
                    "extraSecretField": "must-not-appear",
                },
                {
                    # Same credentialId as cred-host-moved-03, but trusted for OLD host only -> MUST NOT count!
                    "credentialId": "cred-host-moved-03",
                    "label": "Old Host Entry",
                    "rpId": "old-studio.example.test",
                    "trustedAt": "2026-11-20T15:12:55Z",
                },
                {
                    # Present in Vault only (not in Fleet passkeys.json) -> MUST NOT be returned
                    "credentialId": "cred-vault-only-99",
                    "label": "Other Device",
                    "rpId": "studio.example.test",
                    "trustedAt": "2026-11-20T15:12:55Z",
                },
            ],
        }
        self._make_fake_vault(f"printf '%s\\n' {json.dumps(json.dumps(vault_resp))}\n")

        stderr_buf = io.StringIO()
        with mock.patch.object(_sys, "stderr", stderr_buf):
            res = vault.collect_vault_passkeys()

        self.assertTrue(res["known"])
        pks = res["passkeys"]
        self.assertEqual([p["id"] for p in pks], ["cred-trusted-01", "cred-untrusted-02", "cred-host-moved-03"])
        self.assertEqual(
            pks[0],
            {
                "id": "cred-trusted-01",
                "label": "iPhone Face ID",
                "host": "studio.example.test",
                "created_at": 1700000100.0,
                "trusted": True,
            },
        )
        self.assertEqual(
            pks[1],
            {
                "id": "cred-untrusted-02",
                "label": "iPad Touch ID",
                "host": "studio.example.test",
                "created_at": 1700000200.0,
                "trusted": False,
            },
        )
        self.assertEqual(
            pks[2],
            {
                "id": "cred-host-moved-03",
                "label": "Renamed Host Phone",
                "host": "new-studio.example.test",
                "created_at": 1700000300.0,
                "trusted": False,
            },
        )
        blob = json.dumps(res)
        self.assertNotIn("PUBLIC KEY", blob)
        self.assertNotIn("extraSecretField", blob)
        self.assertNotIn("cred-vault-only-99", blob)
        self.assertNotIn("cred-trusted-01", stderr_buf.getvalue())

    def test_02_vault_empty_list_is_known_true_with_untrusted_entries(self) -> None:
        self._seed_fleet_passkeys([
            {"id": "cred-a", "label": "Phone A", "rp_id": "studio.example.test", "created_at": 1700000111.0},
        ])
        self._make_fake_vault('printf \'{"ok": true, "data": []}\\n\'\n')
        res = vault.collect_vault_passkeys()
        self.assertEqual(
            res,
            {
                "known": True,
                "passkeys": [
                    {
                        "id": "cred-a",
                        "label": "Phone A",
                        "host": "studio.example.test",
                        "created_at": 1700000111.0,
                        "trusted": False,
                    }
                ],
            },
        )

    def test_03_vault_missing_timeout_error_or_unreadable_returns_known_false_never_trusted_false(self) -> None:
        self._seed_fleet_passkeys([
            {"id": "cred-x", "label": "Phone X", "rp_id": "studio.example.test", "created_at": 1700000999.0},
        ])

        # (a) Vault binary missing
        os.environ["FLEET_VAULT_BIN"] = str(self.root / "no-such-vault")
        vault.invalidate_vault_cache()
        self.assertIsNone(vault.list_vault_trusted_passkeys())
        self.assertEqual(vault.collect_vault_passkeys(), {"known": False, "passkeys": []})

        # (b) Vault returns ok: false (error -> unknown, NOT "no phone trusted"!)
        self._make_fake_vault('printf \'{"ok": false, "error": "keychain unavailable"}\\n\'\n')
        vault.invalidate_vault_cache()
        self.assertIsNone(vault.list_vault_trusted_passkeys())
        self.assertEqual(vault.collect_vault_passkeys(), {"known": False, "passkeys": []})

        # (c) Vault returns unreadable non-JSON output (even with exit 0)
        self._make_fake_vault('printf \'not-json-at-all\\n\'\n')
        vault.invalidate_vault_cache()
        self.assertIsNone(vault.list_vault_trusted_passkeys())
        self.assertEqual(vault.collect_vault_passkeys(), {"known": False, "passkeys": []})

        # (d) Vault returns ok: true with non-list data or non-dict items
        self._make_fake_vault('printf \'{"ok": true, "data": "bad"}\\n\'\n')
        vault.invalidate_vault_cache()
        self.assertEqual(vault.collect_vault_passkeys(), {"known": False, "passkeys": []})

        self._make_fake_vault('printf \'{"ok": true, "data": ["bad-item"]}\\n\'\n')
        vault.invalidate_vault_cache()
        self.assertEqual(vault.collect_vault_passkeys(), {"known": False, "passkeys": []})

        # (e) Vault times out (and verify timeout is bounded <= 3.0s)
        seen_timeouts: list[float] = []

        def _fake_run(args, timeout=6.0, stdin_text=None):
            seen_timeouts.append(float(timeout))
            return 124, {"ok": False, "error": "vault command timed out"}

        vault.invalidate_vault_cache()
        with mock.patch.object(vault, "_run_vault", side_effect=_fake_run):
            self.assertIsNone(vault.list_vault_trusted_passkeys())
            self.assertEqual(vault.collect_vault_passkeys(), {"known": False, "passkeys": []})
        self.assertEqual(len(seen_timeouts), 1)
        self.assertLessEqual(seen_timeouts[0], 3.0)

    def test_04_cache_5s_ttl_bounds_vault_cli_calls_while_passkeys_json_reads_fresh(self) -> None:
        self._seed_fleet_passkeys([
            {"id": "cred-1", "label": "Phone 1", "rp_id": "studio.example.test", "created_at": 1700001000.0},
        ])
        calls: list[list[str]] = []

        def _fake_run(args, timeout=6.0, stdin_text=None):
            calls.append(list(args))
            return 0, {
                "ok": True,
                "data": [{"credentialId": "cred-1", "label": "Phone 1", "rpId": "studio.example.test", "trustedAt": "2026-12-19T12:00:00Z"}],
            }

        with mock.patch.object(vault, "_run_vault", side_effect=_fake_run):
            r1 = vault.collect_vault_passkeys()
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0], ["passkey", "ls", "--json"])
            self.assertTrue(r1["known"] and len(r1["passkeys"]) == 1 and r1["passkeys"][0]["trusted"] is True)

            # Enroll a second Fleet passkey right away: next call uses cached Vault list (still 1 CLI call)
            # yet immediately includes the new Fleet passkey as trusted=False!
            self._seed_fleet_passkeys([
                {"id": "cred-1", "label": "Phone 1", "rp_id": "studio.example.test", "created_at": 1700001000.0},
                {"id": "cred-2", "label": "Phone 2", "rp_id": "studio.example.test", "created_at": 1700002000.0},
            ])
            r2 = vault.collect_vault_passkeys()
            self.assertEqual(len(calls), 1, "Expected 5s cache hit for vault passkey ls")
            self.assertEqual([(p["id"], p["trusted"]) for p in r2["passkeys"]], [("cred-1", True), ("cred-2", False)])

            # After invalidating cache, Vault CLI is called again
            vault.invalidate_vault_cache()
            vault.collect_vault_passkeys()
            self.assertEqual(len(calls), 2)

    def test_05_http_endpoint_auth_loopback_remote_state_privacy_and_readonly_only(self) -> None:
        self._seed_fleet_passkeys([
            {
                "id": "cred-http-1",
                "label": "iPhone Face ID",
                "rp_id": "studio.example.test",
                "public_key_pem": "-----BEGIN PUBLIC KEY-----\nPEM\n-----END PUBLIC KEY-----\n",
                "created_at": 1700005555.0,
                "last_used_at": 1700005666.0,
            }
        ])
        self._make_fake_vault(
            'printf \'{"ok": true, "data": [{"credentialId": "cred-http-1", "label": "iPhone Face ID", "rpId": "studio.example.test", "trustedAt": "2026-12-19T12:00:00Z"}]}\\n\'\n'
        )
        raw_state = {
            "sessions": [],
            "accounts": [],
            "system": {},
            "security": {
                "passkey_enforced": True,
                "passkeys": webauthn.list_passkeys_public(),
                "trusted_devices": {"enrolled": [], "pending": []},
            },
        }

        async def _run() -> None:
            with mock.patch.object(server, "build_state_payload", return_value=raw_state):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                tok = config.get_or_create_auth_token()

                def _req(method: str, path: str, headers: dict[str, str] | None = None, body: bytes | None = None):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        data=body,
                        headers=headers or {},
                        method=method,
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=10.0) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as e:
                        try:
                            raw = e.read().decode("utf-8", errors="replace")
                        finally:
                            e.close()
                        try:
                            return e.code, json.loads(raw)
                        except ValueError:
                            return e.code, {"raw": raw}

                try:
                    # 1. Loopback GET /api/vault/passkeys -> 200 with created_at matching /api/state
                    st_vpk, body_vpk = await asyncio.to_thread(_req, "GET", "/api/vault/passkeys")
                    self.assertEqual(st_vpk, 200, body_vpk)
                    self.assertEqual(
                        body_vpk,
                        {
                            "known": True,
                            "passkeys": [
                                {
                                    "id": "cred-http-1",
                                    "label": "iPhone Face ID",
                                    "host": "studio.example.test",
                                    "created_at": 1700005555.0,
                                    "trusted": True,
                                }
                            ],
                        },
                    )

                    # 2. /api/state STILL omits passkey IDs, and created_at matches GET /api/vault/passkeys!
                    st_state, body_state = await asyncio.to_thread(_req, "GET", "/api/state")
                    self.assertEqual(st_state, 200)
                    state_pks = body_state["security"]["passkeys"]
                    self.assertEqual(len(state_pks), 1)
                    self.assertNotIn("id", state_pks[0])
                    self.assertNotIn("cred-http-1", json.dumps(body_state))
                    self.assertEqual(state_pks[0]["created_at"], body_vpk["passkeys"][0]["created_at"])

                    # 3. Unauthenticated non-loopback (simulated via X-Forwarded-For without Tailscale auth) -> 401
                    st_unauth, _ = await asyncio.to_thread(
                        _req, "GET", "/api/vault/passkeys", {"X-Forwarded-For": "100.64.0.9"}
                    )
                    self.assertEqual(st_unauth, 401)

                    # 4. Authenticated remote (Bearer token) -> 200
                    st_auth, body_auth = await asyncio.to_thread(
                        _req,
                        "GET",
                        "/api/vault/passkeys",
                        {"X-Forwarded-For": "100.64.0.9", "Authorization": f"Bearer {tok}"},
                    )
                    self.assertEqual(st_auth, 200)
                    self.assertTrue(body_auth["known"])

                    # 5. DNS-rebind Host -> 403
                    st_reb, _ = await asyncio.to_thread(
                        _req, "GET", "/api/vault/passkeys", {"Host": f"evil.example:{port}"}
                    )
                    self.assertEqual(st_reb, 403)

                    # 6. Read-only only: POST to /api/vault/passkeys or /trust -> 404
                    st_post, _ = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/vault/passkeys",
                        {"Content-Type": "application/json"},
                        b"{}",
                    )
                    self.assertEqual(st_post, 404)
                    st_post2, _ = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/vault/passkeys/trust",
                        {"Content-Type": "application/json"},
                        b'{"id":"cred-http-1"}',
                    )
                    self.assertEqual(st_post2, 404)
                finally:
                    await srv.close()

        asyncio.run(_run())

        # 7. DemoBackend returns known=False, passkeys=[] (zero hostnames or IDs)
        demo_be = demo_backend.DemoBackend(demo_store.DemoStore({"sessions": [], "accounts": []}))
        self.assertEqual(demo_be.collect_vault_passkeys(), {"known": False, "passkeys": []})

    def test_06_fleet_isolated_returns_known_false_zero_subprocess_and_devices_copy_updated(self) -> None:
        self._seed_fleet_passkeys([
            {"id": "cred-iso-1", "label": "Phone", "rp_id": "studio.example.test", "created_at": 1700001234.0},
        ])
        self._make_fake_vault('echo "SHOULD NOT RUN" >&2; exit 99\n')
        vault.invalidate_vault_cache()

        prev_iso = os.environ.get("FLEET_ISOLATED")
        os.environ["FLEET_ISOLATED"] = "1"
        try:
            with mock.patch.object(vault, "_run_vault", side_effect=AssertionError("Must not call vault in FLEET_ISOLATED mode!")):
                self.assertIsNone(vault.list_vault_trusted_passkeys())
                self.assertEqual(vault.collect_vault_passkeys(), {"known": False, "passkeys": []})
        finally:
            if prev_iso is None:
                os.environ.pop("FLEET_ISOLATED", None)
            else:
                os.environ["FLEET_ISOLATED"] = prev_iso

        # Verify waiting-device copy points to "Settings → Devices" (no stale "Settings → Security")
        repo_root = Path(__file__).resolve().parents[1]
        for rel in ("fleetd/server.py", "fleetd/security.py"):
            src = (repo_root / rel).read_text(encoding="utf-8")
            self.assertNotIn("Settings → Security", src, f"{rel} still has stale 'Settings → Security' wording")
            self.assertIn("Settings → Devices", src, f"{rel} missing updated 'Settings → Devices' wording")


if __name__ == "__main__":
    unittest.main()
