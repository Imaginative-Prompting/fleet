"""Failing-first tests for 127.0.0.1 bind default + opt-in multi-Mac Tailscale peer bind & side-port sync."""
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
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import config, nodes, security, server


class TestBindDefaultAndTailscalePeerSync(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-bind-sync-")
        self._root = Path(self._tmp.name)
        os.chmod(self._root, 0o700)
        self._prev_env = {
            k: os.environ.get(k)
            for k in (
                "FLEET_STATE_DIR",
                "FLEET_ISOLATED",
                "FLEET_INPROCESS_STATE_REFRESH",
                "FLEET_VAULT_NO_NOTIFY",
                "FLEET_BIND_TAILSCALE",
                "FLEET_HOST",
            )
        }
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
        os.environ["FLEET_VAULT_NO_NOTIFY"] = "1"
        os.environ.pop("FLEET_BIND_TAILSCALE", None)
        os.environ.pop("FLEET_HOST", None)
        self._state_a = self._root / "node-a"
        self._state_a.mkdir(mode=0o700)
        os.environ["FLEET_STATE_DIR"] = str(self._state_a)

    async def asyncTearDown(self) -> None:
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    async def test_fresh_install_defaults_to_loopback_only_and_rejects_wildcard(self) -> None:
        """Fresh install defaults DEFAULT_HOST to 127.0.0.1, binds loopback only, and refuses 0.0.0.0 / ::."""
        self.assertEqual(config.DEFAULT_HOST, "127.0.0.1")
        self.assertFalse(config.get_bind_tailscale_peers())

        with self.assertRaises(ValueError):
            server.FleetHTTPServer(host="0.0.0.0", port=0)
        with self.assertRaises(ValueError):
            server.FleetHTTPServer(host="::", port=0)

        with patch.object(
            server,
            "build_state_payload",
            return_value={"sessions": [], "parked": [], "briefs": [], "accounts": [], "proposals": [], "nodes": [], "system": {}, "updated_at": 1.0},
        ):
            srv = server.FleetHTTPServer(port=0)
            await srv.start()
            try:
                assert srv.server is not None and srv.server.sockets
                bound_addrs = [sock.getsockname()[0] for sock in srv.server.sockets]
                self.assertEqual(bound_addrs, ["127.0.0.1"])
                self.assertNotIn("0.0.0.0", bound_addrs)
                self.assertIsNone(srv._tailscale_server)
            finally:
                await srv.close()

    async def test_opt_in_tailscale_bind_retries_until_tailscale_up_and_never_binds_wildcard(self) -> None:
        """Opt-in bind_tailscale_peers retries cleanly while Tailscale is down, ignores invalid IPs, and binds Tailscale IP once up."""
        ts_ip = server._resolve_tailscale_bind_ip()
        if not ts_ip:
            self.skipTest("No local Tailscale IPv4 address active on this host")

        # Simulate Tailscale offline -> bogus non-Tailscale IP -> real Tailscale IP
        sequence = iter([None, "0.0.0.0", "192.168.1.50", ts_ip, ts_ip, ts_ip])

        def _fake_ts_ip() -> str | None:
            return next(sequence, ts_ip)

        config.set_bind_tailscale_peers(True)
        self.assertTrue(config.get_bind_tailscale_peers())

        with patch.object(
            server,
            "build_state_payload",
            return_value={"sessions": [], "parked": [], "briefs": [], "accounts": [], "proposals": [], "nodes": [], "system": {}, "updated_at": 1.0},
        ):
            srv = server.FleetHTTPServer(
                port=0,
                tailscale_ip_fn=_fake_ts_ip,
                tailscale_retry_sec=0.05,
            )
            await srv.start()
            try:
                # Primary listener is immediately ready on 127.0.0.1 while Tailscale retries
                assert srv.server is not None and srv.server.sockets
                self.assertEqual([s.getsockname()[0] for s in srv.server.sockets], ["127.0.0.1"])

                deadline = asyncio.get_running_loop().time() + 3.0
                while srv._tailscale_server is None and asyncio.get_running_loop().time() < deadline:
                    await asyncio.sleep(0.05)

                self.assertIsNotNone(srv._tailscale_server, "Tailscale peer listener should bind after retries")
                assert srv._tailscale_server is not None and srv._tailscale_server.sockets
                ts_addrs = [s.getsockname()[0] for s in srv._tailscale_server.sockets]
                self.assertEqual(ts_addrs, [ts_ip])
                self.assertNotIn("0.0.0.0", ts_addrs)
                self.assertEqual(srv._tailscale_bound_ip, ts_ip)
            finally:
                await srv.close()

    async def test_two_side_port_daemons_sync_over_tailscale_ip_with_opt_in_only(self) -> None:
        """Two isolated side-port daemons on this Mac sync over the Tailscale IP when opted in (never 0.0.0.0)."""
        ts_ip = server._resolve_tailscale_bind_ip()
        if not ts_ip:
            self.skipTest("No local Tailscale IPv4 address active on this host")

        state_hub = self._root / "hub-state"
        state_peer = self._root / "peer-state"
        state_hub.mkdir(mode=0o700)
        state_peer.mkdir(mode=0o700)

        shared_peer_token = "side-port-shared-peer-tok-test"
        for sd in (state_hub, state_peer):
            os.environ["FLEET_STATE_DIR"] = str(sd)
            config.write_json_atomic(sd / "auth.json", {"token": shared_peer_token, "peer_token": shared_peer_token}, mode=0o600)
            security.enroll_device(
                "side-port-peer-dev-1",
                node_key="nodekey:test-side-port-1",
                label="Peer Mac",
                os_name="macOS",
                ip=ts_ip,
                enrolled_by="test",
            )

        def _fake_whois(ip_str: str) -> dict[str, Any]:
            return {
                "stable_id": "side-port-peer-dev-1",
                "node_key": "nodekey:test-side-port-1",
                "login": "owner@example.test",
                "host_name": "peer-mac",
                "os": "macOS",
                "ip": ip_str,
            }

        peer_state_payload = {
            "sessions": [
                {
                    "name": "peer-worker-1",
                    "cli": "claude",
                    "state": "idle",
                    "role": "worker",
                    "cwd": "/workspace/demo",
                    "activity_summary": "Standing by on peer Mac.",
                    "updated_at": 1765700000.0,
                }
            ],
            "parked": [],
            "briefs": [],
            "accounts": [],
            "proposals": [],
            "nodes": [{"id": "peer-mac", "label": "Peer Mac", "online": True, "self": True}],
            "system": {"host": "peer-mac"},
            "updated_at": 1765700000.0,
        }
        hub_state_payload = {
            "sessions": [
                {
                    "name": "hub-worker-1",
                    "cli": "claude",
                    "state": "idle",
                    "role": "worker",
                    "cwd": "/workspace/demo",
                    "activity_summary": "Standing by on hub Mac.",
                    "updated_at": 1765700000.0,
                }
            ],
            "parked": [],
            "briefs": [],
            "accounts": [],
            "proposals": [],
            "nodes": [{"id": "hub-mac", "label": "Hub Mac", "online": True, "self": True}],
            "system": {"host": "hub-mac"},
            "updated_at": 1765700000.0,
        }

        # Start Peer daemon (opted in to Tailscale peer bind) on an ephemeral side port
        os.environ["FLEET_STATE_DIR"] = str(state_peer)
        with (
            patch.object(server, "build_state_payload", return_value=peer_state_payload),
            patch.object(server, "_owner_tailscale_login", return_value="owner@example.test"),
            patch.object(server, "_active_https_dns", return_value=None),
        ):
            peer_srv = server.FleetHTTPServer(
                port=0,
                bind_tailscale_peers=True,
                tailscale_ip_fn=lambda: ts_ip,
                tailscale_retry_sec=0.05,
            )
            peer_srv._peer_whois_fn = _fake_whois
            await peer_srv.start()
            try:
                assert peer_srv.server is not None and peer_srv.server.sockets
                peer_port = int(peer_srv.server.sockets[0].getsockname()[1])
                deadline = asyncio.get_running_loop().time() + 3.0
                while peer_srv._tailscale_server is None and asyncio.get_running_loop().time() < deadline:
                    await asyncio.sleep(0.05)
                self.assertIsNotNone(peer_srv._tailscale_server)
                assert peer_srv._tailscale_server is not None and peer_srv._tailscale_server.sockets
                self.assertEqual([s.getsockname()[0] for s in peer_srv.server.sockets], ["127.0.0.1"])
                self.assertEqual([s.getsockname()[0] for s in peer_srv._tailscale_server.sockets], [ts_ip])

                # Now configure Hub daemon pointing at Peer over `http://<ts_ip>:<peer_port>` and poll once!
                os.environ["FLEET_STATE_DIR"] = str(state_hub)
                nodes.init_self_node("hub-mac", label="Hub Mac", role="hub")
                nodes.upsert_peer(
                    "peer-mac",
                    base_url=f"http://{ts_ip}:{peer_port}",
                    label="Peer Mac",
                    tailscale_ip=ts_ip,
                )
                with patch.object(server, "build_state_payload", return_value=hub_state_payload):
                    hub_srv = server.FleetHTTPServer(port=0, bind_tailscale_peers=False)
                    await hub_srv.start()
                    try:
                        assert hub_srv.server is not None and hub_srv.server.sockets
                        hub_port = int(hub_srv.server.sockets[0].getsockname()[1])
                        # Fresh-default hub (bind_tailscale_peers=False) MUST NOT listen on ts_ip!
                        with self.assertRaises(OSError):
                            _, w_refused = await asyncio.wait_for(asyncio.open_connection(ts_ip, hub_port), timeout=1.0)
                            w_refused.close()

                        await hub_srv._get_state_bytes(force_refresh=True)
                        # Peer daemon needs state_peer's trusted_devices when authenticating the incoming call
                        os.environ["FLEET_STATE_DIR"] = str(state_peer)
                        snap = await asyncio.to_thread(
                            nodes.fetch_peer_snapshot,
                            {
                                "id": "peer-mac",
                                "label": "Peer Mac",
                                "base_url": f"http://{ts_ip}:{peer_port}",
                                "tailscale_ip": ts_ip,
                            },
                            timeout=3.0,
                        )
                        self.assertTrue(snap.get("online"), f"Peer sync over Tailscale IP failed: {snap!r}")
                        peer_names = [s["name"] for s in (snap.get("sessions") or [])]
                        self.assertIn("peer-worker-1", peer_names)

                        # Merge into hub state and confirm federated state carries BOTH nodes' sessions!
                        os.environ["FLEET_STATE_DIR"] = str(state_hub)
                        hub_srv._peer_snapshots = {"peer-mac": snap}
                        hub_srv._remerge_cached_state()
                        assert hub_srv._cached_state is not None
                        all_names = [s["name"] for s in hub_srv._cached_state["sessions"]]
                        self.assertIn("hub-worker-1", all_names)
                        self.assertIn("peer-worker-1", all_names)
                    finally:
                        await hub_srv.close()
            finally:
                await peer_srv.close()


if __name__ == "__main__":
    unittest.main()
