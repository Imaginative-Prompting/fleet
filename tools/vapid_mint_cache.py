#!/usr/bin/env python3
"""Pinned Vault background service script for unattended Web Push VAPID JWT caching.

Vault-only mode applies after running `fleet push setup`; by default `fleetd` writes a `0600`
`<FLEET_STATE_DIR>/webpush-vapid-private.json` and signs in-process. Once `fleet push setup`
moves the key into Vault, LaunchAgent `com.imaginativeprompting.fleet-vapid-signer` invokes this
script via:
    vault run -k fleet/VAPID_PRIVATE_KEY=FLEET_VAPID_PRIVATE_KEY -- /usr/bin/python3 -P tools/vapid_mint_cache.py

Once approved via `vault service add fleet-webpush --label com.imaginativeprompting.fleet-vapid-signer`,
Vault pins the plist and this script's SHA-256 and runs it every 6 hours unattended (even when
chief-of-staff is down or Vault is frozen), keeping 12-hour VAPID JWTs warm per push-service origin
in `<FLEET_STATE_DIR>/webpush-jwt-cache.json` (0600) while the Vault-held private scalar never enters
`fleetd` or `<FLEET_STATE_DIR>/`.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from fleetd.webpush import _cli_main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(_cli_main(["mint-cache", *sys.argv[1:]]))
