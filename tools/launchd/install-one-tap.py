#!/usr/bin/env python3
"""Install the standalone One Tap LaunchAgent and its single private Serve route on the hub."""
from __future__ import annotations

import json
import os
import plistlib
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from fleetd.browser_tap import HTTPS_PORT, TAP_PORT  # noqa: E402
from fleetd.config import TAILSCALE_BIN, get_state_dir  # noqa: E402
from fleetd.launchd import launchctl_job  # noqa: E402

LABEL = "com.imaginativeprompting.fleet-one-tap"
HOME = Path.home()
PLIST = HOME / "Library/LaunchAgents" / f"{LABEL}.plist"
LAUNCHER = HOME / "Applications/Fleetd.app/Contents/MacOS/Fleetd"
UPSTREAM = f"http://127.0.0.1:{TAP_PORT}"


def agent() -> dict:
    state = get_state_dir()
    return {
        "Label": LABEL,
        "AssociatedBundleIdentifiers": ["com.imaginativeprompting.fleetd"],
        "ProgramArguments": [str(LAUNCHER), "-m", "fleetd.tap_server"],
        "WorkingDirectory": str(HOME),
        "EnvironmentVariables": {
            "FLEETD_CHDIR": str(ROOT),
            "PYTHONPATH": str(ROOT),
            "FLEET_STATE_DIR": str(state),
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        },
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardErrorPath": str(state / "logs/one-tap.err.log"),
        "StandardOutPath": str(state / "logs/one-tap.out.log"),
    }


def serve_config() -> dict:
    result = subprocess.run([TAILSCALE_BIN, "serve", "status", "--json"], capture_output=True, timeout=8)
    if result.returncode:
        raise SystemExit("Could not read Tailscale Serve configuration.")
    return json.loads(result.stdout)


def install() -> None:
    if TAP_PORT != 7401 or not LAUNCHER.is_file():
        raise SystemExit("Install with Fleetd.app and the default One Tap port.")
    cfg = serve_config()
    if str(HTTPS_PORT) in cfg.get("TCP", {}) or any(
        k.endswith(f":{HTTPS_PORT}") for group in ("Web", "AllowFunnel") for k in cfg.get(group, {})
    ):
        raise SystemExit("One Tap HTTPS port already configured. Existing rules left intact.")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", TAP_PORT))
    PLIST.parent.mkdir(parents=True, exist_ok=True)
    (get_state_dir() / "logs").mkdir(parents=True, exist_ok=True)
    with PLIST.open("xb") as f:
        plistlib.dump(agent(), f)
    launchctl_job("bootstrap", LABEL, plist=PLIST, check=True)
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", TAP_PORT), timeout=.2):
                break
        except OSError:
            time.sleep(.2)
    else:
        raise SystemExit("One Tap not listening. Check one-tap.err.log. Serve unchanged.")
    result = subprocess.run(
        [TAILSCALE_BIN, "serve", "--bg", f"--https={HTTPS_PORT}", "--yes", UPSTREAM],
        capture_output=True, timeout=15,
    )
    if result.returncode:
        raise SystemExit("One Tap is local only. Tailscale Serve failed.")
    after = serve_config()
    routes = [v for k, v in after.get("Web", {}).items() if k.endswith(f":{HTTPS_PORT}")]
    if (len(routes) != 1 or routes[0]["Handlers"]["/"].get("Proxy") != UPSTREAM
            or any(v for k, v in after.get("AllowFunnel", {}).items() if k.endswith(f":{HTTPS_PORT}"))):
        raise SystemExit("Could not verify the private Serve route.")
    for group in ("TCP", "Web", "AllowFunnel"):
        if any(after.get(group, {}).get(k) != v for k, v in cfg.get(group, {}).items()):
            raise SystemExit("A prior Serve route changed. Check Serve status.")
    print(f"{LABEL} installed. Tailnet HTTPS :{HTTPS_PORT} → {UPSTREAM}. Prior routes intact.")


if __name__ == "__main__":
    if sys.argv[1:] == ["--install"]:
        install()
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(plistlib.dumps(agent()))
    else:
        raise SystemExit("Pass --install to enable One Tap or no arguments to preview the plist.")
