#!/usr/bin/env python3
"""Render or install the Fleet Deck LaunchAgent (`com.imaginativeprompting.fleetd`)."""
from __future__ import annotations

import argparse
import os
import plistlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from fleetd.config import DEFAULT_PORT, get_state_dir  # noqa: E402
from fleetd.launchd import launchctl_job  # noqa: E402

LABEL = "com.imaginativeprompting.fleetd"


def build_agent_plist(
    *,
    home: Path | None = None,
    repo_root: Path | None = None,
    state_dir: Path | None = None,
    port: int = DEFAULT_PORT,
    launcher: Path | None = None,
) -> dict:
    """Build the LaunchAgent plist dictionary for the current user and checkout."""
    home_dir = (home or Path.home()).expanduser()
    root_dir = (repo_root or ROOT).expanduser()
    state = (state_dir or get_state_dir()).expanduser()
    exe = (launcher or (home_dir / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd")).expanduser()
    return {
        "Label": LABEL,
        "AssociatedBundleIdentifiers": [LABEL],
        "ProgramArguments": [str(exe), "-m", "fleetd.server", str(int(port))],
        "WorkingDirectory": str(home_dir),
        "EnvironmentVariables": {
            "FLEETD_CHDIR": str(root_dir),
            "PYTHONPATH": str(root_dir),
            "FLEET_STATE_DIR": str(state),
            "PATH": f"{home_dir}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        },
        "RunAtLoad": True,
        "KeepAlive": True,
        "SoftResourceLimits": {"NumberOfFiles": 8192},
        "HardResourceLimits": {"NumberOfFiles": 8192},
        "StandardErrorPath": str(state / "logs" / "fleetd.err.log"),
        "StandardOutPath": str(state / "logs" / "fleetd.out.log"),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Render or install the com.imaginativeprompting.fleetd LaunchAgent.")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Daemon port (default: {DEFAULT_PORT})")
    ap.add_argument("--install", action="store_true", help="Write plist to ~/Library/LaunchAgents and bootstrap it")
    ap.add_argument("--write-only", action="store_true", help="Write plist to ~/Library/LaunchAgents without bootstrapping")
    ap.add_argument("--out", default="", help="Write rendered plist to a custom path instead of stdout")
    args = ap.parse_args(argv)

    home = Path.home()
    state = get_state_dir()
    launcher = home / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd"
    data = build_agent_plist(home=home, repo_root=ROOT, state_dir=state, port=args.port, launcher=launcher)
    raw = plistlib.dumps(data)

    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(raw)
        return 0

    if not args.install and not args.write_only:
        sys.stdout.buffer.write(raw)
        return 0

    if not launcher.is_file():
        raise SystemExit(
            f"Missing {launcher} — build and install it first with:\n"
            f"  tools/launchd/ensure-fleetd-signing-identity.sh\n"
            f"  tools/launchd/build-fleetd-app.sh --install"
        )

    dst = home / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    dst.parent.mkdir(parents=True, exist_ok=True)
    (state / "logs").mkdir(parents=True, exist_ok=True)
    dst.write_bytes(raw)
    os.chmod(dst, 0o644)
    print(f"Wrote {dst}")

    if args.install:
        uid = os.getuid()
        launchctl_job("bootout", LABEL, capture_output=True)
        launchctl_job("bootstrap", LABEL, plist=dst, check=True)
        print(f"Bootstrapped gui/{uid}/{LABEL} on port {args.port}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
