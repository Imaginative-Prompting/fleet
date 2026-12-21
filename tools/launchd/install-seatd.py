#!/usr/bin/env python3
"""Render or install the permanent Fleet Seat Keeper LaunchAgent (`com.imaginativeprompting.fleet-seats`).

IMPORTANT: Never reloads an already-running seat keeper unless `--force-restart` is passed
(restarting the keeper orphans any headless seats born under it; see `docs/seat-keeper.md`).
"""
from __future__ import annotations

import argparse
import os
import plistlib
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from fleetd.config import get_state_dir  # noqa: E402
from fleetd.launchd import launchctl_job  # noqa: E402
from fleetd.seatd import (  # noqa: E402
    FLEETD_LAUNCHD_LABEL,
    SEATD_LAUNCHD_LABEL,
    launchd_job_pid,
    seatd_socket_path,
)

LABEL = SEATD_LAUNCHD_LABEL
BUNDLE_ID = "com.imaginativeprompting.fleetd"


def build_agent_plist(
    *,
    home: Path | None = None,
    repo_root: Path | None = None,
    state_dir: Path | None = None,
    launcher: Path | None = None,
    label: str = LABEL,
    fleetd_label: str = FLEETD_LAUNCHD_LABEL,
    extra_env: dict[str, str] | None = None,
) -> dict:
    """Build the LaunchAgent plist dictionary for the permanent seat keeper."""
    home_dir = (home or Path.home()).expanduser()
    root_dir = (repo_root or ROOT).expanduser()
    state = (state_dir or get_state_dir()).expanduser()
    exe = (launcher or (home_dir / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd")).expanduser()

    env_vars: dict[str, str] = {
        "FLEETD_CHDIR": str(root_dir),
        "PYTHONPATH": str(root_dir),
        "FLEET_STATE_DIR": str(state),
        "PATH": f"{home_dir}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
    }
    if label != LABEL:
        env_vars["FLEET_SEATD_LABEL"] = label
    if fleetd_label != FLEETD_LAUNCHD_LABEL:
        env_vars["FLEET_SEATD_FLEETD_LABEL"] = fleetd_label
    if extra_env:
        for k, v in extra_env.items():
            env_vars[str(k)] = str(v)

    return {
        "Label": label,
        "AssociatedBundleIdentifiers": [BUNDLE_ID],
        # Argv intentionally omits `fleetd.server` (Vault BrokerText.who rule).
        "ProgramArguments": [str(exe), "-m", "fleetd.seatd"],
        "WorkingDirectory": str(home_dir),
        "EnvironmentVariables": env_vars,
        "RunAtLoad": True,
        "KeepAlive": True,
        "SoftResourceLimits": {"NumberOfFiles": 8192},
        "HardResourceLimits": {"NumberOfFiles": 8192},
        "StandardErrorPath": str(state / "logs" / "fleet-seats.err.log"),
        "StandardOutPath": str(state / "logs" / "fleet-seats.out.log"),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Render or install the com.imaginativeprompting.fleet-seats LaunchAgent.")
    ap.add_argument("--install", action="store_true", help="Write plist to ~/Library/LaunchAgents and bootstrap if not running")
    ap.add_argument("--write-only", action="store_true", help="Write plist to ~/Library/LaunchAgents without bootstrapping")
    ap.add_argument(
        "--force-restart",
        action="store_true",
        help="Bootout and re-bootstrap an already-running seat keeper (ONLY after parking seats per docs/seat-keeper.md)",
    )
    ap.add_argument("--out", default="", help="Write rendered plist to a custom path instead of stdout")
    ap.add_argument("--label", default=LABEL, help=f"LaunchAgent label (default: {LABEL})")
    ap.add_argument("--fleetd-label", default=FLEETD_LAUNCHD_LABEL, help=f"Authorized fleetd label (default: {FLEETD_LAUNCHD_LABEL})")
    ap.add_argument("--state-dir", default="", help="Override FLEET_STATE_DIR")
    args = ap.parse_args(argv)

    home = Path.home()
    state = Path(args.state_dir).expanduser() if args.state_dir else get_state_dir()
    launcher = home / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd"
    data = build_agent_plist(
        home=home,
        repo_root=ROOT,
        state_dir=state,
        launcher=launcher,
        label=args.label,
        fleetd_label=args.fleetd_label,
    )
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

    dst = home / "Library" / "LaunchAgents" / f"{args.label}.plist"
    dst.parent.mkdir(parents=True, exist_ok=True)
    (state / "logs").mkdir(parents=True, exist_ok=True)

    existing_pid = launchd_job_pid(args.label) if args.install else None
    if args.install and existing_pid and not args.force_restart:
        if dst.is_file() and dst.read_bytes() == raw:
            print(f"{args.label} is already running (pid {existing_pid}); leaving it untouched.")
            return 0
        raise SystemExit(
            f"Refusing to restart running seat keeper {args.label} (pid {existing_pid}) without --force-restart: "
            "restarting orphans live headless seats. Park seats first per docs/seat-keeper.md."
        )

    tmp = dst.with_suffix(f".plist.tmp.{os.getpid()}")
    tmp.write_bytes(raw)
    os.chmod(tmp, 0o644)
    lint = subprocess.run(["/usr/bin/plutil", "-lint", str(tmp)], capture_output=True, text=True)
    if lint.returncode != 0:
        tmp.unlink(missing_ok=True)
        raise SystemExit(f"Generated plist failed plutil -lint: {lint.stderr or lint.stdout}")
    os.replace(tmp, dst)
    print(f"Wrote {dst}")

    if args.install:
        uid = os.getuid()
        if existing_pid or args.force_restart:
            launchctl_job("bootout", args.label, capture_output=True)
            un_deadline = time.monotonic() + 10.0
            while time.monotonic() < un_deadline:
                chk = launchctl_job("print", args.label, capture_output=True)
                if chk.returncode != 0:
                    time.sleep(0.2)
                    break
                time.sleep(0.15)
        launchctl_job("bootstrap", args.label, plist=dst, check=True)
        sock = seatd_socket_path(state)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if sock.exists():
                break
            time.sleep(0.15)
        if not sock.exists():
            raise SystemExit(f"Bootstrapped {args.label} but {sock} did not appear within 10s (check fleet-seats.err.log)")
        print(f"Bootstrapped gui/{uid}/{args.label} (socket: {sock})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
