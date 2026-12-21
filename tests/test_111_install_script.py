"""Isolated tests for the root ./install.sh installer (zero live launchd/Keychain/HOME side effects)."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import http.server
import json
import os
import plistlib
import re
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / "install.sh"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _write_exec(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


class _HealthHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class InstallScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-install-test-")
        self.root = Path(self._td.name)
        self._bg_procs: list[subprocess.Popen[bytes]] = []

    def tearDown(self) -> None:
        for p in self._bg_procs:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        # Also kill any mock daemons spawned by test shims via pidfiles
        for pidfile in self.root.rglob("*.mock.pid"):
            try:
                pid = int(pidfile.read_text(encoding="utf-8").strip())
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
        self._td.cleanup()

    def _make_launchctl_shim(self, shims_dir: Path) -> None:
        _write_exec(shims_dir / "launchctl", "#!/bin/sh\nexit 1\n")

    def _build_shimmed_checkout(
        self,
        name: str,
        *,
        fleet_port: int,
        tap_port: int,
        include_vault: bool = True,
    ) -> tuple[Path, Path, Path, Path, dict[str, str]]:
        """Create an isolated fake checkout + fake HOME + shims (never calls /bin/launchctl)."""
        fake_repo = self.root / name
        fake_repo.mkdir(parents=True, exist_ok=True)
        fake_home = self.root / f"{name}-home"
        fake_home.mkdir(parents=True, exist_ok=True)
        state_dir = fake_home / ".ip-fleet"
        action_log = self.root / f"{name}-actions.log"
        shims = self.root / f"{name}-shims"
        shims.mkdir(parents=True, exist_ok=True)

        shutil.copy2(INSTALL_SH, fake_repo / "install.sh")
        (fake_repo / "tools" / "launchd").mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / "tools" / "launchd" / "launchctl-safe.sh", fake_repo / "tools" / "launchd" / "launchctl-safe.sh")

        # Tiny background server script launched ONLY when mock launchd bootstraps an agent
        mock_srv_script = self.root / f"{name}-mock-srv.py"
        mock_srv_script.write_text(
            "import http.server, os, pathlib, signal, sys\n"
            "port, pidfile = int(sys.argv[1]), pathlib.Path(sys.argv[2])\n"
            "pidfile.write_text(str(os.getpid()), encoding='utf-8')\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        body = b'{\"ok\": true}'\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', 'application/json')\n"
            "        self.send_header('Content-Length', str(len(body)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(body)\n"
            "    def log_message(self, *a): return\n"
            "srv = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)\n"
            "signal.signal(signal.SIGTERM, lambda *a: os._exit(0))\n"
            "srv.serve_forever()\n",
            encoding="utf-8",
        )

        # Stub bin/fleet
        _write_exec(
            fake_repo / "bin" / "fleet",
            f"""#!{sys.executable}
import json, os, pathlib, sys
repo = pathlib.Path(__file__).resolve().parent.parent
home = pathlib.Path.home()
state = pathlib.Path(os.environ.get("FLEET_STATE_DIR", str(home / ".ip-fleet")))
log = pathlib.Path({str(action_log)!r})
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "accounts" and len(sys.argv) > 2 and sys.argv[2] == "init":
    with log.open("a") as f: f.write("accounts_init\\n")
    state.mkdir(parents=True, exist_ok=True)
    (state / "accounts.json").write_text("[]", encoding="utf-8")
    (home / ".local" / "bin").mkdir(parents=True, exist_ok=True)
    link = home / ".local" / "bin" / "fleet"
    if link.is_symlink() or link.exists(): link.unlink()
    link.symlink_to(repo / "bin" / "fleet")
    (home / ".claude.json").write_text(json.dumps({{"mcpServers": {{"ip-fleet": {{"env": {{"PYTHONPATH": str(repo)}}}}}}}}), encoding="utf-8")
    print(json.dumps({{"ok": True}}))
elif cmd == "doctor":
    print(json.dumps({{"all_ok": False, "checks": [
        {{"name": "fleetd HTTP (:7399)", "ok": True, "detail": "ok"}},
        {{"name": "Disk free space", "ok": True, "detail": "100 GB free"}},
        {{"name": "Tailscale IPv4", "ok": False, "detail": "Not connected"}},
    ]}}))
""",
        )

        (fake_repo / "fleetd").mkdir(parents=True, exist_ok=True)
        (fake_repo / "fleetd" / "__init__.py").write_text("", encoding="utf-8")
        (fake_repo / "fleetd" / "seatd.py").write_text(
            """import os, pathlib
def check_seat_keeper_status():
    state = pathlib.Path(os.environ.get("FLEET_STATE_DIR", str(pathlib.Path.home() / ".ip-fleet")))
    return {"ok": (state / "seatd.mock.ready").is_file()}
""",
            encoding="utf-8",
        )

        # Stub tools/launchd/*
        _write_exec(
            fake_repo / "tools" / "launchd" / "install-seatd.py",
            f"""#!{sys.executable}
import os, pathlib, plistlib, sys
repo = pathlib.Path(__file__).resolve().parents[2]
home = pathlib.Path.home()
state = pathlib.Path(os.environ.get("FLEET_STATE_DIR", str(home / ".ip-fleet")))
data = {{
    "Label": "com.imaginativeprompting.fleet-seats",
    "EnvironmentVariables": {{"FLEETD_CHDIR": str(repo), "PYTHONPATH": str(repo), "FLEET_STATE_DIR": str(state)}},
}}
if "--force-restart" in sys.argv:
    sys.stderr.write("ERROR: install.sh must NEVER pass --force-restart to install-seatd.py\\n")
    raise SystemExit(99)
if "--install" in sys.argv:
    with open({str(action_log)!r}, "a") as f: f.write("install_seatd_agent\\n")
    dst = home / "Library" / "LaunchAgents" / "com.imaginativeprompting.fleet-seats.plist"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(plistlib.dumps(data))
    state.mkdir(parents=True, exist_ok=True)
    (state / "seatd.mock.ready").write_text("ok", encoding="utf-8")
    (home / ".mock-launchd-seatd").write_text("\\tpid = 4242\\n\\tstate = running\\n", encoding="utf-8")
else:
    sys.stdout.buffer.write(plistlib.dumps(data))
""",
        )
        _write_exec(
            fake_repo / "tools" / "launchd" / "ensure-fleetd-signing-identity.sh",
            f"""#!/usr/bin/env bash
set -euo pipefail
echo "signing_identity" >> "{action_log}"
d="${{FLEETD_SIGNING_DIR:-$HOME/.ip-fleet/signing}}"
mkdir -p "$d"
: > "$d/fleetd-codesign.keychain-db"
echo "pw" > "$d/keychain.pass"
echo "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" > "$d/fleetd-codesign.sha1"
""",
        )
        _write_exec(
            fake_repo / "tools" / "launchd" / "build-fleetd-app.sh",
            f"""#!/usr/bin/env bash
set -euo pipefail
echo "build_fleetd_app" >> "{action_log}"
app="$HOME/Applications/Fleetd.app"
mkdir -p "$app/Contents/MacOS"
printf '#!/bin/sh\\nexit 0\\n' > "$app/Contents/MacOS/Fleetd"
chmod 755 "$app/Contents/MacOS/Fleetd"
"{sys.executable}" - "$app/Contents/Info.plist" <<'PY'
import plistlib, sys
with open(sys.argv[1], "wb") as f:
    plistlib.dump({{"CFBundleIdentifier": "com.imaginativeprompting.fleetd", "FleetCommit": "unknown"}}, f)
PY
""",
        )
        _write_exec(
            fake_repo / "tools" / "launchd" / "install-fleetd.py",
            f"""#!{sys.executable}
import os, pathlib, plistlib, signal, subprocess, sys
repo = pathlib.Path(__file__).resolve().parents[2]
home = pathlib.Path.home()
data = {{
    "Label": "com.imaginativeprompting.fleetd",
    "EnvironmentVariables": {{"FLEETD_CHDIR": str(repo), "PYTHONPATH": str(repo)}},
    "Port": "{fleet_port}",
}}
if "--install" in sys.argv:
    with open({str(action_log)!r}, "a") as f: f.write("install_fleetd_agent\\n")
    dst = home / "Library" / "LaunchAgents" / "com.imaginativeprompting.fleetd.plist"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(plistlib.dumps(data))
    pidf = home / "fleetd.mock.pid"
    if pidf.is_file():
        try: os.kill(int(pidf.read_text().strip()), signal.SIGTERM)
        except Exception: pass
    subprocess.Popen(
        [{sys.executable!r}, {str(mock_srv_script)!r}, str({fleet_port}), str(pidf)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    (home / ".mock-launchd-fleetd").write_text("loaded", encoding="utf-8")
else:
    sys.stdout.buffer.write(plistlib.dumps(data))
""",
        )
        _write_exec(
            fake_repo / "tools" / "launchd" / "install-one-tap.py",
            f"""#!{sys.executable}
import pathlib, plistlib, sys
repo = pathlib.Path(__file__).resolve().parents[2]
sys.stdout.buffer.write(plistlib.dumps({{
    "Label": "com.imaginativeprompting.fleet-one-tap",
    "EnvironmentVariables": {{"FLEETD_CHDIR": str(repo), "PYTHONPATH": str(repo)}},
}}))
""",
        )

        if include_vault:
            (fake_repo / "vault").mkdir(parents=True, exist_ok=True)
            (fake_repo / "vault" / "Package.swift").write_text("// swift-tools-version:6.0\n", encoding="utf-8")
            _write_exec(
                fake_repo / "vault" / "scripts" / "build.sh",
                f"""#!/usr/bin/env bash
set -euo pipefail
echo "vault_build" >> "{action_log}"
""",
            )
            _write_exec(
                fake_repo / "vault" / "scripts" / "install.sh",
                f"""#!/usr/bin/env bash
set -euo pipefail
echo "vault_install" >> "{action_log}"
mkdir -p "$HOME/Applications/Vault.app/Contents/Helpers" "$HOME/.local/bin"
printf '#!/bin/sh\\necho "Vault running"\\n' > "$HOME/Applications/Vault.app/Contents/Helpers/vault"
chmod 755 "$HOME/Applications/Vault.app/Contents/Helpers/vault"
ln -sfn "$HOME/Applications/Vault.app/Contents/Helpers/vault" "$HOME/.local/bin/vault"
echo loaded > "$HOME/.mock-launchd-vault"
""",
            )

        _write_exec(
            shims / "launchctl",
            f"""#!/usr/bin/env bash
cmd="${{1:-}}"
if [[ "$cmd" == "print" ]]; then
  case "${{2:-}}" in
    *com.imaginativeprompting.fleet-seats)
      if [[ -f "$HOME/.mock-launchd-seatd" ]]; then cat "$HOME/.mock-launchd-seatd"; exit 0; else exit 1; fi ;;
    *com.imaginativeprompting.fleetd)        [[ -f "$HOME/.mock-launchd-fleetd" ]] ;;
    *com.imaginativeprompting.fleet-one-tap) [[ -f "$HOME/.mock-launchd-onetap" ]] ;;
    *com.imaginative-prompting.vault)        [[ -f "$HOME/.mock-launchd-vault" ]] ;;
    *) exit 1 ;;
  esac
elif [[ "$cmd" == "bootstrap" ]]; then
  echo "launchctl_bootstrap_${{3:-}}" >> "{action_log}"
  case "${{3:-}}" in
    *fleet-one-tap.plist)
      if [[ -f "$HOME/tap.mock.pid" ]]; then kill "$(cat "$HOME/tap.mock.pid")" 2>/dev/null || true; fi
      nohup "{sys.executable}" "{mock_srv_script}" "{tap_port}" "$HOME/tap.mock.pid" >/dev/null 2>&1 &
      echo loaded > "$HOME/.mock-launchd-onetap"
      ;;
    *fleetd.plist) echo loaded > "$HOME/.mock-launchd-fleetd" ;;
    *vault.plist)  echo loaded > "$HOME/.mock-launchd-vault" ;;
  esac
elif [[ "$cmd" == "bootout" ]]; then
  case "${{2:-}}" in
    *fleet-one-tap)
      if [[ -f "$HOME/tap.mock.pid" ]]; then kill "$(cat "$HOME/tap.mock.pid")" 2>/dev/null || true; fi
      rm -f "$HOME/.mock-launchd-onetap"
      ;;
    *fleetd)
      if [[ -f "$HOME/fleetd.mock.pid" ]]; then kill "$(cat "$HOME/fleetd.mock.pid")" 2>/dev/null || true; fi
      rm -f "$HOME/.mock-launchd-fleetd"
      ;;
  esac
  exit 0
fi
""",
        )
        _write_exec(
            shims / "codesign",
            """#!/usr/bin/env bash
if [[ "${1:-}" == "--verify" ]]; then exit 0; fi
if [[ "${1:-}" == "-d" ]]; then
  echo 'designated => identifier "com.imaginativeprompting.fleetd" and certificate root = H"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"'
  exit 0
fi
exit 0
""",
        )
        _write_exec(shims / "swift", "#!/bin/sh\necho 'Apple Swift version 6.0.2'\n")
        _write_exec(shims / "claude", "#!/bin/sh\nexit 0\n")
        _write_exec(shims / "security", "#!/bin/sh\nexit 0\n")

        env = {
            "HOME": str(fake_home),
            "FLEET_STATE_DIR": str(state_dir),
            "FLEETD_PYTHON": sys.executable,
            "FLEET_PORT": str(fleet_port),
            "FLEET_TAP_PORT": str(tap_port),
            "FLEET_INSTALL_ALLOW_FAKE_HOME": "1",
            "PATH": f"{shims}:{fake_home}/.local/bin:/opt/homebrew/bin:/usr/bin:/bin",
            "NO_COLOR": "1",
        }
        return fake_repo, fake_home, action_log, shims, env

    def test_help_and_unknown_option(self) -> None:
        r_help = subprocess.run([str(INSTALL_SH), "--help"], capture_output=True, text=True, timeout=15)
        self.assertEqual(r_help.returncode, 0, r_help.stderr)
        self.assertIn("--dry-run", r_help.stdout)
        self.assertIn("--no-vault", r_help.stdout)
        self.assertIn("--reinstall", r_help.stdout)

        r_bad = subprocess.run([str(INSTALL_SH), "--not-a-flag"], capture_output=True, text=True, timeout=15)
        self.assertEqual(r_bad.returncode, 2)
        self.assertIn("Unknown option", r_bad.stderr)

    def test_real_home_guard_refuses_fake_home_without_explicit_var_and_shimmed_launchctl(self) -> None:
        fake_home = self.root / "fake-home-guard"
        fake_home.mkdir()
        shims = self.root / "guard-shims"
        self._make_launchctl_shim(shims)
        fp, tp = _free_port(), _free_port()

        # 1. Fake HOME with real /bin/launchctl and NO test var -> REFUSED
        r1 = subprocess.run(
            [str(INSTALL_SH), "--dry-run"],
            env={
                "HOME": str(fake_home),
                "FLEET_PORT": str(fp),
                "FLEET_TAP_PORT": str(tp),
                "FLEETD_PYTHON": sys.executable,
                "PATH": "/opt/homebrew/bin:/usr/bin:/bin",
                "NO_COLOR": "1",
            },
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r1.returncode, 1)
        self.assertIn("user-database home", r1.stdout)
        self.assertEqual(list(fake_home.iterdir()), [])

        # 2. Fake HOME with FLEET_INSTALL_ALLOW_FAKE_HOME=1 BUT real /bin/launchctl -> STILL REFUSED
        r2 = subprocess.run(
            [str(INSTALL_SH), "--dry-run"],
            env={
                "HOME": str(fake_home),
                "FLEET_PORT": str(fp),
                "FLEET_TAP_PORT": str(tp),
                "FLEETD_PYTHON": sys.executable,
                "FLEET_INSTALL_ALLOW_FAKE_HOME": "1",
                "PATH": "/opt/homebrew/bin:/usr/bin:/bin",
                "NO_COLOR": "1",
            },
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r2.returncode, 1)
        self.assertIn("user-database home", r2.stdout)

        # 3. Fake HOME with shimmed launchctl BUT NO FLEET_INSTALL_ALLOW_FAKE_HOME=1 -> STILL REFUSED
        r3 = subprocess.run(
            [str(INSTALL_SH), "--dry-run"],
            env={
                "HOME": str(fake_home),
                "FLEET_PORT": str(fp),
                "FLEET_TAP_PORT": str(tp),
                "FLEETD_PYTHON": sys.executable,
                "PATH": f"{shims}:/opt/homebrew/bin:/usr/bin:/bin",
                "NO_COLOR": "1",
            },
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r3.returncode, 1)
        self.assertIn("user-database home", r3.stdout)

    def test_dry_run_makes_no_changes_in_clean_home(self) -> None:
        clean_home = self.root / "clean-home"
        clean_home.mkdir()
        shims = self.root / "dry-shims"
        self._make_launchctl_shim(shims)
        env = {
            "HOME": str(clean_home),
            "PATH": f"{shims}:{os.environ.get('PATH', '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin')}",
            "FLEETD_PYTHON": sys.executable,
            "FLEET_PORT": str(_free_port()),
            "FLEET_TAP_PORT": str(_free_port()),
            "FLEET_INSTALL_ALLOW_FAKE_HOME": "1",
            "NO_COLOR": "1",
        }
        r = subprocess.run([str(INSTALL_SH), "--dry-run", "--no-vault"], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        self.assertIn("Fleet Installer (dry-run,no-vault)", r.stdout)
        self.assertNotIn("Fleet & Fleet Deck Installer", r.stdout)
        self.assertIn("1. Prerequisites", r.stdout)
        self.assertIn("2. Plan (dry-run", r.stdout)
        self.assertIn("would run: ./bin/fleet accounts init", r.stdout)
        self.assertIn("Seat keeper (LaunchAgent) — would install & start com.imaginativeprompting.fleet-seats", r.stdout)
        self.assertLess(
            r.stdout.index("Seat keeper (LaunchAgent)"),
            r.stdout.index("Fleet daemon (LaunchAgent)"),
            "Dry-run plan must list Seat keeper before Fleet daemon",
        )
        self.assertIn("skipped (--no-vault)", r.stdout)
        self.assertIn("Dry run complete", r.stdout)
        self.assertEqual(list(clean_home.iterdir()), [])

    def test_missing_prerequisites_report_plain_one_line_fixes(self) -> None:
        clean_home = self.root / "prereq-home"
        clean_home.mkdir()
        fp, tp = _free_port(), _free_port()

        # Case 1: non-macOS OS -> exit 1 with Fix line
        shims_linux = self.root / "shims-linux"
        _write_exec(shims_linux / "uname", "#!/bin/sh\necho Linux\n")
        r_lin = subprocess.run(
            [str(INSTALL_SH), "--dry-run"],
            env={
                "HOME": str(clean_home),
                "PATH": f"{shims_linux}:/usr/bin:/bin",
                "FLEETD_PYTHON": sys.executable,
                "NO_COLOR": "1",
            },
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r_lin.returncode, 1)
        self.assertIn("macOS 14+ required", r_lin.stdout)
        self.assertIn("Fix:", r_lin.stdout)

        # Case 2: missing xcrun clang -> exit 1 with xcode-select --install fix
        shims_noclang = self.root / "shims-noclang"
        self._make_launchctl_shim(shims_noclang)
        _write_exec(shims_noclang / "xcrun", "#!/bin/sh\nexit 1\n")
        r_nc = subprocess.run(
            [str(INSTALL_SH), "--dry-run", "--no-vault"],
            env={
                "HOME": str(clean_home),
                "PATH": f"{shims_noclang}:/opt/homebrew/bin:/usr/bin:/bin",
                "FLEETD_PYTHON": sys.executable,
                "FLEET_PORT": str(fp),
                "FLEET_TAP_PORT": str(tp),
                "FLEET_INSTALL_ALLOW_FAKE_HOME": "1",
                "NO_COLOR": "1",
            },
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r_nc.returncode, 1)
        self.assertIn("xcode-select --install", r_nc.stdout)

        # Case 3: Vault checkout present, Swift missing (< 6) -> skips Vault cleanly without failing
        fake_repo = self.root / "repo-noswift"
        fake_repo.mkdir()
        shutil.copy2(INSTALL_SH, fake_repo / "install.sh")
        (fake_repo / "tools" / "launchd").mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / "tools" / "launchd" / "launchctl-safe.sh", fake_repo / "tools" / "launchd" / "launchctl-safe.sh")
        (fake_repo / "vault").mkdir()
        (fake_repo / "vault" / "Package.swift").write_text("// swift-tools-version:6.0\n", encoding="utf-8")
        shims_noswift = self.root / "shims-noswift"
        self._make_launchctl_shim(shims_noswift)
        _write_exec(shims_noswift / "swift", "#!/bin/sh\necho 'Apple Swift version 5.10'\n")
        r_ns = subprocess.run(
            [str(fake_repo / "install.sh"), "--dry-run"],
            env={
                "HOME": str(clean_home),
                "PATH": f"{shims_noswift}:/opt/homebrew/bin:/usr/bin:/bin",
                "FLEETD_PYTHON": sys.executable,
                "FLEET_PORT": str(fp),
                "FLEET_TAP_PORT": str(tp),
                "FLEET_INSTALL_ALLOW_FAKE_HOME": "1",
                "NO_COLOR": "1",
            },
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r_ns.returncode, 0, f"STDOUT:\n{r_ns.stdout}\nSTDERR:\n{r_ns.stderr}")
        self.assertIn("Swift 6+ not found", r_ns.stdout)
        self.assertIn("xcode-select --install", r_ns.stdout)

    def test_refuses_takeover_of_other_checkout_or_foreign_port_and_allows_reinstall(self) -> None:
        fleet_port = _free_port()
        tap_port = _free_port()
        fake_repo, fake_home, action_log, _shims, env = self._build_shimmed_checkout(
            "takeover-test",
            fleet_port=fleet_port,
            tap_port=tap_port,
            include_vault=False,
        )

        # 1. Seed a foreign LaunchAgent plist pointing to another checkout -> MUST refuse & change NOTHING
        other_checkout = self.root / "other-fleet-checkout"
        other_checkout.mkdir()
        la_dir = fake_home / "Library" / "LaunchAgents"
        la_dir.mkdir(parents=True)
        fd_plist = la_dir / "com.imaginativeprompting.fleetd.plist"
        orig_fd_bytes = plistlib.dumps(
            {
                "Label": "com.imaginativeprompting.fleetd",
                "EnvironmentVariables": {
                    "FLEETD_CHDIR": str(other_checkout),
                    "PYTHONPATH": str(other_checkout),
                },
            }
        )
        fd_plist.write_bytes(orig_fd_bytes)
        tap_plist = la_dir / "com.imaginativeprompting.fleet-one-tap.plist"
        orig_tap_bytes = plistlib.dumps(
            {
                "Label": "com.imaginativeprompting.fleet-one-tap",
                "EnvironmentVariables": {
                    "FLEETD_CHDIR": str(other_checkout),
                    "PYTHONPATH": str(other_checkout),
                },
            }
        )
        tap_plist.write_bytes(orig_tap_bytes)

        r_refuse_plist = subprocess.run(
            [str(fake_repo / "install.sh"), "--no-vault"],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(r_refuse_plist.returncode, 1, f"Expected refusal on other checkout's plist:\n{r_refuse_plist.stdout}")
        self.assertIn("another checkout", r_refuse_plist.stdout)
        self.assertIn("--reinstall", r_refuse_plist.stdout)
        # Verify NOTHING changed on disk
        self.assertEqual(fd_plist.read_bytes(), orig_fd_bytes)
        self.assertEqual(tap_plist.read_bytes(), orig_tap_bytes)
        self.assertFalse((fake_home / ".ip-fleet").exists())
        self.assertFalse(action_log.exists())

        # 2. Foreign process already listening on :FLEET_PORT (not our LaunchAgent) -> MUST refuse & change NOTHING
        foreign_srv = http.server.ThreadingHTTPServer(("127.0.0.1", fleet_port), _HealthHandler)
        foreign_th = threading.Thread(target=foreign_srv.serve_forever, daemon=True)
        foreign_th.start()
        try:
            fd_plist.unlink()
            tap_plist.unlink()
            r_foreign = subprocess.run(
                [str(fake_repo / "install.sh"), "--no-vault"],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r_foreign.returncode, 1, f"Expected refusal on foreign :7399:\n{r_foreign.stdout}")
            self.assertIn(f"127.0.0.1:{fleet_port}", r_foreign.stdout)
            self.assertFalse((fake_home / ".ip-fleet").exists())
            self.assertFalse(action_log.exists())
        finally:
            foreign_srv.shutdown()
            foreign_srv.server_close()

        # 2b. Foreign process already listening on :TAP_PORT (7401) -> MUST refuse & change NOTHING
        class _NoopTCP(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                return

        foreign_tap = socketserver.ThreadingTCPServer(("127.0.0.1", tap_port), _NoopTCP)
        foreign_tap_th = threading.Thread(target=foreign_tap.serve_forever, daemon=True)
        foreign_tap_th.start()
        try:
            r_foreign_tap = subprocess.run(
                [str(fake_repo / "install.sh"), "--no-vault"],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r_foreign_tap.returncode, 1, f"Expected refusal on foreign :7401:\n{r_foreign_tap.stdout}")
            self.assertIn(f"127.0.0.1:{tap_port}", r_foreign_tap.stdout)
            self.assertFalse((fake_home / ".ip-fleet").exists())
            self.assertFalse(action_log.exists())
        finally:
            foreign_tap.shutdown()
            foreign_tap.server_close()

        # 2c. Existing ~/Applications/Fleetd.app from another commit -> MUST refuse & change NOTHING
        foreign_app = fake_home / "Applications" / "Fleetd.app"
        (foreign_app / "Contents" / "MacOS").mkdir(parents=True)
        _write_exec(foreign_app / "Contents" / "MacOS" / "Fleetd", "#!/bin/sh\nexit 0\n")
        (foreign_app / "Contents" / "Info.plist").write_bytes(
            plistlib.dumps({"CFBundleIdentifier": "com.imaginativeprompting.fleetd", "FleetCommit": "deadbee"})
        )
        r_foreign_app = subprocess.run(
            [str(fake_repo / "install.sh"), "--no-vault"],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(r_foreign_app.returncode, 1, f"Expected refusal on foreign Fleetd.app:\n{r_foreign_app.stdout}")
        self.assertIn("Fleetd.app", r_foreign_app.stdout)
        self.assertIn("--reinstall", r_foreign_app.stdout)
        self.assertFalse((fake_home / ".ip-fleet").exists())
        self.assertFalse(action_log.exists())

        # 3. With another checkout's plists + Fleetd.app present, explicit `--reinstall` takes over cleanly!
        fd_plist.write_bytes(orig_fd_bytes)
        tap_plist.write_bytes(orig_tap_bytes)
        r_reinstall = subprocess.run(
            [str(fake_repo / "install.sh"), "--no-vault", "--reinstall"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r_reinstall.returncode, 0, f"REINSTALL STDOUT:\n{r_reinstall.stdout}\nSTDERR:\n{r_reinstall.stderr}")
        new_fd = plistlib.loads(fd_plist.read_bytes())
        new_tap = plistlib.loads(tap_plist.read_bytes())
        self.assertEqual(Path(new_fd["EnvironmentVariables"]["FLEETD_CHDIR"]).resolve(), fake_repo.resolve())
        self.assertEqual(Path(new_tap["EnvironmentVariables"]["FLEETD_CHDIR"]).resolve(), fake_repo.resolve())

    def test_two_pass_idempotent_install_in_isolated_home_and_arbitrary_dir(self) -> None:
        fleet_port = _free_port()
        tap_port = _free_port()
        fake_repo, _fake_home, action_log, _shims, env = self._build_shimmed_checkout(
            "my fleet checkout",
            fleet_port=fleet_port,
            tap_port=tap_port,
            include_vault=True,
        )

        # Pass 1: fresh install
        r1 = subprocess.run([str(fake_repo / "install.sh")], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r1.returncode, 0, f"PASS 1 STDOUT:\n{r1.stdout}\nSTDERR:\n{r1.stderr}")
        self.assertIn("Fleet Installer", r1.stdout)
        self.assertNotIn("Fleet & Fleet Deck Installer", r1.stdout)
        self.assertIn("Fleet CLI, state & MCP — initialized", r1.stdout)
        self.assertIn("Fleetd.app — built, signed, and installed", r1.stdout)
        self.assertIn("Seat keeper (LaunchAgent) — running", r1.stdout)
        self.assertIn("Fleet daemon (LaunchAgent) — running", r1.stdout)
        self.assertIn("One Tap relay (LaunchAgent) — running", r1.stdout)
        self.assertIn("Vault — built and installed", r1.stdout)
        self.assertIn("Seat keeper — responding", r1.stdout)
        self.assertIn("Fleet daemon — http://127.0.0.1:", r1.stdout)
        self.assertNotIn("Fleetd HTTP", r1.stdout)
        self.assertIn("200 OK", r1.stdout)
        self.assertIn("Fleet Deck is live on this Mac at:", r1.stdout)
        self.assertIn("Two things left", r1.stdout)
        self.assertIn("1. Connect your iPhone over private Tailscale HTTPS + Face ID:", r1.stdout)
        self.assertIn("2. Approve Vault requests from your phone:", r1.stdout)

        actions_pass1 = action_log.read_text(encoding="utf-8").splitlines()
        self.assertIn("accounts_init", actions_pass1)
        self.assertIn("build_fleetd_app", actions_pass1)
        self.assertIn("install_seatd_agent", actions_pass1)
        self.assertIn("install_fleetd_agent", actions_pass1)
        self.assertIn("vault_build", actions_pass1)
        self.assertIn("vault_install", actions_pass1)
        # Order invariant: Fleetd.app -> Seat keeper -> Fleet daemon
        self.assertLess(
            actions_pass1.index("build_fleetd_app"),
            actions_pass1.index("install_seatd_agent"),
            f"Seat keeper must install after Fleetd.app: {actions_pass1}",
        )
        self.assertLess(
            actions_pass1.index("install_seatd_agent"),
            actions_pass1.index("install_fleetd_agent"),
            f"Seat keeper must install and start BEFORE fleetd: {actions_pass1}",
        )

        # Pass 2: idempotent re-run MUST print "already set up" for every step and run ZERO installers!
        action_log.write_text("", encoding="utf-8")
        r2 = subprocess.run([str(fake_repo / "install.sh")], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r2.returncode, 0, f"PASS 2 STDOUT:\n{r2.stdout}\nSTDERR:\n{r2.stderr}")
        for step in (
            "Fleet CLI, state & MCP — already set up",
            "Fleetd.app — already set up",
            "Seat keeper (LaunchAgent) — already set up",
            "Fleet daemon (LaunchAgent) — already set up",
            "One Tap relay (LaunchAgent) — already set up",
            "Vault — already set up",
        ):
            self.assertIn(step, r2.stdout, f"Missing idempotent status {step!r} in:\n{r2.stdout}")
        self.assertEqual(
            action_log.read_text(encoding="utf-8").strip(),
            "",
            "Idempotent re-run must not re-run build/install/bootstrap actions",
        )

    def test_step_failure_propagates_real_exit_code_and_stops_immediately(self) -> None:
        fleet_port = _free_port()
        tap_port = _free_port()
        fake_repo, _fake_home, action_log, _shims, env = self._build_shimmed_checkout(
            "fail-stop-test",
            fleet_port=fleet_port,
            tap_port=tap_port,
            include_vault=False,
        )
        # Force build-fleetd-app.sh to exit 42 with an error message
        _write_exec(
            fake_repo / "tools" / "launchd" / "build-fleetd-app.sh",
            "#!/usr/bin/env bash\necho 'simulated signing error' >&2\nexit 42\n",
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 42, f"Expected real exit code 42, got {r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        self.assertIn("failed (exit 42)", r.stdout)
        self.assertIn("simulated signing error", r.stderr)
        actions = action_log.read_text(encoding="utf-8").splitlines()
        self.assertNotIn("install_fleetd_agent", actions, "Installer must stop immediately after a failing step")

    def _install_security_shim(
        self,
        shims: Path,
        sec_log: Path,
        *,
        list_exit: int = 0,
        list_lines: list[str] | None = None,
    ) -> None:
        """Install a recording `security` shim that logs every `-s` call as JSON args."""
        lines_repr = repr(list_lines or [])
        _write_exec(
            shims / "security",
            f"""#!{sys.executable}
import json, pathlib, sys
log = pathlib.Path({str(sec_log)!r})
args = sys.argv[1:]
if len(args) >= 1 and args[0] == "list-keychains":
    if "-s" in args:
        with log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(args) + "\\n")
        raise SystemExit(0)
    for ln in {lines_repr}:
        print(ln)
    raise SystemExit({int(list_exit)})
raise SystemExit(0)
""",
        )

    def _read_sec_set_calls(self, sec_log: Path) -> list[list[str]]:
        if not sec_log.exists():
            return []
        return [json.loads(line) for line in sec_log.read_text(encoding="utf-8").splitlines() if line.strip()]

    def test_signing_keychain_safety_cases_a_through_d(self) -> None:
        # (a1) security list-keychains fails (exit 1) -> ZERO `-s` calls; if build fails, prints one-line Fix
        fake_repo, fake_home, _action_log, shims, env = self._build_shimmed_checkout(
            "kc-a1-fail",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        sec_log = fake_home / "sec-a1.log"
        self._install_security_shim(shims, sec_log, list_exit=1, list_lines=[])
        _write_exec(
            fake_repo / "tools" / "launchd" / "build-fleetd-app.sh",
            "#!/usr/bin/env bash\necho 'no identity found' >&2\nexit 1\n",
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self._read_sec_set_calls(sec_log), [], "Must NEVER call `security list-keychains -s` when read fails")
        self.assertIn("Fix:", r.stderr, f"Expected one-line Fix when build fails without keychain modification:\n{r.stderr}")

        # (a2) security list-keychains exits 0 with empty output -> ZERO `-s` calls; if build fails, prints Fix
        fake_repo, fake_home, _action_log, shims, env = self._build_shimmed_checkout(
            "kc-a2-empty",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        sec_log = fake_home / "sec-a2.log"
        self._install_security_shim(shims, sec_log, list_exit=0, list_lines=[])
        _write_exec(
            fake_repo / "tools" / "launchd" / "build-fleetd-app.sh",
            "#!/usr/bin/env bash\necho 'no identity found' >&2\nexit 1\n",
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self._read_sec_set_calls(sec_log), [], "Must NEVER call `security list-keychains -s` when list is empty")
        self.assertIn("Fix:", r.stderr)

        # (b) Normal non-empty list (including path with spaces) -> exactly 1 add call, then 1 exact restore call
        fake_repo, fake_home, _action_log, shims, env = self._build_shimmed_checkout(
            "kc-b-normal",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        sec_log = fake_home / "sec-b.log"
        orig_a = "/Users/alice/Library/Keychains/login.keychain-db"
        orig_b = "/Users/alice/Library/Keychains/Custom Keychain.keychain-db"
        self._install_security_shim(
            shims,
            sec_log,
            list_exit=0,
            list_lines=[f'    "{orig_a}"', f'    "{orig_b}"'],
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        expected_kc = str(fake_home / ".ip-fleet" / "signing" / "fleetd-codesign.keychain-db")
        calls = self._read_sec_set_calls(sec_log)
        self.assertEqual(
            calls,
            [
                ["list-keychains", "-d", "user", "-s", orig_a, orig_b, expected_kc],
                ["list-keychains", "-d", "user", "-s", orig_a, orig_b],
            ],
        )

        # (c1) Wrapped step killed with SIGTERM -> add call runs AND exact restore still runs
        fake_repo, fake_home, action_log, shims, env = self._build_shimmed_checkout(
            "kc-c1-step-term",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        sec_log = fake_home / "sec-c1.log"
        self._install_security_shim(shims, sec_log, list_exit=0, list_lines=[f'    "{orig_a}"'])
        _write_exec(
            fake_repo / "tools" / "launchd" / "build-fleetd-app.sh",
            "#!/usr/bin/env bash\nkill -TERM $$\n",
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(r.returncode, 0)
        expected_kc = str(fake_home / ".ip-fleet" / "signing" / "fleetd-codesign.keychain-db")
        self.assertEqual(
            self._read_sec_set_calls(sec_log),
            [
                ["list-keychains", "-d", "user", "-s", orig_a, expected_kc],
                ["list-keychains", "-d", "user", "-s", orig_a],
            ],
        )
        self.assertNotIn("install_fleetd_agent", action_log.read_text(encoding="utf-8").splitlines())

        # (c2) Installer itself killed with SIGTERM while wrapped step is running -> trap still restores exact list
        fake_repo, fake_home, _action_log, shims, env = self._build_shimmed_checkout(
            "kc-c2-installer-term",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        sec_log = fake_home / "sec-c2.log"
        marker = fake_home / "step-running.marker"
        self._install_security_shim(shims, sec_log, list_exit=0, list_lines=[f'    "{orig_a}"', f'    "{orig_b}"'])
        _write_exec(
            fake_repo / "tools" / "launchd" / "build-fleetd-app.sh",
            f"#!/usr/bin/env bash\necho $$ > {str(marker)!r}\nsleep 30\n",
        )
        with subprocess.Popen(
            [str(fake_repo / "install.sh"), "--no-vault"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as proc:
            try:
                deadline = time.time() + 15.0
                while not marker.exists() and time.time() < deadline:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.05)
                self.assertTrue(marker.exists(), "Wrapped step never started before timeout")
                proc.terminate()
                proc.communicate(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
        expected_kc = str(fake_home / ".ip-fleet" / "signing" / "fleetd-codesign.keychain-db")
        self.assertEqual(
            self._read_sec_set_calls(sec_log),
            [
                ["list-keychains", "-d", "user", "-s", orig_a, orig_b, expected_kc],
                ["list-keychains", "-d", "user", "-s", orig_a, orig_b],
            ],
        )

        # (d) Fleet signing keychain already in list -> ZERO `-s` calls
        fake_repo, fake_home, _action_log, shims, env = self._build_shimmed_checkout(
            "kc-d-already",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        sec_log = fake_home / "sec-d.log"
        expected_kc = str(fake_home / ".ip-fleet" / "signing" / "fleetd-codesign.keychain-db")
        self._install_security_shim(
            shims,
            sec_log,
            list_exit=0,
            list_lines=[f'    "{orig_a}"', f'    "{expected_kc}"'],
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        self.assertEqual(self._read_sec_set_calls(sec_log), [], "Must not call `-s` when Fleet keychain is already listed")

    def test_doctor_summary_is_neutral_and_closing_counts_honestly(self) -> None:
        def _set_doctor_payload(fake_repo: Path, action_log: Path, checks: list[dict]) -> None:
            all_ok = all(bool(c.get("ok")) for c in checks)
            _write_exec(
                fake_repo / "bin" / "fleet",
                f"""#!{sys.executable}
import json, os, pathlib, sys
repo = pathlib.Path(__file__).resolve().parent.parent
home = pathlib.Path.home()
state = pathlib.Path(os.environ.get("FLEET_STATE_DIR", str(home / ".ip-fleet")))
log = pathlib.Path({str(action_log)!r})
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "accounts" and len(sys.argv) > 2 and sys.argv[2] == "init":
    with log.open("a") as f: f.write("accounts_init\\n")
    state.mkdir(parents=True, exist_ok=True)
    (state / "accounts.json").write_text("[]", encoding="utf-8")
    (home / ".local" / "bin").mkdir(parents=True, exist_ok=True)
    link = home / ".local" / "bin" / "fleet"
    if link.is_symlink() or link.exists(): link.unlink()
    link.symlink_to(repo / "bin" / "fleet")
    (home / ".claude.json").write_text(json.dumps({{"mcpServers": {{"ip-fleet": {{"env": {{"PYTHONPATH": str(repo)}}}}}}}}), encoding="utf-8")
    print(json.dumps({{"ok": True}}))
elif cmd == "doctor":
    print(json.dumps({{"all_ok": {all_ok!r}, "checks": {checks!r}}}))
""",
            )

        # Case 1: 0 agent accounts signed in (claude installed) + Tailscale signed out + low disk warning ->
        # no partial doctor count line, Disk warning gets its own line, Account claude-1 and Tailscale IPv4
        # are NOT in "Optional, not set up" (covered by "Two things left" #1 and #2), while renamed MCP labels stay.
        fake_repo, _fake_home, action_log, _shims, env = self._build_shimmed_checkout(
            "closing-no-acct",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        _set_doctor_payload(
            fake_repo,
            action_log,
            [
                {"name": "fleetd HTTP (:7399)", "ok": True, "detail": "ok"},
                {"name": "Seat keeper (fleet-seats)", "ok": True, "detail": "running v1.0.0"},
                {"name": "Program pins", "ok": False, "detail": "no pin sweep recorded yet (is fleetd running?)"},
                {"name": "Disk free space", "ok": False, "detail": "11.2 GB free"},
                {"name": "Claude CLI", "ok": True, "detail": "claude"},
                {"name": "Tailscale IPv4", "ok": False, "detail": "Tailscale not connected — sign in to Tailscale"},
                {"name": "Codex: Fleet tools (MCP)", "ok": False, "detail": "~/.codex/config.toml"},
                {"name": "Antigravity: Fleet tools (MCP)", "ok": False, "detail": "agy mcp list"},
                {"name": "Account claude-1", "ok": False, "detail": "LOGGED OUT"},
                {"name": "Account codex", "ok": False, "detail": "LOGGED OUT"},
                {"name": "Account agy", "ok": False, "detail": "LOGGED OUT"},
                {"name": "Account identity", "ok": True, "detail": "0 distinct account(s)"},
            ],
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        self.assertNotIn("fleet doctor:", r.stdout, "Must omit partial doctor count line when anything is missing")
        self.assertIn("· Disk: 11.2 GB free; Fleet wants 40 GB", r.stdout)
        self.assertIn("· Program pins: no pin sweep recorded yet (is fleetd running?)", r.stdout)
        self.assertNotIn("· Account identity:", r.stdout, "Passing Account identity check must not print a warning line")
        opt_line = [ln for ln in r.stdout.splitlines() if "Optional, not set up" in ln]
        self.assertEqual(len(opt_line), 1, f"Expected Optional line in:\n{r.stdout}")
        self.assertIn("Optional, not set up (4):", opt_line[0])
        self.assertNotIn("Disk free space", opt_line[0], "Machine disk warning must not be listed as optional/not set up")
        self.assertNotIn("Program pins", opt_line[0], "Program pins warning must not be listed as optional/not set up")
        self.assertNotIn("Account identity", opt_line[0], "Account identity must never be listed as optional/not set up")
        self.assertNotIn("Account claude-1", opt_line[0], "Primary required account must not be listed as optional")
        self.assertNotIn("Tailscale IPv4", opt_line[0], "Tailscale IPv4 is covered by closing iPhone step, not Optional list")
        self.assertIn("Codex: Fleet tools (MCP)", opt_line[0])
        self.assertIn("Antigravity: Fleet tools (MCP)", opt_line[0])
        self.assertIn("Account codex", opt_line[0])
        self.assertIn("Account agy", opt_line[0])
        self.assertIn("Two things left", r.stdout)
        self.assertIn("1. Sign in an agent account: fleet accounts login claude-1", r.stdout)
        self.assertIn("Settings → Face ID", r.stdout)
        self.assertNotIn("Settings → Security", r.stdout)
        self.assertNotIn("One thing left", r.stdout)

        # Case 1b: Failing Account identity check surfaces on its own line, never under Optional,
        # and does not masquerade as a signed-in account slot or login command.
        fake_repo, _fake_home, action_log, _shims, env = self._build_shimmed_checkout(
            "closing-acct-id-fail",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        _set_doctor_payload(
            fake_repo,
            action_log,
            [
                {"name": "fleetd HTTP (:7399)", "ok": True, "detail": "ok"},
                {"name": "Account claude-1", "ok": True, "detail": "logged in"},
                {"name": "Account identity", "ok": False, "detail": "duplicate login across claude-1, claude-2"},
                {"name": "Account codex", "ok": False, "detail": "LOGGED OUT"},
            ],
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        self.assertIn("· Account identity: duplicate login across claude-1, claude-2", r.stdout)
        opt_line = [ln for ln in r.stdout.splitlines() if "Optional, not set up" in ln]
        self.assertEqual(len(opt_line), 1, f"Expected Optional line in:\n{r.stdout}")
        self.assertIn("Optional, not set up (1): Account codex", opt_line[0])
        self.assertNotIn("Account identity", opt_line[0])
        self.assertIn("One thing left: connect your iPhone", r.stdout)

        # Case 2: Account claude-1 IS signed in, Tailscale signed out, other extras absent ->
        # Tailscale IPv4 excluded from Optional list, closing says "One thing left: connect your iPhone"
        fake_repo, _fake_home, action_log, _shims, env = self._build_shimmed_checkout(
            "closing-signed-in",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        _set_doctor_payload(
            fake_repo,
            action_log,
            [
                {"name": "fleetd HTTP (:7399)", "ok": True, "detail": "ok"},
                {"name": "Account claude-1", "ok": True, "detail": "logged in"},
                {"name": "Tailscale IPv4", "ok": False, "detail": "Tailscale not connected — sign in to Tailscale"},
                {"name": "Codex: Fleet tools (MCP)", "ok": False, "detail": "~/.codex/config.toml"},
                {"name": "Account codex", "ok": False, "detail": "LOGGED OUT"},
            ],
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        self.assertNotIn("fleet doctor:", r.stdout, "Must omit partial doctor count line when anything is missing")
        self.assertIn("Optional, not set up (2): Codex: Fleet tools (MCP), Account codex", r.stdout)
        self.assertNotIn("Tailscale IPv4", r.stdout)
        self.assertIn("One thing left: connect your iPhone", r.stdout)
        self.assertNotIn("Two things left", r.stdout)

        # Case 2b: Only Tailscale IPv4 is disconnected (nothing else unconfigured) -> no Optional line at all
        fake_repo, _fake_home, action_log, _shims, env = self._build_shimmed_checkout(
            "closing-only-tailscale",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        _set_doctor_payload(
            fake_repo,
            action_log,
            [
                {"name": "fleetd HTTP (:7399)", "ok": True, "detail": "ok"},
                {"name": "Account claude-1", "ok": True, "detail": "logged in"},
                {"name": "Tailscale IPv4", "ok": False, "detail": "Tailscale not connected — sign in to Tailscale"},
            ],
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        self.assertNotIn("fleet doctor:", r.stdout)
        self.assertNotIn("Optional, not set up", r.stdout)
        self.assertNotIn("Tailscale IPv4", r.stdout)
        self.assertIn("One thing left: connect your iPhone", r.stdout)

        # Case 3: All checks ready -> green ✓ checkmark and no Optional line
        fake_repo, _fake_home, action_log, _shims, env = self._build_shimmed_checkout(
            "closing-all-ready",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        _set_doctor_payload(
            fake_repo,
            action_log,
            [
                {"name": "fleetd HTTP (:7399)", "ok": True, "detail": "ok"},
                {"name": "Disk free space", "ok": True, "detail": "44 GB free"},
                {"name": "Account claude-1", "ok": True, "detail": "logged in"},
            ],
        )
        r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        self.assertIn("✓ fleet doctor: all 3 ready", r.stdout)
        self.assertNotIn("Optional, not set up", r.stdout)
        self.assertIn("One thing left: connect your iPhone", r.stdout)

    def test_seat_keeper_never_restarts_running_keeper_and_guards_foreign_checkout(self) -> None:
        fake_repo, fake_home, action_log, _shims, env = self._build_shimmed_checkout(
            "seatd-guard",
            fleet_port=_free_port(),
            tap_port=_free_port(),
            include_vault=False,
        )
        other_checkout = self.root / "other-seatd-checkout"
        other_checkout.mkdir(parents=True, exist_ok=True)
        la_dir = fake_home / "Library" / "LaunchAgents"
        la_dir.mkdir(parents=True, exist_ok=True)
        seatd_plist = la_dir / "com.imaginativeprompting.fleet-seats.plist"
        foreign_bytes = plistlib.dumps({
            "Label": "com.imaginativeprompting.fleet-seats",
            "EnvironmentVariables": {"FLEETD_CHDIR": str(other_checkout), "PYTHONPATH": str(other_checkout)},
        })
        seatd_plist.write_bytes(foreign_bytes)

        # 1. Running keeper belonging to another checkout -> refused EVEN WITH --reinstall (zero changes!)
        (fake_home / ".mock-launchd-seatd").write_text("\tpid = 8888\n\tstate = running\n", encoding="utf-8")
        for extra in ([], ["--reinstall"]):
            r = subprocess.run([str(fake_repo / "install.sh"), "--no-vault", *extra], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 1, f"Must refuse running foreign seat keeper ({extra}):\n{r.stdout}")
            self.assertIn("com.imaginativeprompting.fleet-seats", r.stdout)
            self.assertIn("docs/seat-keeper.md", r.stdout)
            self.assertEqual(seatd_plist.read_bytes(), foreign_bytes, "Must not overwrite running keeper plist")
            self.assertFalse(action_log.exists(), "Must not run any setup step before refusing running keeper")

        # 2. Stopped foreign seat keeper plist -> refused without --reinstall, taken over WITH --reinstall
        (fake_home / ".mock-launchd-seatd").unlink()
        r_refuse = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r_refuse.returncode, 1)
        self.assertIn("--reinstall", r_refuse.stdout)
        self.assertEqual(seatd_plist.read_bytes(), foreign_bytes)

        r_takeover = subprocess.run([str(fake_repo / "install.sh"), "--no-vault", "--reinstall"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r_takeover.returncode, 0, f"STDOUT:\n{r_takeover.stdout}\nSTDERR:\n{r_takeover.stderr}")
        new_seatd = plistlib.loads(seatd_plist.read_bytes())
        self.assertEqual(Path(new_seatd["EnvironmentVariables"]["FLEETD_CHDIR"]).resolve(), fake_repo.resolve())

        # 3. Running keeper for THIS checkout whose readiness check fails (e.g., version mismatch) ->
        #    MUST refuse without calling install-seatd.py or restarting it!
        action_log.write_text("", encoding="utf-8")
        (fake_home / ".ip-fleet" / "seatd.mock.ready").unlink()
        r_mismatch = subprocess.run([str(fake_repo / "install.sh"), "--no-vault"], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r_mismatch.returncode, 1, f"Expected refusal on running mismatched keeper:\n{r_mismatch.stdout}")
        self.assertIn("already running and cannot be restarted automatically", r_mismatch.stdout)
        self.assertIn("docs/seat-keeper.md", r_mismatch.stdout)
        self.assertNotIn("install_seatd_agent", action_log.read_text(encoding="utf-8").splitlines())

    def test_vault_passkey_trust_step_and_all_four_closing_counts(self) -> None:
        def _set_doctor_checks(fake_repo: Path, action_log: Path, checks: list[dict]) -> None:
            all_ok = all(bool(c.get("ok")) for c in checks)
            _write_exec(
                fake_repo / "bin" / "fleet",
                f"""#!{sys.executable}
import json, os, pathlib, sys
repo = pathlib.Path(__file__).resolve().parent.parent
home = pathlib.Path.home()
state = pathlib.Path(os.environ.get("FLEET_STATE_DIR", str(home / ".ip-fleet")))
log = pathlib.Path({str(action_log)!r})
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "accounts" and len(sys.argv) > 2 and sys.argv[2] == "init":
    with log.open("a") as f: f.write("accounts_init\\n")
    state.mkdir(parents=True, exist_ok=True)
    (state / "accounts.json").write_text("[]", encoding="utf-8")
    (home / ".local" / "bin").mkdir(parents=True, exist_ok=True)
    link = home / ".local" / "bin" / "fleet"
    if link.is_symlink() or link.exists(): link.unlink()
    link.symlink_to(repo / "bin" / "fleet")
    (home / ".claude.json").write_text(json.dumps({{"mcpServers": {{"ip-fleet": {{"env": {{"PYTHONPATH": str(repo)}}}}}}}}), encoding="utf-8")
    print(json.dumps({{"ok": True}}))
elif cmd == "doctor":
    print(json.dumps({{"all_ok": {all_ok!r}, "checks": {checks!r}}}))
""",
            )

        fresh_checks = [
            {"name": "fleetd HTTP (:7399)", "ok": True, "detail": "ok"},
            {"name": "Account claude-1", "ok": False, "detail": "LOGGED OUT"},
            {"name": "Account identity", "ok": True, "detail": "0 distinct account(s)"},
        ]
        signed_in_checks = [
            {"name": "fleetd HTTP (:7399)", "ok": True, "detail": "ok"},
            {"name": "Account claude-1", "ok": True, "detail": "logged in"},
            {"name": "Account identity", "ok": True, "detail": "1 distinct account(s)"},
        ]
        vault_cmd = "~/.local/bin/vault passkey trust --from-fleet <ID> --rp-id <your Fleet Deck host name>"

        # Case 1: Fresh (0 accounts) + Vault -> "Three things left" (1. account, 2. iPhone, 3. Vault) + Vault recovery
        repo1, _h1, log1, _s1, env1 = self._build_shimmed_checkout(
            "four-fresh-vault", fleet_port=_free_port(), tap_port=_free_port(), include_vault=True
        )
        _set_doctor_checks(repo1, log1, fresh_checks)
        r1 = subprocess.run([str(repo1 / "install.sh")], env=env1, capture_output=True, text=True, timeout=30)
        self.assertEqual(r1.returncode, 0, f"STDOUT:\n{r1.stdout}\nSTDERR:\n{r1.stderr}")
        self.assertIn("Three things left", r1.stdout)
        self.assertNotIn("Two things left", r1.stdout)
        self.assertNotIn("One thing left", r1.stdout)
        self.assertIn("1. Sign in an agent account: fleet accounts login claude-1", r1.stdout)
        self.assertIn("2. Connect your iPhone over private Tailscale HTTPS + Face ID:", r1.stdout)
        self.assertIn("3. Approve Vault requests from your phone:", r1.stdout)
        self.assertIn("Settings → Face ID → Trust for Vault.", r1.stdout)
        self.assertIn("Copy the line it shows, run it in Terminal on this Mac, and confirm with Touch ID", r1.stdout)
        self.assertIn("or your Mac password. It looks like this:", r1.stdout)
        self.assertIn(vault_cmd, r1.stdout)
        self.assertIn("Vault recovery:", r1.stdout)
        self.assertNotIn("Settings → Security", r1.stdout)

        # Case 2: Fresh (0 accounts) + --no-vault -> "Two things left" (1. account, 2. iPhone; NO Vault trust/recovery)
        repo2, _h2, log2, _s2, env2 = self._build_shimmed_checkout(
            "four-fresh-novault", fleet_port=_free_port(), tap_port=_free_port(), include_vault=True
        )
        _set_doctor_checks(repo2, log2, fresh_checks)
        r2 = subprocess.run([str(repo2 / "install.sh"), "--no-vault"], env=env2, capture_output=True, text=True, timeout=30)
        self.assertEqual(r2.returncode, 0, f"STDOUT:\n{r2.stdout}\nSTDERR:\n{r2.stderr}")
        self.assertIn("Two things left", r2.stdout)
        self.assertNotIn("Three things left", r2.stdout)
        self.assertNotIn("One thing left", r2.stdout)
        self.assertIn("1. Sign in an agent account: fleet accounts login claude-1", r2.stdout)
        self.assertIn("2. Connect your iPhone over private Tailscale HTTPS + Face ID:", r2.stdout)
        self.assertNotIn("Approve Vault requests from your phone", r2.stdout)
        self.assertNotIn("vault passkey trust", r2.stdout)
        self.assertNotIn("Vault recovery:", r2.stdout)
        self.assertIn("Settings → Face ID", r2.stdout)
        self.assertNotIn("Settings → Security", r2.stdout)

        # Case 3: Signed-in (>=1 account) + Vault -> "Two things left" (1. iPhone, 2. Vault) + Vault recovery
        repo3, _h3, log3, _s3, env3 = self._build_shimmed_checkout(
            "four-signedin-vault", fleet_port=_free_port(), tap_port=_free_port(), include_vault=True
        )
        _set_doctor_checks(repo3, log3, signed_in_checks)
        r3 = subprocess.run([str(repo3 / "install.sh")], env=env3, capture_output=True, text=True, timeout=30)
        self.assertEqual(r3.returncode, 0, f"STDOUT:\n{r3.stdout}\nSTDERR:\n{r3.stderr}")
        self.assertIn("Two things left", r3.stdout)
        self.assertNotIn("Three things left", r3.stdout)
        self.assertNotIn("One thing left", r3.stdout)
        self.assertNotIn("Sign in an agent account", r3.stdout)
        self.assertIn("1. Connect your iPhone over private Tailscale HTTPS + Face ID:", r3.stdout)
        self.assertIn("2. Approve Vault requests from your phone:", r3.stdout)
        self.assertIn("Settings → Face ID → Trust for Vault.", r3.stdout)
        self.assertIn(vault_cmd, r3.stdout)
        self.assertIn("Vault recovery:", r3.stdout)
        self.assertNotIn("Settings → Security", r3.stdout)

        # Case 4: Signed-in (>=1 account) + --no-vault -> "One thing left: connect your iPhone" (NO Vault)
        repo4, _h4, log4, _s4, env4 = self._build_shimmed_checkout(
            "four-signedin-novault", fleet_port=_free_port(), tap_port=_free_port(), include_vault=True
        )
        _set_doctor_checks(repo4, log4, signed_in_checks)
        r4 = subprocess.run([str(repo4 / "install.sh"), "--no-vault"], env=env4, capture_output=True, text=True, timeout=30)
        self.assertEqual(r4.returncode, 0, f"STDOUT:\n{r4.stdout}\nSTDERR:\n{r4.stderr}")
        self.assertIn("One thing left: connect your iPhone", r4.stdout)
        self.assertNotIn("Two things left", r4.stdout)
        self.assertNotIn("Three things left", r4.stdout)
        self.assertNotIn("Sign in an agent account", r4.stdout)
        self.assertNotIn("Approve Vault requests from your phone", r4.stdout)
        self.assertNotIn("vault passkey trust", r4.stdout)
        self.assertNotIn("Vault recovery:", r4.stdout)
        self.assertIn("Settings → Face ID", r4.stdout)
        self.assertNotIn("Settings → Security", r4.stdout)

    def test_settings_paths_in_install_and_readme_exist_in_web_copy_js(self) -> None:
        """Every Fleet Deck `Settings → …` path in install.sh and README.md must exist as a label in web/copy.js."""
        copy_js = (REPO_ROOT / "web" / "copy.js").read_text(encoding="utf-8")

        def _extract_js_string_literals(src: str) -> set[str]:
            labels: set[str] = set()
            i, n = 0, len(src)
            while i < n:
                ch = src[i]
                # Skip // line comments
                if ch == "/" and i + 1 < n and src[i + 1] == "/":
                    nl = src.find("\n", i + 2)
                    i = n if nl == -1 else nl + 1
                    continue
                # Skip /* block */ comments
                if ch == "/" and i + 1 < n and src[i + 1] == "*":
                    end = src.find("*/", i + 2)
                    i = n if end == -1 else end + 2
                    continue
                # Extract "..." or '...' string literals (skipping template literals `...`)
                if ch in ('"', "'", "`"):
                    quote = ch
                    j = i + 1
                    buf: list[str] = []
                    while j < n:
                        c = src[j]
                        if c == "\\" and j + 1 < n:
                            nxt = src[j + 1]
                            buf.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
                            j += 2
                            continue
                        if c == quote:
                            j += 1
                            break
                        buf.append(c)
                        j += 1
                    if quote in ('"', "'"):
                        labels.add("".join(buf))
                    i = j
                    continue
                i += 1
            return labels

        def _extract_settings_paths(src: str) -> list[tuple[int, str, list[str]]]:
            found: list[tuple[int, str, list[str]]] = []
            bold_span_re = re.compile(r"\*\*(?<!System )Settings\s*→\s*([^*\n]+)\*\*")
            bold_chain_re = re.compile(
                r"(?<!System )\*\*Settings\*\*(?:\s+gear\s+icon)?((?:\s*→\s*\*\*[^*\n]+\*\*)+)"
            )
            plain_re = re.compile(r"(?<!System )(?<!\*\*)\bSettings\s*→\s*([^.,;:()\n]+)")
            for lineno, line in enumerate(src.splitlines(), 1):
                matched_spans: list[tuple[int, int]] = []
                for m in bold_span_re.finditer(line):
                    matched_spans.append(m.span())
                    segs = ["Settings"] + [s.strip() for s in m.group(1).split("→") if s.strip()]
                    found.append((lineno, m.group(0), segs))
                for m in bold_chain_re.finditer(line):
                    if any(a <= m.start() < b for a, b in matched_spans):
                        continue
                    matched_spans.append(m.span())
                    segs = ["Settings"] + [s.strip() for s in re.findall(r"\*\*([^*\n]+)\*\*", m.group(1)) if s.strip()]
                    found.append((lineno, m.group(0), segs))
                for m in plain_re.finditer(line):
                    if any(a <= m.start() < b for a, b in matched_spans):
                        continue
                    segs = ["Settings"] + [s.strip().strip("*`") for s in m.group(1).split("→") if s.strip()]
                    found.append((lineno, m.group(0), segs))
            return found

        copy_labels = _extract_js_string_literals(copy_js)
        self.assertIn("Settings", copy_labels, "web/copy.js must define the Settings label")

        all_paths: list[tuple[str, int, str, list[str]]] = []
        missing: list[str] = []
        for rel in ("install.sh", "README.md"):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            paths = _extract_settings_paths(text)
            self.assertGreaterEqual(len(paths), 3, f"Expected >= 3 Settings → … paths in {rel}, found {paths}")
            for lineno, raw, segs in paths:
                all_paths.append((rel, lineno, raw, segs))
                for seg in segs:
                    if seg not in copy_labels:
                        missing.append(f"{rel}:{lineno}: label {seg!r} not in web/copy.js (from {raw!r})")

        self.assertEqual(
            missing,
            [],
            "Found Settings → … labels in install.sh/README.md that do not exist in web/copy.js:\n  "
            + "\n  ".join(missing),
        )


if __name__ == "__main__":
    unittest.main()
