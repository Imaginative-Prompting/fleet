"""Trip-mode supervision (launchd daemon, caffeinate, remote-control daemons, doctor, QR)."""
from __future__ import annotations

import json
import os
import plistlib
import sqlite3
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any

from .config import (
    AGY_BIN,
    CLAUDE_BIN,
    CODEX_BIN,
    DEFAULT_PORT,
    REPO_ROOT,
    TAILSCALE_BIN,
    ensure_dirs,
    get_or_create_auth_token,
    get_state_dir,
    read_json,
)
from .launchd import launchctl_job
from .orphans import check_orphaned_seats_status
from .pins import check_program_pins_status
from .profiles import account_statuses, mask_email
from .qr import render_terminal
from .seatd import check_seat_keeper_status
from .security import load_trusted_devices, sync_tailscale_localapi_creds
from .usage import collect_system_health, evaluate_account_identities

FLEETD_LABEL = "com.imaginativeprompting.fleetd"
CAFFEINE_LABEL = "com.imaginativeprompting.fleet-awake"


def _launch_agents_dir() -> Path:
    return Path.home() / "Library" / "LaunchAgents"


def _fleetd_plist() -> Path:
    return _launch_agents_dir() / f"{FLEETD_LABEL}.plist"


def _caffeine_plist() -> Path:
    return _launch_agents_dir() / f"{CAFFEINE_LABEL}.plist"


def _write_plist(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        plistlib.dump(payload, f)


def _bootout(label: str, plist: Path) -> None:
    launchctl_job("bootout", label, capture_output=True, text=True)


def _bootstrap(label: str, plist: Path) -> tuple[bool, str]:
    _bootout(label, plist)
    r = launchctl_job("bootstrap", label, plist=plist, capture_output=True, text=True)
    if r.returncode != 0:
        return False, r.stderr.strip() or f"launchctl bootstrap failed ({r.returncode})"
    launchctl_job("kickstart", label, kickstart_k=True, capture_output=True, text=True)
    return True, "started"


def trip_on(
    port: int = DEFAULT_PORT,
    *,
    start_rc: bool = True,
    disable_usage_probes: bool = False,
) -> dict[str, Any]:
    """Install and start launchd daemons for Fleet Deck (:7399), caffeinate, and optionally AGY/Codex remote control."""
    ensure_dirs()
    sd = get_state_dir()
    log_dir = sd / "logs"
    get_or_create_auth_token()

    env_vars = {
        "PYTHONPATH": str(REPO_ROOT),
        "FLEET_STATE_DIR": str(sd),
        "PATH": f"{Path.home()}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
    }
    if disable_usage_probes:
        env_vars["FLEET_DISABLE_USAGE_PROBES"] = "1"

    fleetd_payload = {
        "Label": FLEETD_LABEL,
        "ProgramArguments": ["/opt/homebrew/bin/python3", "-m", "fleetd.server", str(port)],
        "WorkingDirectory": str(REPO_ROOT),
        "EnvironmentVariables": env_vars,
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": str(log_dir / "fleetd.out.log"),
        "StandardErrorPath": str(log_dir / "fleetd.err.log"),
    }
    # Check actual python3 path in case /opt/homebrew/bin/python3 differs
    py_bin = "/opt/homebrew/bin/python3" if os.path.exists("/opt/homebrew/bin/python3") else "/usr/bin/python3"
    fleetd_payload["ProgramArguments"][0] = py_bin

    caffeine_payload = {
        "Label": CAFFEINE_LABEL,
        "ProgramArguments": ["/usr/bin/caffeinate", "-dims"],
        "RunAtLoad": True,
        "KeepAlive": True,
    }

    _write_plist(_fleetd_plist(), fleetd_payload)
    _write_plist(_caffeine_plist(), caffeine_payload)

    ok_f, msg_f = _bootstrap(FLEETD_LABEL, _fleetd_plist())
    ok_c, msg_c = _bootstrap(CAFFEINE_LABEL, _caffeine_plist())

    # Start AGY & Codex remote-control background daemons cleanly if available and requested
    agy_rc = "skipped"
    if start_rc and os.path.exists(AGY_BIN):
        try:
            r = subprocess.run([AGY_BIN, "remote-control", "status"], capture_output=True, text=True, timeout=6)
            if "not running" in (r.stdout + r.stderr).lower():
                r2 = subprocess.run([AGY_BIN, "remote-control", "start"], capture_output=True, text=True, timeout=12)
                agy_rc = "started" if r2.returncode == 0 else f"warn: {(r2.stderr or r2.stdout).strip()}"
            else:
                agy_rc = "already-running"
        except Exception as e:
            agy_rc = f"warn: {e}"

    codex_rc = "skipped"
    if start_rc and os.path.exists(CODEX_BIN):
        try:
            r = subprocess.run([CODEX_BIN, "remote-control", "start"], capture_output=True, text=True, timeout=4)
            codex_rc = "started" if r.returncode == 0 else (r.stderr.strip() or r.stdout.strip() or "checked")
        except Exception as e:
            codex_rc = f"warn: {e}"

    # Wait briefly for fleetd HTTP health
    server_ok = False
    for _ in range(25):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1.5) as resp:
                if resp.status == 200:
                    server_ok = True
                    break
        except Exception:
            time.sleep(0.25)

    return {
        "fleetd": {"ok": ok_f and server_ok, "detail": msg_f, "port": port},
        "caffeinate": {"ok": ok_c, "detail": msg_c},
        "agy_remote_control": agy_rc,
        "codex_remote_control": codex_rc,
    }


def trip_off() -> dict[str, Any]:
    """Stop Fleet Deck and caffeinate launchd daemons."""
    _bootout(FLEETD_LABEL, _fleetd_plist())
    _bootout(CAFFEINE_LABEL, _caffeine_plist())
    return {"ok": True, "stopped": [FLEETD_LABEL, CAFFEINE_LABEL]}


def trip_status(port: int = DEFAULT_PORT) -> dict[str, Any]:
    """Return status of Fleet Deck daemon, awake guard, Tailscale, and remote-control daemons."""
    sys_info = collect_system_health()
    server_up = False
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1.5) as resp:
            server_up = resp.status == 200
    except Exception:
        pass

    agy_rc = "unknown"
    if os.path.exists(AGY_BIN):
        try:
            r = subprocess.run([AGY_BIN, "remote-control", "status"], capture_output=True, text=True, timeout=4)
            agy_rc = (r.stdout or r.stderr).strip().splitlines()[0] if (r.stdout or r.stderr).strip() else "unknown"
        except Exception:
            pass

    return {
        "fleetd_up": server_up,
        "port": port,
        "caffeinate_running": sys_info["caffeinate_running"],
        "tailscale_ip": sys_info["tailscale_ip"],
        "disk_free_gb": sys_info["disk_free_gb"],
        "agy_remote_control": agy_rc,
    }


def pair_info(port: int = DEFAULT_PORT) -> dict[str, Any]:
    """Return pairing URL and terminal QR string for iPhone (prefers Tailscale HTTPS when active)."""
    token = get_or_create_auth_token()
    sys_info = collect_system_health()
    ts_ip = sys_info.get("tailscale_ip")
    ts_dns = sys_info.get("tailscale_dns")
    https_active = bool(sys_info.get("tailscale_https_active"))
    if https_active and ts_dns:
        url = f"https://{ts_dns}/auth?token={token}"
    else:
        host = f"{ts_ip}:{port}" if ts_ip else f"127.0.0.1:{port}"
        url = f"http://{host}/auth?token={token}"
    return {
        "url": url,
        "tailscale_ip": ts_ip,
        "tailscale_dns": ts_dns,
        "https_active": https_active,
        "local_pair_page": f"http://127.0.0.1:{port}/pair",
        "terminal_qr": render_terminal(url, quiet=2),
    }


def _invalidate_sys_cache() -> None:
    try:
        (get_state_dir() / "usage" / "sys-cache.json").unlink(missing_ok=True)
    except OSError:
        pass


def tailscale_https_status(
    fleet_port: int = DEFAULT_PORT,
) -> dict[str, Any]:
    """Inspect Tailscale MagicDNS, HTTPS cert capability, and active `tailscale serve` HTTPS routes."""
    from .config import get_local_proxies

    _invalidate_sys_cache()
    sys_info = collect_system_health()
    dns = sys_info.get("tailscale_dns")
    capable = bool(sys_info.get("tailscale_https_capable"))
    active = bool(sys_info.get("tailscale_https_active"))
    serve_cfg: dict[str, Any] = {}
    if os.path.exists(TAILSCALE_BIN):
        try:
            r = subprocess.run(
                [TAILSCALE_BIN, "serve", "status", "--json"],
                capture_output=True,
                text=True,
                timeout=3,
                env={**os.environ, "TAILSCALE_BE_CLI": "1"},
            )
            if r.returncode == 0 and r.stdout.strip():
                serve_cfg = json.loads(r.stdout) or {}
        except Exception:
            pass
    urls: dict[str, str] = {}
    if dns:
        urls["fleet_deck"] = f"https://{dns}"
        for lp in get_local_proxies():
            hp = lp.get("https_port")
            if hp:
                urls[str(lp["id"])] = f"https://{dns}:{hp}"
    return {
        "tailscale_ip": sys_info.get("tailscale_ip"),
        "tailscale_dns": dns,
        "https_capable": capable,
        "https_active": active,
        "urls": urls,
        "serve_config": serve_cfg,
    }


def setup_tailscale_https(
    fleet_port: int = DEFAULT_PORT,
) -> dict[str, Any]:
    """Configure Tailscale Serve HTTPS endpoint for Fleet Deck (:443) plus any configured local_proxies."""
    from .config import get_local_proxies

    if not os.path.exists(TAILSCALE_BIN):
        raise RuntimeError(f"Tailscale CLI not found at {TAILSCALE_BIN}")

    st = tailscale_https_status(fleet_port=fleet_port)
    dns = st.get("tailscale_dns")
    if not dns:
        raise RuntimeError("Tailscale MagicDNS hostname not detected — ensure Tailscale is connected")

    routes: list[tuple[int, str, str]] = [
        (443, f"http://127.0.0.1:{fleet_port}", f"https://{dns}"),
    ]
    for lp in get_local_proxies():
        hp = lp.get("https_port")
        lp_port = int(lp.get("listen_port") or 0)
        if hp and lp_port > 0:
            routes.append((int(hp), f"http://127.0.0.1:{lp_port}", f"https://{dns}:{hp}"))
    configured: list[dict[str, Any]] = []
    for https_p, upstream, pub_url in routes:
        try:
            r = subprocess.run(
                [TAILSCALE_BIN, "serve", "--bg", f"--https={https_p}", "--yes", upstream],
                capture_output=True,
                text=True,
                timeout=8,
            )
        except subprocess.TimeoutExpired as te:
            txt = ((te.stdout or b"").decode("utf-8", errors="replace") if isinstance(te.stdout, bytes) else (te.stdout or "")) + "\n" + (
                (te.stderr or b"").decode("utf-8", errors="replace") if isinstance(te.stderr, bytes) else (te.stderr or "")
            )
            import re
            m = re.search(r"https://login\.tailscale\.com/\S+", txt)
            return {
                "ok": False,
                "needs_enable": True,
                "enable_url": m.group(0) if m else "https://login.tailscale.com/admin/dns",
                "tailscale_dns": dns,
                "detail": txt.strip() or "Tailscale Serve / HTTPS is not enabled on this tailnet yet.",
            }
        combined = (r.stdout + "\n" + r.stderr).strip()
        if r.returncode != 0 or "not enabled" in combined.lower():
            import re
            m = re.search(r"https://login\.tailscale\.com/\S+", combined)
            return {
                "ok": False,
                "needs_enable": True,
                "enable_url": m.group(0) if m else "https://login.tailscale.com/admin/dns",
                "tailscale_dns": dns,
                "detail": combined,
            }
        configured.append({"https_port": https_p, "upstream": upstream, "url": pub_url})

    _invalidate_sys_cache()
    sync_tailscale_localapi_creds()
    load_trusted_devices()
    after = tailscale_https_status(fleet_port=fleet_port)
    return {
        "ok": True,
        "tailscale_dns": dns,
        "https_active": after["https_active"],
        "urls": after["urls"],
        "configured": configured,
    }


def disable_tailscale_https() -> dict[str, Any]:
    """Reset Tailscale Serve HTTPS proxy rules."""
    if not os.path.exists(TAILSCALE_BIN):
        raise RuntimeError(f"Tailscale CLI not found at {TAILSCALE_BIN}")
    r = subprocess.run([TAILSCALE_BIN, "serve", "reset"], capture_output=True, text=True, timeout=6)
    _invalidate_sys_cache()
    return {"ok": r.returncode == 0, "output": (r.stdout + "\n" + r.stderr).strip()}


def codex_remote_control_status() -> dict[str, Any]:
    """Inspect Codex remote-control slot ownership (ChatGPT Desktop vs CLI daemon) and mobile pairing."""
    desktop_pids: list[int] = []
    cli_pids: list[int] = []
    try:
        r = subprocess.run(["pgrep", "-f", "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"], capture_output=True, text=True, timeout=2)
        desktop_pids = [int(x) for x in r.stdout.split() if x.strip().isdigit()]
    except Exception:
        pass
    try:
        r2 = subprocess.run(["pgrep", "-f", "codex app-server --remote-control"], capture_output=True, text=True, timeout=2)
        cli_pids = [int(x) for x in r2.stdout.split() if x.strip().isdigit()]
    except Exception:
        pass

    codex_dir = Path.home() / ".codex"
    gs = read_json(codex_dir / ".codex-global-state.json", {}) or {}
    paired = bool(gs.get("codex-mobile-has-connected-device"))
    inst_id = gs.get("electron-local-remote-control-installation-id")
    rc_settings = read_json(codex_dir / "app-server-daemon" / "settings.json", {}) or {}
    cli_enabled = bool(rc_settings.get("remoteControlEnabled"))

    last_conflict = False
    last_rc_msg = ""
    db_path = codex_dir / "logs_2.sqlite"
    if db_path.exists():
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
            row = con.execute(
                "SELECT feedback_log_body FROM logs WHERE target LIKE '%remote_control%' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            con.close()
            if row and row[0]:
                full_msg = str(row[0])
                last_conflict = "409 Conflict" in full_msg or "already online" in full_msg
                last_rc_msg = full_msg[:360]
        except Exception:
            pass

    owner = "desktop" if (desktop_pids and last_conflict) else ("cli-daemon" if (cli_pids and not last_conflict) else ("desktop" if desktop_pids else "none"))
    return {
        "mobile_paired": paired,
        "installation_id": inst_id,
        "cli_daemon_enabled": cli_enabled,
        "desktop_running": bool(desktop_pids),
        "cli_daemon_running": bool(cli_pids),
        "websocket_conflict_409": last_conflict,
        "slot_owner": owner,
        "last_log": last_rc_msg,
    }


def switch_codex_rc_to_terminal() -> dict[str, Any]:
    """Quit ChatGPT.app Desktop so CLI `codex` app-server daemon claims the single remote-control WebSocket slot."""
    if not os.path.exists(CODEX_BIN):
        raise RuntimeError(f"Codex binary not found: {CODEX_BIN}")
    subprocess.run(["osascript", "-e", 'tell application "ChatGPT" to quit'], capture_output=True, text=True, timeout=6)
    for _ in range(15):
        r = subprocess.run(["pgrep", "-f", "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"], capture_output=True, timeout=2)
        if r.returncode != 0:
            break
        time.sleep(0.3)
    def _run_codex_step(args: list[str], timeout: int) -> tuple[int, str]:
        try:
            r = subprocess.run([CODEX_BIN, *args], capture_output=True, text=True, timeout=timeout)
            return r.returncode, (r.stdout or r.stderr).strip()
        except subprocess.TimeoutExpired:
            return -1, f"timed out after {timeout}s"

    _run_codex_step(["app-server", "daemon", "enable-remote-control"], timeout=15)
    _, restart_out = _run_codex_step(["app-server", "daemon", "restart"], timeout=15)
    rc_code, rc_out = _run_codex_step(["remote-control", "start", "--json"], timeout=15)
    time.sleep(1.0)
    st = codex_remote_control_status()
    return {
        "ok": rc_code == 0 or st["slot_owner"] == "cli-daemon",
        "daemon_restart": restart_out,
        "remote_control_start": rc_out,
        "status": st,
    }


def pair_codex_terminal() -> dict[str, Any]:
    """Generate a short-lived Codex remote-control pairing code."""
    if not os.path.exists(CODEX_BIN):
        raise RuntimeError(f"Codex binary not found: {CODEX_BIN}")
    r = subprocess.run([CODEX_BIN, "remote-control", "pair", "--json"], capture_output=True, text=True, timeout=12)
    out = (r.stdout or r.stderr).strip()
    try:
        return json.loads(out)
    except ValueError:
        return {"ok": r.returncode == 0, "output": out}


def run_doctor(port: int = DEFAULT_PORT) -> dict[str, Any]:
    """Run comprehensive pre-trip readiness diagnostics."""
    checks: list[dict[str, Any]] = []
    st = trip_status(port=port)
    checks.append({"name": "fleetd HTTP (:7399)", "ok": st["fleetd_up"], "detail": f"port {port}"})
    checks.append(check_seat_keeper_status())
    checks.append(check_program_pins_status())
    checks.append(check_orphaned_seats_status())
    checks.append({"name": "caffeinate awake", "ok": st["caffeinate_running"], "detail": "launchd keepalive"})
    checks.append(
        {
            "name": "Tailscale IPv4",
            "ok": bool(st["tailscale_ip"]),
            "detail": st["tailscale_ip"] or "Tailscale not connected — sign in to Tailscale",
        }
    )
    checks.append(
        {
            "name": "Disk free space",
            "ok": st["disk_free_gb"] >= 40.0,
            "detail": f"{st['disk_free_gb']} GB free",
        }
    )

    # Check Mac sleep settings (read-only pmset -g)
    sleep_detail = "unknown"
    sleep_ok = True
    try:
        r = subprocess.run(["pmset", "-g"], capture_output=True, text=True, timeout=2)
        for line in r.stdout.splitlines():
            if line.strip().startswith("sleep "):
                val = line.split()[1]
                sleep_detail = f"sleep={val} (caffeinate -dims active={st['caffeinate_running']})"
                break
    except Exception:
        pass
    checks.append({"name": "Power & sleep", "ok": sleep_ok and st["caffeinate_running"], "detail": sleep_detail})

    # Check CLI binaries & accounts
    for label, bin_path in (
        ("Claude CLI", CLAUDE_BIN),
        ("Codex CLI", CODEX_BIN),
        ("Antigravity CLI", AGY_BIN),
    ):
        found = os.path.exists(bin_path)
        checks.append(
            {
                "name": label,
                "ok": found,
                "detail": bin_path if found else f"not installed (looked in {bin_path})",
            }
        )

    # Check iTerm2 Scripting
    iterm_path = "/Applications/iTerm.app"
    iterm_ok = os.path.exists(iterm_path)
    checks.append(
        {
            "name": "iTerm2 installed",
            "ok": iterm_ok,
            "detail": iterm_path if iterm_ok else f"not installed (looked in {iterm_path})",
        }
    )

    # Check MCP registrations
    codex_toml = (Path.home() / ".codex" / "config.toml").read_text(errors="replace") if (Path.home() / ".codex" / "config.toml").exists() else ""
    checks.append({"name": "Codex: Fleet tools (MCP)", "ok": "mcp_servers.ip_fleet" in codex_toml, "detail": "~/.codex/config.toml"})

    agy_mcp_ok = False
    if os.path.exists(AGY_BIN):
        try:
            r = subprocess.run([AGY_BIN, "mcp", "list"], capture_output=True, text=True, timeout=5)
            agy_mcp_ok = "ip-fleet" in (r.stdout + r.stderr)
        except Exception:
            pass
    checks.append({"name": "Antigravity: Fleet tools (MCP)", "ok": agy_mcp_ok, "detail": "agy mcp list"})

    rc = codex_remote_control_status()
    if rc["desktop_running"] and rc["websocket_conflict_409"]:
        rc_detail = "ChatGPT.app owns the WebSocket slot (`409 Conflict` for CLI); run `fleet codex-rc terminal` for terminal sessions"
    elif rc["slot_owner"] == "cli-daemon":
        rc_detail = f"CLI daemon active (mobile paired={rc['mobile_paired']})"
    else:
        rc_detail = f"owner={rc['slot_owner']}, paired={rc['mobile_paired']}"
    checks.append({"name": "Codex remote-control", "ok": rc["mobile_paired"], "detail": rc_detail})

    accts = account_statuses()
    all_accounts_authed = True
    for a in accts:
        if not a.get("enabled", True):
            continue
        ok_a = bool(a.get("logged_in"))
        if not ok_a:
            all_accounts_authed = False
        masked_cur = mask_email(a.get("email"))
        masked_hint = mask_email(a.get("expected_email") or a.get("email_hint"))
        hint = f" (expected {masked_hint})" if (not ok_a and masked_hint) else ""
        checks.append(
            {
                "name": f"Account {a['id']}",
                "ok": ok_a,
                "detail": (masked_cur or "logged in")
                if ok_a
                else f"LOGGED OUT{hint} -> run: fleet accounts login {a['id']}",
            }
        )

    id_eval = evaluate_account_identities(accts)
    id_alerts = id_eval.get("alerts") or []
    if id_alerts:
        detail_parts: list[str] = []
        for al in id_alerts:
            msg = str(al.get("message") or "")
            if al.get("kind") == "duplicate_account":
                em_m = al.get("email_masked")
                detail_parts.append(f"{msg} ({em_m})" if em_m else msg)
            elif al.get("kind") == "unexpected_account":
                em_m = al.get("email_masked")
                exp_m = al.get("expected_email_masked")
                if em_m and exp_m:
                    detail_parts.append(f"{msg} (got {em_m}, expected {exp_m})")
                elif em_m:
                    detail_parts.append(f"{msg} (got {em_m})")
                else:
                    detail_parts.append(msg)
            else:
                detail_parts.append(msg)
        checks.append(
            {
                "name": "Account identity",
                "ok": False,
                "severity": "fail",
                "detail": "; ".join(detail_parts),
            }
        )
    else:
        enabled_authed = [a for a in accts if a.get("enabled", True) and a.get("logged_in")]
        expected_cnt = sum(1 for a in accts if a.get("enabled", True) and a.get("expected_email"))
        checks.append(
            {
                "name": "Account identity",
                "ok": True,
                "detail": f"{len(enabled_authed)} distinct account(s)"
                + (f" ({expected_cnt} pinned to expected)" if expected_cnt else ""),
            }
        )

    from .webpush import build_push_state_payload

    wp = build_push_state_payload()
    if wp.get("configured"):
        n_sub = int(wp.get("subscription_count") or 0)
        n_proven = int(wp.get("proven_count") or 0)
        wp_summary = str(wp.get("summary") or f"proven on {n_proven} of {n_sub} {'device' if n_sub == 1 else 'devices'}")
        if wp.get("signer_status") not in (None, "ok"):
            checks.append(
                {
                    "name": "Web push",
                    "ok": True,
                    "severity": "warn",
                    "detail": f"configured ({wp_summary})",
                }
            )
        elif wp.get("all_proven"):
            checks.append(
                {
                    "name": "Web push",
                    "ok": True,
                    "severity": "ok",
                    "detail": f"configured ({wp_summary})",
                }
            )
        else:
            checks.append(
                {
                    "name": "Web push",
                    "ok": True,
                    "severity": "warn",
                    "detail": f"configured ({wp_summary}; unproven device(s) remain — send a 60 s test alert in Settings and tap it while Fleet Deck is closed)",
                }
            )
    else:
        checks.append(
            {
                "name": "Web push",
                "ok": True,
                "severity": "info",
                "detail": "not configured yet (restart Fleet on the Mac to create keys)",
            }
        )

    return {"checks": checks, "all_ok": all(c["ok"] for c in checks), "all_accounts_authed": all_accounts_authed}
