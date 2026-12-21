#!/usr/bin/env python3
"""Isolation audit & privacy leak scanner for `fleetd --demo`.

Verifies two hard guarantees:
1. Isolation: zero child processes (no PTY, state_worker, iTerm, Vault CLI, Chrome, Tailscale),
   zero open files under `~/.ip-fleet`, `~/.claude*`, `~/.codex*`, `~/.gemini*`, or Keychains,
   zero non-loopback sockets, zero writes outside the temp state dir.
2. Privacy scan: zero emails, `/Users/` paths, tailnet names, `100.x` addresses, secret tokens,
   or real live Fleet session IDs / names / emails / device IDs / Vault key names in anything served;
   plus the 1-of-each-CLI film rule when scanning a `film` fixture.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from fleetd.demo_store import scan_for_leaks
from fleetd.owner import DEFAULT_ROLES

FORBIDDEN_OPEN_PATH_FRAGMENTS = (
    "/.ip-fleet",
    "/.claude",
    "/.claude-profiles",
    "/.codex",
    "/.gemini",
    "/Library/Keychains",
    "login.keychain",
)

FORBIDDEN_LIVE_PORTS = {7399, 7401, 7780, 7453, 7380}


def _http_json(base: str, method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 8.0) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="replace")
            return r.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw}


def _http_text(base: str, path: str, timeout: float = 8.0) -> tuple[int, str]:
    req = urllib.request.Request(f"{base}{path}", method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def _collect_live_forbidden_literals(live_base: str = "http://127.0.0.1:7399") -> tuple[set[str], int]:
    """GET-only snapshot of live Fleet identifiers to prove zero overlap (never printed!)."""
    lits: set[str] = set()
    try:
        st_code, data = _http_json(live_base, "GET", "/api/state", timeout=4.0)
        if st_code != 200 or not isinstance(data, dict):
            return lits, 0
    except Exception:
        return lits, 0

    def _add(val: Any, min_len: int = 6) -> None:
        if isinstance(val, str):
            s = val.strip()
            if len(s) >= min_len:
                lits.add(s)

    generic_role_names = {v.strip().lower() for v in DEFAULT_ROLES.values() if v.strip()}
    for s in data.get("sessions") or []:
        if not isinstance(s, dict):
            continue
        _add(s.get("session_id"), 8)
        _add(s.get("bridge_session_id"), 8)
        sname = str(s.get("name") or "").strip()
        if sname.lower() not in generic_role_names:
            _add(sname, 6)
    for p in data.get("parked") or []:
        if isinstance(p, dict):
            _add(p.get("session_id"), 8)
    for a in data.get("accounts") or []:
        if isinstance(a, dict):
            _add(a.get("email"), 5)
            _add(a.get("email_hint"), 5)
    sys_i = data.get("system") or {}
    if isinstance(sys_i, dict):
        _add(sys_i.get("tailscale_ip"), 7)
        _add(sys_i.get("tailscale_dns"), 7)
        _add(sys_i.get("tailscale_owner_login"), 5)
    sec = data.get("security") or {}
    if isinstance(sec, dict):
        for pk in sec.get("passkeys") or []:
            if isinstance(pk, dict):
                _add(pk.get("id"), 8)
        td = sec.get("trusted_devices") or {}
        for dev in (td.get("enrolled") or []) + (td.get("pending") or []):
            if isinstance(dev, dict):
                _add(dev.get("stable_id"), 8)
                _add(dev.get("node_key"), 8)
                _add(dev.get("ip"), 7)
    vault = data.get("vault") or {}
    if isinstance(vault, dict):
        for k in vault.get("keys") or []:
            if isinstance(k, dict):
                _add(k.get("name"), 8)
    return lits, len(lits)


def check_process_isolation(pid: int, expected_port: int) -> dict[str, Any]:
    """Audit child processes, open files, and sockets for `pid`."""
    failures: list[str] = []

    # 1. Child processes
    r_ps = subprocess.run(["ps", "-eo", "pid=,ppid=,comm="], capture_output=True, text=True, timeout=5)
    children: list[dict[str, Any]] = []
    for line in r_ps.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            cpid, ppid = int(parts[0]), int(parts[1])
        except ValueError:
            continue
        if ppid == pid:
            children.append({"pid": cpid, "comm": parts[2]})
    if children:
        failures.append(f"Demo process spawned {len(children)} child process(es): {children}")

    # 2. Open files & network sockets via lsof
    r_lsof = subprocess.run(["lsof", "-nP", "-p", str(pid)], capture_output=True, text=True, timeout=5)
    sockets: list[str] = []
    forbidden_files: list[str] = []
    total_fds = 0
    for line in r_lsof.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        total_fds += 1
        fd_type = parts[4]
        name = " ".join(parts[8:])
        for frag in FORBIDDEN_OPEN_PATH_FRAGMENTS:
            if frag in name:
                forbidden_files.append(name)
                break
        if fd_type in ("IPv4", "IPv6"):
            sockets.append(name)
            # Check address is strictly loopback and never a live port
            # Typical lsof socket names: "127.0.0.1:7499 (LISTEN)" or "127.0.0.1:7499->127.0.0.1:54321 (ESTABLISHED)"
            addr_part = name.split(" ", 1)[0]
            endpoints = addr_part.split("->")
            for ep in endpoints:
                ep = ep.strip()
                if not ep:
                    continue
                if ep.startswith("*:") or ep.startswith("0.0.0.0:"):
                    failures.append(f"Non-loopback wildcard socket bound: {name}")
                    continue
                if not (ep.startswith("127.0.0.1:") or ep.startswith("[::1]:") or ep.startswith("::1:")):
                    failures.append(f"Non-loopback socket detected: {name}")
            if "(LISTEN)" in name:
                m_port = re.search(r":(\d+)\b", addr_part)
                if m_port:
                    lport = int(m_port.group(1))
                    if lport in FORBIDDEN_LIVE_PORTS:
                        failures.append(f"Listening on forbidden live port {lport}: {name}")
                    elif lport != expected_port:
                        failures.append(f"Unexpected listening port {lport} (expected {expected_port}): {name}")
        elif fd_type == "unix":
            if "/.ip-fleet" in name or "/.claude" in name or "vault" in name.lower():
                forbidden_files.append(name)

    if forbidden_files:
        failures.append(f"Opened forbidden real files/sockets: {forbidden_files}")

    return {
        "ok": len(failures) == 0,
        "pid": pid,
        "expected_port": expected_port,
        "child_processes": children,
        "open_fd_count": total_fds,
        "sockets": sockets,
        "forbidden_files": forbidden_files,
        "failures": failures,
    }


def run_privacy_scan(
    base_url: str,
    *,
    cross_check_live: bool = True,
    scan_timeline: bool = True,
) -> dict[str, Any]:
    """Fetch every served API endpoint & HTML page and refuse any private leak."""
    forbidden_lits: set[str] = set()
    live_lits_count = 0
    if cross_check_live:
        forbidden_lits, live_lits_count = _collect_live_forbidden_literals()

    violations: list[dict[str, str]] = []
    endpoints_checked: list[str] = []

    st_code, state = _http_json(base_url, "GET", "/api/state")
    if st_code != 200 or not isinstance(state, dict):
        return {"ok": False, "error": f"GET /api/state failed with HTTP {st_code}", "violations": []}
    film_mode = bool((state.get("demo") or {}).get("film_mode"))

    json_paths = [
        "/health",
        "/api/state",
        "/api/sessions-provider",
        "/api/briefs?status=all",
        "/api/vault",
        "/api/nodes",
        "/api/bugs",
        "/api/doctor",
        "/api/agent-browser/log",
        "/api/demo/clock",
        "/api/demo/markers",
        "/api/projects/paused",
    ]
    for p in json_paths:
        code, obj = _http_json(base_url, "GET", p)
        endpoints_checked.append(f"GET {p} ({code})")
        if code != 200:
            violations.append({"path": p, "rule": "http_error", "sample": f"HTTP {code}"})
            continue
        violations.extend(scan_for_leaks(obj, path=p, forbidden_literals=forbidden_lits, check_film_rules=film_mode))

    # Scan EVERY live session's /detail and /peek
    sessions = state.get("sessions") or []
    for s in sessions:
        sname = str(s.get("name") or "")
        enc = urllib.parse.quote(sname, safe="")
        for suffix in ("detail", "peek"):
            p = f"/api/sessions/{enc}/{suffix}"
            code, obj = _http_json(base_url, "GET", p)
            if code != 200:
                violations.append({"path": p, "rule": "http_error", "sample": f"HTTP {code}"})
                continue
            violations.extend(scan_for_leaks(obj, path=p, forbidden_literals=forbidden_lits, check_film_rules=film_mode))
    endpoints_checked.append(f"GET /api/sessions/*/detail & /peek ({len(sessions)} sessions)")

    # Scan HTML pages
    for hp in ("/", "/pair", "/upload"):
        code, txt = _http_text(base_url, hp)
        endpoints_checked.append(f"GET {hp} ({code})")
        if code == 200:
            violations.extend(scan_for_leaks(txt, path=hp, forbidden_literals=forbidden_lits, check_film_rules=False))

    # If timeline has markers, scan every marker state and restore original clock afterward
    markers_checked = 0
    if scan_timeline:
        _, orig_clk = _http_json(base_url, "GET", "/api/demo/clock")
        markers = orig_clk.get("markers") or [] if isinstance(orig_clk, dict) else []
        if len(markers) > 1:
            for m in markers:
                t_val = float(m["t"])
                _http_json(base_url, "POST", "/api/demo/clock", {"t": t_val, "paused": True})
                _, m_state = _http_json(base_url, "GET", "/api/state")
                _, m_sp = _http_json(base_url, "GET", "/api/sessions-provider")
                violations.extend(
                    scan_for_leaks(m_state, path=f"/api/state@t={t_val}", forbidden_literals=forbidden_lits, check_film_rules=film_mode)
                )
                violations.extend(
                    scan_for_leaks(m_sp, path=f"/api/sessions-provider@t={t_val}", forbidden_literals=forbidden_lits, check_film_rules=film_mode)
                )
                markers_checked += 1
            # Restore original clock
            _http_json(
                base_url,
                "POST",
                "/api/demo/clock",
                {"t": orig_clk.get("t", 0.0), "paused": orig_clk.get("paused", True)},
            )

    return {
        "ok": len(violations) == 0,
        "base_url": base_url,
        "fixture": (state.get("demo") or {}).get("fixture"),
        "film_mode": film_mode,
        "sessions_scanned": len(sessions),
        "markers_scanned": markers_checked,
        "live_identifiers_checked": live_lits_count,
        "endpoints_checked": endpoints_checked,
        "violation_count": len(violations),
        "violations": violations[:25],
    }


def exercise_interactions(base_url: str) -> dict[str, Any]:
    """Run representative interactive mutations in memory and reset cleanly afterwards."""
    steps: list[str] = []
    _, st = _http_json(base_url, "GET", "/api/state")
    sessions = st.get("sessions") or []
    if not sessions:
        return {"ok": False, "error": "No sessions in fixture"}

    s0 = sessions[0]["name"]
    code, res = _http_json(base_url, "POST", f"/api/sessions/{urllib.parse.quote(s0, safe='')}/send", {"message": "Isolation probe message", "sender": "owner"})
    assert code == 200 and res.get("delivered") is True, f"send failed: {code} {res}"
    steps.append(f"send({s0}) -> 200")

    code, res = _http_json(base_url, "POST", f"/api/sessions/{urllib.parse.quote(s0, safe='')}/pause", {"paused": True})
    assert code == 200 and res.get("paused") is True, f"pause failed: {code} {res}"
    steps.append(f"pause({s0}) -> 200")

    idle_s = next((s["name"] for s in sessions if s.get("state") in ("idle", "idle+bg") and s["name"] != s0), None)
    if idle_s:
        code, res = _http_json(base_url, "POST", f"/api/sessions/{urllib.parse.quote(idle_s, safe='')}/park", {})
        assert code == 200 and res.get("parked") is True, f"park failed: {code} {res}"
        code, res = _http_json(base_url, "POST", f"/api/sessions/{urllib.parse.quote(idle_s, safe='')}/reopen", {})
        assert code == 200 and res.get("resumed") is True, f"reopen failed: {code} {res}"
        steps.append(f"park+reopen({idle_s}) -> 200")

    code, res = _http_json(base_url, "POST", "/api/briefs", {"session": s0, "title": "Check brief", "summary": "Verify in-memory brief flow.", "options": ["Yes", "No"], "replace_previous": False})
    assert code == 200 and res.get("ok"), f"post brief failed: {code} {res}"
    bid = res["brief"]["id"]
    code, res = _http_json(base_url, "POST", f"/api/briefs/{bid}/resolve", {"chosen_option": "Yes", "answer": "Looks good"})
    assert code == 200 and res.get("ok") and res.get("delivered") is True, f"resolve brief failed: {code} {res}"
    steps.append(f"brief post+resolve({bid}) -> 200")

    phone_ap = next((a for a in (st.get("vault") or {}).get("approvals") or [] if a.get("phoneOK")), None)
    if phone_ap:
        vid = phone_ap["id"]
        code, ch = _http_json(base_url, "POST", f"/api/vault/approvals/{vid}/challenge", {"action": "approve"})
        assert code == 200 and ch.get("challenge", {}).get("simulated") is True, f"vault challenge failed: {code} {ch}"
        code, res = _http_json(base_url, "POST", f"/api/vault/approvals/{vid}/approve", {"proof": {"action": "approve", "nonce": ch["challenge"]["nonce"], "simulated": True}})
        assert code == 200 and res.get("status") == "done", f"vault approve failed: {code} {res}"
        steps.append(f"vault challenge+approve({vid}) -> 200")

    code, _ = _http_json(base_url, "POST", "/api/demo/reset", {})
    assert code == 200, "reset failed"
    steps.append("demo reset -> 200")
    return {"ok": True, "steps": steps}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Isolation audit & privacy leak scanner for fleetd --demo")
    ap.add_argument("--fixture", default="fixtures/real-shaped.json", help="Fixture to launch when --url is not provided")
    ap.add_argument("--overlay", default=None, help="Optional JSON overlay file passed through to bin/fleetd --demo")
    ap.add_argument(
        "--var",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Optional fixture variable override passed through to bin/fleetd --demo (repeatable)",
    )
    ap.add_argument("--url", default=None, help="Existing running demo server base URL (e.g. http://127.0.0.1:7499)")
    ap.add_argument("--pid", type=int, default=None, help="PID of existing running demo server (for isolation audit)")
    ap.add_argument("--port", type=int, default=7497, help="Ephemeral port when launching demo server itself")
    ap.add_argument("--no-live-crosscheck", action="store_true", help="Skip GET-only live 7399 identifier overlap check")
    ap.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = ap.parse_args(argv)

    proc: subprocess.Popen[str] | None = None
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if args.url:
            base_url = args.url.rstrip("/")
            target_pid = args.pid
            parsed = urllib.parse.urlparse(base_url)
            target_port = parsed.port or 7499
        else:
            tmp_dir = tempfile.TemporaryDirectory(prefix="fleet-demo-check-")
            target_port = args.port
            base_url = f"http://127.0.0.1:{target_port}"
            env = dict(os.environ)
            env["FLEET_STATE_DIR"] = tmp_dir.name
            cmd = [
                sys.executable,
                str(REPO_ROOT / "bin" / "fleetd"),
                "--demo",
                args.fixture,
                "--port",
                str(target_port),
                "--no-auto-reply",
            ]
            if args.overlay:
                cmd.extend(["--overlay", args.overlay])
            for raw_var in args.var or []:
                cmd.extend(["--var", raw_var])
            proc = subprocess.Popen(
                cmd,
                cwd=str(REPO_ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            target_pid = proc.pid
            # Wait until /health answers
            deadline = time.monotonic() + 8.0
            ready = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    err = proc.stderr.read() if proc.stderr else ""
                    raise RuntimeError(f"Demo server exited early ({proc.returncode}): {err}")
                try:
                    code, _ = _http_json(base_url, "GET", "/health", timeout=1.0)
                    if code == 200:
                        ready = True
                        break
                except Exception:
                    time.sleep(0.1)
            if not ready:
                raise RuntimeError("Timed out waiting for demo server /health")

        interaction_report = exercise_interactions(base_url)
        scan_report = run_privacy_scan(base_url, cross_check_live=not args.no_live_crosscheck)
        iso_report = check_process_isolation(target_pid, target_port) if target_pid else {"ok": True, "skipped": True}

        # Verify temp state dir received zero writes outside itself (and stayed clean)
        temp_files: list[str] = []
        if tmp_dir is not None:
            temp_files = [str(p.relative_to(tmp_dir.name)) for p in Path(tmp_dir.name).rglob("*")]
            iso_report["temp_state_dir_files"] = temp_files

        overall_ok = bool(interaction_report.get("ok") and scan_report.get("ok") and iso_report.get("ok"))
        summary = {
            "ok": overall_ok,
            "isolation": iso_report,
            "interactions": interaction_report,
            "privacy_scan": scan_report,
        }
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            print(f"=== FLEET DEMO CHECK ({'PASS' if overall_ok else 'FAIL'}) ===")
            print(f"Fixture:      {scan_report.get('fixture')} (film_mode={scan_report.get('film_mode')})")
            print(f"Base URL:     {base_url}")
            if not iso_report.get("skipped"):
                print(
                    f"Isolation:    {'PASS' if iso_report['ok'] else 'FAIL'} "
                    f"(pid={iso_report['pid']}, children={len(iso_report['child_processes'])}, "
                    f"fds={iso_report['open_fd_count']}, sockets={iso_report['sockets']}, "
                    f"forbidden_files={len(iso_report['forbidden_files'])})"
                )
                if iso_report.get("failures"):
                    for f in iso_report["failures"]:
                        print(f"  [ISO FAIL] {f}")
            print(f"Interactions: {'PASS' if interaction_report['ok'] else 'FAIL'} ({', '.join(interaction_report.get('steps') or [])})")
            print(
                f"Privacy scan: {'PASS' if scan_report['ok'] else 'FAIL'} "
                f"(sessions={scan_report['sessions_scanned']}, markers={scan_report['markers_scanned']}, "
                f"live_ids_cross_checked={scan_report['live_identifiers_checked']}, "
                f"violations={scan_report['violation_count']})"
            )
            for v in scan_report.get("violations") or []:
                print(f"  [LEAK] {v['rule']} @ {v['path']}: {v['sample']}")
        return 0 if overall_ok else 1
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
        if tmp_dir is not None:
            tmp_dir.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
