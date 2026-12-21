"""Persistent hardened Chrome for Testing Agent Browser + audit log for Fleet."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .config import ensure_dirs, get_state_dir, read_json, write_json_atomic

AGENT_BROWSER_PORT = int(os.environ.get("FLEET_AGENT_BROWSER_PORT", "9222"))
AGENT_BROWSER_AUTO_HIDE_SEC = float(os.environ.get("FLEET_AGENT_BROWSER_AUTO_HIDE_SEC", "120"))
CHROME_DEVTOOLS_MCP_VERSION = "1.13.0"
CHECK_CHROME_VERSION = "156.0.8078.80"
CHECK_CHROME_BUNDLE = "com.google.chrome.for.testing"
CHECK_CHROME_APP = (
    Path.home()
    / ".local"
    / "share"
    / "chrome-for-testing"
    / CHECK_CHROME_VERSION
    / "chrome-mac-arm64"
    / "Google Chrome for Testing.app"
)

AGENT_BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
)

AGENT_BROWSER_DISABLED_BLINK_FEATURES = (
    "AutomationControlled",
    "PaymentRequest",
    "SecurePaymentConfirmation",
)

AGENT_BROWSER_DISABLED_FEATURES = (
    "AperitifHelpers",
    "WebPayments",
    "PaymentRequest",
    "SecurePaymentConfirmation",
    "ServiceWorkerPaymentApps",
    "WebPaymentsSingleAppUiSkip",
    "WebPaymentsJustInTimePaymentApp",
    "WebPaymentsExperimentalFeatures",
    "PaymentHandler",
    "WebAuthenticationAmbient",
    "WebAuthenticationAmbientSignin",
    "WebAuthenticationICloudKeychainForActiveWithoutDrive",
    "WebAuthenticationICloudKeychainForInactiveWithoutDrive",
)

AGENT_BROWSER_FLAGS = (
    "--disable-sync",
    "--disable-extensions",
    "--no-first-run",
    "--no-default-browser-check",
    f"--disable-blink-features={','.join(AGENT_BROWSER_DISABLED_BLINK_FEATURES)}",
    f"--disable-features={','.join(AGENT_BROWSER_DISABLED_FEATURES)}",
    "--disable-notifications",
    "--deny-permission-prompts",
    f"--user-agent={AGENT_BROWSER_USER_AGENT}",
    "--window-size=1440,900",
    "--mute-audio",
)

AGENT_BROWSER_HEADLESS_FLAGS = ("--headless=new",)


def agent_browser_dir() -> Path:
    d = get_state_dir() / "agent-browser"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def agent_browser_profile_dir() -> Path:
    p = agent_browser_dir() / "profile"
    p.mkdir(parents=True, exist_ok=True)
    return p


def agent_browser_audit_log_path() -> Path:
    ensure_dirs()
    return get_state_dir() / "logs" / "agent-browser-audit.jsonl"


def pinned_mcp_bin_path() -> Path:
    return (
        Path.home()
        / ".ip-fleet"
        / "agent-browser"
        / "mcp-bin"
        / "node_modules"
        / ".bin"
        / "chrome-devtools-mcp"
    )


def verify_cft_binary(app_path: Path = CHECK_CHROME_APP) -> str:
    """Return Chrome for Testing executable path after proving bundle ID is `com.google.chrome.for.testing`."""
    exe = app_path / "Contents" / "MacOS" / "Google Chrome for Testing"
    if not exe.is_file():
        raise FileNotFoundError(
            f"Chrome for Testing {CHECK_CHROME_VERSION} not found at {app_path}. "
            "Agent browser never uses /Applications/Google Chrome.app."
        )
    plist = app_path / "Contents" / "Info.plist"
    r = subprocess.run(
        ["/usr/bin/plutil", "-extract", "CFBundleIdentifier", "raw", "-o", "-", str(plist)],
        capture_output=True,
        text=True,
        timeout=3,
    )
    bundle = r.stdout.strip()
    if bundle != CHECK_CHROME_BUNDLE:
        raise RuntimeError(
            f"Refusing to launch {app_path}: CFBundleIdentifier is '{bundle}', not '{CHECK_CHROME_BUNDLE}'"
        )
    return str(exe)


def ensure_hardened_profile(profile_root: Path | None = None) -> Path:
    """Pre-seed or harden Default/Preferences so Chrome Sync, Extensions, and Password Manager stay OFF."""
    root = profile_root or agent_browser_profile_dir()
    def_dir = root / "Default"
    def_dir.mkdir(parents=True, exist_ok=True)
    prefs_path = def_dir / "Preferences"
    prefs = read_json(prefs_path, {})
    if not isinstance(prefs, dict):
        prefs = {}

    prefs["signin"] = {
        "allowed": False,
        "allowed_on_next_startup": False,
    }
    prefs["account_info"] = []
    prefs.pop("google", None)

    sync_obj = prefs.get("sync") if isinstance(prefs.get("sync"), dict) else {}
    sync_obj["keep_everything_synced"] = False
    for k in (
        "apps",
        "autofill",
        "bookmarks",
        "extensions",
        "passwords",
        "payments",
        "preferences",
        "reading_list",
        "saved_tab_groups",
        "tabs",
        "themes",
        "typed_urls",
    ):
        sync_obj[k] = False
    sync_obj.pop("selected_types_per_account", None)
    sync_obj.pop("transport_data_per_account", None)
    sync_obj.pop("gaia_id", None)
    prefs["sync"] = sync_obj

    prefs["credentials_enable_service"] = False
    prefs["credentials_enable_autosignin"] = False
    profile_obj = prefs.get("profile") if isinstance(prefs.get("profile"), dict) else {}
    profile_obj["password_manager_enabled"] = False
    profile_obj["password_manager_leak_detection"] = False
    cs_vals = (
        profile_obj.get("default_content_setting_values")
        if isinstance(profile_obj.get("default_content_setting_values"), dict)
        else {}
    )
    # Block OS-level sheets/pickers (PaymentHandler / Apple Pay, notifications, USB/BT/HID/Serial, fonts, window mgmt)
    for cs_key in (
        "payment_handler",
        "notifications",
        "bluetooth_guard",
        "usb_guard",
        "serial_guard",
        "hid_guard",
        "local_fonts",
        "window_management",
    ):
        cs_vals[cs_key] = 2
    profile_obj["default_content_setting_values"] = cs_vals
    prefs["profile"] = profile_obj

    payments_obj = prefs.get("payments") if isinstance(prefs.get("payments"), dict) else {}
    payments_obj["can_make_payment_enabled"] = False
    prefs["payments"] = payments_obj

    autofill_obj = prefs.get("autofill") if isinstance(prefs.get("autofill"), dict) else {}
    autofill_obj["profile_enabled"] = False
    autofill_obj["credit_card_enabled"] = False
    autofill_obj["iban_enabled"] = False
    autofill_obj["payment_card_benefits"] = False
    prefs["autofill"] = autofill_obj

    proto_obj = prefs.get("protocol_handler") if isinstance(prefs.get("protocol_handler"), dict) else {}
    excl_obj = proto_obj.get("excluded_schemes") if isinstance(proto_obj.get("excluded_schemes"), dict) else {}
    for scheme in ("mailto", "tel", "facetime", "facetime-audio", "sms", "itms", "itms-apps", "macappstores", "applepay"):
        excl_obj[scheme] = True
    proto_obj["excluded_schemes"] = excl_obj
    prefs["protocol_handler"] = proto_obj

    ext_obj = prefs.get("extensions") if isinstance(prefs.get("extensions"), dict) else {}
    ext_obj["settings"] = {}
    ext_obj["pinned_extensions"] = []
    prefs["extensions"] = ext_obj

    write_json_atomic(prefs_path, prefs, mode=0o600)
    return root


def _probe_dir_writable(path: Path, label: str) -> None:
    """Prove we can create and write inside `path` (catches command sandboxes before closing anything)."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f".fleet-write-probe-{os.getpid()}-{time.time_ns()}"
        with open(probe, "wb") as fh:
            fh.write(b"ok")
        probe.unlink(missing_ok=True)
    except OSError as e:
        raise RuntimeError(
            f"Refusing to modify Agent Browser: cannot write {label} at {path} ({e}) — "
            "run with the sandbox off; existing browser and tabs were left untouched."
        ) from e


def _assert_can_write_browser_profile(profile_root: Path | None = None) -> Path:
    """Verify both the agent-browser state dir and Chrome profile dir are writable before any action."""
    base = get_state_dir() / "agent-browser"
    _probe_dir_writable(base, "agent-browser state directory")
    prof = profile_root if profile_root is not None else (base / "profile")
    _probe_dir_writable(prof, "Agent Browser profile directory")
    _probe_dir_writable(prof / "Default", "Agent Browser profile Default directory")
    return prof


def _assert_can_restart_browser(
    *,
    port: int = AGENT_BROWSER_PORT,
    profile_root: Path | None = None,
    ver: dict[str, Any] | None = None,
) -> Path:
    """Prove we can launch Chrome for Testing and write its profile BEFORE ever closing a live browser."""
    prof = _assert_can_write_browser_profile(profile_root)
    try:
        verify_cft_binary()
    except Exception as e:
        raise RuntimeError(
            f"Refusing to restart Agent Browser: cannot verify Chrome for Testing binary ({e}) — "
            "run with the sandbox off; existing browser and tabs were left untouched."
        ) from e
    if isinstance(ver, dict) and ver.get("webSocketDebuggerUrl"):
        pid = _find_cft_pid_for_port(port)
        if not pid:
            raise RuntimeError(
                f"Refusing to restart Agent Browser: CDP is live on 127.0.0.1:{port} but the browser "
                "process is not visible to `ps` (likely sandboxed) — "
                "run with the sandbox off; existing browser and tabs were left untouched."
            )
    return prof


def _merge_restore_urls(existing_tabs: list[dict[str, Any]], extra_urls: list[str] | None = None) -> list[str]:
    """Combine previously open tab URLs and any requested extra URLs, preserving order without duplicates."""
    ordered: list[str] = []
    seen: set[str] = set()
    for t in existing_tabs:
        u = str(t.get("url") or "").strip()
        if not u or u in seen:
            continue
        seen.add(u)
        ordered.append(u)
    for u in extra_urls or []:
        clean = str(u or "").strip()
        if not clean or clean in seen:
            continue
        seen.add(clean)
        ordered.append(clean)
    non_blank = [u for u in ordered if u != "about:blank"]
    return non_blank or ordered


def _ensure_tabs_restored(ws_url: str, port: int, expected_urls: list[str]) -> list[dict[str, Any]]:
    """After a browser restart, open any expected URLs that Chrome didn't already bring up on launch."""
    real_expected = [u for u in expected_urls if u and u != "about:blank"]
    if not real_expected:
        return get_active_cdp_tabs(port)

    def _norm(u: str) -> str:
        return u.rstrip("/")

    current = get_active_cdp_tabs(port)
    open_set = {_norm(str(t.get("url") or "")) for t in current if t.get("url")}
    missing = [u for u in real_expected if _norm(u) not in open_set]
    if missing:
        _cdp_open_urls(ws_url, missing)
        time.sleep(0.25)
        current = get_active_cdp_tabs(port)
    return current


def _cdp_get_json(url: str, timeout: float = 1.2) -> Any:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


def get_active_cdp_tabs(port: int = AGENT_BROWSER_PORT) -> list[dict[str, Any]]:
    raw = _cdp_get_json(f"http://127.0.0.1:{port}/json/list", timeout=1.0)
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for t in raw:
        if not isinstance(t, dict) or t.get("type") != "page":
            continue
        u = str(t.get("url") or "")
        if u.startswith("chrome://"):
            continue
        parsed = urllib.parse.urlparse(u)
        out.append(
            {
                "id": t.get("id"),
                "title": str(t.get("title") or ""),
                "url": u,
                "site": parsed.netloc or u,
            }
        )
    return out


def _auto_hide_off_flag_path(port: int = AGENT_BROWSER_PORT) -> Path:
    base = agent_browser_dir()
    if port == AGENT_BROWSER_PORT:
        return base / "auto-hide-off"
    return base / f"auto-hide-off-{port}"


def auto_hide_enabled(port: int = AGENT_BROWSER_PORT) -> bool:
    """False when the owner turned auto-hide off (`fleet browser autohide off`): Fleet then never hides the window by itself."""
    return not _auto_hide_off_flag_path(port).exists()


def set_auto_hide(enabled: bool, port: int = AGENT_BROWSER_PORT, *, reason: str = "") -> dict[str, Any]:
    """Turn the Agent Browser's automatic hiding on or off (useful during screen sharing).

    Off means: no idle-timer hide, no re-hide when the window drifts visible, no re-hide after agent tool calls.
    `fleet browser hide` still hides it on request. The switch is a flag file, read on every check, so it applies
    without restarting fleetd.
    """
    flag = _auto_hide_off_flag_path(port)
    now = time.time()
    if enabled:
        try:
            flag.unlink()
        except FileNotFoundError:
            pass
    else:
        flag.write_text(
            json.dumps({"off_since": now, "reason": (reason or "").strip()[:200]}) + "\n",
            encoding="utf-8",
        )
        # A window the owner can already see must not count as "drifted" for older processes still on the hidden-mode guard.
        state_path = _agent_browser_state_path(port)
        state = read_json(state_path, {}) or {}
        pid = _find_cft_pid_for_port(port)
        if pid and str(state.get("mode") or "hidden").lower() == "hidden" and not _is_pid_headless(pid):
            vis = _jxa_cft_visibility(pid, "status")
            if vis.get("ok") and not vis.get("is_hidden"):
                state.update({"pid": pid, "mode": "visible", "is_hidden": False})
                write_json_atomic(state_path, state, mode=0o600)
    append_agent_browser_audit(
        session="fleet",
        tool="auto_hide_on" if enabled else "auto_hide_off",
        detail=(reason or "").strip()[:160],
    )
    return {"ok": True, "auto_hide": bool(enabled), "flag": str(flag)}


def _agent_browser_state_path(port: int = AGENT_BROWSER_PORT) -> Path:
    base = agent_browser_dir()
    if port == AGENT_BROWSER_PORT:
        return base / "state.json"
    return base / f"state-{port}.json"


def is_agent_browser_hidden(port: int = AGENT_BROWSER_PORT) -> bool:
    """Return True when the Agent Browser is currently hidden (or legacy headless)."""
    state = read_json(_agent_browser_state_path(port), {}) or {}
    mode = str(state.get("mode") or "hidden").lower()
    return mode in ("hidden", "headless")


def _find_cft_pid_for_port(port: int = AGENT_BROWSER_PORT) -> int | None:
    """Find the main Chrome for Testing browser PID listening on `--remote-debugging-port=<port>`."""
    flag = f"--remote-debugging-port={port}"
    try:
        r = subprocess.run(
            ["/bin/ps", "-eo", "pid=,args="],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
    except Exception:
        return None
    for line in r.stdout.splitlines():
        s = line.strip()
        if not s or flag not in s:
            continue
        if "Google Chrome for Testing" not in s or "--type=" in s:
            continue
        parts = s.split(None, 1)
        if not parts:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        # Ensure exact port boundary (avoid matching 92220 for 9222)
        args_str = parts[1] if len(parts) > 1 else ""
        if f"{flag} " in args_str or args_str.endswith(flag):
            return pid
    return None


def _is_pid_headless(pid: int | None, ver: dict[str, Any] | None = None) -> bool:
    """Return True only if the running Chrome for Testing process was launched with `--headless`."""
    if pid:
        try:
            r = subprocess.run(
                ["/bin/ps", "-p", str(pid), "-o", "args="],
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            if "--headless" in (r.stdout or ""):
                return True
            if r.stdout.strip():
                return False
        except Exception:
            pass
    if isinstance(ver, dict) and "Headless" in str(ver.get("User-Agent") or ""):
        return True
    return False


def _jxa_cft_visibility(pid: int, action: str = "status") -> dict[str, Any]:
    """Hide, show/activate, or query macOS AppKit visibility for a verified Chrome for Testing PID.

    Strictly checks `CFBundleIdentifier === com.google.chrome.for.testing` before touching any window.
    """
    if action not in ("hide", "show", "status"):
        raise ValueError(f"Unsupported visibility action: {action}")
    if action == "hide":
        act_js = (
            "app.hide;"
            "for (let i = 0; i < 12; i++) {"
            "  $.NSRunLoop.currentRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(0.06));"
            "  if (Boolean(app.isHidden)) break;"
            "  app.hide;"
            "}"
        )
    elif action == "show":
        act_js = (
            "app.unhide; app.activateWithOptions(2);"
            "for (let i = 0; i < 12; i++) {"
            "  $.NSRunLoop.currentRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(0.06));"
            "  if (!Boolean(app.isHidden)) break;"
            "  app.unhide; app.activateWithOptions(2);"
            "}"
        )
    else:
        act_js = ""
    script = (
        "ObjC.import('AppKit');"
        f"const app = $.NSRunningApplication.runningApplicationWithProcessIdentifier({int(pid)});"
        "if (!app || app.isNil()) { JSON.stringify({ok: false, error: 'pid_not_found'}); }"
        "else {"
        "  const bid = app.bundleIdentifier && !app.bundleIdentifier.isNil() ? ObjC.unwrap(app.bundleIdentifier) : '';"
        f"  if (bid !== {json.dumps(CHECK_CHROME_BUNDLE)}) {{ JSON.stringify({{ok: false, error: 'wrong_bundle', bundle: bid}}); }}"
        "  else {"
        f"    {act_js}"
        "    JSON.stringify({ok: true, pid: Number(app.processIdentifier), bundle: bid, is_hidden: Boolean(app.isHidden), is_active: Boolean(app.isActive)});"
        "  }"
        "}"
    )
    try:
        r = subprocess.run(
            ["/usr/bin/osascript", "-l", "JavaScript", "-e", script],
            capture_output=True,
            text=True,
            timeout=4.0,
        )
        out = (r.stdout or "").strip()
        if out:
            data = json.loads(out)
            if isinstance(data, dict):
                return data
        return {"ok": False, "error": (r.stderr or "empty_osascript_output").strip()}
    except Exception as e:
        return {"ok": False, "error": str(e)}


_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_CDP_WS_MAX_MESSAGE_BYTES = 64 * 1024 * 1024  # 64 MiB safety ceiling
_CDP_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _ws_send_frame(sock: socket.socket, opcode: int, payload: bytes) -> None:
    """Send one RFC 6455 masked client-to-server WebSocket frame."""
    n = len(payload)
    mask = os.urandom(4)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask)
    if n:
        reps = (n // 4) + 1
        masked = bytes(a ^ b for a, b in zip(payload, (mask * reps)[:n]))
        sock.sendall(bytes(header) + masked)
    else:
        sock.sendall(bytes(header))


def _ws_read_exact(sock: socket.socket, buf: bytearray, n: int, deadline: float) -> bytes | None:
    while len(buf) < n:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return None
        sock.settimeout(rem)
        chunk = sock.recv(max(65536, n - len(buf)))
        if not chunk:
            return None
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out


def _ws_recv_text(sock: socket.socket, buf: bytearray, deadline: float) -> str | None:
    """Receive one complete RFC 6455 text message (handling fragmentation and Ping/Pong/Close)."""
    fragments: list[bytes] = []
    total_len = 0
    while True:
        hdr = _ws_read_exact(sock, buf, 2, deadline)
        if hdr is None:
            return None
        b0, b1 = hdr[0], hdr[1]
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        plen = b1 & 0x7F
        if plen == 126:
            ext = _ws_read_exact(sock, buf, 2, deadline)
            if ext is None:
                return None
            plen = struct.unpack("!H", ext)[0]
        elif plen == 127:
            ext = _ws_read_exact(sock, buf, 8, deadline)
            if ext is None:
                return None
            plen = struct.unpack("!Q", ext)[0]
        if plen > _CDP_WS_MAX_MESSAGE_BYTES or (total_len + plen) > _CDP_WS_MAX_MESSAGE_BYTES:
            return None
        mask_key = _ws_read_exact(sock, buf, 4, deadline) if masked else None
        if masked and mask_key is None:
            return None
        payload = _ws_read_exact(sock, buf, plen, deadline) if plen else b""
        if payload is None:
            return None
        if mask_key is not None and payload:
            reps = (plen // 4) + 1
            payload = bytes(a ^ b for a, b in zip(payload, (mask_key * reps)[:plen]))

        # Control frames (may arrive interleaved between fragmented data frames)
        if opcode == 0x8:  # Close
            return None
        if opcode == 0x9:  # Ping -> reply with Pong
            try:
                _ws_send_frame(sock, 0xA, payload[:125])
            except OSError:
                return None
            continue
        if opcode == 0xA:  # Pong
            continue
        if opcode in (0x1, 0x2, 0x0):
            fragments.append(payload)
            total_len += len(payload)
            if fin:
                return b"".join(fragments).decode("utf-8", errors="replace")


def _cdp_send_commands(
    ws_url: str, commands: list[dict[str, Any]], timeout: float = 4.0, *, batch: bool = False
) -> list[dict[str, Any]]:
    """Send a short sequence of CDP JSON commands over loopback `ws_url` using pure-stdlib RFC 6455 WebSocket."""
    if not commands:
        return []
    parsed = urllib.parse.urlsplit(str(ws_url or ""))
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme != "ws" or host not in _CDP_LOOPBACK_HOSTS:
        return []
    port = parsed.port or 80
    if not (1 <= port <= 65535):
        return []
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_hdr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

    deadline = time.monotonic() + max(0.2, float(timeout))
    sock: socket.socket | None = None
    try:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return []
        sock = socket.create_connection((host, port), timeout=rem)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        ).encode("ascii")
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        sock.sendall(req)

        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            rem = deadline - time.monotonic()
            if rem <= 0.0 or len(buf) > 16384:
                return []
            sock.settimeout(rem)
            chunk = sock.recv(4096)
            if not chunk:
                return []
            buf.extend(chunk)
        sep = buf.index(b"\r\n\r\n")
        head_lines = bytes(buf[:sep]).decode("latin-1").split("\r\n")
        del buf[: sep + 4]
        if not head_lines or " 101 " not in head_lines[0]:
            return []
        hdr_map: dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" in line:
                hk, hv = line.split(":", 1)
                hdr_map[hk.strip().lower()] = hv.strip()
        if hdr_map.get("sec-websocket-accept") != expected_accept:
            return []

        n_cmds = len(commands)
        if batch:
            # Queue the entire sequence in order so a slow ack cannot strand a pressed mouse/key event.
            for idx, cmd in enumerate(commands):
                msg = json.dumps({"id": idx + 1, "method": cmd["method"], "params": cmd.get("params") or {}}).encode(
                    "utf-8"
                )
                sock.settimeout(max(0.05, deadline - time.monotonic()))
                _ws_send_frame(sock, 0x1, msg)
            slots: list[dict[str, Any] | None] = [None] * n_cmds
            got = 0
            while got < n_cmds:
                raw_txt = _ws_recv_text(sock, buf, deadline)
                if raw_txt is None:
                    break
                try:
                    m = json.loads(raw_txt)
                except ValueError:
                    continue
                if not isinstance(m, dict):
                    continue
                mid = m.get("id")
                if isinstance(mid, int) and 1 <= mid <= n_cmds and slots[mid - 1] is None:
                    slots[mid - 1] = m
                    got += 1
            results = [s for s in slots if s is not None]
        else:
            results = []
            for idx, cmd in enumerate(commands):
                msg = json.dumps({"id": idx + 1, "method": cmd["method"], "params": cmd.get("params") or {}}).encode(
                    "utf-8"
                )
                sock.settimeout(max(0.05, deadline - time.monotonic()))
                _ws_send_frame(sock, 0x1, msg)
                matched: dict[str, Any] | None = None
                while True:
                    raw_txt = _ws_recv_text(sock, buf, deadline)
                    if raw_txt is None:
                        break
                    try:
                        m = json.loads(raw_txt)
                    except ValueError:
                        continue
                    if isinstance(m, dict) and m.get("id") == idx + 1:
                        matched = m
                        break
                if matched is None:
                    break
                results.append(matched)

        try:
            sock.settimeout(0.2)
            _ws_send_frame(sock, 0x8, b"")
        except OSError:
            pass
        return results
    except Exception:
        return []
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _cdp_restore_windows_normal(ws_url: str, port: int) -> None:
    """If any Chrome for Testing window is minimized, restore it to normal state via CDP (no reload)."""
    tabs = get_active_cdp_tabs(port)
    if not tabs:
        return
    tid = tabs[0].get("id")
    if not tid:
        return
    res = _cdp_send_commands(
        ws_url,
        [{"method": "Browser.getWindowForTarget", "params": {"targetId": tid}}],
        timeout=2.5,
    )
    if not res or not isinstance(res[0].get("result"), dict):
        return
    win_info = res[0]["result"]
    win_id = win_info.get("windowId")
    bounds = win_info.get("bounds") or {}
    if win_id is not None and bounds.get("windowState") == "minimized":
        _cdp_send_commands(
            ws_url,
            [{"method": "Browser.setWindowBounds", "params": {"windowId": win_id, "bounds": {"windowState": "normal"}}}],
            timeout=2.5,
        )


def _cdp_open_urls(ws_url: str, urls: list[str]) -> None:
    """Open additional URLs in new tabs without closing or reloading existing pages."""
    cmds = [{"method": "Target.createTarget", "params": {"url": u}} for u in urls if u]
    if cmds:
        _cdp_send_commands(ws_url, cmds, timeout=3.0)


def start_agent_browser(
    urls: list[str] | None = None,
    *,
    port: int = AGENT_BROWSER_PORT,
    hidden: bool | None = None,
    headless: bool | None = None,
    activate: bool = False,
    profile_root: Path | None = None,
) -> dict[str, Any]:
    """Ensure the persistent hardened Chrome for Testing agent browser is running on loopback CDP.

    Always launches headed Chrome for Testing (never `--headless=new`) so `show` and `hide` simply
    toggle macOS AppKit visibility in-place without restarting Chrome or losing open dialogs/DOM state.
    Defaults to `hidden=True` (`open -g -j` + `NSRunningApplication.hide`) so agent browsing never
    steals macOS keyboard/window focus from the owner.
    """
    if hidden is None:
        hidden = bool(headless) if headless is not None else (not activate)

    state_path = _agent_browser_state_path(port)
    ver = _cdp_get_json(f"http://127.0.0.1:{port}/json/version", timeout=0.8)
    if isinstance(ver, dict) and ver.get("webSocketDebuggerUrl"):
        state = read_json(state_path, {}) or {}
        pid = _find_cft_pid_for_port(port) or state.get("pid")
        mode = state.get("mode") or ("hidden" if _is_pid_headless(pid, ver) else "visible")
        return {
            "ok": True,
            "already_running": True,
            "restarted": False,
            "pid": pid,
            "mode": mode,
            "cdp_url": f"http://127.0.0.1:{port}",
            "browser": ver.get("Browser"),
            "tabs": get_active_cdp_tabs(port),
        }

    _assert_can_write_browser_profile(profile_root)
    cft_bin = verify_cft_binary()
    base_dir = agent_browser_dir()
    prof = ensure_hardened_profile(profile_root)
    log_path = base_dir / ("chrome.log" if port == AGENT_BROWSER_PORT else f"chrome-{port}.log")

    chrome_args = [
        f"--user-data-dir={prof}",
        f"--remote-debugging-port={port}",
        "--remote-debugging-address=127.0.0.1",
        *AGENT_BROWSER_FLAGS,
        *(urls or ["about:blank"]),
    ]
    open_cmd = ["/usr/bin/open"]
    if hidden:
        open_cmd.extend(["-g", "-j"])
    elif not activate:
        open_cmd.append("-g")
    open_cmd.extend(["-n", "-a", str(CHECK_CHROME_APP), "--args", *chrome_args])

    with open(log_path, "ab") as lf:
        subprocess.run(open_cmd, stdin=subprocess.DEVNULL, stdout=lf, stderr=lf, timeout=8.0, check=False)

    ver2 = None
    for _ in range(40):
        ver2 = _cdp_get_json(f"http://127.0.0.1:{port}/json/version", timeout=0.8)
        if isinstance(ver2, dict) and ver2.get("webSocketDebuggerUrl"):
            break
        time.sleep(0.25)
    if not ver2:
        raise RuntimeError(f"Chrome for Testing CDP did not come up on 127.0.0.1:{port}")

    pid = _find_cft_pid_for_port(port)
    is_hidden_now = hidden
    if pid:
        if hidden:
            vis = _jxa_cft_visibility(pid, "hide")
            if not vis.get("is_hidden"):
                time.sleep(0.15)
                vis = _jxa_cft_visibility(pid, "hide")
            is_hidden_now = bool(vis.get("is_hidden", True))
        elif activate:
            vis = _jxa_cft_visibility(pid, "show")
            is_hidden_now = bool(vis.get("is_hidden", False))

    mode = "hidden" if hidden else "visible"
    state = {
        "pid": pid,
        "port": port,
        "mode": mode,
        "always_headed": True,
        "is_hidden": is_hidden_now,
        "cdp_url": f"http://127.0.0.1:{port}",
        "profile_dir": str(prof),
        "binary": cft_bin,
        "flags": list(AGENT_BROWSER_FLAGS),
        "mcp_version": CHROME_DEVTOOLS_MCP_VERSION,
        "started_at": time.time(),
        "browser": ver2.get("Browser"),
        "user_agent": ver2.get("User-Agent"),
    }
    write_json_atomic(state_path, state, mode=0o600)
    return {
        "ok": True,
        "already_running": False,
        "restarted": False,
        "pid": pid,
        "mode": mode,
        "is_hidden": is_hidden_now,
        "cdp_url": f"http://127.0.0.1:{port}",
        "browser": ver2.get("Browser"),
        "tabs": get_active_cdp_tabs(port),
    }


def stop_agent_browser(port: int = AGENT_BROWSER_PORT) -> dict[str, Any]:
    """Gracefully close the persistent Chrome for Testing agent browser via CDP `Browser.close`."""
    ver = _cdp_get_json(f"http://127.0.0.1:{port}/json/version", timeout=1.0)
    if not isinstance(ver, dict) or not ver.get("webSocketDebuggerUrl"):
        return {"ok": True, "was_running": False}
    pid = _find_cft_pid_for_port(port)
    ws_url = str(ver["webSocketDebuggerUrl"])
    _cdp_send_commands(ws_url, [{"method": "Browser.close"}], timeout=3.0)
    for _ in range(30):
        cdp_gone = _cdp_get_json(f"http://127.0.0.1:{port}/json/version", timeout=0.3) is None
        pid_gone = True
        if pid:
            try:
                os.kill(pid, 0)
                pid_gone = False
            except OSError:
                pid_gone = True
        if cdp_gone and pid_gone:
            break
        time.sleep(0.2)
    # Wait briefly for any direct helper children to exit before callers delete a temp profile dir.
    if pid:
        child_deadline = time.monotonic() + 2.0
        while time.monotonic() < child_deadline:
            try:
                r = subprocess.run(
                    ["pgrep", "-P", str(int(pid))],
                    capture_output=True,
                    text=True,
                    timeout=1.0,
                )
                if r.returncode != 0 or not (r.stdout or "").strip():
                    break
            except Exception:
                break
            time.sleep(0.1)
    return {"ok": True, "was_running": True, "pid": pid}


def restart_agent_browser(
    urls: list[str] | None = None,
    *,
    port: int = AGENT_BROWSER_PORT,
    hidden: bool | None = None,
    headless: bool | None = None,
    activate: bool = False,
    profile_root: Path | None = None,
    preserve_tabs: bool = True,
) -> dict[str, Any]:
    if hidden is None:
        hidden = bool(headless) if headless is not None else (not activate)
    ver = _cdp_get_json(f"http://127.0.0.1:{port}/json/version", timeout=0.8)
    # Never close a running browser unless we have proved we can see it, write its profile, and relaunch it.
    _assert_can_restart_browser(port=port, profile_root=profile_root, ver=ver)
    existing_tabs = get_active_cdp_tabs(port) if isinstance(ver, dict) and ver.get("webSocketDebuggerUrl") else []
    if preserve_tabs:
        restore_urls = _merge_restore_urls(existing_tabs, urls)
    else:
        restore_urls = [str(u).strip() for u in (urls or []) if str(u or "").strip()]
    stop_agent_browser(port=port)
    time.sleep(0.3)
    res = start_agent_browser(
        urls=restore_urls or ["about:blank"],
        port=port,
        hidden=hidden,
        activate=activate,
        profile_root=profile_root,
    )
    if restore_urls:
        ver_new = _cdp_get_json(f"http://127.0.0.1:{port}/json/version", timeout=1.0)
        ws_new = str((ver_new or {}).get("webSocketDebuggerUrl") or "")
        if ws_new:
            res["tabs"] = _ensure_tabs_restored(ws_new, port, restore_urls)
    res["restarted"] = True
    res["restored_tabs"] = restore_urls
    return res


def _post_show_notice_to_owner(reason: str, tabs: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Post a Fleet Deck brief explaining why the Agent Browser window was shown on the owner's screen."""
    try:
        from .briefs import post_brief

        hints = []
        for t in tabs[:3]:
            s = str(t.get("site") or "").strip()
            if s and not s.startswith("data:"):
                hints.append(s[:80])
        tab_hint = ", ".join(hints)
        summary = f"Agent Browser window was shown on your Mac for: **{reason}**."
        if tab_hint:
            summary += f" Open tab(s): {tab_hint}."
        if auto_hide_enabled():
            summary += " It will auto-hide cleanly (without restarting) after ~2 min once you switch away."
        else:
            summary += " Auto-hide is off, so it stays until you hide it (`fleet browser hide`)."
        return post_brief(
            session="agent-browser",
            title=f"Agent Browser shown: {reason[:90]}",
            summary=summary,
            project="fleet-deck",
            options=["Hide Window"],
            replace_previous=True,
        )
    except Exception:
        return None


def _resolve_show_notices(note: str = "Agent Browser hidden") -> None:
    """Auto-resolve any open `agent-browser` 'shown' briefs when the window hides."""
    try:
        from .briefs import list_briefs, resolve_brief

        for b in list_briefs(status="open"):
            if str(b.get("session") or "").lower() == "agent-browser" and str(b.get("title") or "").startswith("Agent Browser shown:"):
                resolve_brief(str(b["id"]), resolution_note=note)
    except Exception:
        pass


def show_agent_browser(
    urls: list[str] | None = None,
    port: int = AGENT_BROWSER_PORT,
    *,
    for_owner: str | None = None,
    auto_hide_sec: float = AGENT_BROWSER_AUTO_HIDE_SEC,
    profile_root: Path | None = None,
    post_notice: bool = True,
    **compat_kwargs: Any,
) -> dict[str, Any]:
    """Reveal the persistent Agent Browser window on the owner's Mac WITHOUT restarting Chrome.

    Requires an explicit `for_owner` reason (`fleet browser show --for-owner "<reason>"`) so no agent
    or script can silently pop Chrome onto the screen. Posts that reason to the owner and schedules
    automatic in-place hiding after `auto_hide_sec` (~2 min) of inactivity once they switch away.
    """
    from .owner import legacy_for_owner_key

    legacy_key = legacy_for_owner_key()
    legacy_val = compat_kwargs.pop(legacy_key, None) if (legacy_key and legacy_key in compat_kwargs) else None
    if compat_kwargs:
        bad = ", ".join(sorted(compat_kwargs.keys()))
        raise TypeError(f"show_agent_browser() got unexpected keyword argument(s): {bad}")
    reason = str(for_owner if for_owner is not None else (legacy_val or "")).strip()
    if not reason:
        raise ValueError(
            "Refusing to show Agent Browser on the owner's screen without --for-owner '<reason>'. "
            "Pass an explicit reason explaining what needs the owner's attention."
        )

    now = time.time()
    eff_auto_hide = max(15.0, float(auto_hide_sec))
    _assert_can_write_browser_profile(profile_root)
    state_path = _agent_browser_state_path(port)
    state = read_json(state_path, {}) or {}
    ver = _cdp_get_json(f"http://127.0.0.1:{port}/json/version", timeout=0.8)
    if isinstance(ver, dict) and ver.get("webSocketDebuggerUrl"):
        ws_url = str(ver["webSocketDebuggerUrl"])
        pid = _find_cft_pid_for_port(port)
        if not pid:
            raise RuntimeError(
                f"Refusing to show Agent Browser: CDP is live on 127.0.0.1:{port} but the browser "
                "process is not visible to `ps` (likely running inside a command sandbox) — "
                "run with the sandbox off; existing browser and tabs were left untouched."
            )
        if not _is_pid_headless(pid, ver):
            _cdp_restore_windows_normal(ws_url, port)
            if urls:
                _cdp_open_urls(ws_url, urls)
            vis = _jxa_cft_visibility(pid, "show")
            if not vis.get("ok"):
                raise RuntimeError(
                    f"Failed to reveal Agent Browser (pid {pid}): {vis.get('error') or 'visibility error'} — "
                    "run with the sandbox off if sandboxed; existing browser and tabs were left untouched."
                )
            tabs = get_active_cdp_tabs(port)
            state.update(
                {
                    "pid": pid,
                    "port": port,
                    "mode": "visible",
                    "always_headed": True,
                    "is_hidden": bool(vis.get("is_hidden", False)),
                    "shown_reason": reason,
                    "shown_at": now,
                    "last_frontmost_at": now,
                    "auto_hide_after_sec": eff_auto_hide,
                    "browser": ver.get("Browser") or state.get("browser"),
                }
            )
            write_json_atomic(state_path, state, mode=0o600)
            append_agent_browser_audit(session="fleet", tool="show_for_owner", detail=reason)
            notice = _post_show_notice_to_owner(reason, tabs) if post_notice else None
            out_vis: dict[str, Any] = {
                "ok": True,
                "mode": "visible",
                "restarted": False,
                "pid": pid,
                "is_hidden": bool(vis.get("is_hidden", False)),
                "for_owner": reason,
                "auto_hide_after_sec": eff_auto_hide,
                "brief_id": notice.get("id") if isinstance(notice, dict) else None,
                "cdp_url": f"http://127.0.0.1:{port}",
                "tabs": tabs,
            }
            if legacy_key and legacy_val is not None:
                out_vis[legacy_key] = reason
            return out_vis
        # Legacy --headless=new instance cannot reveal a window without restarting once into always-headed mode.
        # restart_agent_browser preflights profile+binary+pid AND restores all previously open tabs.
        res = restart_agent_browser(
            urls=urls,
            port=port,
            hidden=False,
            activate=True,
            profile_root=profile_root,
            preserve_tabs=True,
        )
    else:
        _assert_can_restart_browser(port=port, profile_root=profile_root)
        res = start_agent_browser(urls=urls, port=port, hidden=False, activate=True, profile_root=profile_root)

    st2 = read_json(state_path, {}) or {}
    st2.update(
        {
            "shown_reason": reason,
            "shown_at": now,
            "last_frontmost_at": now,
            "auto_hide_after_sec": eff_auto_hide,
        }
    )
    write_json_atomic(state_path, st2, mode=0o600)
    append_agent_browser_audit(session="fleet", tool="show_for_owner", detail=reason)
    notice = _post_show_notice_to_owner(reason, res.get("tabs") or []) if post_notice else None
    res["for_owner"] = reason
    if legacy_key and legacy_val is not None:
        res[legacy_key] = reason
    res["auto_hide_after_sec"] = eff_auto_hide
    if isinstance(notice, dict):
        res["brief_id"] = notice.get("id")
    return res


def hide_agent_browser(
    urls: list[str] | None = None,
    port: int = AGENT_BROWSER_PORT,
    *,
    reason: str = "manual",
    profile_root: Path | None = None,
) -> dict[str, Any]:
    """Hide the persistent Agent Browser window WITHOUT restarting Chrome.

    Keeps the exact same Chrome for Testing process, open tabs, DOM state, forms, and open modals intact
    while hiding it from the owner's screen and suppressing focus-stealing CDP calls.
    """
    now = time.time()
    _assert_can_write_browser_profile(profile_root)
    state_path = _agent_browser_state_path(port)
    state = read_json(state_path, {}) or {}
    ver = _cdp_get_json(f"http://127.0.0.1:{port}/json/version", timeout=0.8)
    if isinstance(ver, dict) and ver.get("webSocketDebuggerUrl"):
        pid = _find_cft_pid_for_port(port)
        if not pid:
            raise RuntimeError(
                f"Refusing to hide Agent Browser: CDP is live on 127.0.0.1:{port} but the browser "
                "process is not visible to `ps` (likely running inside a command sandbox) — "
                "run with the sandbox off; browser state was left untouched."
            )
        if not _is_pid_headless(pid, ver):
            vis = _jxa_cft_visibility(pid, "hide")
            if not vis.get("ok"):
                raise RuntimeError(
                    f"Failed to hide Agent Browser (pid {pid}): {vis.get('error') or 'visibility error'} — "
                    "run with the sandbox off if sandboxed; browser state was left untouched."
                )
            state.update(
                {
                    "pid": pid,
                    "port": port,
                    "mode": "hidden",
                    "always_headed": True,
                    "is_hidden": bool(vis.get("is_hidden", True)),
                    "shown_reason": "",
                    "hidden_at": now,
                    "hidden_reason": reason,
                    "browser": ver.get("Browser") or state.get("browser"),
                }
            )
            write_json_atomic(state_path, state, mode=0o600)
            _resolve_show_notices(note=f"Agent Browser hidden ({reason})")
            return {
                "ok": True,
                "mode": "hidden",
                "restarted": False,
                "pid": pid,
                "is_hidden": bool(vis.get("is_hidden", True)),
                "hidden_reason": reason,
                "cdp_url": f"http://127.0.0.1:{port}",
                "tabs": get_active_cdp_tabs(port),
            }
        # Legacy --headless=new process is already invisible; do not restart it and drop open pages.
        state.update(
            {
                "pid": pid or state.get("pid"),
                "port": port,
                "mode": "hidden",
                "is_hidden": True,
                "shown_reason": "",
                "hidden_at": now,
                "hidden_reason": reason,
            }
        )
        write_json_atomic(state_path, state, mode=0o600)
        _resolve_show_notices(note=f"Agent Browser hidden ({reason})")
        return {
            "ok": True,
            "mode": "hidden",
            "restarted": False,
            "pid": pid or state.get("pid"),
            "is_hidden": True,
            "hidden_reason": reason,
            "cdp_url": f"http://127.0.0.1:{port}",
            "tabs": get_active_cdp_tabs(port),
        }
    _assert_can_restart_browser(port=port, profile_root=profile_root)
    return start_agent_browser(urls=urls, port=port, hidden=True, activate=False, profile_root=profile_root)


def enforce_hidden_if_needed(port: int = AGENT_BROWSER_PORT) -> dict[str, Any]:
    """If the Agent Browser is supposed to be hidden (`mode == 'hidden'`) but macOS unhid it (e.g. after Target.createTarget), re-hide immediately."""
    if not auto_hide_enabled(port):
        return {"ok": True, "action": "auto_hide_off"}
    if not is_agent_browser_hidden(port):
        return {"ok": True, "action": "mode_visible"}
    pid = _find_cft_pid_for_port(port)
    if not pid or _is_pid_headless(pid):
        return {"ok": True, "action": "not_headed"}
    vis = _jxa_cft_visibility(pid, "status")
    if not vis.get("ok"):
        return {"ok": False, "action": "status_failed", "error": vis.get("error")}
    if vis.get("is_hidden"):
        return {"ok": True, "action": "still_hidden", "pid": pid}
    vis2 = _jxa_cft_visibility(pid, "hide")
    return {
        "ok": True,
        "action": "re_hidden",
        "pid": pid,
        "is_hidden": bool(vis2.get("is_hidden", True)),
    }


def maybe_auto_hide_agent_browser(
    port: int = AGENT_BROWSER_PORT,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Automatically hide a visible Agent Browser after ~2 min idle AND re-hide any hidden browser that drifted visible."""
    cur_now = time.time() if now is None else float(now)
    state_path = _agent_browser_state_path(port)
    state = read_json(state_path, {}) or {}
    raw_mode = str(state.get("mode") or "hidden").lower()

    if not auto_hide_enabled(port):
        # Never hide. If the owner brought a hidden-mode window forward themselves, record it as visible so no other
        # process (older MCP wrappers re-hide in hidden mode after tool calls) takes it away from him.
        if raw_mode in ("hidden", "headless"):
            pid_off = _find_cft_pid_for_port(port)
            if pid_off and not _is_pid_headless(pid_off):
                vis_off = _jxa_cft_visibility(pid_off, "status")
                if vis_off.get("ok") and not vis_off.get("is_hidden"):
                    state.update({"pid": pid_off, "mode": "visible", "is_hidden": False})
                    write_json_atomic(state_path, state, mode=0o600)
                    return {"ok": True, "action": "auto_hide_off_synced_visible", "pid": pid_off}
        return {"ok": True, "action": "auto_hide_off"}

    pid = _find_cft_pid_for_port(port)
    if not pid:
        return {"ok": True, "action": "not_running"}
    if _is_pid_headless(pid):
        return {"ok": True, "action": "legacy_headless"}

    if raw_mode in ("hidden", "headless"):
        # Guard against macOS unhiding Chrome for Testing when background tabs/sheets occur while hidden.
        vis_h = _jxa_cft_visibility(pid, "status")
        if vis_h.get("ok") and not vis_h.get("is_hidden"):
            vis_fix = _jxa_cft_visibility(pid, "hide")
            append_agent_browser_audit(
                session="fleet",
                tool="re_hide_guard",
                detail="Re-hid Agent Browser that drifted unhidden while in hidden mode",
            )
            return {
                "ok": True,
                "action": "re_hidden_drift",
                "pid": pid,
                "is_hidden": bool(vis_fix.get("is_hidden", True)),
            }
        return {"ok": True, "action": "already_hidden"}

    vis = _jxa_cft_visibility(pid, "status")
    if not vis.get("ok"):
        return {"ok": False, "action": "status_failed", "error": vis.get("error")}
    if vis.get("is_hidden"):
        state.update({"pid": pid, "mode": "hidden", "is_hidden": True, "shown_reason": ""})
        write_json_atomic(state_path, state, mode=0o600)
        _resolve_show_notices(note="Agent Browser already hidden")
        return {"ok": True, "action": "synced_hidden", "pid": pid}

    if vis.get("is_active"):
        # The owner is actively using the Chrome for Testing window right now: extend the idle timer.
        state["last_frontmost_at"] = cur_now
        write_json_atomic(state_path, state, mode=0o600)
        return {"ok": True, "action": "active_in_use", "pid": pid}

    auto_hide_after = float(state.get("auto_hide_after_sec") or AGENT_BROWSER_AUTO_HIDE_SEC)
    last_active = max(
        float(state.get("last_frontmost_at") or 0.0),
        float(state.get("shown_at") or 0.0),
        float(state.get("started_at") or 0.0),
    )
    if last_active <= 0.0:
        state["last_frontmost_at"] = cur_now
        write_json_atomic(state_path, state, mode=0o600)
        return {"ok": True, "action": "timer_started", "pid": pid}

    idle_sec = max(0.0, cur_now - last_active)
    if idle_sec >= auto_hide_after:
        res = hide_agent_browser(port=port, reason=f"auto-hide after {int(idle_sec)}s idle")
        append_agent_browser_audit(
            session="fleet",
            tool="auto_hide",
            detail=f"Auto-hidden in-place after {int(idle_sec)}s idle (no restart)",
        )
        return {"ok": True, "action": "auto_hidden", "idle_sec": round(idle_sec, 1), "result": res}
    return {
        "ok": True,
        "action": "waiting",
        "pid": pid,
        "idle_sec": round(idle_sec, 1),
        "remaining_sec": round(auto_hide_after - idle_sec, 1),
    }


def append_agent_browser_audit(
    *,
    session: str,
    tool: str,
    url: str = "",
    site: str = "",
    account: str = "",
    cli: str = "",
    detail: str = "",
) -> dict[str, Any]:
    """Append one agent-browser tool usage event to `logs/agent-browser-audit.jsonl`."""
    now = time.time()
    clean_url = (url or "").strip()
    clean_site = (site or "").strip()
    if not clean_site and clean_url:
        parsed = urllib.parse.urlparse(clean_url)
        clean_site = parsed.netloc or clean_url[:80]
    entry = {
        "ts": now,
        "iso": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now)),
        "session": (session or "unknown").strip(),
        "cli": (cli or "").strip(),
        "account": (account or "").strip(),
        "tool": (tool or "").strip(),
        "site": clean_site,
        "url": clean_url[:300],
        "detail": (detail or "").strip()[:160],
    }
    path = agent_browser_audit_log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        os.chmod(path, 0o600)
    except OSError:
        pass
    return entry


def read_agent_browser_audit(limit: int = 80) -> list[dict[str, Any]]:
    """Return the most recent `limit` agent-browser usage events (newest first), bounded tail read."""
    path = agent_browser_audit_log_path()
    if not path.is_file():
        return []
    max_tail = 512 * 1024
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_tail:
                fh.seek(size - max_tail)
                fh.readline()
            lines = fh.read(max_tail).decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for ln in reversed(lines):
        if not ln.strip():
            continue
        try:
            d = json.loads(ln)
            if isinstance(d, dict):
                out.append(d)
                if len(out) >= limit:
                    break
        except ValueError:
            continue
    return out


def agent_browser_status(port: int = AGENT_BROWSER_PORT, log_limit: int = 50) -> dict[str, Any]:
    """Return live status, open tabs, pinned MCP version, and recent audit log for Fleet Deck."""
    if os.environ.get("FLEET_ISOLATED") == "1":
        return {
            "running": False,
            "mode": "hidden",
            "pid": None,
            "always_headed": False,
            "auto_hide": False,
            "port": port,
            "cdp_url": f"http://127.0.0.1:{port}",
            "browser": None,
            "mcp_name": "agent-browser",
            "mcp_version": CHROME_DEVTOOLS_MCP_VERSION,
            "tabs": [],
            "tab_count": 0,
            "recent_log": [],
            "log_count": 0,
            "destructive_guard_note": "Destructive confirms (deletes, payments, domain removals) stay the owner's clicks.",
        }
    ver = _cdp_get_json(f"http://127.0.0.1:{port}/json/version", timeout=0.6)
    running = bool(isinstance(ver, dict) and ver.get("webSocketDebuggerUrl"))
    tabs = get_active_cdp_tabs(port) if running else []
    recent = read_agent_browser_audit(limit=log_limit)
    state = read_json(_agent_browser_state_path(port), {}) or {}
    raw_mode = str(state.get("mode") or "hidden").lower()
    mode = "hidden" if raw_mode in ("hidden", "headless") else "visible"
    return {
        "running": running,
        "mode": mode,
        "pid": state.get("pid"),
        "always_headed": bool(state.get("always_headed", raw_mode != "headless")),
        "auto_hide": auto_hide_enabled(port),
        "port": port,
        "cdp_url": f"http://127.0.0.1:{port}",
        "browser": ver.get("Browser") if running else state.get("browser"),
        "mcp_name": "agent-browser",
        "mcp_version": CHROME_DEVTOOLS_MCP_VERSION,
        "tabs": tabs,
        "tab_count": len(tabs),
        "recent_log": recent,
        "log_count": len(recent),
        "destructive_guard_note": "Destructive confirms (deletes, payments, domain removals) stay the owner's clicks.",
    }
