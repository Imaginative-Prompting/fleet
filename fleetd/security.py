"""Kernel-verified Tailscale Serve identity + enrolled device allowlist for Fleet Deck."""
from __future__ import annotations

import base64
import ctypes
import glob
import hmac
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .briefs import post_brief
from .config import DEFAULT_PORT, TAILSCALE_BIN, ensure_dirs, get_state_dir, read_json, state_lock, write_json_atomic

ALLOWED_TAILSCALE_DAEMON_PATHS = (
    "/Applications/Tailscale.app/Contents/PlugIns/IPNExtension.appex/Contents/MacOS/IPNExtension",
    "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    "/opt/homebrew/bin/tailscaled",
    "/usr/local/bin/tailscaled",
    "/usr/sbin/tailscaled",
)

# macOS XNU <sys/proc_info.h> constants (verified against macOS SDK on arm64)
_PROC_PIDLISTFDS = 1
_PROC_PIDFDSOCKETINFO = 3
_PROX_FDTYPE_SOCKET = 2
_SOCKINFO_TCP = 2
_SIZEOF_SOCKET_FDINFO = 792
_OFF_SOI_FAMILY = 184
_OFF_SOI_KIND = 256
_OFF_INSI_FPORT = 264
_OFF_INSI_LPORT = 268
_OFF_INSI_VFLAG = 288
_OFF_INSI_FADDR6 = 296
_OFF_INSI_FADDR4 = 308
_OFF_INSI_LADDR6 = 312
_OFF_INSI_LADDR4 = 324
_OFF_TCPSI_STATE = 344
_TSI_S_LISTEN = 1
_INI_IPV4 = 0x1
_INI_IPV6 = 0x2


class _ProcFDInfo(ctypes.Structure):
    _fields_ = [("proc_fd", ctypes.c_int32), ("proc_fdtype", ctypes.c_uint32)]


_LIBSYSTEM: ctypes.CDLL | None = None
_TS_PIDS_CACHE: tuple[float, list[tuple[int, str]]] = (0.0, [])
_WHOIS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_NEW_DEVICE_BRIEF_SENT: dict[str, float] = {}


def _get_libsystem() -> ctypes.CDLL | None:
    global _LIBSYSTEM
    if _LIBSYSTEM is not None:
        return _LIBSYSTEM
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        lib.proc_pidpath.restype = ctypes.c_int
        lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.proc_listallpids.restype = ctypes.c_int
        lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
        lib.proc_pidinfo.restype = ctypes.c_int
        lib.proc_pidfdinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        lib.proc_pidfdinfo.restype = ctypes.c_int
        _LIBSYSTEM = lib
    except (OSError, AttributeError):
        _LIBSYSTEM = None
    return _LIBSYSTEM


def pid_executable_path(pid: int) -> str:
    """Return full executable path of `pid` using macOS `proc_pidpath` (fallback `ps`)."""
    lib = _get_libsystem()
    if lib is not None:
        buf = ctypes.create_string_buffer(4096)
        n = lib.proc_pidpath(int(pid), buf, 4096)
        if n > 0:
            return buf.value.decode("utf-8", errors="replace").strip()
    try:
        r = subprocess.run(["ps", "-p", str(int(pid)), "-o", "comm="], capture_output=True, text=True, timeout=1.5)
        return r.stdout.strip()
    except Exception:
        return ""


def _is_allowed_tailscale_exe(exe: str) -> bool:
    if not exe:
        return False
    if exe in ALLOWED_TAILSCALE_DAEMON_PATHS:
        return True
    if exe.startswith("/Applications/Tailscale.app/") and exe.endswith("/IPNExtension"):
        return True
    return False


def _fast_proc_pidpath(pid: int) -> str:
    """Sub-microsecond `proc_pidpath` without subprocess fallback (safe to scan all PIDs)."""
    lib = _get_libsystem()
    if lib is None:
        return ""
    buf = ctypes.create_string_buffer(4096)
    n = lib.proc_pidpath(int(pid), buf, 4096)
    if n > 0:
        return buf.value.decode("utf-8", errors="replace").strip()
    return ""


def _discover_tailscale_daemon_pids(*, force_refresh: bool = False) -> list[tuple[int, str]]:
    """Find running Tailscale daemon PIDs via direct XNU `proc_listallpids` + `proc_pidpath` (zero subprocesses, <2ms)."""
    global _TS_PIDS_CACHE
    now = time.time()
    cached_at, cached_list = _TS_PIDS_CACHE
    # Even when `force_refresh=True`, rate-limit full PID-table scans to at most once every 10s
    # so concurrent requests under load never scan 1000+ PIDs back-to-back.
    min_ttl = 10.0 if force_refresh else 30.0
    if cached_list and (now - cached_at) < min_ttl:
        alive = []
        for pid, exe in cached_list:
            try:
                os.kill(pid, 0)
                alive.append((pid, exe))
            except OSError:
                pass
        if alive:
            return alive

    found: list[tuple[int, str]] = []
    lib = _get_libsystem()
    if lib is not None:
        # Note: macOS proc_listallpids(NULL, 0) returns the COUNT of PIDs (not bytes)!
        n_pids = lib.proc_listallpids(None, 0)
        if n_pids > 0:
            cap = int(n_pids) + 256
            arr = (ctypes.c_int * cap)()
            ret = lib.proc_listallpids(arr, cap * ctypes.sizeof(ctypes.c_int))
            count = max(0, min(cap, int(ret)))
            for i in range(count):
                pid = int(arr[i])
                if pid <= 1:
                    continue
                exe = _fast_proc_pidpath(pid)
                if _is_allowed_tailscale_exe(exe):
                    found.append((pid, exe))
    _TS_PIDS_CACHE = (now, found)
    return found


def _pid_owns_loopback_tcp_xnu(pid: int, peer_port: int, local_port: int) -> bool:
    """Inspect ONLY `pid`'s own socket FDs directly via XNU `proc_pidinfo` (sub-millisecond, zero `lsof`)."""
    lib = _get_libsystem()
    if lib is None:
        return False
    buf_sz = lib.proc_pidinfo(int(pid), _PROC_PIDLISTFDS, 0, None, 0)
    if buf_sz <= 0:
        return False
    cap = (buf_sz // ctypes.sizeof(_ProcFDInfo)) + 32
    fd_arr = (_ProcFDInfo * cap)()
    ret = lib.proc_pidinfo(int(pid), _PROC_PIDLISTFDS, 0, fd_arr, cap * ctypes.sizeof(_ProcFDInfo))
    if ret <= 0:
        return False
    count = ret // ctypes.sizeof(_ProcFDInfo)
    sinfo = ctypes.create_string_buffer(_SIZEOF_SOCKET_FDINFO)
    want_lport = int(peer_port)
    want_fport = int(local_port)
    v4_loopback = b"\x7f\x00\x00\x01"
    v6_loopback = b"\x00" * 15 + b"\x01"
    v6_v4mapped_loopback = b"\x00" * 10 + b"\xff\xff\x7f\x00\x00\x01"

    for i in range(count):
        if fd_arr[i].proc_fdtype != _PROX_FDTYPE_SOCKET:
            continue
        fd = int(fd_arr[i].proc_fd)
        sz = lib.proc_pidfdinfo(int(pid), fd, _PROC_PIDFDSOCKETINFO, sinfo, _SIZEOF_SOCKET_FDINFO)
        if sz < _OFF_INSI_LADDR4 + 4:
            continue
        raw = sinfo.raw
        soi_family = struct.unpack_from("i", raw, _OFF_SOI_FAMILY)[0]
        soi_kind = struct.unpack_from("i", raw, _OFF_SOI_KIND)[0]
        if soi_kind != _SOCKINFO_TCP or soi_family not in (socket.AF_INET, socket.AF_INET6):
            continue
        # XNU stores insi_fport / insi_lport in network byte order in the low 16 bits of int32
        fport_raw = struct.unpack_from("i", raw, _OFF_INSI_FPORT)[0]
        lport_raw = struct.unpack_from("i", raw, _OFF_INSI_LPORT)[0]
        fport = socket.ntohs(fport_raw & 0xFFFF)
        lport = socket.ntohs(lport_raw & 0xFFFF)
        if lport != want_lport or fport != want_fport:
            continue
        vflag = raw[_OFF_INSI_VFLAG]
        if vflag & _INI_IPV4:
            laddr4 = raw[_OFF_INSI_LADDR4 : _OFF_INSI_LADDR4 + 4]
            faddr4 = raw[_OFF_INSI_FADDR4 : _OFF_INSI_FADDR4 + 4]
            if laddr4 == v4_loopback and faddr4 == v4_loopback:
                return True
        if vflag & _INI_IPV6:
            laddr6 = raw[_OFF_INSI_LADDR6 : _OFF_INSI_LADDR6 + 16]
            faddr6 = raw[_OFF_INSI_FADDR6 : _OFF_INSI_FADDR6 + 16]
            if laddr6 in (v6_loopback, v6_v4mapped_loopback) and faddr6 in (v6_loopback, v6_v4mapped_loopback):
                return True
    return False


def _pid_owns_loopback_tcp(pid: int, peer_port: int, local_port: int) -> bool:
    return _pid_owns_loopback_tcp_xnu(pid, peer_port, local_port)


def _xnu_find_loopback_peer_pid(peer_port: int, local_port: int) -> int | None:
    """Fast in-kernel XNU loopback TCP peer PID lookup (~1–2 ms, zero `lsof`/`fork`)."""
    lib = _get_libsystem()
    if lib is None:
        return None
    n_pids = lib.proc_listallpids(None, 0)
    if n_pids <= 0:
        return None
    cap = int(n_pids) + 256
    arr = (ctypes.c_int * cap)()
    ret = lib.proc_listallpids(arr, cap * ctypes.sizeof(ctypes.c_int))
    count = max(0, min(cap, int(ret)))
    my_pid = os.getpid()
    want_peer = int(peer_port)
    want_local = int(local_port)
    for i in range(count):
        pid = int(arr[i])
        if pid <= 1 or pid == my_pid:
            continue
        if _pid_owns_loopback_tcp_xnu(pid, want_peer, want_local):
            return pid
    return None


def _xnu_read_pid_step(pid: int) -> tuple[int, str] | None:
    """Fast in-kernel XNU `(ppid, lower_cmd)` reader (~0.13 ms, zero `ps`/`fork`)."""
    from .pins import proc_argv as _proc_argv, proc_bsdinfo as _proc_bsdinfo

    info = _proc_bsdinfo(int(pid))
    if not isinstance(info, dict):
        return None
    ppid = int(info.get("ppid") or 0)
    comm = str(info.get("comm") or "")
    exe, argv = _proc_argv(int(pid))
    parts = [p for p in (comm, exe, " ".join(argv or [])) if p]
    if not parts:
        return None
    return ppid, " ".join(parts).lower()


_FLEETD_SERVER_PIDS_CACHE: dict[int, tuple[float, list[tuple[int, str]]]] = {}


def _is_allowed_fleetd_exe(exe: str) -> bool:
    """Allow only genuine Python / Fleetd executables outside temp directories (never arbitrary binaries)."""
    path = (exe or "").strip()
    if not path or not path.startswith("/"):
        return False
    if path.startswith(("/tmp/", "/private/tmp/", "/var/tmp/")):
        return False
    try:
        if path == os.path.realpath(sys.executable):
            return True
    except OSError:
        pass
    base = os.path.basename(path).lower()
    return base in ("python", "python3", "fleetd") or base.startswith("python3.")


def _pid_owns_tcp_listener(pid: int, listen_port: int) -> bool:
    """Prove via XNU `proc_pidinfo` that `pid` holds a TCP LISTEN socket on `listen_port` (zero `ps`/`lsof`)."""
    lib = _get_libsystem()
    if lib is None or listen_port <= 0:
        return False
    buf_sz = lib.proc_pidinfo(int(pid), _PROC_PIDLISTFDS, 0, None, 0)
    if buf_sz <= 0:
        return False
    cap = (buf_sz // ctypes.sizeof(_ProcFDInfo)) + 32
    fd_arr = (_ProcFDInfo * cap)()
    ret = lib.proc_pidinfo(int(pid), _PROC_PIDLISTFDS, 0, fd_arr, cap * ctypes.sizeof(_ProcFDInfo))
    if ret <= 0:
        return False
    count = ret // ctypes.sizeof(_ProcFDInfo)
    sinfo = ctypes.create_string_buffer(_SIZEOF_SOCKET_FDINFO)
    want_port = int(listen_port)
    for i in range(count):
        if fd_arr[i].proc_fdtype != _PROX_FDTYPE_SOCKET:
            continue
        fd = int(fd_arr[i].proc_fd)
        sz = lib.proc_pidfdinfo(int(pid), fd, _PROC_PIDFDSOCKETINFO, sinfo, _SIZEOF_SOCKET_FDINFO)
        if sz < _OFF_TCPSI_STATE + 4:
            continue
        raw = sinfo.raw
        soi_family = struct.unpack_from("i", raw, _OFF_SOI_FAMILY)[0]
        soi_kind = struct.unpack_from("i", raw, _OFF_SOI_KIND)[0]
        if soi_kind != _SOCKINFO_TCP or soi_family not in (socket.AF_INET, socket.AF_INET6):
            continue
        tcpsi_state = struct.unpack_from("i", raw, _OFF_TCPSI_STATE)[0]
        if tcpsi_state != _TSI_S_LISTEN:
            continue
        fport = socket.ntohs(struct.unpack_from("i", raw, _OFF_INSI_FPORT)[0] & 0xFFFF)
        lport = socket.ntohs(struct.unpack_from("i", raw, _OFF_INSI_LPORT)[0] & 0xFFFF)
        if lport == want_port and fport == 0:
            return True
    return False


def _resolve_deck_listen_port(deck_port: int | None = None) -> int:
    if deck_port is not None:
        return int(deck_port)
    raw = (os.environ.get("FLEET_PORT") or "").strip()
    if raw:
        try:
            p = int(raw)
            if 1 <= p <= 65535:
                return p
        except ValueError:
            pass
    return int(DEFAULT_PORT)


def _discover_fleetd_server_pids(
    deck_port: int | None = None,
    *,
    force_refresh: bool = False,
) -> list[tuple[int, str]]:
    """Find PID(s) owning the TCP LISTEN socket on Fleet Deck's port via XNU `proc_pidinfo` (never trusts argv)."""
    target_port = _resolve_deck_listen_port(deck_port)
    now = time.time()
    cached = _FLEETD_SERVER_PIDS_CACHE.get(target_port)
    if not force_refresh and cached is not None:
        cached_at, cached_list = cached
        if cached_list and (now - cached_at) < 10.0:
            verified: list[tuple[int, str]] = []
            for pid, exe in cached_list:
                if _is_allowed_fleetd_exe(exe) and _pid_owns_tcp_listener(pid, target_port):
                    verified.append((pid, exe))
            if verified:
                return verified

    found: list[tuple[int, str]] = []
    lib = _get_libsystem()
    if lib is not None:
        my_pid = os.getpid()
        n_pids = lib.proc_listallpids(None, 0)
        if n_pids > 0:
            cap = int(n_pids) + 256
            arr = (ctypes.c_int * cap)()
            ret = lib.proc_listallpids(arr, cap * ctypes.sizeof(ctypes.c_int))
            count = max(0, min(cap, int(ret)))
            for i in range(count):
                pid = int(arr[i])
                if pid <= 1 or pid == my_pid:
                    continue
                exe = _fast_proc_pidpath(pid)
                if not _is_allowed_fleetd_exe(exe):
                    continue
                if _pid_owns_tcp_listener(pid, target_port):
                    found.append((pid, exe))
    _FLEETD_SERVER_PIDS_CACHE[target_port] = (now, found)
    return found


def is_fleetd_server_process(
    peer_port: int,
    local_port: int,
    *,
    deck_port: int | None = None,
) -> tuple[bool, int | None, str]:
    """Prove via XNU `proc_pidinfo` that this loopback TCP peer owns the LISTEN socket on Fleet Deck's port."""
    target_port = _resolve_deck_listen_port(deck_port)
    for pid, exe in _discover_fleetd_server_pids(target_port, force_refresh=False):
        if _pid_owns_tcp_listener(pid, target_port) and _pid_owns_loopback_tcp(pid, peer_port, local_port):
            return True, pid, exe
    for pid, exe in _discover_fleetd_server_pids(target_port, force_refresh=True):
        if _pid_owns_tcp_listener(pid, target_port) and _pid_owns_loopback_tcp(pid, peer_port, local_port):
            return True, pid, exe
    return False, None, ""


def is_tailscale_serve_process(peer_port: int, local_port: int) -> tuple[bool, int | None, str]:
    """Prove via direct XNU `proc_pidinfo` on Tailscale's PID(s) that this loopback TCP peer is Tailscale (<0.5ms, no lsof)."""
    candidates = _discover_tailscale_daemon_pids(force_refresh=False)
    for pid, exe in candidates:
        if _pid_owns_loopback_tcp(pid, peer_port, local_port):
            return True, pid, exe
    # One quick refresh in case Tailscale restarted and got a new PID
    refreshed = _discover_tailscale_daemon_pids(force_refresh=True)
    for pid, exe in refreshed:
        if _pid_owns_loopback_tcp(pid, peer_port, local_port):
            return True, pid, exe
    return False, None, ""


def log_auth_event(event: dict[str, Any]) -> None:
    """Append a structured JSON refusal/fallback record to `~/.ip-fleet/logs/auth-refusals.log` (0600)."""
    try:
        ensure_dirs()
        log_dir = get_state_dir() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "auth-refusals.log"
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
        line = json.dumps(rec, separators=(",", ":")) + "\n"
        fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass


def is_ip_enrolled_fallback(client_ip: str) -> dict[str, Any] | None:
    """Check if `client_ip` matches an already-enrolled device in `trusted_devices.json` (used only with valid 400d cookie)."""
    ip = (client_ip or "").strip()
    if not ip:
        return None
    data = load_trusted_devices()
    for d in data.get("enrolled") or []:
        if isinstance(d, dict) and str(d.get("ip") or "").strip() == ip:
            return dict(d)
    return None


def _localapi_creds_file() -> Path:
    ensure_dirs()
    return get_state_dir() / "tailscale-localapi.json"


def sync_tailscale_localapi_creds() -> dict[str, Any] | None:
    """Discover Tailscale LocalAPI `(port, token)` from Group Containers and persist to `~/.ip-fleet/tailscale-localapi.json` (0600)."""
    pattern = str(Path.home() / "Library" / "Group Containers" / "*tailscale*" / "sameuserproof-*")
    files = sorted(glob.glob(pattern), key=os.path.getmtime, reverse=True)
    for fp in files:
        fname = os.path.basename(fp)
        parts = fname.split("-", 2)
        if len(parts) == 3 and parts[1].isdigit():
            rec = {"port": int(parts[1]), "token": parts[2], "synced_at": time.time()}
            write_json_atomic(_localapi_creds_file(), rec, mode=0o600)
            return rec
    return None


def tailscale_localapi_get(path_and_query: str, timeout: float = 2.0) -> dict[str, Any] | None:
    """Query macOS Tailscale LocalAPI directly via `sameuserproof` or `~/.ip-fleet/tailscale-localapi.json` (works in launchd)."""
    candidates: list[tuple[int, str]] = []
    # 1. Try direct Group Containers discovery (works in terminal sessions)
    pattern = str(Path.home() / "Library" / "Group Containers" / "*tailscale*" / "sameuserproof-*")
    for fp in sorted(glob.glob(pattern), key=os.path.getmtime, reverse=True):
        parts = os.path.basename(fp).split("-", 2)
        if len(parts) == 3 and parts[1].isdigit():
            candidates.append((int(parts[1]), parts[2]))
    # 2. Fall back to persisted `~/.ip-fleet/tailscale-localapi.json` (launchd-safe, no Group Containers TCC needed)
    saved = read_json(_localapi_creds_file(), {})
    if isinstance(saved, dict) and saved.get("port") and saved.get("token"):
        pair = (int(saved["port"]), str(saved["token"]))
        if pair not in candidates:
            candidates.append(pair)

    for port, tok in candidates:
        auth = base64.b64encode(f":{tok}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path_and_query}",
            headers={"Authorization": f"Basic {auth}", "Sec-Tailscale": "localapi"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except Exception:
            continue
    return None


def tailscale_whois(client_ip: str, *, ttl_sec: float = 300.0) -> dict[str, Any] | None:
    """Query local Tailscale LocalAPI `whois` (fallback CLI) for immutable Node StableID, NodeKey, and LoginName."""
    ip = (client_ip or "").strip()
    if not ip:
        return None
    now = time.time()
    cached = _WHOIS_CACHE.get(ip)
    if cached and (now - cached[0]) < ttl_sec:
        return dict(cached[1])
    addr_q = urllib.parse.quote(f"[{ip}]:0" if ":" in ip else f"{ip}:0", safe="")
    d = tailscale_localapi_get(f"/localapi/v0/whois?addr={addr_q}", timeout=2.0)
    if not isinstance(d, dict) and os.path.exists(TAILSCALE_BIN):
        try:
            r = subprocess.run(
                [TAILSCALE_BIN, "whois", "--json", ip],
                capture_output=True,
                text=True,
                timeout=3.0,
                env={**os.environ, "TAILSCALE_BE_CLI": "1"},
            )
            if r.returncode == 0 and r.stdout.strip():
                d = json.loads(r.stdout)
        except Exception:
            d = None
    if not isinstance(d, dict):
        return None
    try:
        node = d.get("Node") or {}
        user = d.get("UserProfile") or {}
        hi = node.get("Hostinfo") or {}
        info = {
            "ip": ip,
            "stable_id": str(node.get("StableID") or "").strip(),
            "node_key": str(node.get("Key") or "").strip(),
            "computed_name": str(node.get("ComputedName") or "").strip(),
            "host_name": str(hi.get("Hostname") or node.get("ComputedName") or "").strip(),
            "os": str(hi.get("OS") or "").strip(),
            "login": str(user.get("LoginName") or "").strip().lower(),
            "display_name": str(user.get("DisplayName") or "").strip(),
        }
        if not info["stable_id"]:
            return None
        _WHOIS_CACHE[ip] = (now, info)
        return dict(info)
    except Exception:
        return None


def _devices_file() -> Path:
    ensure_dirs()
    return get_state_dir() / "trusted_devices.json"


def _seed_initial_trusted_devices() -> dict[str, Any]:
    """Seed allowlist with ONLY this Mac (`Self`) and the owner's iOS device(s) on first run."""
    enrolled: list[dict[str, Any]] = []
    now = time.time()
    # Never seed real Tailscale devices/names/IPs into isolated or test-fenced state directories.
    if os.environ.get("FLEET_ISOLATED") == "1" or str(os.environ.get("FLEET_TEST_ROOT") or "").strip():
        return {"enrolled": enrolled, "pending": [], "updated_at": now}
    st = tailscale_localapi_get("/localapi/v0/status", timeout=2.0)
    if not isinstance(st, dict) and os.path.exists(TAILSCALE_BIN):
        try:
            r = subprocess.run(
                [TAILSCALE_BIN, "status", "--json"],
                capture_output=True,
                text=True,
                timeout=3.0,
                env={**os.environ, "TAILSCALE_BE_CLI": "1"},
            )
            if r.returncode == 0 and r.stdout.strip():
                st = json.loads(r.stdout)
        except Exception:
            st = None
    if isinstance(st, dict):
        try:
            self_node = st.get("Self") or {}
            owner_uid = self_node.get("UserID")

            def _add_node(n: dict[str, Any], default_label: str) -> None:
                sid = str(n.get("ID") or "").strip()
                key = str(n.get("PublicKey") or "").strip()
                if not sid:
                    return
                ips = [str(x) for x in (n.get("TailscaleIPs") or []) if "." in str(x)]
                host = str(n.get("HostName") or "").strip()
                os_name = str(n.get("OS") or "").strip()
                label = host if (host and host.lower() != "localhost") else default_label
                enrolled.append(
                    {
                        "stable_id": sid,
                        "node_key": key,
                        "label": label,
                        "os": os_name,
                        "ip": ips[0] if ips else "",
                        "enrolled_at": now,
                        "enrolled_by": "initial-seed",
                    }
                )

            _add_node(self_node, "Owner Mac")
            for peer in (st.get("Peer") or {}).values():
                if not isinstance(peer, dict):
                    continue
                if owner_uid is not None and peer.get("UserID") != owner_uid:
                    continue
                if str(peer.get("OS") or "").lower() == "ios":
                    _add_node(peer, "Owner iPhone")
        except Exception:
            pass
    return {"enrolled": enrolled, "pending": [], "updated_at": now}


def _load_trusted_devices_unlocked() -> dict[str, Any]:
    path = _devices_file()
    data = read_json(path)
    if isinstance(data, dict) and isinstance(data.get("enrolled"), list):
        data.setdefault("pending", [])
        return data
    seeded = _seed_initial_trusted_devices()
    write_json_atomic(path, seeded, mode=0o600)
    return seeded


_TRUSTED_DEVICES_CACHE: tuple[str, int, dict[str, Any]] | None = None


def load_trusted_devices() -> dict[str, Any]:
    """Load trusted Tailscale device allowlist, mtime-cached in memory and seeding Mac + iPhone on first use."""
    global _TRUSTED_DEVICES_CACHE
    path = _devices_file()
    try:
        mtime_ns = int(path.stat().st_mtime_ns)
    except OSError:
        mtime_ns = -1
    cached = _TRUSTED_DEVICES_CACHE
    if cached and cached[0] == str(path) and cached[1] == mtime_ns and mtime_ns >= 0:
        return {
            "enrolled": [dict(d) for d in cached[2].get("enrolled") or [] if isinstance(d, dict)],
            "pending": [dict(d) for d in cached[2].get("pending") or [] if isinstance(d, dict)],
            "updated_at": cached[2].get("updated_at"),
        }
    data = read_json(path)
    if isinstance(data, dict) and isinstance(data.get("enrolled"), list):
        data.setdefault("pending", [])
        if mtime_ns >= 0:
            _TRUSTED_DEVICES_CACHE = (str(path), mtime_ns, data)
        return data
    with state_lock("devices"):
        res = _load_trusted_devices_unlocked()
        try:
            _TRUSTED_DEVICES_CACHE = (str(path), int(path.stat().st_mtime_ns), res)
        except OSError:
            pass
        return res


def is_device_enrolled(stable_id: str, node_key: str = "") -> bool:
    """Return True iff `stable_id` (and `node_key` when both are present) is in `trusted_devices.json`."""
    sid = (stable_id or "").strip()
    nkey = (node_key or "").strip()
    if not sid:
        return False
    data = load_trusted_devices()
    for d in data.get("enrolled") or []:
        if not isinstance(d, dict):
            continue
        if str(d.get("stable_id") or "").strip() != sid:
            continue
        stored_key = str(d.get("node_key") or "").strip()
        if stored_key and nkey and not hmac.compare_digest(stored_key, nkey):
            return False
        return True
    return False


def record_blocked_device(whois: dict[str, Any], *, post_alert_brief: bool = True) -> dict[str, Any]:
    """Record an unenrolled Tailscale node attempt and post a rate-limited Fleet Brief."""
    sid = str(whois.get("stable_id") or "").strip()
    now = time.time()
    entry = {
        "stable_id": sid,
        "node_key": str(whois.get("node_key") or "").strip(),
        "label": str(whois.get("host_name") or whois.get("computed_name") or sid),
        "os": str(whois.get("os") or ""),
        "ip": str(whois.get("ip") or ""),
        "login": str(whois.get("login") or ""),
        "last_seen_at": now,
    }
    path = _devices_file()
    with state_lock("devices"):
        data = _load_trusted_devices_unlocked()
        pending = [p for p in (data.get("pending") or []) if isinstance(p, dict) and p.get("stable_id") != sid]
        pending.insert(0, entry)
        data["pending"] = pending[:20]
        data["updated_at"] = now
        write_json_atomic(path, data, mode=0o600)

    if post_alert_brief and sid:
        last_sent = _NEW_DEVICE_BRIEF_SENT.get(sid, 0.0)
        if (now - last_sent) > 600.0:
            _NEW_DEVICE_BRIEF_SENT[sid] = now
            try:
                from .owner import role_name

                post_brief(
                    session=role_name("director"),
                    title=f"New device tried Fleet Deck: {entry['label']}",
                    summary=(
                        f"Blocked an unenrolled Tailscale device from opening Fleet Deck:\n\n"
                        f"- **Device:** `{entry['label']}` ({entry['os'] or 'unknown OS'})\n"
                        f"- **Tailscale IP:** `{entry['ip']}`\n"
                        f"- **Stable ID:** `{sid}`\n"
                        f"- **Node Key:** `{entry['node_key'][:28]}…`\n"
                        f"- **Login:** `{entry['login']}`\n\n"
                        "To allow this device, open **Settings → Devices** on an already-trusted device and approve it with **Face ID / Touch ID**."
                    ),
                    project="fleet-deck",
                    replace_previous=False,
                )
            except Exception:
                pass
    return entry


def enroll_device(
    stable_id: str,
    *,
    node_key: str = "",
    label: str = "",
    os_name: str = "",
    ip: str = "",
    enrolled_by: str = "passkey",
) -> dict[str, Any]:
    """Add a Tailscale device to the trusted allowlist (removing it from `pending`)."""
    sid = (stable_id or "").strip()
    if not sid:
        raise ValueError("stable_id is required")
    now = time.time()
    path = _devices_file()
    with state_lock("devices"):
        data = _load_trusted_devices_unlocked()
        pend_match = next(
            (p for p in (data.get("pending") or []) if isinstance(p, dict) and p.get("stable_id") == sid),
            {},
        )
        rec = {
            "stable_id": sid,
            "node_key": (node_key or str(pend_match.get("node_key") or "")).strip(),
            "label": (label or str(pend_match.get("label") or sid)).strip(),
            "os": (os_name or str(pend_match.get("os") or "")).strip(),
            "ip": (ip or str(pend_match.get("ip") or "")).strip(),
            "enrolled_at": now,
            "enrolled_by": enrolled_by,
        }
        enrolled = [e for e in (data.get("enrolled") or []) if isinstance(e, dict) and e.get("stable_id") != sid]
        enrolled.append(rec)
        data["enrolled"] = enrolled
        data["pending"] = [p for p in (data.get("pending") or []) if isinstance(p, dict) and p.get("stable_id") != sid]
        data["updated_at"] = now
        write_json_atomic(path, data, mode=0o600)
    return rec


def revoke_device(stable_id: str) -> dict[str, Any]:
    """Remove a Tailscale device from the trusted allowlist."""
    sid = (stable_id or "").strip()
    if not sid:
        raise ValueError("stable_id is required")
    path = _devices_file()
    with state_lock("devices"):
        data = _load_trusted_devices_unlocked()
        before = len(data.get("enrolled") or [])
        data["enrolled"] = [e for e in (data.get("enrolled") or []) if isinstance(e, dict) and e.get("stable_id") != sid]
        data["pending"] = [p for p in (data.get("pending") or []) if isinstance(p, dict) and p.get("stable_id") != sid]
        data["updated_at"] = time.time()
        write_json_atomic(path, data, mode=0o600)
    try:
        from .webpush import remove_push_subscription

        remove_push_subscription(device_id=sid)
    except Exception:
        pass
    return {"ok": True, "stable_id": sid, "removed": len(data["enrolled"]) < before}


def enroll_self_device(*, label_override: str = "") -> dict[str, Any]:
    """Enroll this Mac's own Tailscale `Self` node into `trusted_devices.json` without removing existing devices (e.g. iPhone)."""
    from .config import save_tailscale_owner_login

    sync_tailscale_localapi_creds()
    st = tailscale_localapi_get("/localapi/v0/status", timeout=2.5)
    if not isinstance(st, dict) and os.path.exists(TAILSCALE_BIN):
        try:
            r = subprocess.run(
                [TAILSCALE_BIN, "status", "--json"],
                capture_output=True,
                text=True,
                timeout=3.0,
                env={**os.environ, "TAILSCALE_BE_CLI": "1"},
            )
            if r.returncode == 0 and r.stdout.strip():
                st = json.loads(r.stdout)
        except Exception:
            st = None
    if not isinstance(st, dict):
        raise RuntimeError("Tailscale status unavailable; make sure Tailscale is running and signed in.")
    self_node = st.get("Self") or {}
    sid = str(self_node.get("ID") or "").strip()
    if not sid:
        raise RuntimeError("Tailscale Self node StableID missing from status.")
    nkey = str(self_node.get("PublicKey") or "").strip()
    host = str(self_node.get("HostName") or "").strip()
    os_name = str(self_node.get("OS") or "macOS").strip()
    ips = [str(x) for x in (self_node.get("TailscaleIPs") or []) if "." in str(x)]
    label = (label_override or "").strip() or (host if host and host.lower() != "localhost" else "Owner Mac")

    uid = str(self_node.get("UserID") or "")
    login = str(((st.get("User") or {}).get(uid) or {}).get("LoginName") or "").strip().lower()
    if login:
        save_tailscale_owner_login(login)

    rec = enroll_device(
        sid,
        node_key=nkey,
        label=label,
        os_name=os_name,
        ip=ips[0] if ips else "",
        enrolled_by="trust-self",
    )
    return {"ok": True, "device": rec, "owner_login": login or None, "enrolled_count": len(load_trusted_devices().get("enrolled") or [])}


def _pid_cwd(pid: int) -> str | None:
    """Return the current working directory of a local process via `lsof -a -d cwd -Fn -p <pid>`."""
    try:
        r = subprocess.run(
            ["/usr/sbin/lsof", "-a", "-d", "cwd", "-Fn", "-p", str(int(pid))],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        for line in (r.stdout or "").splitlines():
            if line.startswith("n") and len(line) > 1:
                return line[1:].strip() or None
    except Exception:
        pass
    return None


def resolve_loopback_peer_cwd(
    peer_port: int,
    local_port: int,
    *,
    parent_pid_hint: int | None = None,
) -> tuple[int | None, str | None]:
    """Identify the exact local PID owning loopback TCP `peer_port -> local_port` and its cwd."""
    if not peer_port or not local_port:
        return None, None
    cands: list[int] = []
    seen: set[int] = set()

    def _add(p: int) -> None:
        if p > 1 and p not in seen:
            seen.add(p)
            cands.append(p)

    # 1. Fast path: children of `parent_pid_hint` (e.g. Codex shared daemon's ~6 mcp_server children)
    if parent_pid_hint and parent_pid_hint > 1:
        try:
            r = subprocess.run(["/bin/ps", "-eo", "pid=,ppid="], capture_output=True, text=True, timeout=2.0)
            for line in (r.stdout or "").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                    if int(parts[1]) == int(parent_pid_hint):
                        _add(int(parts[0]))
        except Exception:
            pass
        _add(int(parent_pid_hint))

    # 2. Fallback: any running fleetd.mcp_server process
    try:
        r2 = subprocess.run(["/usr/bin/pgrep", "-f", "fleetd.mcp_server"], capture_output=True, text=True, timeout=2.0)
        for line in (r2.stdout or "").splitlines():
            if line.strip().isdigit():
                _add(int(line.strip()))
    except Exception:
        pass

    for pid in cands:
        if _pid_owns_loopback_tcp(pid, peer_port, local_port):
            return pid, _pid_cwd(pid)

    # 3. Last resort: lsof on the exact loopback peer port
    try:
        r3 = subprocess.run(
            ["/usr/sbin/lsof", "-nP", "-i", f"TCP:{int(peer_port)}", "-Fpn"],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        cur_pid: int | None = None
        for line in (r3.stdout or "").splitlines():
            if line.startswith("p") and line[1:].isdigit():
                cur_pid = int(line[1:])
            elif line.startswith("n") and cur_pid and cur_pid != os.getpid():
                if f":{int(peer_port)}->" in line and f":{int(local_port)}" in line:
                    return cur_pid, _pid_cwd(cur_pid)
    except Exception:
        pass
    return None, None


_LOOPBACK_AGENT_PROC_MARKERS: tuple[tuple[str, str], ...] = (
    ("fleetd.mcp_server", "mcp"),
    ("claude", "claude"),
    ("codex", "codex"),
    ("antigravity", "agy"),
    ("agy", "agy"),
    ("gemini-cli", "gemini-cli"),
    ("cursor-agent", "cursor-agent"),
    ("aider", "aider"),
)

_LOOPBACK_AGENT_BROWSER_MARKERS = (
    "google chrome for testing",
    "chrome-headless-shell",
    "ms-playwright",
    "chrome-devtools-mcp",
)

_AGY_TOKEN_RE = re.compile(r"(?:^|[/\s\-_.])agy(?:$|[/\s\-_.])")


def _live_agent_browser_pids(
    *,
    state_dir: Path | None = None,
    bsdinfo_fn: Any = None,
) -> set[int]:
    """Return live UID-verified PIDs recorded under `<state_dir>/agent-browser/state*.json`."""
    from .pins import proc_bsdinfo as _proc_bsdinfo

    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    ab_dir = sd / "agent-browser"
    if not ab_dir.is_dir():
        return set()
    bsd_fn = bsdinfo_fn or _proc_bsdinfo
    my_uid = os.getuid()
    pids: set[int] = set()
    try:
        for p in sorted(ab_dir.glob("state*.json")):
            if not p.is_file():
                continue
            data = read_json(p, {})
            if not isinstance(data, dict):
                continue
            raw_pid = data.get("pid")
            try:
                cand = int(raw_pid) if raw_pid is not None else 0
            except (TypeError, ValueError):
                cand = 0
            if cand <= 1:
                continue
            info = bsd_fn(cand)
            if info and info.get("uid") == my_uid:
                pids.add(cand)
    except OSError:
        pass
    return pids


def _ps_read_pid_step(pid: int) -> tuple[tuple[int, str] | None, str | None]:
    """Read `(ppid, lower_cmd)` via `/bin/ps`, retrying once with a longer timeout on TimeoutExpired."""
    last_err: str | None = None
    for timeout_sec in (1.5, 4.0):
        try:
            r_ps = subprocess.run(
                ["/bin/ps", "-p", str(int(pid)), "-o", "ppid=,comm=,args="],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            line = (r_ps.stdout or "").strip()
            if not line:
                return None, "ps_empty"
            parts = line.split(None, 2)
            ppid = int(parts[0])
            cmd = (parts[1] + " " + (parts[2] if len(parts) > 2 else "")).lower()
            return (ppid, cmd), None
        except subprocess.TimeoutExpired:
            last_err = "ps_timeout"
            continue
        except Exception:
            return None, "ps_error"
    return None, last_err or "ps_timeout"


def classify_loopback_peer_pid(
    peer_pid: int | None,
    *,
    live_sessions: list[dict[str, Any]] | None = None,
    bsdinfo_fn: Any = None,
    state_dir: Path | None = None,
    prefer_xnu: bool = False,
) -> dict[str, Any]:
    """Classify a local loopback peer PID into one of THREE strict outcomes (never fails open).

    Outcomes:
      - `{"outcome": "agent", "kind": "managed_seat"|"unmanaged_cli"|"agent_browser", "label": ..., "pid": ..., "reason": ...}`
      - `{"outcome": "owner", "pid": <peer_pid>, "reason": ...}` — ONLY when `peer_pid` was found AND its
        entire ancestor chain cleanly reached `ppid <= 1` with no managed seat, AI CLI/MCP, or `agent_browser`.
      - `{"outcome": "could_not_check", "reason": ...}` — when `peer_pid` is missing or its process chain
        could not be read cleanly to root (e.g. `ps` timeout/error).
    """
    if not peer_pid or int(peer_pid) <= 1:
        return {"outcome": "could_not_check", "reason": "peer_pid_invalid"}
    sd = Path(state_dir) if state_dir is not None else get_state_dir()

    pid = int(peer_pid)
    ancestors: set[int] = set()
    chain: list[tuple[int, str]] = []
    reached_root = False
    incomplete_reason: str | None = None

    while pid > 1 and pid not in ancestors and len(ancestors) < 32:
        ancestors.add(pid)
        step: tuple[int, str] | None = None
        if prefer_xnu and bsdinfo_fn is None:
            step = _xnu_read_pid_step(pid)
        if step is None:
            step, ps_err = _ps_read_pid_step(pid)
            if step is None:
                incomplete_reason = ps_err or "ps_unreadable"
                chain.append((pid, ""))
                break
        ppid, cmd = step
        chain.append((pid, cmd))
        if ppid <= 1:
            reached_root = True
            break
        pid = ppid

    # 1. Live managed Fleet seat (checked FIRST so managed CLIs get their exact seat name)
    seat = _match_ancestors_to_live_managed_seat(ancestors, live_sessions=live_sessions, bsdinfo_fn=bsdinfo_fn)
    if isinstance(seat, dict):
        sname = str(seat.get("name") or "unknown")
        try:
            spid = int(seat.get("child_pid") or seat.get("host_pid") or peer_pid)
        except (TypeError, ValueError):
            spid = int(peer_pid)
        return {
            "outcome": "agent",
            "kind": "managed_seat",
            "seat": sname,
            "pid": spid,
            "label": sname,
            "reason": f"peer process descends from managed seat '{sname}'",
        }

    # 2. Unmanaged / orphaned AI CLI process in ancestor chain
    for apid, cmd in chain:
        if not cmd:
            continue
        for marker, cli_name in _LOOPBACK_AGENT_PROC_MARKERS:
            matched = bool(_AGY_TOKEN_RE.search(cmd)) if marker == "agy" else (marker in cmd)
            if matched:
                cwd = _pid_cwd(apid)
                proj = Path(cwd).name if (cwd and Path(cwd).name) else "unknown"
                return {
                    "outcome": "agent",
                    "kind": "unmanaged_cli",
                    "cli": cli_name,
                    "project": proj,
                    "pid": apid,
                    "label": f"unmanaged {cli_name} session, project {proj}, pid {apid}",
                    "reason": f"peer process tree matches '{marker}' (pid {apid})",
                }

    # 3. Fleet's own `agent_browser` / automated browser (walk top-down so main browser PID beats helper PID)
    ab_pids = _live_agent_browser_pids(state_dir=sd, bsdinfo_fn=bsdinfo_fn)
    ab_dir_marker = str(sd / "agent-browser").lower()
    for apid, _cmd in reversed(chain):
        if apid in ab_pids:
            return {
                "outcome": "agent",
                "kind": "agent_browser",
                "pid": apid,
                "label": f"agent-browser (pid {apid})",
                "reason": f"peer process descends from Fleet agent_browser (pid {apid})",
            }
    for apid, cmd in reversed(chain):
        if not cmd:
            continue
        for bmarker in _LOOPBACK_AGENT_BROWSER_MARKERS:
            if bmarker in cmd:
                return {
                    "outcome": "agent",
                    "kind": "agent_browser",
                    "pid": apid,
                    "label": f"agent-browser (pid {apid})",
                    "reason": f"peer process tree matches agent browser '{bmarker}'",
                }
        if ab_dir_marker in cmd or "/agent-browser/profile" in cmd:
            return {
                "outcome": "agent",
                "kind": "agent_browser",
                "pid": apid,
                "label": f"agent-browser (pid {apid})",
                "reason": "peer process uses Fleet agent-browser profile",
            }

    # 4. Positively verified owner ONLY when ancestor chain cleanly reached PID 1 with no unreadable hops
    if reached_root and not incomplete_reason:
        return {
            "outcome": "owner",
            "pid": int(peer_pid),
            "reason": "verified non-agent loopback peer",
        }
    return {
        "outcome": "could_not_check",
        "reason": incomplete_reason or "ancestor_chain_incomplete",
    }


def classify_loopback_peer(
    peer_port: int | None,
    local_port: int | None,
    *,
    live_sessions: list[dict[str, Any]] | None = None,
    bsdinfo_fn: Any = None,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """Resolve and classify the local process owning loopback `peer_port -> local_port` into three outcomes.

    Outcomes: `"agent"` (with `kind`/`label`), `"owner"` (positively verified), or `"could_not_check"` (fail closed).
    Fast path uses in-kernel XNU `proc_listallpids` + `proc_pidfdinfo` (~1–2 ms, zero `lsof`); falls back to
    `lsof` with a single retry at a longer timeout (1.5 s -> 4.0 s) before returning `"could_not_check"`.
    """
    from .test_fence import is_test_mode

    if is_test_mode():
        return {"outcome": "owner", "pid": None, "reason": "test_mode"}
    if not peer_port or not local_port:
        return {"outcome": "could_not_check", "reason": "missing_loopback_ports"}

    # 1. Fast in-kernel XNU socket-table lookup (~1–2 ms, zero subprocesses, load-resilient)
    xnu_pid = _xnu_find_loopback_peer_pid(int(peer_port), int(local_port))
    if xnu_pid and xnu_pid > 1:
        return classify_loopback_peer_pid(
            xnu_pid,
            live_sessions=live_sessions,
            bsdinfo_fn=bsdinfo_fn,
            state_dir=state_dir,
            prefer_xnu=True,
        )

    # 2. Fallback: direct fleetd.mcp_server check + lsof (with retry once at longer timeout on failure/miss)
    try:
        r_pg = subprocess.run(["/usr/bin/pgrep", "-f", "fleetd.mcp_server"], capture_output=True, text=True, timeout=1.5)
        for line in (r_pg.stdout or "").splitlines():
            if line.strip().isdigit():
                cand = int(line.strip())
                if _pid_owns_loopback_tcp(cand, int(peer_port), int(local_port)):
                    cls = classify_loopback_peer_pid(
                        cand,
                        live_sessions=live_sessions,
                        bsdinfo_fn=bsdinfo_fn,
                        state_dir=state_dir,
                        prefer_xnu=False,
                    )
                    if cls.get("outcome") == "agent":
                        return cls
                    return {
                        "outcome": "agent",
                        "kind": "unmanaged_cli",
                        "cli": "mcp",
                        "project": "unknown",
                        "pid": cand,
                        "label": f"unmanaged mcp session, project unknown, pid {cand}",
                        "reason": "peer process is fleetd.mcp_server",
                    }
    except Exception:
        pass

    peer_pid: int | None = None
    last_lsof_err: str | None = None
    for timeout_sec in (1.5, 4.0):
        try:
            r_lsof = subprocess.run(
                ["/usr/sbin/lsof", "-nP", "-i", f"TCP:{int(peer_port)}", "-Fp"],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            for line in (r_lsof.stdout or "").splitlines():
                if line.startswith("p") and line[1:].strip().isdigit():
                    cand = int(line[1:].strip())
                    if cand != os.getpid() and _pid_owns_loopback_tcp(cand, int(peer_port), int(local_port)):
                        peer_pid = cand
                        break
            if peer_pid and peer_pid > 1:
                break
            last_lsof_err = "peer_pid_not_found"
        except subprocess.TimeoutExpired:
            last_lsof_err = "lsof_timeout"
            continue
        except Exception:
            last_lsof_err = "lsof_error"
            continue

    if not peer_pid or peer_pid <= 1:
        return {
            "outcome": "could_not_check",
            "reason": last_lsof_err or "peer_pid_not_found",
        }
    return classify_loopback_peer_pid(
        peer_pid,
        live_sessions=live_sessions,
        bsdinfo_fn=bsdinfo_fn,
        state_dir=state_dir,
        prefer_xnu=False,
    )


def is_loopback_peer_agent(
    peer_port: int | None,
    local_port: int | None,
    *,
    live_sessions: list[dict[str, Any]] | None = None,
    bsdinfo_fn: Any = None,
    state_dir: Path | None = None,
) -> tuple[bool, str | None]:
    """Return (True, reason) when the loopback peer is an agent OR could not be verified (fail closed).

    Delegates to `classify_loopback_peer`. Returns (False, None) ONLY when positively verified as `"owner"`.
    """
    info = classify_loopback_peer(
        peer_port,
        local_port,
        live_sessions=live_sessions,
        bsdinfo_fn=bsdinfo_fn,
        state_dir=state_dir,
    )
    outcome = str(info.get("outcome") or "could_not_check") if isinstance(info, dict) else "could_not_check"
    if outcome == "owner":
        return False, None
    if outcome == "agent":
        return True, str(info.get("reason") or "agent loopback peer")
    return True, f"could_not_check:{info.get('reason') if isinstance(info, dict) else 'unknown'}"


def _parse_session_started_ts(raw: Any) -> float | None:
    if isinstance(raw, (int, float)) and float(raw) > 0:
        return float(raw)
    if isinstance(raw, str) and raw.strip():
        s = raw.strip()
        try:
            return float(s)
        except ValueError:
            pass
        try:
            from datetime import datetime, timezone

            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def _ancestor_pids_for_pid(start_pid: int, *, max_depth: int = 24) -> set[int]:
    ancestors: set[int] = set()
    pid = int(start_pid)
    while pid > 1 and pid not in ancestors and len(ancestors) < max_depth:
        ancestors.add(pid)
        try:
            r_ps = subprocess.run(
                ["/bin/ps", "-p", str(pid), "-o", "ppid="],
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            raw_ppid = (r_ps.stdout or "").strip()
            if not raw_ppid.isdigit():
                break
            pid = int(raw_ppid)
        except Exception:
            break
    return ancestors


def _match_ancestors_to_live_managed_seat(
    ancestors: set[int],
    *,
    live_sessions: list[dict[str, Any]] | None = None,
    bsdinfo_fn: Any = None,
) -> dict[str, Any] | None:
    if not ancestors:
        return None
    try:
        from .messaging import list_sessions as _list_sessions
        from .pins import proc_bsdinfo as _proc_bsdinfo

        sessions = live_sessions if live_sessions is not None else _list_sessions()
        bsd_fn = bsdinfo_fn or _proc_bsdinfo
        my_uid = os.getuid()
        for s in sessions:
            if not isinstance(s, dict) or s.get("managed") is not True:
                continue
            started_ts = _parse_session_started_ts(s.get("started_at"))
            for key in ("child_pid", "host_pid"):
                try:
                    spid = int(s.get(key) or 0)
                except (TypeError, ValueError):
                    continue
                if spid <= 1 or spid not in ancestors:
                    continue
                info = bsd_fn(spid)
                if not info or info.get("uid") != my_uid:
                    continue
                if started_ts is not None:
                    p_start = float(info.get("start") or 0.0)
                    if p_start > 0.0 and abs(p_start - started_ts) > 120.0:
                        continue
                return s
    except Exception:
        return None
    return None


def resolve_loopback_peer_seat(
    peer_port: int | None,
    local_port: int | None,
    *,
    live_sessions: list[dict[str, Any]] | None = None,
    bsdinfo_fn: Any = None,
) -> dict[str, Any] | None:
    """Resolve the live managed Fleet seat owning loopback `peer_port -> local_port`, or None.

    Verifies BOTH:
      1. `managed is True` (hand-opened / unwrapped tabs never resolve as Fleet seats), and
      2. Kernel PID identity & start time (`proc_bsdinfo`) matches the live session's `started_at`
         so a recycled PID cannot impersonate a seat.
    """
    from .test_fence import is_test_mode

    if is_test_mode() or not peer_port or not local_port:
        return None
    peer_pid: int | None = None
    try:
        r_lsof = subprocess.run(
            ["/usr/sbin/lsof", "-nP", "-i", f"TCP:{int(peer_port)}", "-Fp"],
            capture_output=True,
            text=True,
            timeout=1.5,
        )
        for line in (r_lsof.stdout or "").splitlines():
            if line.startswith("p") and line[1:].strip().isdigit():
                cand = int(line[1:].strip())
                if cand != os.getpid() and _pid_owns_loopback_tcp(cand, int(peer_port), int(local_port)):
                    peer_pid = cand
                    break
    except Exception:
        return None
    if not peer_pid or peer_pid <= 1:
        return None
    ancestors = _ancestor_pids_for_pid(peer_pid)
    return _match_ancestors_to_live_managed_seat(ancestors, live_sessions=live_sessions, bsdinfo_fn=bsdinfo_fn)


def verify_live_chief_seat(
    sess: dict[str, Any] | None,
    *,
    live_keeper_pids: set[int] | None = None,
    responsible_fn: Any = None,
    bsdinfo_fn: Any = None,
) -> tuple[bool, str | None]:
    """Return `(True, None)` iff `sess` is the live, managed, keeper-born supervisor (`chief-of-staff`) seat."""
    from .owner import role_name
    from .pins import proc_bsdinfo as _proc_bsdinfo
    from .pins import proc_responsible_info as _proc_responsible_info

    if not isinstance(sess, dict):
        return False, "caller is not a live managed Fleet seat"
    if sess.get("managed") is not True:
        return False, "caller seat is not managed by Fleet"
    sup_name = role_name("supervisor").strip().lower()
    sname = str(sess.get("name") or "").strip().lower()
    if sname != sup_name and sname != "chief-of-staff":
        return False, f"caller seat '{sess.get('name') or 'unknown'}' is not {role_name('supervisor')}"
    try:
        child_pid = int(sess.get("child_pid") or 0)
    except (TypeError, ValueError):
        child_pid = 0
    if child_pid <= 1:
        return False, "chief seat has no live child_pid"

    bsd_fn = bsdinfo_fn or _proc_bsdinfo
    resp_fn = responsible_fn or _proc_responsible_info
    my_uid = os.getuid()
    c_info = bsd_fn(child_pid)
    if not c_info or c_info.get("uid") != my_uid:
        return False, "chief seat process is not alive under this user"

    if live_keeper_pids is None:
        try:
            from .orphans import discover_live_fleet_launcher_pids

            live_keeper_pids = discover_live_fleet_launcher_pids()
        except Exception:
            live_keeper_pids = set()
    if not live_keeper_pids:
        return False, "seat keeper is not running; cannot prove chief is keeper-born"

    resp_pid, _ = resp_fn(child_pid)
    if not isinstance(resp_pid, int) or resp_pid <= 0 or resp_pid not in live_keeper_pids:
        return False, "chief seat is not keeper-born (responsible pid is not a live seat keeper)"
    r_info = bsd_fn(resp_pid)
    if not r_info or r_info.get("uid") != my_uid:
        return False, "seat keeper process is not alive"
    return True, None


def resolve_loopback_peer_chief_seat(
    peer_port: int | None,
    local_port: int | None,
    *,
    live_sessions: list[dict[str, Any]] | None = None,
    live_keeper_pids: set[int] | None = None,
    responsible_fn: Any = None,
    bsdinfo_fn: Any = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Resolve loopback TCP peer strictly to the live, managed, keeper-born chief-of-staff seat (fail closed)."""
    seat = resolve_loopback_peer_seat(
        peer_port,
        local_port,
        live_sessions=live_sessions,
        bsdinfo_fn=bsdinfo_fn,
    )
    if seat is None:
        return None, "caller could not be resolved to a live managed Fleet seat"
    ok, reason = verify_live_chief_seat(
        seat,
        live_keeper_pids=live_keeper_pids,
        responsible_fn=responsible_fn,
        bsdinfo_fn=bsdinfo_fn,
    )
    if not ok:
        return None, reason
    return seat, None


def resolve_local_process_chief_seat(
    *,
    start_pid: int | None = None,
    live_sessions: list[dict[str, Any]] | None = None,
    live_keeper_pids: set[int] | None = None,
    responsible_fn: Any = None,
    bsdinfo_fn: Any = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Resolve the current process tree strictly to the live, managed, keeper-born chief-of-staff seat (fail closed)."""
    ancestors = _ancestor_pids_for_pid(os.getpid() if start_pid is None else int(start_pid))
    seat = _match_ancestors_to_live_managed_seat(ancestors, live_sessions=live_sessions, bsdinfo_fn=bsdinfo_fn)
    if seat is None:
        return None, "local caller is not inside a live managed Fleet seat"
    ok, reason = verify_live_chief_seat(
        seat,
        live_keeper_pids=live_keeper_pids,
        responsible_fn=responsible_fn,
        bsdinfo_fn=bsdinfo_fn,
    )
    if not ok:
        return None, reason
    return seat, None


def verify_tailscale_serve_request(
    *,
    is_loopback: bool,
    peer_port: int | None,
    local_port: int | None,
    headers: dict[str, str],
    owner_login: str | None,
    has_valid_cookie: bool = False,
    peer_verifier=None,
    whois_fn=None,
    post_alert_brief: bool = True,
) -> dict[str, Any]:
    """Cryptographically & kernel-level verify a request arriving via `tailscale serve` (zero lsof).

    Checks:
      1. `Tailscale-User-Login` MUST match `owner_login`.
      2. Tailscale LocalAPI `whois` on `X-Forwarded-For` MUST confirm `owner_login` AND an enrolled `StableID` + `NodeKey`
         in `trusted_devices.json`. Unknown nodes are ALWAYS refused (403) and trigger a Fleet Brief.
      3. Direct XNU `proc_pidinfo` on Tailscale's PID(s) proves this loopback TCP peer is `IPNExtension` / `tailscaled`
         (<0.5 ms, no `lsof` subprocess).
      4. Resilience: if peer-PID or LocalAPI verification is transiently uncertain on a request that ALREADY carries
         the owner's valid 400-day owner cookie AND comes from an already-enrolled device, keep them signed in (never
         bounce to the owner-token page!), while logging the fallback. Forged local curls without the owner cookie
         are ALWAYS refused (401) and logged.
    """
    hdr_login = (headers.get("tailscale-user-login") or "").strip().lower()
    if not is_loopback or not hdr_login:
        return {"ok": False, "status": 401, "reason": "not_tailscale_serve"}

    expected = (owner_login or "").strip().lower()
    if not expected:
        return {"ok": False, "status": 401, "reason": "owner_login_unconfigured"}

    # Step 1: Header login must match owner
    if not hmac.compare_digest(hdr_login, expected):
        return {"ok": False, "status": 403, "reason": "wrong_tailscale_user", "login": hdr_login}

    # Step 2: Verify exact client device StableID + NodeKey via Tailscale LocalAPI `whois` on X-Forwarded-For
    xff = (headers.get("x-forwarded-for") or "").strip()
    client_ip = xff.split(",")[0].strip() if xff else ""
    if not client_ip:
        return {"ok": False, "status": 403, "reason": "missing_forwarded_client_ip"}

    wfn = whois_fn or tailscale_whois
    who = wfn(client_ip)
    enrolled_by_whois = False
    if who and who.get("stable_id"):
        if not hmac.compare_digest(str(who.get("login") or "").lower(), expected):
            return {"ok": False, "status": 403, "reason": "whois_user_mismatch", "device": who}
        if not is_device_enrolled(who["stable_id"], who.get("node_key") or ""):
            record_blocked_device(who, post_alert_brief=post_alert_brief)
            return {"ok": False, "status": 403, "reason": "device_not_enrolled", "device": who}
        enrolled_by_whois = True
    else:
        # LocalAPI whois transiently unavailable: ONLY allow if valid 400-day cookie AND IP is already enrolled
        if has_valid_cookie:
            enrolled_dev = is_ip_enrolled_fallback(client_ip)
            if enrolled_dev:
                log_auth_event(
                    {
                        "event": "cookie_fallback_allowed",
                        "reason": "whois_unavailable_with_valid_cookie_and_enrolled_ip",
                        "client_ip": client_ip,
                        "stable_id": enrolled_dev.get("stable_id"),
                    }
                )
                return {
                    "ok": True,
                    "status": 200,
                    "login": expected,
                    "device": enrolled_dev,
                    "verified_via": "cookie+enrolled_ip_fallback",
                }
        return {"ok": False, "status": 403, "reason": "whois_failed", "client_ip": client_ip}

    # Step 3: Kernel XNU peer-PID verification (0.3ms, zero lsof) — proves TCP socket belongs to IPNExtension/tailscaled
    if peer_port is None or local_port is None:
        if has_valid_cookie and enrolled_by_whois:
            log_auth_event(
                {
                    "event": "cookie_fallback_allowed",
                    "reason": "missing_peer_port_with_valid_cookie_and_enrolled_device",
                    "client_ip": client_ip,
                    "stable_id": who.get("stable_id"),
                }
            )
            return {"ok": True, "status": 200, "login": expected, "device": who, "verified_via": "cookie+whois_fallback"}
        return {"ok": False, "status": 401, "reason": "missing_peer_port"}

    verify_fn = peer_verifier or is_tailscale_serve_process
    is_ts_proc, peer_pid, peer_exe = verify_fn(int(peer_port), int(local_port))
    if not is_ts_proc:
        if has_valid_cookie and enrolled_by_whois:
            log_auth_event(
                {
                    "event": "cookie_fallback_allowed",
                    "reason": "peer_pid_uncertain_with_valid_cookie_and_enrolled_device",
                    "client_ip": client_ip,
                    "peer_port": peer_port,
                    "local_port": local_port,
                    "stable_id": who.get("stable_id"),
                }
            )
            return {
                "ok": True,
                "status": 200,
                "login": expected,
                "device": who,
                "verified_via": "cookie+whois_fallback",
            }
        return {
            "ok": False,
            "status": 401,
            "reason": "forged_tailscale_header",
            "peer_pid": peer_pid,
            "peer_exe": peer_exe,
            "client_ip": client_ip,
        }

    return {"ok": True, "status": 200, "login": expected, "device": who, "peer_pid": peer_pid, "verified_via": "kernel+whois"}
