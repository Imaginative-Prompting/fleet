"""Multi-node Fleet federation: node registry, Tailscale+token peer auth, background polling, and proxy helpers."""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import platform
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .config import (
    ensure_dirs,
    get_or_create_auth_token,
    get_state_dir,
    read_json,
    state_lock,
    write_json_atomic,
)
from .security import (
    is_device_enrolled,
    log_auth_event,
    record_blocked_device,
    tailscale_whois,
)

TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


class PeerUnavailableError(RuntimeError):
    """Raised when a remote Fleet peer cannot be reached within its timeout."""


def _nodes_file() -> Path:
    ensure_dirs()
    return get_state_dir() / "nodes.json"


def _peer_cache_file() -> Path:
    ensure_dirs()
    return get_state_dir() / "peer-state-cache.json"


def _default_self_node() -> dict[str, Any]:
    host = socket.gethostname().split(".")[0] or "local"
    low = host.lower()
    if "studio" in low:
        nid, label = "studio", "Mac Studio"
    elif "macbook" in low:
        nid, label = "macbook", "MacBook Pro"
    else:
        nid = "".join(c if c.isalnum() or c in "-_" else "-" for c in low).strip("-") or "local"
        label = host
    return {
        "id": nid,
        "label": label,
        "role": "hub",
        "gpu_label": "",
        "platform": platform.machine(),
    }


def load_nodes_config() -> dict[str, Any]:
    """Load `~/.ip-fleet/nodes.json`, returning zero-config local defaults if absent."""
    data = read_json(_nodes_file())
    if isinstance(data, dict) and isinstance(data.get("self"), dict):
        self_node = dict(_default_self_node())
        self_node.update({k: v for k, v in data["self"].items() if v is not None})
        peers = [dict(p) for p in (data.get("peers") or []) if isinstance(p, dict) and p.get("id") and p.get("base_url")]
        return {"self": self_node, "peers": peers, "updated_at": data.get("updated_at")}
    return {"self": _default_self_node(), "peers": [], "updated_at": None}


def save_nodes_config(cfg: dict[str, Any]) -> dict[str, Any]:
    ensure_dirs()
    out = {
        "self": dict(cfg.get("self") or _default_self_node()),
        "peers": [dict(p) for p in (cfg.get("peers") or []) if isinstance(p, dict) and p.get("id") and p.get("base_url")],
        "updated_at": time.time(),
    }
    with state_lock("nodes"):
        write_json_atomic(_nodes_file(), out, mode=0o600)
    return out


def get_self_node() -> dict[str, Any]:
    return load_nodes_config()["self"]


def list_peers(*, enabled_only: bool = True) -> list[dict[str, Any]]:
    peers = load_nodes_config().get("peers") or []
    if enabled_only:
        return [p for p in peers if p.get("enabled", True)]
    return peers


def get_peer(node_id: str) -> dict[str, Any] | None:
    needle = (node_id or "").strip().lower()
    if not needle:
        return None
    for p in list_peers(enabled_only=False):
        if str(p.get("id") or "").strip().lower() == needle:
            return p
    return None


def init_self_node(
    node_id: str,
    *,
    label: str = "",
    role: str = "hub",
    gpu_label: str = "",
) -> dict[str, Any]:
    nid = (node_id or "").strip().lower()
    if not nid:
        raise ValueError("node_id is required")
    if role not in ("hub", "peer"):
        raise ValueError("role must be 'hub' or 'peer'")
    cfg = load_nodes_config()
    self_node = dict(cfg["self"])
    self_node["id"] = nid
    if label:
        self_node["label"] = label.strip()
    self_node["role"] = role
    if gpu_label:
        self_node["gpu_label"] = gpu_label.strip()
    cfg["self"] = self_node
    return save_nodes_config(cfg)


def upsert_peer(
    node_id: str,
    *,
    base_url: str,
    label: str = "",
    tailscale_ip: str = "",
    tailscale_dns: str = "",
    gpu_label: str = "",
    enabled: bool = True,
) -> dict[str, Any]:
    nid = (node_id or "").strip().lower()
    url = (base_url or "").strip().rstrip("/")
    if not nid or not url:
        raise ValueError("node_id and base_url are required")
    if not (url.startswith("http://") or url.startswith("https://")):
        raise ValueError("base_url must start with http:// or https://")
    cfg = load_nodes_config()
    if nid == str(cfg["self"].get("id") or "").strip().lower():
        raise ValueError(f"Peer id '{nid}' cannot match self node id")
    rec = {
        "id": nid,
        "label": (label or nid).strip(),
        "base_url": url,
        "tailscale_ip": tailscale_ip.strip(),
        "tailscale_dns": tailscale_dns.strip(),
        "gpu_label": gpu_label.strip(),
        "enabled": bool(enabled),
    }
    peers = [p for p in (cfg.get("peers") or []) if str(p.get("id") or "").strip().lower() != nid]
    peers.append(rec)
    cfg["peers"] = peers
    return save_nodes_config(cfg)


def remove_peer(node_id: str) -> dict[str, Any]:
    nid = (node_id or "").strip().lower()
    cfg = load_nodes_config()
    before = len(cfg.get("peers") or [])
    cfg["peers"] = [p for p in (cfg.get("peers") or []) if str(p.get("id") or "").strip().lower() != nid]
    saved = save_nodes_config(cfg)
    return {"ok": True, "removed": len(saved["peers"]) < before, "nodes": saved}


def get_peer_token() -> str:
    """Return shared peer bearer token from `~/.ip-fleet/auth.json` (defaults to owner_token so synced Macs match)."""
    ensure_dirs()
    auth_path = get_state_dir() / "auth.json"
    data = read_json(auth_path, {}) or {}
    if isinstance(data, dict) and data.get("peer_token"):
        return str(data["peer_token"])
    return get_or_create_auth_token()


def is_tailscale_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in TAILSCALE_V4
    if isinstance(ip, ipaddress.IPv6Address):
        return ip in TAILSCALE_V6
    return False


def is_tailscale_ipv4(ip_str: str) -> bool:
    """True iff `ip_str` is strictly a valid Tailscale CGNAT IPv4 address (`100.64.0.0/10`)."""
    clean = (ip_str or "").strip()
    if not clean or ":" in clean:
        return False
    return is_tailscale_ip(clean)


def verify_peer_request(
    *,
    peer_ip: str,
    headers: dict[str, str],
    expected_token: str,
    owner_login: str | None,
    whois_fn=None,
    allow_loopback_for_tests: bool = False,
    post_alert_brief: bool = True,
) -> dict[str, Any]:
    """Fail-closed peer auth: requires BOTH valid `X-Fleet-Peer-Token` AND enrolled Tailscale device identity."""
    provided = (headers.get("x-fleet-peer-token") or "").strip()
    if not provided or not expected_token or not hmac.compare_digest(provided, expected_token):
        return {"ok": False, "status": 401, "reason": "invalid_peer_token"}

    ip_clean = (peer_ip or "").strip()
    is_ts = is_tailscale_ip(ip_clean)
    is_loop = False
    try:
        is_loop = ipaddress.ip_address(ip_clean).is_loopback
    except ValueError:
        is_loop = False

    if not is_ts and not (allow_loopback_for_tests and is_loop):
        return {"ok": False, "status": 403, "reason": "peer_non_tailscale_ip"}

    fn = whois_fn or tailscale_whois
    whois = fn(ip_clean)
    if not isinstance(whois, dict) or not whois.get("stable_id"):
        return {"ok": False, "status": 403, "reason": "peer_whois_unavailable"}

    whois_login = str(whois.get("login") or "").strip().lower()
    if owner_login and whois_login and whois_login != owner_login.strip().lower():
        return {"ok": False, "status": 403, "reason": "peer_owner_mismatch", "device": whois}

    sid = str(whois.get("stable_id") or "").strip()
    nkey = str(whois.get("node_key") or "").strip()
    if not is_device_enrolled(sid, nkey):
        record_blocked_device(whois, post_alert_brief=post_alert_brief)
        return {"ok": False, "status": 403, "reason": "peer_device_not_enrolled", "device": whois}

    return {
        "ok": True,
        "status": 200,
        "device": whois,
        "from_node": (headers.get("x-fleet-from-node") or "").strip(),
    }


def peer_http_json(
    peer: dict[str, Any],
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    *,
    timeout: float = 1.5,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Send an authenticated JSON request to a peer `fleetd` over Tailscale with strict timeout."""
    base = str(peer.get("base_url") or "").rstrip("/")
    if not base:
        raise PeerUnavailableError(f"Peer '{peer.get('id')}' has no base_url")
    url = f"{base}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {
        "X-Fleet-Peer-Token": get_peer_token(),
        "X-Fleet-From-Node": str(get_self_node().get("id") or "local"),
    }
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            return int(resp.status), (parsed if isinstance(parsed, dict) else {"data": parsed})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {"error": str(e)}
        except ValueError:
            parsed = {"error": raw or str(e)}
        return int(e.code), (parsed if isinstance(parsed, dict) else {"error": str(parsed)})
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as e:
        raise PeerUnavailableError(f"Peer '{peer.get('id')}' unreachable: {e}") from e


def fetch_peer_snapshot(
    peer: dict[str, Any],
    *,
    timeout: float = 1.5,
    previous: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Poll one peer's `/api/peer/state` with strict timeout; returns an offline card immediately on failure."""
    pid = str(peer.get("id") or "")
    label = str(peer.get("label") or pid)
    t0 = time.monotonic()
    now = time.time()
    try:
        status, data = peer_http_json(peer, "GET", "/api/peer/state", timeout=timeout)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if status != 200:
            err_msg = str(data.get("error") or f"HTTP {status}")
            return {
                "id": pid,
                "label": label,
                "base_url": peer.get("base_url"),
                "gpu_label": peer.get("gpu_label") or "",
                "online": False,
                "latency_ms": elapsed_ms,
                "last_seen_at": (previous or {}).get("last_seen_at"),
                "checked_at": now,
                "error": err_msg,
                "sessions": [],
                "system": (previous or {}).get("system") or {},
            }
        raw_sessions = data.get("sessions") if isinstance(data.get("sessions"), list) else []
        tagged_sessions = []
        for s in raw_sessions:
            if not isinstance(s, dict):
                continue
            sc = dict(s)
            sc["node"] = pid
            sc["node_label"] = label
            sc["remote_node"] = True
            tagged_sessions.append(sc)
        peer_node = data.get("node") if isinstance(data.get("node"), dict) else {}
        return {
            "id": pid,
            "label": str(peer_node.get("label") or label),
            "base_url": peer.get("base_url"),
            "gpu_label": str(peer.get("gpu_label") or peer_node.get("gpu_label") or ""),
            "online": True,
            "latency_ms": elapsed_ms,
            "last_seen_at": now,
            "checked_at": now,
            "error": None,
            "sessions": tagged_sessions,
            "system": data.get("system") if isinstance(data.get("system"), dict) else {},
        }
    except PeerUnavailableError as e:
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "id": pid,
            "label": label,
            "base_url": peer.get("base_url"),
            "gpu_label": peer.get("gpu_label") or "",
            "online": False,
            "latency_ms": elapsed_ms,
            "last_seen_at": (previous or {}).get("last_seen_at"),
            "checked_at": now,
            "error": str(e),
            "sessions": [],
            "system": (previous or {}).get("system") or {},
        }


def save_peer_cache(peer_snapshots: dict[str, dict[str, Any]]) -> None:
    try:
        write_json_atomic(
            _peer_cache_file(),
            {"updated_at": time.time(), "peers": peer_snapshots},
            mode=0o600,
        )
    except OSError:
        pass


def load_peer_cache() -> dict[str, dict[str, Any]]:
    data = read_json(_peer_cache_file(), {}) or {}
    peers = data.get("peers") if isinstance(data, dict) else None
    return peers if isinstance(peers, dict) else {}


def find_peer_for_session(
    target: str,
    peer_snapshots: dict[str, dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Return `(peer_config, session_dict)` if `target` (exact name, session_id, or fuzzy) lives on an online peer."""
    needle = (target or "").strip().lower()
    if not needle:
        return None
    snaps = peer_snapshots if peer_snapshots is not None else load_peer_cache()
    peers_by_id = {str(p["id"]).lower(): p for p in list_peers(enabled_only=True)}
    fuzzy: tuple[dict[str, Any], dict[str, Any]] | None = None
    for pid, snap in snaps.items():
        if not isinstance(snap, dict) or not snap.get("online"):
            continue
        pcfg = peers_by_id.get(str(pid).lower())
        if not pcfg:
            continue
        for s in snap.get("sessions") or []:
            if not isinstance(s, dict):
                continue
            sname = str(s.get("name") or "").strip().lower()
            sid = str(s.get("session_id") or "").strip().lower()
            if sname == needle or (sid and sid == needle):
                return pcfg, s
            if fuzzy is None and (needle in sname or (sid and sid.startswith(needle))):
                fuzzy = (pcfg, s)
    return fuzzy


def merge_federated_state(
    local_payload: dict[str, Any],
    peer_snapshots: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Merge cached peer snapshots into a local state payload purely in memory (<0.2ms, zero network I/O)."""
    self_node = get_self_node()
    self_id = str(self_node.get("id") or "local")
    self_label = str(self_node.get("label") or self_id)

    merged = dict(local_payload)
    local_sessions = []
    local_working = 0
    for s in local_payload.get("sessions") or []:
        if not isinstance(s, dict):
            continue
        sc = dict(s)
        sc.setdefault("node", self_id)
        sc.setdefault("node_label", self_label)
        sc.setdefault("remote_node", False)
        if sc.get("state") in ("working", "busy"):
            local_working += 1
        local_sessions.append(sc)

    nodes_list: list[dict[str, Any]] = [
        {
            "id": self_id,
            "label": self_label,
            "role": str(self_node.get("role") or "hub"),
            "is_self": True,
            "online": True,
            "latency_ms": 0.0,
            "last_seen_at": local_payload.get("updated_at") or time.time(),
            "error": None,
            "gpu_label": str(self_node.get("gpu_label") or ""),
            "session_count": len(local_sessions),
            "working_count": local_working,
            "system": local_payload.get("system") if isinstance(local_payload.get("system"), dict) else {},
        }
    ]

    all_sessions = list(local_sessions)
    snaps = peer_snapshots or {}
    for pcfg in list_peers(enabled_only=True):
        pid = str(pcfg.get("id") or "")
        snap = snaps.get(pid) or {}
        is_online = bool(snap.get("online"))
        p_sessions = list(snap.get("sessions") or []) if is_online else []
        p_working = sum(1 for s in p_sessions if isinstance(s, dict) and s.get("state") in ("working", "busy"))
        all_sessions.extend(p_sessions)
        nodes_list.append(
            {
                "id": pid,
                "label": str(snap.get("label") or pcfg.get("label") or pid),
                "role": "peer",
                "is_self": False,
                "online": is_online,
                "latency_ms": snap.get("latency_ms"),
                "last_seen_at": snap.get("last_seen_at"),
                "error": snap.get("error"),
                "gpu_label": str(snap.get("gpu_label") or pcfg.get("gpu_label") or ""),
                "session_count": len(p_sessions),
                "working_count": p_working,
                "system": snap.get("system") if isinstance(snap.get("system"), dict) else {},
            }
        )

    online_count = sum(1 for n in nodes_list if isinstance(n, dict) and n.get("online"))
    merged["self_node"] = self_id
    merged["sessions"] = all_sessions
    merged["nodes"] = nodes_list
    merged["online_node_count"] = online_count
    sys_dict = dict(merged.get("system")) if isinstance(merged.get("system"), dict) else {}
    sys_dict["online_node_count"] = online_count
    merged["system"] = sys_dict
    return merged
