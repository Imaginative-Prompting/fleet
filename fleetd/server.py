"""Fleet Deck asyncio HTTP + SSE server (:7399) with Tailscale/loopback guard & token auth."""
from __future__ import annotations

import asyncio
import atexit
import base64
import concurrent.futures
from datetime import datetime, timezone
import functools
import hashlib
import hmac
import html
import http.client
import ipaddress
import json
import mimetypes
import os
import re
import resource
import secrets
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
from http import cookies
from pathlib import Path
from typing import Any

from .backend import FleetBackend, LiveBackend

from .agent_browser import (
    agent_browser_status,
    hide_agent_browser,
    read_agent_browser_audit,
    restart_agent_browser,
    show_agent_browser,
    start_agent_browser,
)
from .audit import load_project_metadata, stop_bg_procs_for_root
from .briefs import (
    annotate_briefs,
    classify_project_slug,
    format_brief_answer_message,
    get_brief,
    list_briefs,
    load_project_pauses,
    normalize_brief_kind,
    normalize_choices,
    normalize_refs,
    post_brief,
    reconcile_stale_briefs,
    reopen_brief,
    resolve_brief,
    set_project_pause,
)
from .bug_watcher import (
    get_bug_reports_payload,
    load_bug_watcher_config,
    poll_bug_inboxes,
    record_bug_triage,
)
from .config import (
    AGY_MODELS,
    CLAUDE_MODELS,
    CODEX_MODELS,
    DEFAULT_HOST,
    DEFAULT_PORT,
    REPO_ROOT,
    TAILSCALE_BIN,
    WEB_DIR,
    account_cli,
    ensure_dirs,
    get_auto_relaunch_on_boot,
    get_bind_tailscale_peers,
    get_browser_account,
    get_browser_account_changed_at,
    get_chief_self_heal,
    get_local_proxies,
    get_or_create_auth_token,
    get_orphan_auto_relaunch,
    get_state_dir,
    get_system_uptime_sec,
    get_tailscale_owner_login,
    list_workspaces,
    read_json,
    save_tailscale_owner_login,
    set_auto_relaunch_on_boot,
    set_bind_tailscale_peers,
    set_chief_self_heal,
    set_orphan_auto_relaunch,
)
from .iterm import test_iterm_tab
from .messaging import find_exact_session, find_session, interrupt_session, list_sessions, peek_session, read_chat_messages, send_message
from .nodes import (
    PeerUnavailableError,
    fetch_peer_snapshot,
    find_peer_for_session,
    get_peer,
    get_peer_token,
    get_self_node,
    is_tailscale_ip,
    is_tailscale_ipv4,
    list_peers,
    load_peer_cache,
    merge_federated_state,
    peer_http_json,
    save_peer_cache,
    verify_peer_request,
)
from .profiles import set_account_enabled
from .qr import generate_apple_touch_png, render_svg
from .security import (
    classify_loopback_peer,
    enroll_device,
    is_tailscale_serve_process,
    load_trusted_devices,
    log_auth_event,
    resolve_loopback_peer_chief_seat,
    resolve_loopback_peer_cwd,
    revoke_device,
    tailscale_localapi_get,
    verify_tailscale_serve_request,
)
from .spawner import (
    approve_proposal,
    handoff_session,
    list_parked_sessions,
    list_proposals,
    list_unstarted_manifest_sessions,
    park_session,
    reject_proposal,
    relaunch_manifest,
    reopen_session,
    set_browser_account,
    set_session_needs_tags,
    set_session_paused,
    spawn_session,
)
from .usage import collect_all_usage, probe_all_accounts
from .uploads import (
    MAX_CHUNK_BYTES,
    InsufficientDiskError,
    cancel_upload,
    complete_upload,
    default_upload_destination,
    get_upload_status,
    init_upload,
    list_upload_state,
    notify_upload_batch,
    write_upload_chunk,
)
from .projects import (
    enrich_sessions_for_deck,
    load_user_projects_config,
    sanitize_handoff_meta,
)
from .vault import (
    _normalize_owner_label,
    approve_vault_request,
    collect_vault_audit,
    collect_vault_passkeys,
    collect_vault_state,
    compute_vault_approval_challenge,
    deny_vault_request,
    format_vault_approval_plain,
    freeze_vault,
    get_vault_approval_challenge,
    turn_agent_mode_off,
    turn_agent_mode_on,
    unfreeze_vault,
)
from .extensions import HTTP_HANDLERS as _EXTENSION_HTTP_HANDLERS
from .extensions import collect_extension_state_fields, load_extensions
from .owner import (
    DEFAULT_OWNER_NAME,
    format_outside_fleet_requester,
    is_owner_sender,
    legacy_for_owner_key,
    list_owner_sends,
    record_owner_send,
    role_name,
)
from .orphans import (
    annotate_sessions_with_orphans,
    get_urgent_alerts,
    summarize_orphans_for_deck,
    sweep_orphaned_seats,
)
from .pins import annotate_sessions_with_ghosts, pin_self, summarize_pins_for_deck
from .watchdog import annotate_sessions_with_watchdog, run_watchdog_tick
from .webauthn import (
    begin_assertion,
    begin_registration,
    check_passkey_rp_match,
    consume_step_up_proof,
    consume_step_up_proof_detail,
    finish_assertion,
    finish_registration,
    has_registered_passkeys,
    list_passkeys_public,
    revoke_passkey,
    verify_bound_assertion,
)
from .webpush import (
    DEFAULT_TEST_ALERT_DELAY_SEC,
    build_push_state_payload,
    deliver_scheduled_test_alert,
    ensure_vapid_configured,
    load_vapid_public_config,
    record_test_alert_opened,
    register_push_subscription,
    remove_push_subscription,
    schedule_test_alert,
)

TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")

_TOUCH_ICON_BYTES: bytes | None = None


def _utc_iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_dt(raw: Any) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        try:
            v = float(raw)
            if v > 1e12:
                v /= 1000.0
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except (OSError, ValueError, OverflowError):
            return None
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _sanitize_chat_only_turns(
    chat: list[dict[str, Any]],
    *,
    since_raw: str | None = None,
    limit: int = 45,
) -> list[dict[str, Any]]:
    since_dt = _parse_iso_dt(since_raw) if since_raw else None
    out: list[dict[str, Any]] = []
    for m in chat or []:
        if not isinstance(m, dict):
            continue
        if since_dt is not None:
            m_dt = _parse_iso_dt(m.get("ts"))
            if m_dt is None or m_dt <= since_dt:
                continue
        out.append(
            {
                "role": "assistant" if m.get("role") == "assistant" else "user",
                "text": str(m.get("text") or ""),
                "tools": [str(t) for t in (m.get("tools") or [])[:12]],
                "ts": m.get("ts"),
            }
        )
    lim = max(1, min(200, int(limit or 45)))
    return out[-lim:]


_VALID_OWNER_SEND_SOURCES = frozenset({"remote-deck", "local-deck", "local-cli", "peer"})


_DECK_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-*\u2026]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_DECK_USER_HOME_PREFIX_RE = re.compile(r"/Users/[A-Za-z0-9._-]+")
_DECK_USER_HOME_RE = re.compile(r"/Users/[^/\s\"'`,;)]+(?:/[^\s\"'`,;)]*)?")
_DECK_TS_NET_URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+\.ts\.net(?::\d+)?", re.I)
_DECK_TS_NET_HOST_RE = re.compile(r"\b[A-Za-z0-9.-]+\.ts\.net\b", re.I)
_DECK_TS_IP_RE = re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")
_DECK_PRIVATE_SESSION_KEYS = frozenset(
    {
        "cwd",
        "sock_path",
        "config_dir",
        "session_dir",
        "messaging_socket_path",
        "transcript_path",
        "handoff_path",
        "session_id",
        "bridge_session_id",
        "host_pid",
        "child_pid",
        "tty",
    }
)
_DECK_PRIVATE_ACCOUNT_KEYS = frozenset(
    {"email", "email_hint", "expected_email", "account_uuid", "config_dir", "agy_home", "codex_home"}
)
_DECK_PRIVATE_SYSTEM_KEYS = frozenset({"tailscale_owner_login", "tailscale_ip", "tailscale_dns"})


def _scrub_deck_text(value: Any) -> str:
    s = str(value or "")
    if not s:
        return ""
    if "@" in s:
        s = _DECK_EMAIL_RE.sub("[redacted]", s)
    if "/Users/" in s:
        s = _DECK_USER_HOME_PREFIX_RE.sub("~", s)
    if ".ts.net" in s.lower():
        s = _DECK_TS_NET_URL_RE.sub("https://[tailnet]", s)
        s = _DECK_TS_NET_HOST_RE.sub("[tailnet]", s)
    if "100." in s:
        s = _DECK_TS_IP_RE.sub("[tailnet-ip]", s)
    return s


def _redact_cmd_host_paths(cmd: Any) -> str:
    s = str(cmd or "")
    if not s:
        return ""
    s = _DECK_USER_HOME_RE.sub(lambda m: Path(m.group(0)).name or "~", s)
    return _scrub_deck_text(s)


def _scrub_deck_nested(obj: Any) -> Any:
    if isinstance(obj, str):
        return _scrub_deck_text(obj)
    if isinstance(obj, list):
        return [_scrub_deck_nested(v) for v in obj]
    if isinstance(obj, dict):
        return {_scrub_deck_text(k) if isinstance(k, str) else k: _scrub_deck_nested(v) for k, v in obj.items()}
    return obj


def _sanitize_deck_system(sys_info: Any) -> dict[str, Any]:
    if not isinstance(sys_info, dict):
        return {}
    out = {k: v for k, v in sys_info.items() if k not in _DECK_PRIVATE_SYSTEM_KEYS}
    out["tailscale_connected"] = bool(
        sys_info.get("tailscale_connected") or sys_info.get("tailscale_ip") or sys_info.get("tailscale_dns")
    )
    if isinstance(out.get("gpu"), dict):
        out["gpu"] = _scrub_deck_nested(out["gpu"])
    if isinstance(out.get("gpu_status"), str):
        out["gpu_status"] = _scrub_deck_text(out["gpu_status"])
    return out


def sanitize_security_details(
    passkeys: list[dict[str, Any]],
    passkey_enforced: bool,
    trusted_devices: dict[str, Any],
) -> dict[str, Any]:
    """Return on-demand security management payload for Settings -> Security (omits PEM, node_key, and IPs)."""
    devs = trusted_devices if isinstance(trusted_devices, dict) else {}

    def _clean_dev(d: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in d.items() if k not in ("node_key", "ip")}

    return {
        "passkeys": [dict(p) for p in (passkeys or []) if isinstance(p, dict)],
        "passkey_enforced": bool(passkey_enforced),
        "trusted_devices": {
            "enrolled": [_clean_dev(d) for d in (devs.get("enrolled") or []) if isinstance(d, dict)],
            "pending": [_clean_dev(d) for d in (devs.get("pending") or []) if isinstance(d, dict)],
        },
    }


def _sanitize_deck_brief_list(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for b in items:
        if not isinstance(b, dict):
            continue
        cb = dict(b)
        cb.pop("po_link", None)
        for field in ("title", "summary", "resolution_note"):
            if isinstance(cb.get(field), str) and cb[field]:
                cb[field] = _scrub_deck_text(cb[field])
        out.append(cb)
    return out


def _sanitize_deck_vault(vault: Any) -> Any:
    if not isinstance(vault, dict):
        return vault
    v = dict(vault)
    if isinstance(v.get("status"), dict):
        v["status"] = {
            k: val
            for k, val in v["status"].items()
            if k not in ("backupLocation", "you")
        }
    if isinstance(v.get("due"), list):
        clean_due: list[dict[str, Any]] = []
        for item in v["due"]:
            if not isinstance(item, dict):
                continue
            ci = {k: val for k, val in item.items() if k not in ("exposures", "origins")}
            if isinstance(item.get("exposures"), list):
                ci["exposure_count"] = len(item["exposures"])
            if isinstance(ci.get("notes"), str):
                ci["notes"] = _scrub_deck_text(ci["notes"])
            clean_due.append(ci)
        v["due"] = clean_due
    if isinstance(v.get("policy"), dict):
        pol = dict(v["policy"])
        if isinstance(pol.get("agentMode"), dict):
            am = dict(pol["agentMode"])
            if am.get("changedBy"):
                am["changedBy"] = _normalize_owner_label(am["changedBy"])
            pol["agentMode"] = am
        if isinstance(pol.get("frozen"), dict):
            fr = dict(pol["frozen"])
            if fr.get("by"):
                fr["by"] = _normalize_owner_label(fr["by"])
            pol["frozen"] = fr
        if isinstance(pol.get("services"), list):
            clean_svcs = []
            for svc in pol["services"]:
                if not isinstance(svc, dict):
                    continue
                cs = {k: val for k, val in svc.items() if k != "pins"}
                if isinstance(cs.get("argv"), list):
                    cs["argv"] = [_scrub_deck_text(a) for a in cs["argv"]]
                clean_svcs.append(_scrub_deck_nested(cs))
            pol["services"] = clean_svcs
        v["policy"] = pol
    if isinstance(v.get("agent_mode"), dict):
        am_top = dict(v["agent_mode"])
        if am_top.get("changedBy"):
            am_top["changedBy"] = _normalize_owner_label(am_top["changedBy"])
        v["agent_mode"] = am_top
    if isinstance(v.get("frozen_info"), dict):
        fi_top = dict(v["frozen_info"])
        if fi_top.get("by"):
            fi_top["by"] = _normalize_owner_label(fi_top["by"])
        v["frozen_info"] = fi_top
    _forbidden_val_keys = frozenset({"value", "secret", "secretValue", "secret_value", "plaintext", "raw_value"})
    if isinstance(v.get("keys"), list):
        v["keys"] = [
            {kk: kv for kk, kv in k.items() if kk not in _forbidden_val_keys}
            for k in v["keys"]
            if isinstance(k, dict)
        ]
    keys_by_name = {
        str(k["name"]): k
        for k in (v.get("keys") or [])
        if isinstance(k, dict) and k.get("name")
    }
    for list_key in ("approvals", "history", "alerts"):
        if isinstance(v.get(list_key), list):
            cleaned_list = []
            for entry in v[list_key]:
                if not isinstance(entry, dict):
                    cleaned_list.append(_scrub_deck_text(entry) if isinstance(entry, str) else entry)
                    continue
                ce = {ek: ev for ek, ev in entry.items() if ek not in _forbidden_val_keys}
                if ce.get("decidedBy"):
                    ce["decidedBy"] = _normalize_owner_label(ce["decidedBy"])
                if ce.get("requestedBy"):
                    ce["requestedBy"] = format_outside_fleet_requester(ce["requestedBy"])
                if list_key in ("approvals", "history") and (not ce.get("headline") or not ce.get("target")):
                    pm = format_vault_approval_plain(ce, keys_by_name=keys_by_name)
                    ce.setdefault("headline", pm["headline"])
                    if not ce.get("headline"):
                        ce["headline"] = pm["headline"]
                    ce.setdefault("target", pm["target"])
                    if not ce.get("target"):
                        ce["target"] = pm["target"]
                    if "grant_id" not in ce and pm.get("grant_id"):
                        ce["grant_id"] = pm["grant_id"]
                for tf in ("summary", "text", "headline", "target"):
                    if isinstance(ce.get(tf), str) and ce[tf]:
                        ce[tf] = _scrub_deck_text(ce[tf])
                cleaned_list.append(ce)
            v[list_key] = cleaned_list
    if isinstance(v.get("audit"), list):
        clean_audit: list[dict[str, Any]] = []
        for ae in v["audit"]:
            if not isinstance(ae, dict):
                continue
            ca = {
                ak: av
                for ak, av in ae.items()
                if ak not in _forbidden_val_keys and ak not in ("prev", "mac")
            }
            if ca.get("actor"):
                ca["actor"] = _normalize_owner_label(ca["actor"])
            if isinstance(ca.get("detail"), str):
                ca["detail"] = _scrub_deck_text(ca["detail"])
            if isinstance(ca.get("keys"), list):
                ca["keys"] = [_scrub_deck_text(str(k)) for k in ca["keys"] if str(k).strip()]
            clean_audit.append(ca)
        v["audit"] = clean_audit
    return v


def _sanitize_deck_vault_action_response(res: Any, vstate: Any) -> dict[str, Any]:
    """Sanitize a Vault POST action response: drop raw Vault `result`, scrub messages/approvals, attach clean `vault`."""
    _forbidden_keys = frozenset({"result", "value", "secret", "secretValue", "secret_value", "plaintext", "raw_value"})
    clean_vault = _sanitize_deck_vault(vstate)
    out: dict[str, Any] = {}
    if isinstance(res, dict):
        for k, val in res.items():
            if k in _forbidden_keys or k == "vault":
                continue
            if k == "message" and isinstance(val, str):
                out[k] = _scrub_deck_text(val)
            elif k == "approval" and isinstance(val, dict):
                ce = {ek: ev for ek, ev in val.items() if ek not in _forbidden_keys}
                if ce.get("decidedBy"):
                    ce["decidedBy"] = _normalize_owner_label(ce["decidedBy"])
                if ce.get("requestedBy"):
                    ce["requestedBy"] = format_outside_fleet_requester(ce["requestedBy"])
                for tf in ("summary", "text", "headline", "target"):
                    if isinstance(ce.get(tf), str) and ce[tf]:
                        ce[tf] = _scrub_deck_text(ce[tf])
                out[k] = _scrub_deck_nested(ce)
            else:
                out[k] = _scrub_deck_nested(val)
    out["vault"] = clean_vault
    return out


def _sanitize_deck_agent_browser(ab: Any) -> Any:
    if not isinstance(ab, dict):
        return ab
    out = {k: v for k, v in ab.items() if k not in ("cdp_url", "pid")}
    if isinstance(out.get("tabs"), list):
        clean_tabs = []
        for t in out["tabs"]:
            if not isinstance(t, dict):
                continue
            ct = dict(t)
            for tf in ("title", "url", "site"):
                if isinstance(ct.get(tf), str) and ct[tf]:
                    ct[tf] = _scrub_deck_text(ct[tf])
            clean_tabs.append(ct)
        out["tabs"] = clean_tabs
    if isinstance(out.get("recent_log"), list):
        clean_log = []
        for entry in out["recent_log"]:
            if not isinstance(entry, dict):
                continue
            ce = dict(entry)
            for tf in ("url", "site", "detail"):
                if isinstance(ce.get(tf), str) and ce[tf]:
                    ce[tf] = _scrub_deck_text(ce[tf])
            clean_log.append(ce)
        out["recent_log"] = clean_log
    return out


def _sanitize_deck_session(s: dict[str, Any]) -> dict[str, Any]:
    cs = {k: v for k, v in s.items() if k not in _DECK_PRIVATE_SESSION_KEYS}
    cs["has_session_id"] = bool(s.get("session_id") or s.get("has_session_id"))
    hp = str(s.get("handoff_path") or "").strip()
    cs["has_handoff"] = bool(hp or s.get("has_handoff"))
    cs["handoff_name"] = Path(hp).name if hp else str(s.get("handoff_name") or "")
    if "handoff_from" in cs:
        cs["handoff_from"] = sanitize_handoff_meta(cs.get("handoff_from"))
    if "handoff_to" in cs:
        cs["handoff_to"] = sanitize_handoff_meta(cs.get("handoff_to"))
    for tf in ("last_snippet", "activity_summary", "project_headline", "last_error", "stalled_reason", "recovery_hint"):
        if isinstance(cs.get(tf), str) and cs[tf]:
            cs[tf] = _scrub_deck_text(cs[tf])
    if isinstance(cs.get("limit"), dict):
        lim = dict(cs["limit"])
        if isinstance(lim.get("reset_text"), str) and lim["reset_text"]:
            lim["reset_text"] = _scrub_deck_text(lim["reset_text"])
        cs["limit"] = lim
    if isinstance(cs.get("ghost"), dict):
        g = cs["ghost"]
        cs["ghost"] = {
            "program": _scrub_deck_text(str(g.get("program") or "unknown")),
            "busy": bool(g.get("busy", True)),
            "protected": bool(g.get("protected", False)),
            "notice": _scrub_deck_text(str(g.get("notice") or "")),
            "since": g.get("since"),
        }
    if isinstance(cs.get("orphan"), dict):
        o = cs["orphan"]
        cs["orphan"] = {
            "reason": str(o.get("reason") or "responsible_not_live_launcher"),
            "reasons": [str(r) for r in (o.get("reasons") or []) if str(r).strip()],
            "access_lost": o.get("access_lost") if isinstance(o.get("access_lost"), bool) else None,
            "protected": bool(o.get("protected", False)),
            "can_restart": bool(o.get("can_restart", True)),
            "held": bool(o.get("held", False)),
            "hold_reason": _scrub_deck_text(str(o.get("hold_reason") or "")),
            "healing": bool(o.get("healing", False)),
            "will_auto_relaunch": bool(o.get("will_auto_relaunch", False)),
            "retry_at": o.get("retry_at") if isinstance(o.get("retry_at"), (int, float)) else None,
            "gave_up": bool(o.get("gave_up", False)),
            "notice": _scrub_deck_text(str(o.get("notice") or "")),
            "since": o.get("since"),
        }
    if "orphaned" in cs:
        cs["orphaned"] = bool(cs.get("orphaned"))
    if "owner_restart" in cs:
        cs["owner_restart"] = bool(cs.get("owner_restart"))
    if "can_restart" in cs:
        cs["can_restart"] = bool(cs.get("can_restart"))
    if "can_send_files" in cs:
        cs["can_send_files"] = bool(cs.get("can_send_files"))
    else:
        is_parked_sess = str(s.get("status") or "").strip().lower() == "parked"
        cs["can_send_files"] = bool(
            (not is_parked_sess)
            and (not s.get("remote"))
            and (s.get("managed") is True)
            and bool(str(s.get("sock_path") or "").strip())
            and (s.get("sock_ok") is not False)
        )
    if isinstance(cs.get("bg_procs"), list):
        cs["bg_procs"] = [
            {
                **bp,
                "cmd": _redact_cmd_host_paths(bp.get("cmd")),
            }
            for bp in cs["bg_procs"]
            if isinstance(bp, dict)
        ]
    return cs


FLEET_FEATURE_CAPABILITIES: dict[str, bool] = {
    "detail_chat_only": True,
    "delivery_metadata": True,
    "passkey_required_briefs": True,
    "stale_briefs": True,
    "claude_handoff": True,
    "one_tap_in_deck": True,
    "session_limit": True,
    "owner_sends": True,
    "account_identity_alerts": True,
    "orphan_detection": True,
    "chief_self_heal": True,
    "chief_remote_restart": True,
    "clean_chat_messages": True,
    "send_files_as_owner": True,
}


def _tap_relay_port() -> int | None:
    """Return loopback TapServer port, or None in isolated mode unless FLEET_TAP_PORT is explicitly configured."""
    raw = (os.environ.get("FLEET_TAP_PORT") or "").strip()
    if raw:
        try:
            p = int(raw)
            return p if (1 <= p <= 65535) else None
        except ValueError:
            return None
    if os.environ.get("FLEET_ISOLATED") == "1":
        return None
    return 7401


def tap_relay_action(
    action: str,
    data: dict[str, Any],
    owner_token: str = "",
    *,
    timeout: float = 8.0,
) -> tuple[int, dict[str, Any]]:
    """Relay a Deck-authenticated One Tap call to the separate loopback TapServer process."""
    act = (action or "").strip().lower()
    if act not in ("pending", "frame", "input", "type", "done"):
        return 404, {"error": "Unknown One Tap action."}
    port = _tap_relay_port()
    if port is None:
        return 503, {"error": "One Tap service is unavailable."}
    tok = owner_token or get_or_create_auth_token()
    body = json.dumps(data if isinstance(data, dict) else {}).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(
            "POST",
            f"/api/agent-browser/tap/{act}",
            body=body,
            headers={
                "Host": f"127.0.0.1:{port}",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {tok}",
                "X-Fleet-Deck-Relay": "1",
            },
        )
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except ValueError:
            parsed = {"error": raw or f"Tap service HTTP {resp.status}"}
        if not isinstance(parsed, dict):
            parsed = {"error": "Invalid response from One Tap service."}
        return int(resp.status), parsed
    except (OSError, http.client.HTTPException):
        return 503, {"error": "One Tap service is unavailable."}
    finally:
        conn.close()


def tap_relay_pending(owner_token: str = "") -> dict[str, Any]:
    """Fetch read-only pending One Tap request cards from the separate TapServer process (never JPEGs/URLs)."""
    status, data = tap_relay_action("pending", {}, owner_token, timeout=1.2)
    if status != 200:
        return {"available": False, "count": 0, "next": None, "requests": []}
    raw_reqs = data.get("requests")
    if not isinstance(raw_reqs, list):
        nxt = data.get("next")
        raw_reqs = [nxt] if isinstance(nxt, dict) else []
    cards = []
    for item in raw_reqs:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        cards.append(
            {
                "id": str(item["id"]),
                "who": _scrub_deck_text(item.get("who") or ""),
                "why": _scrub_deck_text(item.get("why") or ""),
                "expires": float(item.get("expires") or 0.0),
                "taps": int(item.get("taps") or 0),
            }
        )
    return {
        "available": True,
        "count": len(cards),
        "next": cards[-1] if cards else None,
        "requests": cards,
    }


def _sanitize_one_tap_state(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {"available": False, "count": 0, "requests": []}
    reqs_in = raw.get("requests") if isinstance(raw.get("requests"), list) else []
    clean_reqs: list[dict[str, Any]] = []
    for item in reqs_in:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        clean_reqs.append(
            {
                "id": str(item["id"]),
                "who": _scrub_deck_text(item.get("who") or ""),
                "why": _scrub_deck_text(item.get("why") or ""),
                "expires": float(item.get("expires") or 0.0),
                "taps": int(item.get("taps") or 0),
                "unlocked": bool(item.get("unlocked", False)),
            }
        )
    return {
        "available": bool(raw.get("available", False)),
        "count": len(clean_reqs),
        "requests": clean_reqs,
    }


def _sanitize_deck_nodes(nodes: Any) -> list[dict[str, Any]]:
    if not isinstance(nodes, list):
        return []
    clean_nodes: list[dict[str, Any]] = []
    for n in nodes:
        if not isinstance(n, dict):
            continue
        cn = {k: v for k, v in n.items() if k not in ("base_url", "tailscale_ip", "tailscale_dns")}
        if isinstance(cn.get("system"), dict):
            cn["system"] = _sanitize_deck_system(cn["system"])
        clean_nodes.append(cn)
    return clean_nodes


def _sanitize_deck_push(p_in: Any) -> dict[str, Any]:
    if not isinstance(p_in, dict):
        return {
            "configured": False,
            "proven": False,
            "all_proven": False,
            "proven_count": 0,
            "summary": "not configured",
            "status": "not_configured",
            "subject_is_placeholder": False,
            "subscription_count": 0,
            "subscriptions": [],
            "last_opened_at": None,
            "last_test": None,
        }
    lt = p_in.get("last_test")
    clean_lt = (
        {
            "id": lt.get("id"),
            "subscription_id": lt.get("subscription_id") or lt.get("sub_id"),
            "state": lt.get("state"),
            "delay_sec": lt.get("delay_sec"),
            "requested_at": lt.get("requested_at"),
            "scheduled_for": lt.get("scheduled_for"),
            "sent_at": lt.get("sent_at"),
            "opened_at": lt.get("opened_at"),
            "error_code": lt.get("error_code"),
            "error": _scrub_deck_text(lt["error"]) if isinstance(lt.get("error"), str) else None,
        }
        if isinstance(lt, dict)
        else None
    )
    clean_subs: list[dict[str, Any]] = []
    for s in p_in.get("subscriptions") or []:
        if not isinstance(s, dict):
            continue
        clean_subs.append(
            {
                "id": str(s.get("id") or ""),
                "label": _scrub_deck_text(str(s.get("label") or "Browser")),
                "created_at": s.get("created_at"),
                "proven": bool(s.get("proven")),
                "last_opened_at": s.get("last_opened_at"),
            }
        )
    proven_count = sum(1 for s in clean_subs if s["proven"])
    total_subs = int(p_in.get("subscription_count") or len(clean_subs))
    configured = bool(p_in.get("configured"))
    summary_raw = p_in.get("summary")
    if isinstance(summary_raw, str) and summary_raw.strip():
        summary_str = _scrub_deck_text(summary_raw)
    elif not configured:
        summary_str = "not configured"
    else:
        summary_str = f"proven on {proven_count} of {total_subs} {'device' if total_subs == 1 else 'devices'}"
    return {
        "configured": configured,
        "proven": bool(p_in.get("proven")),
        "all_proven": bool(p_in.get("all_proven")),
        "proven_count": int(p_in.get("proven_count") if p_in.get("proven_count") is not None else proven_count),
        "summary": summary_str,
        "status": str(p_in.get("status") or "not_configured"),
        "subject_is_placeholder": bool(p_in.get("subject_is_placeholder")),
        "subscription_count": total_subs,
        "subscriptions": clean_subs,
        "last_opened_at": p_in.get("last_opened_at"),
        "last_test": clean_lt,
    }


def sanitize_deck_state_payload(
    payload: dict[str, Any], *, preserve_demo_links: bool = False
) -> dict[str, Any]:
    """Strip private emails, host paths, device IDs, and tailnet addresses from Deck list payloads."""
    if not isinstance(payload, dict):
        return {}
    out = dict(payload)
    out.pop("built_started_at", None)

    if isinstance(out.get("accounts"), list):
        clean_accounts: list[dict[str, Any]] = []
        for a in out["accounts"]:
            if not isinstance(a, dict):
                continue
            ca = {k: v for k, v in a.items() if k not in _DECK_PRIVATE_ACCOUNT_KEYS}
            if isinstance(ca.get("note"), str) and ca["note"]:
                ca["note"] = _scrub_deck_text(ca["note"])
            if isinstance(ca.get("identity_alert"), str) and ca["identity_alert"]:
                ca["identity_alert"] = _scrub_deck_text(ca["identity_alert"])
            clean_accounts.append(ca)
        out["accounts"] = clean_accounts

    if isinstance(out.get("account_identity_alerts"), list):
        clean_id_alerts: list[dict[str, Any]] = []
        for al in out["account_identity_alerts"]:
            if not isinstance(al, dict):
                continue
            clean_id_alerts.append(
                {
                    "id": str(al.get("id") or ""),
                    "kind": str(al.get("kind") or ""),
                    "cli": str(al.get("cli") or ""),
                    "account": str(al.get("account") or ""),
                    "accounts": [str(x) for x in (al.get("accounts") or []) if str(x)],
                    "message": _scrub_deck_text(al.get("message") or ""),
                }
            )
        out["account_identity_alerts"] = clean_id_alerts

    if isinstance(out.get("account_pools"), list):
        clean_pools: list[dict[str, Any]] = []
        for pl in out["account_pools"]:
            if not isinstance(pl, dict):
                continue
            cp = {
                k: v
                for k, v in pl.items()
                if k not in _DECK_PRIVATE_ACCOUNT_KEYS and k not in ("email_masked", "expected_email_masked")
            }
            clean_pools.append(_scrub_deck_nested(cp))
        out["account_pools"] = clean_pools

    if isinstance(out.get("sessions"), list):
        out["sessions"] = [_sanitize_deck_session(s) for s in out["sessions"] if isinstance(s, dict)]

    if isinstance(out.get("parked"), list):
        out["parked"] = [_sanitize_deck_session(p) for p in out["parked"] if isinstance(p, dict)]

    if isinstance(out.get("project_meta"), dict):
        clean_pm: dict[str, Any] = {}
        for slug, meta in out["project_meta"].items():
            if isinstance(meta, dict):
                clean_pm[slug] = {k: v for k, v in meta.items() if k != "state_path"}
            else:
                clean_pm[slug] = meta
        out["project_meta"] = clean_pm

    if isinstance(out.get("briefs"), list):
        out["briefs"] = _sanitize_deck_brief_list(out["briefs"])
    if isinstance(out.get("stale_briefs"), list):
        out["stale_briefs"] = _sanitize_deck_brief_list(out["stale_briefs"])

    if isinstance(out.get("proposals"), list):
        clean_props: list[dict[str, Any]] = []
        for prop in out["proposals"]:
            if not isinstance(prop, dict):
                continue
            cp = dict(prop)
            if isinstance(cp.get("reason"), str) and cp["reason"]:
                cp["reason"] = _scrub_deck_text(cp["reason"])
            if isinstance(cp.get("items"), list):
                clean_items = []
                for it in cp["items"]:
                    if not isinstance(it, dict):
                        continue
                    ci = {k: v for k, v in it.items() if k != "cwd"}
                    if not ci.get("project") and it.get("cwd"):
                        ci["project"] = Path(str(it["cwd"])).name
                    if isinstance(ci.get("prompt"), str) and ci["prompt"]:
                        ci["prompt"] = _scrub_deck_text(ci["prompt"])
                    clean_items.append(ci)
                cp["items"] = clean_items
            clean_props.append(cp)
        out["proposals"] = clean_props

    if isinstance(out.get("vault"), dict):
        out["vault"] = _sanitize_deck_vault(out["vault"])

    if "push" in out and isinstance(out.get("push"), dict):
        out["push"] = _sanitize_deck_push(out["push"])

    if isinstance(out.get("agent_browser"), dict):
        out["agent_browser"] = _sanitize_deck_agent_browser(out["agent_browser"])

    if "one_tap" in out:
        out["one_tap"] = _sanitize_one_tap_state(out.get("one_tap"))

    if "program_pins" in out:
        out["program_pins"] = summarize_pins_for_deck(out.get("program_pins"))

    if "orphans" in out:
        out["orphans"] = summarize_orphans_for_deck(out.get("orphans"))

    if "urgent_alerts" in out:
        clean_ua: list[dict[str, Any]] = []
        for item in out.get("urgent_alerts") or []:
            if not isinstance(item, dict):
                continue
            aid = str(item.get("id") or "").strip()
            kind = str(item.get("kind") or "").strip()
            seat = str(item.get("seat") or "").strip()
            if not aid or not kind or not seat:
                continue
            clean_ua.append(
                {
                    "id": aid,
                    "kind": kind,
                    "seat": seat,
                    "tab": str(item.get("tab") or "agents").strip() or "agents",
                    "ts": round(float(item["ts"]), 3) if isinstance(item.get("ts"), (int, float)) else None,
                }
            )
        out["urgent_alerts"] = clean_ua

    if isinstance(out.get("system"), dict):
        out["system"] = _sanitize_deck_system(out["system"])

    if isinstance(out.get("host_links"), dict):
        hl = out["host_links"]
        clean_hl: dict[str, Any] = {
            "https_active": bool(hl.get("https_active", False)),
        }
        if isinstance(hl.get("local_proxies"), list):
            clean_hl["local_proxies"] = [
                {"id": str(lp.get("id") or ""), "label": str(lp.get("label") or "")}
                for lp in hl["local_proxies"]
                if isinstance(lp, dict)
            ]
        if preserve_demo_links:
            for lk, val in hl.items():
                if isinstance(val, str) and val and lk != "https_dns":
                    clean_hl[lk] = _scrub_deck_text(val)
        out["host_links"] = clean_hl

    if isinstance(out.get("nodes"), list):
        clean_nodes = _sanitize_deck_nodes(out["nodes"])
        out["nodes"] = clean_nodes
        online_n = sum(1 for n in clean_nodes if n.get("online"))
        out["online_node_count"] = int(out.get("online_node_count") or online_n or 1)
        if isinstance(out.get("system"), dict):
            out["system"]["online_node_count"] = out["online_node_count"]
    elif "online_node_count" not in out:
        out["online_node_count"] = 1
        if isinstance(out.get("system"), dict):
            out["system"].setdefault("online_node_count", 1)

    if isinstance(out.get("security"), dict):
        sec = out["security"]
        pks = sec.get("passkeys") if isinstance(sec.get("passkeys"), list) else []
        devs = sec.get("trusted_devices") if isinstance(sec.get("trusted_devices"), dict) else {}
        enrolled = devs.get("enrolled") if isinstance(devs.get("enrolled"), list) else []
        pending = devs.get("pending") if isinstance(devs.get("pending"), list) else []
        out["security"] = {
            "passkey_enforced": bool(sec.get("passkey_enforced", False)),
            "passkey_count": len(pks),
            "enrolled_device_count": len(enrolled),
            "pending_device_count": len(pending),
            "passkeys": [
                {
                    "label": str(p.get("label") or "Passkey"),
                    "created_at": p.get("created_at"),
                    "last_used_at": p.get("last_used_at"),
                }
                for p in pks
                if isinstance(p, dict)
            ],
            "trusted_devices": {
                "enrolled": [
                    {
                        "label": str(d.get("label") or "Trusted device"),
                        "os": str(d.get("os") or ""),
                        "enrolled_at": d.get("enrolled_at"),
                    }
                    for d in enrolled
                    if isinstance(d, dict)
                ],
                "pending": [
                    {
                        "label": str(d.get("label") or "Pending device"),
                        "os": str(d.get("os") or ""),
                        "last_seen_at": d.get("last_seen_at"),
                    }
                    for d in pending
                    if isinstance(d, dict)
                ],
            },
        }

    if isinstance(out.get("workspaces"), list):
        out["workspace_names"] = [Path(str(w)).name for w in out["workspaces"] if str(w).strip()]
        out.pop("workspaces", None)

    caps = dict(FLEET_FEATURE_CAPABILITIES)
    if isinstance(out.get("capabilities"), dict):
        caps.update(out["capabilities"])
    out["capabilities"] = caps

    return out


def _touch_icon() -> bytes:
    global _TOUCH_ICON_BYTES
    if _TOUCH_ICON_BYTES is not None:
        return _TOUCH_ICON_BYTES
    png_file = WEB_DIR / "icon-180.png"
    if png_file.exists():
        _TOUCH_ICON_BYTES = png_file.read_bytes()
    else:
        _TOUCH_ICON_BYTES = generate_apple_touch_png(180)
    return _TOUCH_ICON_BYTES


def is_allowed_ip(ip_str: str) -> tuple[bool, bool]:
    """Return (allowed, is_loopback) checking strict loopback + Tailscale CGNAT/ULA allowlist."""
    raw = (ip_str or "").strip()
    if raw.startswith("::ffff:"):
        raw = raw[7:]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False, False
    if ip.is_loopback:
        return True, True
    if isinstance(ip, ipaddress.IPv4Address) and ip in TAILSCALE_V4:
        return True, False
    if isinstance(ip, ipaddress.IPv6Address) and ip in TAILSCALE_V6:
        return True, False
    return False, False


def _stat_mtime_ns(path: Path) -> int:
    try:
        return int(path.stat().st_mtime_ns)
    except OSError:
        return 0


def _dir_latest_mtime_ns(path: Path) -> tuple[int, int]:
    try:
        st = path.stat()
        latest = int(st.st_mtime_ns)
        count = 0
        for child in path.iterdir():
            count += 1
            try:
                cm = int(child.stat().st_mtime_ns)
                if cm > latest:
                    latest = cm
            except OSError:
                pass
        return count, latest
    except OSError:
        return 0, 0


def _disk_state_signature() -> tuple[Any, ...]:
    sd = get_state_dir()
    return (
        _stat_mtime_ns(sd / "awaiting_briefs.json"),
        _stat_mtime_ns(sd / "project_pause_state.json"),
        _stat_mtime_ns(sd / "proposals.json"),
        _stat_mtime_ns(sd / "accounts.json"),
        _stat_mtime_ns(sd / "settings.json"),
        _stat_mtime_ns(sd / "manifest.json"),
        _stat_mtime_ns(sd / "trusted_devices.json"),
        _stat_mtime_ns(sd / "passkeys.json"),
        _stat_mtime_ns(sd / "watchdog-state.json"),
        _stat_mtime_ns(sd / "logs" / "agent-browser-audit.jsonl"),
        _dir_latest_mtime_ns(sd / "sessions"),
        _dir_latest_mtime_ns(sd / "starting"),
        _dir_latest_mtime_ns(sd / "usage"),
    )


def build_state_payload(force_usage_refresh: bool = False) -> dict[str, Any]:
    """Assemble full Fleet Deck dashboard payload."""
    usage = collect_all_usage(force_refresh=force_usage_refresh)
    sessions = list_sessions()
    parked = list_parked_sessions(live_sessions=sessions)
    proposals = list_proposals()
    peer_live_sessions: list[dict[str, Any]] = []
    peer_session_names: set[str] = set()
    if os.environ.get("FLEET_ISOLATED") != "1":
        for snap in (load_peer_cache() or {}).values():
            if not isinstance(snap, dict):
                continue
            for ps in snap.get("sessions") or []:
                if isinstance(ps, dict) and ps.get("name"):
                    peer_session_names.add(str(ps["name"]).strip().lower())
                    if snap.get("online"):
                        peer_live_sessions.append(ps)
    self_node_id = str(get_self_node().get("id") or "")
    reconcile_stale_briefs(
        live_sessions=sessions,
        parked_sessions=parked,
        peer_session_names=peer_session_names,
        self_node_id=self_node_id,
        persist=True,
    )
    known_live_sessions = sessions + peer_live_sessions
    raw_briefs = list_briefs()
    annotated_briefs = annotate_briefs(
        raw_briefs,
        live_sessions=known_live_sessions,
        parked_sessions=parked,
        project_pauses=load_project_pauses(),
    )
    stale_open_briefs = [b for b in annotated_briefs if b.get("status") == "open" and b.get("stale")]
    briefs = [b for b in annotated_briefs if not (b.get("status") == "open" and b.get("stale"))]
    orphans_info = annotate_sessions_with_orphans(
        sessions,
        accounts=usage["accounts"],
        passkey_enforced=has_registered_passkeys(),
    )
    watchdog_info = annotate_sessions_with_watchdog(sessions, briefs, accounts=usage["accounts"])
    program_pins_info = annotate_sessions_with_ghosts(sessions)
    sys_info = usage["system"]
    enrich_sessions_for_deck(
        sessions,
        parked,
        briefs=briefs,
        accounts=usage["accounts"],
        gpu_info=sys_info.get("gpu") if isinstance(sys_info, dict) else None,
    )
    ts_ip = sys_info.get("tailscale_ip")
    ts_dns = sys_info.get("tailscale_dns")
    https_active = bool(sys_info.get("tailscale_https_active") or (ts_dns and sys_info.get("tailscale_https_capable")))
    host_base = ts_ip or "127.0.0.1"
    if ts_dns and https_active:
        deck_url = f"https://{ts_dns}"
    else:
        deck_url = f"http://{host_base}:{DEFAULT_PORT}" if ts_ip else f"http://127.0.0.1:{DEFAULT_PORT}"
    configured_proxies: list[dict[str, Any]] = []
    for lp in get_local_proxies():
        hp = lp.get("https_port")
        lp_port = int(lp["listen_port"])
        up_port = int(lp["upstream_port"])
        up_host = str(lp.get("upstream_host") or "localhost")
        if ts_dns and https_active and hp:
            lp_url = f"https://{ts_dns}:{hp}"
        elif ts_ip and lp_port:
            lp_url = f"http://{ts_ip}:{lp_port}"
        else:
            lp_url = f"http://{up_host}:{up_port}"
        configured_proxies.append(
            {
                "id": lp["id"],
                "label": lp["label"],
                "url": lp_url,
                "listen_port": lp_port,
                "https_port": hp,
            }
        )
    return {
        "sessions": sessions,
        "parked": parked,
        "project_meta": load_project_metadata(),
        "proposals": proposals,
        "briefs": briefs,
        "stale_briefs": stale_open_briefs,
        "accounts": usage["accounts"],
        "account_identity_alerts": usage.get("account_identity_alerts") or [],
        "account_pools": usage.get("account_pools") or [],
        "browser_account": get_browser_account(),
        "browser_account_changed_at": get_browser_account_changed_at(),
        "auto_relaunch_on_boot": get_auto_relaunch_on_boot(),
        "orphan_auto_relaunch": get_orphan_auto_relaunch(),
        "chief_self_heal": get_chief_self_heal(),
        "urgent_alerts": get_urgent_alerts(),
        "unstarted_manifest_count": len(list_unstarted_manifest_sessions(live_sessions=sessions)),
        "agent_browser": agent_browser_status(log_limit=40),
        "vault": collect_vault_state(force_refresh=False),
        "push": build_push_state_payload(),
        **collect_extension_state_fields(),
        "bug_reports": get_bug_reports_payload(),
        "watchdog": watchdog_info,
        "program_pins": program_pins_info,
        "orphans": orphans_info,
        "security": {
            "passkeys": list_passkeys_public(),
            "passkey_enforced": has_registered_passkeys(),
            "trusted_devices": load_trusted_devices(),
        },
        "system": sys_info,
        "workspaces": list_workspaces(),
        "capabilities": dict(FLEET_FEATURE_CAPABILITIES),
        "models": {
            "claude": CLAUDE_MODELS,
            "codex": CODEX_MODELS,
            "agy": AGY_MODELS,
        },
        "host_links": {
            "fleet_deck": deck_url,
            "https_active": https_active,
            "tailscale_dns": ts_dns,
            "local_proxies": configured_proxies,
        },
        "updated_at": usage["updated_at"],
    }


def _active_https_dns() -> str | None:
    """Return Tailscale MagicDNS hostname for HTTPS redirects whenever Tailscale HTTPS is configured/capable."""
    cache = read_json(get_state_dir() / "usage" / "sys-cache.json", {}) or {}
    if isinstance(cache, dict) and cache.get("tailscale_dns"):
        if cache.get("tailscale_https_active") or cache.get("tailscale_https_capable"):
            return str(cache["tailscale_dns"]).strip().rstrip(".") or None
    return None


_OWNER_TS_CACHE: dict[str, Any] = {"login": None, "at": 0.0}
COOKIE_MAX_AGE_SEC = 34560000  # 400 days (browser max), auto-renewed on every visit


def _owner_tailscale_login() -> str | None:
    """Return this Mac's own Tailscale owner LoginName (persisted + cached 5 min) for local tailscale-serve trust."""
    if os.environ.get("FLEET_ISOLATED") == "1":
        return None
    now = time.time()
    if _OWNER_TS_CACHE["login"] and (now - float(_OWNER_TS_CACHE["at"])) < 300.0:
        return str(_OWNER_TS_CACHE["login"])
    persisted = get_tailscale_owner_login()
    if persisted:
        _OWNER_TS_CACHE["login"] = persisted
        _OWNER_TS_CACHE["at"] = now
        return persisted
    cache = read_json(get_state_dir() / "usage" / "sys-cache.json", {}) or {}
    if isinstance(cache, dict) and cache.get("tailscale_owner_login"):
        val = str(cache["tailscale_owner_login"]).strip().lower()
        if val:
            save_tailscale_owner_login(val)
            _OWNER_TS_CACHE["login"] = val
            _OWNER_TS_CACHE["at"] = now
            return val
    if os.path.exists(TAILSCALE_BIN):
        try:
            r = subprocess.run(
                [TAILSCALE_BIN, "status", "--json"],
                capture_output=True,
                text=True,
                timeout=2.5,
                env={**os.environ, "TAILSCALE_BE_CLI": "1"},
            )
            if r.returncode == 0 and r.stdout.strip():
                st_j = json.loads(r.stdout)
                uid = str((st_j.get("Self") or {}).get("UserID") or "")
                login = str(((st_j.get("User") or {}).get(uid) or {}).get("LoginName") or "").strip().lower()
                if login:
                    save_tailscale_owner_login(login)
                    _OWNER_TS_CACHE["login"] = login
                    _OWNER_TS_CACHE["at"] = now
                    return login
        except Exception:
            pass
    return None


def is_trusted_tailscale_owner(
    is_loopback: bool,
    headers: dict[str, str],
    owner_login: str | None = None,
) -> bool:
    """Trust `Tailscale-User-Login` ONLY from the local loopback `tailscale serve` proxy, matching this Mac's owner."""
    if not is_loopback:
        return False
    hdr_login = (headers.get("tailscale-user-login") or "").strip().lower()
    if not hdr_login:
        return False
    expected = (owner_login if owner_login is not None else _owner_tailscale_login()) or ""
    expected = expected.strip().lower()
    if not expected:
        return False
    return hmac.compare_digest(hdr_login, expected)


def _auth_cookie_header(owner_token: str, headers: dict[str, str]) -> str:
    secure_attr = "; Secure" if headers.get("x-forwarded-proto", "").lower() == "https" else ""
    return f"fleet_auth={owner_token}; Path=/; Max-Age={COOKIE_MAX_AGE_SEC}; HttpOnly; SameSite=Lax{secure_attr}"


def _tap_session_cookie_value(headers: dict[str, str]) -> str:
    raw = headers.get("cookie") or ""
    for part in raw.split(";"):
        k, _, v = part.strip().partition("=")
        if k.strip() == "fleet_tap_session":
            val = v.strip()
            return val if 16 <= len(val) <= 128 else ""
    return ""


def _tap_session_cookie_header(token: str, headers: dict[str, str], *, max_age: int = 180) -> str:
    secure_attr = "; Secure" if headers.get("x-forwarded-proto", "").lower() == "https" else ""
    return f"fleet_tap_session={token}; Path=/api; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure_attr}"


def is_effective_loopback(is_loopback: bool, headers: dict[str, str]) -> bool:
    """True only for genuine local loopback requests (not Tailscale Serve or proxied remote clients)."""
    if not is_loopback:
        return False
    if (
        headers.get("tailscale-user-login")
        or headers.get("x-forwarded-for")
        or headers.get("x-fleet-remote-client") == "1"
    ):
        return False
    return True


_SPECIES_META: dict[str, dict[str, str]] = {
    "ember": {"icon": "/avatars/ember.svg", "color": "#FF9548"},
    "cloud": {"icon": "/avatars/cloud.svg", "color": "#4AA2FF"},
    "wave": {"icon": "/avatars/wave.svg", "color": "#2B84FF"},
}


def _provider_projects_from_config() -> list[dict[str, str]]:
    """Return user-configured projects from `<state_dir>/projects.json` (empty list by default)."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for p in load_user_projects_config():
        slug = str(p.get("slug") or "").strip().lower()
        if not slug or slug in seen:
            continue
        seen.add(slug)
        out.append(
            {
                "slug": slug,
                "title": str(p.get("title") or slug.replace("-", " ").title()).strip(),
                "folder": str(p.get("folder") or "").strip(),
                "icon": str(p.get("icon") or "/icon.svg").strip(),
                "banner": str(p.get("banner") or "/icon.svg").strip(),
                "color": str(p.get("color") or "#4f82e8").strip(),
            }
        )
    return out


def _classify_provider_project(sess: dict[str, Any]) -> str:
    return classify_project_slug(
        name=str(sess.get("name") or ""),
        project=str(sess.get("project") or ""),
        cwd=str(sess.get("cwd") or ""),
        refs=sess.get("refs") if isinstance(sess.get("refs"), list) else None,
    )


def _species_for_session(sess: dict[str, Any]) -> str:
    cli = str(sess.get("cli") or "").lower()
    acc = str(sess.get("account") or "").lower()
    if not cli and acc:
        cli = account_cli(acc) or ""
    if cli == "codex" or acc == "codex":
        return "cloud"
    if cli == "agy" or acc == "agy":
        return "wave"
    return "ember"


def build_sessions_provider_payload(
    port: int = DEFAULT_PORT,
    *,
    cached_state: dict[str, Any] | None = None,
    backend: FleetBackend | None = None,
) -> dict[str, Any]:
    """Assemble the optional Sessions Provider v1 JSON contract for companion tools."""
    pmeta = backend.provider_meta(port) if backend is not None else None
    def _fetch_briefs_source(
        live: list[dict[str, Any]],
        pk: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        p_names: set[str] = set()
        if pmeta is None and os.environ.get("FLEET_ISOLATED") != "1":
            for snap in (load_peer_cache() or {}).values():
                if isinstance(snap, dict):
                    for ps in snap.get("sessions") or []:
                        if isinstance(ps, dict) and ps.get("name"):
                            p_names.add(str(ps["name"]).strip().lower())
        self_nid = str((backend.get_self_node() if backend is not None else get_self_node()).get("id") or "")
        if backend is not None:
            backend.reconcile_stale_briefs(
                live_sessions=live,
                parked_sessions=pk,
                peer_session_names=p_names,
                self_node_id=self_nid,
                persist=True,
            )
            return backend.list_briefs()
        reconcile_stale_briefs(
            live_sessions=live,
            parked_sessions=pk,
            peer_session_names=p_names,
            self_node_id=self_nid,
            persist=True,
        )
        return list_briefs()

    if isinstance(cached_state, dict) and isinstance(cached_state.get("sessions"), list):
        sessions = cached_state["sessions"]
        parked = cached_state.get("parked") or []
        seen_bids: set[str] = set()
        raw_briefs: list[dict[str, Any]] = []
        for src in (cached_state.get("briefs") or [], cached_state.get("stale_briefs") or []):
            for b in src:
                if not isinstance(b, dict):
                    continue
                bid = str(b.get("id") or "")
                if bid and bid in seen_bids:
                    continue
                if bid:
                    seen_bids.add(bid)
                raw_briefs.append(b)
    elif backend is not None:
        sessions = backend.list_sessions()
        parked = backend.list_parked_sessions(live_sessions=sessions)
        raw_briefs = _fetch_briefs_source(sessions, parked)
    else:
        sessions = list_sessions()
        parked = list_parked_sessions(live_sessions=sessions)
        raw_briefs = _fetch_briefs_source(sessions, parked)

    if pmeta is not None:
        home_url = str(pmeta.get("home_url") or f"http://127.0.0.1:{port}")
        projects_source = list(pmeta.get("project_catalog") or [])
        project_pauses = dict(pmeta.get("project_pauses") or {})
        catalog_slugs = {str(p.get("slug") or "").lower() for p in projects_source if isinstance(p, dict) and p.get("slug")}
    else:
        https_dns = _active_https_dns()
        cache = read_json(get_state_dir() / "usage" / "sys-cache.json", {}) or {}
        ts_ip = cache.get("tailscale_ip") if isinstance(cache, dict) else None
        if https_dns:
            home_url = f"https://{https_dns}"
        elif ts_ip:
            home_url = f"http://{ts_ip}:{port}"
        else:
            home_url = f"http://127.0.0.1:{port}"
        projects_source = _provider_projects_from_config()
        project_pauses = backend.load_project_pauses() if backend is not None else load_project_pauses()
        catalog_slugs = set()

    if backend is not None:
        all_briefs = backend.annotate_briefs(
            raw_briefs,
            live_sessions=sessions,
            parked_sessions=parked,
            project_pauses=project_pauses,
        )
    else:
        all_briefs = annotate_briefs(
            raw_briefs,
            live_sessions=sessions,
            parked_sessions=parked,
            project_pauses=project_pauses,
        )
    open_briefs_list = [b for b in all_briefs if b.get("status") == "open" and not b.get("stale")]
    stale_briefs_list = [b for b in all_briefs if b.get("status") == "open" and b.get("stale")]
    recent_resolved_list = [b for b in all_briefs if b.get("status") == "resolved"][:15]
    open_brief_counts: dict[str, int] = {}
    for b in open_briefs_list:
        bsess = str(b.get("session") or "")
        if bsess:
            open_brief_counts[bsess] = open_brief_counts.get(bsess, 0) + 1
    open_briefs = set(open_brief_counts.keys())

    def _classify_for_provider(sess_obj: dict[str, Any]) -> str:
        if catalog_slugs:
            cand = str(sess_obj.get("project_slug") or sess_obj.get("project") or "").strip().lower()
            if cand in catalog_slugs:
                return cand
            return cand or (projects_source[0]["slug"] if projects_source else "studio-hq")
        return _classify_provider_project(sess_obj)

    proj_titles = {p["slug"]: p["title"] for p in projects_source}
    out_sessions: list[dict[str, Any]] = []
    session_project_map: dict[str, str] = {}

    for s in sessions:
        sname = str(s["name"])
        slug = _classify_for_provider(s)
        session_project_map[sname] = slug
        species = _species_for_session(s)
        smeta = _SPECIES_META[species]
        raw_state = str(s.get("state") or "idle")
        if sname in open_briefs or s.get("pending_question") or raw_state == "blocked:dialog":
            state_word = "waiting"
        elif raw_state in ("working", "busy"):
            state_word = "working"
        else:
            state_word = raw_state
        role = str(s.get("role") or "worker")
        chat_link = f"{home_url}/?session={urllib.parse.quote(sname, safe='')}"
        out_sessions.append(
            {
                "name": sname,
                "label": f"{proj_titles.get(slug, slug)} · {role}",
                "cli": str(s.get("cli") or "claude"),
                "species": species,
                "project": slug,
                "role": role,
                "state": state_word,
                "activity_summary": str(s.get("activity_summary") or s.get("last_snippet") or ""),
                "paused": bool(s.get("paused", False)),
                "has_brief": sname in open_briefs,
                "open_brief_count": open_brief_counts.get(sname, 0),
                "last_activity_at": s.get("last_activity_at") or s.get("last_active_at"),
                "icon": smeta["icon"],
                "color": smeta["color"],
                "link": chat_link,
                "chat_url": chat_link,
            }
        )

    for p in parked:
        pname = str(p.get("name") or "")
        if not pname:
            continue
        slug = _classify_for_provider(p)
        session_project_map.setdefault(pname, slug)
        species = _species_for_session(p)
        smeta = _SPECIES_META[species]
        role = str(p.get("role") or "worker")
        chat_link = f"{home_url}/?session={urllib.parse.quote(pname, safe='')}"
        out_sessions.append(
            {
                "name": pname,
                "label": f"{proj_titles.get(slug, slug)} · {role} (parked)",
                "cli": str(p.get("cli") or "claude"),
                "species": species,
                "project": slug,
                "role": role,
                "state": "parked",
                "paused": bool(p.get("paused", False)),
                "has_brief": pname in open_briefs,
                "open_brief_count": open_brief_counts.get(pname, 0),
                "last_activity_at": p.get("parked_at"),
                "icon": smeta["icon"],
                "color": smeta["color"],
                "link": chat_link,
                "chat_url": chat_link,
            }
        )

    def _shape_brief(b: dict[str, Any]) -> dict[str, Any]:
        bsess = str(b.get("session") or "unknown")
        norm_choices, norm_options = normalize_choices(b.get("choices"), b.get("options"))
        norm_refs = normalize_refs(b.get("refs"))
        stored_slug = str(b.get("project_slug") or "").strip()
        if stored_slug and stored_slug not in ("channel", "general"):
            pslug = stored_slug
        else:
            pslug = session_project_map.get(bsess) or _classify_for_provider(
                {"name": bsess, "project": str(b.get("project") or ""), "cwd": "", "refs": norm_refs}
            )
        shaped = {
            "id": str(b.get("id") or ""),
            "session": bsess,
            "project": str(b.get("project") or ""),
            "project_slug": pslug,
            "kind": normalize_brief_kind(b.get("kind"), strict=False, title=b.get("title")),
            "passkey_required": bool(b.get("passkey_required", False)),
            "title": _scrub_deck_text(b.get("title") or ""),
            "summary": _scrub_deck_text(b.get("summary") or ""),
            "refs": norm_refs,
            "options": norm_options,
            "choices": norm_choices,
            "status": str(b.get("status") or "open"),
            "session_state": str(b.get("session_state") or "gone"),
            "project_paused": bool(b.get("project_paused", False)),
            "stale": bool(b.get("stale", False)),
            "stale_reason": str(b.get("stale_reason") or ""),
            "created_at": b.get("created_at"),
            "updated_at": b.get("updated_at"),
            "resolved_at": b.get("resolved_at"),
            "superseded_at": b.get("superseded_at"),
            "superseded_reason": str(b.get("superseded_reason") or ""),
            "answer": _scrub_deck_text(b.get("answer") or ""),
            "chosen_option": str(b.get("chosen_option") or ""),
            "resolution_note": _scrub_deck_text(b.get("resolution_note") or ""),
            "resolved_by": str(b.get("resolved_by") or ""),
            "session_link": f"{home_url}/?session={urllib.parse.quote(bsess, safe='')}",
        }
        if pmeta is not None and b.get("po_link"):
            shaped["po_link"] = str(b["po_link"])
        return shaped

    out_projects: list[dict[str, Any]] = []
    seen_project_slugs: set[str] = set()
    for p in projects_source:
        pslug = p["slug"]
        seen_project_slugs.add(pslug)
        pr = project_pauses.get(pslug) or {}
        is_paused = bool(pr.get("paused", False))
        out_projects.append(
            {
                **p,
                "paused": is_paused,
                "paused_at": pr.get("paused_at") if is_paused else None,
                "paused_reason": str(pr.get("paused_reason") or "") if is_paused else "",
                "paused_by": str(pr.get("paused_by") or "") if is_paused else "",
            }
        )
    # Also surface any extra paused project slugs so external clients see paused status
    for extra_slug, pr in sorted(project_pauses.items()):
        if extra_slug in seen_project_slugs or not pr.get("paused"):
            continue
        seen_project_slugs.add(extra_slug)
        folder_guess = extra_slug if re.match(r"^\d{2}-", extra_slug) else ""
        out_projects.append(
            {
                "slug": extra_slug,
                "title": extra_slug.replace("-", " ").title(),
                "folder": folder_guess,
                "paused": True,
                "paused_at": pr.get("paused_at"),
                "paused_reason": str(pr.get("paused_reason") or ""),
                "paused_by": str(pr.get("paused_by") or ""),
                "icon": "/icon.svg",
                "banner": "/icon.svg",
                "color": "#4f82e8",
            }
        )
    # Surface any dynamically observed session project slugs when no static catalog was configured
    if pmeta is None:
        for s_item in out_sessions:
            pslug = str(s_item.get("project") or "").strip().lower()
            if not pslug or pslug in seen_project_slugs:
                continue
            seen_project_slugs.add(pslug)
            pr = project_pauses.get(pslug) or {}
            is_paused = bool(pr.get("paused", False))
            out_projects.append(
                {
                    "slug": pslug,
                    "title": pslug.replace("-", " ").title(),
                    "folder": "",
                    "paused": is_paused,
                    "paused_at": pr.get("paused_at") if is_paused else None,
                    "paused_reason": str(pr.get("paused_reason") or "") if is_paused else "",
                    "paused_by": str(pr.get("paused_by") or "") if is_paused else "",
                    "icon": "/icon.svg",
                    "banner": "/icon.svg",
                    "color": "#4f82e8",
                }
            )

    return {
        "provider": {
            "name": "Fleet",
            "home": home_url,
            "tab_url": f"{home_url}/?embed=1",
        },
        "capabilities": {
            "version": 1,
            "events": "/api/sessions-provider/events",
            "briefs": "/api/briefs",
            "brief_resolve": "/api/briefs/{id}/resolve",
            "session_send": "/api/sessions/{name}/send",
            "session_pause": "/api/sessions/{name}/pause",
            "session_detail": "/api/sessions/{name}/detail",
            "session_handoff": "/api/sessions/{name}/handoff",
            "webauthn_assert_options": "/api/webauthn/assert/options",
            "webauthn_assert_verify": "/api/webauthn/assert/verify",
            **FLEET_FEATURE_CAPABILITIES,
        },
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "projects": out_projects,
        "sessions": out_sessions,
        "briefs": [_shape_brief(b) for b in open_briefs_list],
        "stale_briefs": [_shape_brief(b) for b in stale_briefs_list],
        "recent_resolved_briefs": [_shape_brief(b) for b in recent_resolved_list],
    }


def check_request_auth(headers: dict[str, str], is_loopback: bool, owner_token: str) -> bool:
    """Return True if request is from loopback or carries valid owner Bearer token / cookie."""
    if is_loopback:
        return True
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        cand = auth[7:].strip()
        if hmac.compare_digest(cand, owner_token):
            return True
    raw_cookie = headers.get("cookie", "")
    if raw_cookie:
        c = cookies.SimpleCookie()
        try:
            c.load(raw_cookie)
            m = c.get("fleet_auth")
            if m and hmac.compare_digest(m.value, owner_token):
                return True
        except Exception:
            pass
    return False


def deck_version() -> str:
    """Names the Deck's files as they are now, so a Deck that stayed open through an update can tell (web/lib/version.js)."""
    version = hashlib.sha256()
    for path in sorted(WEB_DIR.rglob("*")):
        if path.suffix in (".html", ".css", ".js") and path.is_file():
            version.update(path.name.encode() + b"\0" + path.read_bytes())
    return version.hexdigest()[:16]


def _filled_page(name: str, **markers: str) -> str:
    """A page from web/ with each {{marker}} filled. Values must already be safe to put in HTML."""
    page = (WEB_DIR / name).read_text(encoding="utf-8")
    for marker, value in markers.items():
        page = page.replace("{{" + marker + "}}", value)
    return page


def _login_screen_html(error: str = "") -> str:
    """Sign-in. `error` is "" at first, "code" (the code was wrong) or "device" (it could not be confirmed)."""
    return _filled_page("signin.html", error=error if error in ("code", "device") else "")


def _pair_page_html(pair_url: str, qr_svg: str, tailscale_ip: str | None) -> str:
    return _filled_page(
        "pair.html", qr=qr_svg, link=html.escape(pair_url, quote=True), warning="" if tailscale_ip else "network"
    )


def _waiting_page_html(device: dict[str, Any]) -> str:
    """A device on the private network that nobody has let in yet, by the name Settings lists it under. Never its id."""
    name = str(device.get("host_name") or device.get("computed_name") or "").strip()
    return _filled_page("waiting.html", device=html.escape(name))


# What these pages need before anyone is signed in: exactly these, nothing private in any of them.
_SIGN_IN_ASSETS = {
    **{f"/ds/{name}.css": "text/css; charset=utf-8" for name in ("tokens", "base", "parts", "shell")},
    **{f"/fonts/{name}.woff2": "font/woff2" for name in (
        "instrument-sans-var", "instrument-sans-var-latin-ext", "instrument-sans-var-symbols",
        "bricolage-grotesque-var", "geist-mono-var-latin",
    )},
}


_DEMO_FORBIDDEN_PORTS = {7399, 7401, 7780, 7453, 7380}


def _assert_demo_loopback_bind(host: str, port: int) -> str:
    clean_host = (host or "127.0.0.1").strip()
    if clean_host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError(f"Demo Fleet must bind loopback only (127.0.0.1 / ::1 / localhost), refused host={clean_host!r}")
    if int(port) in _DEMO_FORBIDDEN_PORTS:
        raise ValueError(f"Demo Fleet refuses live service port {port}")
    return "127.0.0.1" if clean_host == "localhost" else clean_host


def _resolve_tailscale_bind_ip() -> str | None:
    """Return this Mac's current Tailscale address (100.64.0.0/10 or fd7a:115c:a1e0::/48), or None if Tailscale is down.

    Never returns 0.0.0.0, ::, loopback, or LAN addresses.
    """
    try:
        st = tailscale_localapi_get("/localapi/v0/status", timeout=1.5)
        if isinstance(st, dict):
            backend_state = str(st.get("BackendState") or "").strip()
            if backend_state and backend_state != "Running":
                return None
            self_node = st.get("Self")
            ips = (self_node.get("TailscaleIPs") or []) if isinstance(self_node, dict) else []
            v4 = [str(ip).strip() for ip in ips if is_tailscale_ipv4(str(ip))]
            if v4:
                return v4[0]
            v6 = [str(ip).strip() for ip in ips if is_tailscale_ip(str(ip).strip())]
            if v6:
                return v6[0]
    except Exception:
        pass
    if os.path.exists(TAILSCALE_BIN):
        try:
            r = subprocess.run(
                [TAILSCALE_BIN, "ip", "-4"],
                capture_output=True,
                text=True,
                timeout=2.0,
                env={**os.environ, "TAILSCALE_BE_CLI": "1"},
            )
            if r.returncode == 0 and r.stdout.strip():
                cand = r.stdout.strip().splitlines()[0].strip()
                if is_tailscale_ipv4(cand):
                    return cand
        except Exception:
            pass
    return None


_ACTIVE_STATE_WORKERS_LOCK = threading.Lock()
_ACTIVE_STATE_WORKERS: set[subprocess.Popen[Any]] = set()


def _stop_worker_proc(proc: subprocess.Popen[Any] | None, *, timeout: float = 2.0) -> None:
    """Stop an external `fleetd.state_worker` subprocess cleanly (`terminate` -> `wait` -> `kill`)."""
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    pass
    except OSError:
        pass
    with _ACTIVE_STATE_WORKERS_LOCK:
        _ACTIVE_STATE_WORKERS.discard(proc)


def _stop_all_state_workers() -> None:
    with _ACTIVE_STATE_WORKERS_LOCK:
        procs = list(_ACTIVE_STATE_WORKERS)
    for proc in procs:
        _stop_worker_proc(proc)


atexit.register(_stop_all_state_workers)

_UI_OWNER_RESOLVE_SOURCES = frozenset({"fleet-deck", "deck", "phone", "po", "po-inbox", "inbox"})


class FleetHTTPServer:
    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        *,
        backend: FleetBackend | None = None,
        demo_mode: bool = False,
        bind_tailscale_peers: bool | None = None,
        tailscale_ip_fn: Any = None,
        tailscale_retry_sec: float = 5.0,
    ) -> None:
        self.backend: FleetBackend = backend if backend is not None else LiveBackend()
        self.demo_mode: bool = bool(demo_mode or getattr(self.backend, "is_demo", False))
        clean_host = (host or "").strip()
        if clean_host in ("", "0.0.0.0", "::", "[::]"):
            raise ValueError(
                "Wildcard bind (0.0.0.0 / ::) is disallowed; bind 127.0.0.1 and enable bind_tailscale_peers for multi-Mac sync."
            )
        if self.demo_mode:
            host = _assert_demo_loopback_bind(clean_host, port)
            self.owner_token = f"demo-{secrets.token_urlsafe(18)}"
            self.peer_token = f"demo-peer-{secrets.token_urlsafe(18)}"
        else:
            host = clean_host
            self.owner_token = get_or_create_auth_token()
            self.peer_token = get_peer_token()
        self.host = host
        self.port = port
        self._bound_port: int = port
        self.bind_tailscale_peers: bool = (
            False
            if self.demo_mode
            else (bool(bind_tailscale_peers) if bind_tailscale_peers is not None else get_bind_tailscale_peers())
        )
        self._tailscale_ip_fn: Any = tailscale_ip_fn
        self._tailscale_retry_sec: float = max(0.05, float(tailscale_retry_sec))
        self._tailscale_server: asyncio.AbstractServer | None = None
        self._tailscale_bound_ip: str | None = None
        self._tailscale_bind_task: asyncio.Task[Any] | None = None
        self._seq = 0
        self._cond = asyncio.Condition()
        self._loop: asyncio.AbstractEventLoop | None = None
        self.server: asyncio.AbstractServer | None = None
        self.deck_version = deck_version()
        self._local_state: dict[str, Any] | None = None
        self._cached_state: dict[str, Any] | None = None
        self._cached_state_bytes: bytes | None = None
        self._cached_deck_bytes: bytes | None = None
        self._cached_state_sig: str = ""
        self._cached_state_at: float = 0.0
        self._peer_snapshots: dict[str, dict[str, Any]] = {}
        self._refresh_event: asyncio.Event | None = None
        self._state_task: asyncio.Task[Any] | None = None
        self._peer_task: asyncio.Task[Any] | None = None
        self._sweeper_task: asyncio.Task[Any] | None = None
        self._watchdog_task: asyncio.Task[Any] | None = None
        self._bug_watcher_task: asyncio.Task[Any] | None = None
        self._boot_relaunch_task: asyncio.Task[Any] | None = None
        self._worker_proc: subprocess.Popen[Any] | None = None
        self._closing: bool = False
        self._io_executor: concurrent.futures.ThreadPoolExecutor | None = None
        self._close_drain_timeout_sec: float = 10.0
        self._inflight_io_lock = threading.Lock()
        self._inflight_io_empty = threading.Condition(self._inflight_io_lock)
        self._inflight_io: dict[int, tuple[str, float]] = {}
        self._inflight_io_seq: int = 0
        self._client_tasks: set[asyncio.Task[Any]] = set()
        self._extra_tasks: set[asyncio.Task[Any]] = set()
        self._use_external_worker: bool = False
        self._snapshot_mtime_ns: int = 0
        self._last_patch_at: float = 0.0
        self._peer_whois_fn: Any = None
        self._allow_loopback_peer_auth: bool = False
        self._tap_unlocks: dict[tuple[str, str], list[tuple[str, float]]] = {}
        self._reg_challenge_stepped_up: dict[str, tuple[float, bool]] = {}
        self._one_tap_cache: dict[str, Any] = {"available": False, "count": 0, "requests": []}
        self._one_tap_cache_at: float = 0.0
        self._one_tap_refresh_task: asyncio.Task[dict[str, Any]] | None = None
        self._deck_one_tap_bytes_cache: dict[tuple[str, str], bytes] = {}
        self._deck_one_tap_cache_base_sig: str = ""

    def _ensure_io_executor(self) -> concurrent.futures.ThreadPoolExecutor:
        if self._io_executor is None:
            self._io_executor = concurrent.futures.ThreadPoolExecutor(
                max_workers=min(32, (os.cpu_count() or 1) + 4),
                thread_name_prefix="fleetd-io",
            )
        return self._io_executor

    @staticmethod
    def _callable_label(fn: Any) -> str:
        target = fn.func if isinstance(fn, functools.partial) else fn
        return str(getattr(target, "__qualname__", None) or getattr(target, "__name__", None) or repr(target))

    async def _to_thread(self, fn: Any, /, *args: Any, **kwargs: Any) -> Any:
        """Run blocking work on this server's own executor so `close()` can join every worker thread."""
        if self._closing:
            raise asyncio.CancelledError("FleetHTTPServer is closing")
        ex = self._ensure_io_executor()
        loop = asyncio.get_running_loop()
        fn_label = self._callable_label(fn)
        with self._inflight_io_lock:
            self._inflight_io_seq += 1
            cid = self._inflight_io_seq
            self._inflight_io[cid] = (fn_label, time.monotonic())
        started_flag = False

        def _release_cid() -> None:
            with self._inflight_io_empty:
                if cid in self._inflight_io:
                    self._inflight_io.pop(cid, None)
                    if not self._inflight_io:
                        self._inflight_io_empty.notify_all()

        def _tracked() -> Any:
            nonlocal started_flag
            started_flag = True
            if self._closing:
                _release_cid()
                raise asyncio.CancelledError("FleetHTTPServer is closing")
            with self._inflight_io_lock:
                self._inflight_io[cid] = (fn_label, time.monotonic())
            try:
                return fn(*args, **kwargs)
            finally:
                _release_cid()

        try:
            fut = loop.run_in_executor(ex, _tracked)
        except RuntimeError as exc:
            _release_cid()
            if self._closing:
                raise asyncio.CancelledError("FleetHTTPServer executor closed") from exc
            raise

        def _on_fut_done(_f: asyncio.Future[Any]) -> None:
            if not started_flag:
                _release_cid()

        fut.add_done_callback(_on_fut_done)
        return await fut

    def _drain_io_executor(self, ex: concurrent.futures.ThreadPoolExecutor, timeout_sec: float) -> list[tuple[str, float]]:
        """Stop queuing new work, wait up to `timeout_sec` for active calls, log any stuck calls to stderr."""
        ex.shutdown(wait=False, cancel_futures=True)
        bound = max(0.0, float(timeout_sec))
        deadline = time.monotonic() + bound
        stuck: list[tuple[str, float]] = []
        with self._inflight_io_empty:
            while self._inflight_io:
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    now_m = time.monotonic()
                    stuck = [(name, max(0.0, now_m - started)) for name, started in self._inflight_io.values()]
                    break
                self._inflight_io_empty.wait(timeout=rem)
        if not stuck:
            ex.shutdown(wait=True, cancel_futures=True)
        else:
            desc = ", ".join(f"{name} ({dt:.2f}s)" for name, dt in stuck)
            print(
                f"[fleetd] close() drain timeout after {bound:.2f}s; still running ({len(stuck)}): {desc}",
                file=sys.stderr,
                flush=True,
            )
        return stuck

    def _track_task(self, task: asyncio.Task[Any]) -> asyncio.Task[Any]:
        self._extra_tasks.add(task)
        task.add_done_callback(self._extra_tasks.discard)
        return task

    async def _accept_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._closing:
            try:
                writer.close()
            except Exception:
                pass
            return
        cur = asyncio.current_task()
        if cur is not None:
            self._client_tasks.add(cur)
        try:
            await self.handle_client(reader, writer)
        finally:
            if cur is not None:
                self._client_tasks.discard(cur)

    def _prune_tap_unlocks(self) -> None:
        now = time.time()
        dead_keys: list[tuple[str, str]] = []
        for k, entries in self._tap_unlocks.items():
            alive = [(tok, exp) for tok, exp in entries if exp > now]
            if alive:
                self._tap_unlocks[k] = alive
            else:
                dead_keys.append(k)
        for k in dead_keys:
            self._tap_unlocks.pop(k, None)

    def _tap_caller_binding(
        self,
        headers: dict[str, str],
        ts_device: dict[str, Any] | None,
        eff_loopback: bool,
    ) -> str:
        if eff_loopback:
            return "local"
        if isinstance(ts_device, dict) and ts_device.get("stable_id"):
            return f"ts:{str(ts_device['stable_id']).strip()}"
        ts_login = (headers.get("tailscale-user-login") or "").strip().lower()
        xff = (headers.get("x-forwarded-for") or "").split(",")[0].strip()
        if ts_login:
            return f"ts-login:{ts_login}:{xff}"
        ck = headers.get("cookie") or ""
        return f"cookie:{hashlib.sha256(ck.encode('utf-8')).hexdigest()[:16]}"

    def _record_tap_unlock(self, tap_id: str, caller_binding: str, token: str, expires_at: float) -> None:
        self._prune_tap_unlocks()
        key = (tap_id, caller_binding)
        entries = [(t, e) for t, e in self._tap_unlocks.get(key, []) if not hmac.compare_digest(t, token)]
        entries.append((token, expires_at))
        if len(entries) > 8:
            entries = entries[-8:]
        self._tap_unlocks[key] = entries

    def _is_tap_unlocked(self, tap_id: str, caller_binding: str, tap_cookie_tok: str) -> bool:
        """True ONLY when this exact browser session holds a live HttpOnly tap cookie unlocked via WebAuthn."""
        if not tap_cookie_tok:
            return False
        self._prune_tap_unlocks()
        now = time.time()
        for tok, exp in self._tap_unlocks.get((tap_id, caller_binding), []):
            if exp > now and hmac.compare_digest(tok, tap_cookie_tok):
                return True
        return False

    def _revoke_tap_unlocks(self, tap_id: str) -> None:
        for k in [key for key in self._tap_unlocks if key[0] == tap_id]:
            self._tap_unlocks.pop(k, None)

    def _get_one_tap_summary(self, *, force: bool = False) -> dict[str, Any]:
        now = time.time()
        if not force and self._one_tap_cache_at > 0.0 and (now - self._one_tap_cache_at) < 1.5:
            return self._one_tap_cache
        try:
            raw = self.backend.tap_pending(self.owner_token)
        except Exception:
            raw = {"available": False, "count": 0, "next": None, "requests": []}
        cleaned = _sanitize_one_tap_state(raw)
        self._one_tap_cache = cleaned
        self._one_tap_cache_at = now
        return cleaned

    async def _get_one_tap_summary_async(self, *, force: bool = False) -> dict[str, Any]:
        """Singleflight async cache lookup: 0 thread hops on cache hit, 1 shared poll across all SSE clients."""
        now = time.time()
        if not force and self._one_tap_cache_at > 0.0 and (now - self._one_tap_cache_at) < 1.5:
            return self._one_tap_cache
        if not force and self._one_tap_refresh_task is not None and not self._one_tap_refresh_task.done():
            return await self._one_tap_refresh_task
        task = self._track_task(asyncio.create_task(self._to_thread(self._get_one_tap_summary, force=force)))
        if not force:
            self._one_tap_refresh_task = task
        try:
            return await task
        finally:
            if self._one_tap_refresh_task is task:
                self._one_tap_refresh_task = None

    def _annotate_one_tap_for_caller(
        self,
        raw_one_tap: dict[str, Any],
        caller_binding: str,
        tap_cookie_tok: str,
    ) -> dict[str, Any]:
        raw_reqs = raw_one_tap.get("requests") or []
        if not raw_reqs:
            return {
                "available": bool(raw_one_tap.get("available", False)),
                "count": 0,
                "requests": [],
            }
        reqs = [
            {**r, "unlocked": self._is_tap_unlocked(str(r["id"]), caller_binding, tap_cookie_tok)}
            for r in raw_reqs
            if isinstance(r, dict) and r.get("id")
        ]
        return {
            "available": bool(raw_one_tap.get("available", False)),
            "count": len(reqs),
            "requests": reqs,
        }

    def _one_tap_sig(self, ot_ann: dict[str, Any]) -> str:
        reqs = ot_ann.get("requests") or []
        avail = 1 if ot_ann.get("available") else 0
        if not reqs:
            return f"{avail}:0"
        sig_items = [
            (r["id"], r["who"], r["why"], r["expires"], r["taps"], bool(r.get("unlocked")))
            for r in reqs
        ]
        return f"{avail}:{len(reqs)}:" + hashlib.sha256(json.dumps(sig_items).encode("utf-8")).hexdigest()[:16]

    def _splice_one_tap_into_deck_bytes(
        self,
        base_bytes: bytes,
        base_sig: str,
        ot_ann: dict[str, Any],
        ot_sig: str,
    ) -> bytes:
        """Splice `one_tap` into cached Deck JSON bytes with ZERO full-state json.loads/json.dumps."""
        if base_sig != self._deck_one_tap_cache_base_sig:
            self._deck_one_tap_bytes_cache.clear()
            self._deck_one_tap_cache_base_sig = base_sig
        cache_key = (base_sig, ot_sig)
        cached = self._deck_one_tap_bytes_cache.get(cache_key)
        if cached is not None:
            return cached
        ot_bytes = json.dumps(ot_ann).encode("utf-8")
        if base_bytes == b"{}":
            out = b'{"one_tap": ' + ot_bytes + b"}"
        elif base_bytes.endswith(b"}"):
            out = base_bytes[:-1] + b', "one_tap": ' + ot_bytes + b"}"
        else:
            deck_obj = json.loads(base_bytes.decode("utf-8"))
            deck_obj["one_tap"] = ot_ann
            out = json.dumps(deck_obj).encode("utf-8")
        if len(self._deck_one_tap_bytes_cache) >= 16:
            self._deck_one_tap_bytes_cache.clear()
        self._deck_one_tap_bytes_cache[cache_key] = out
        return out

    def _touch_worker_bump(self) -> None:
        if self._closing:
            return
        try:
            bp = get_state_dir() / "state-bump"
            bp.write_text(f"{time.time():.6f}\n", encoding="utf-8")
        except OSError:
            pass

    def _spawn_state_worker(self) -> None:
        """Start the out-of-process `nice 10` state/watchdog worker if not already running."""
        if self._closing:
            return
        if self._worker_proc is not None and self._worker_proc.poll() is None:
            return
        parent_pid = str(os.getpid())
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        env["FLEET_STATE_DIR"] = str(get_state_dir())
        env["FLEET_PARENT_PID"] = parent_pid
        try:
            proc = subprocess.Popen(
                [sys.executable, "-m", "fleetd.state_worker", "--parent-pid", parent_pid],
                cwd=str(REPO_ROOT),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self._worker_proc = proc
            with _ACTIVE_STATE_WORKERS_LOCK:
                _ACTIVE_STATE_WORKERS.add(proc)
        except Exception:
            self._worker_proc = None

    def _stop_state_worker(self, *, timeout: float = 2.0) -> None:
        """Terminate, wait, and kill this server's external `fleetd.state_worker`."""
        proc = self._worker_proc
        self._worker_proc = None
        _stop_worker_proc(proc, timeout=timeout)

    def _reannotate_federated_briefs(self, merged: dict[str, Any]) -> None:
        """Re-annotate briefs against merged local + online peer sessions so peer briefs never look gone."""
        if self.demo_mode or not isinstance(merged, dict):
            return
        if not any(isinstance(v, dict) and v.get("online") and v.get("sessions") for v in (self._peer_snapshots or {}).values()):
            return
        combined: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for bucket in (merged.get("briefs"), merged.get("stale_briefs")):
            if not isinstance(bucket, list):
                continue
            for b in bucket:
                if not isinstance(b, dict):
                    continue
                bid = str(b.get("id") or "")
                if bid and bid in seen_ids:
                    continue
                if bid:
                    seen_ids.add(bid)
                combined.append(b)
        if not combined:
            return
        sessions = merged.get("sessions") if isinstance(merged.get("sessions"), list) else []
        parked = merged.get("parked") if isinstance(merged.get("parked"), list) else []
        annotated = self.backend.annotate_briefs(
            combined,
            live_sessions=sessions,
            parked_sessions=parked,
            project_pauses=self.backend.load_project_pauses(),
        )
        merged["stale_briefs"] = [b for b in annotated if b.get("status") == "open" and b.get("stale")]
        merged["briefs"] = [b for b in annotated if not (b.get("status") == "open" and b.get("stale"))]

    def _load_snapshot_from_disk(self) -> bool:
        """Load `state-snapshot.json` written by `fleetd.state_worker` into memory if newer (sub-ms)."""
        sp = get_state_dir() / "state-snapshot.json"
        m_ns = _stat_mtime_ns(sp)
        if m_ns <= 0 or m_ns == self._snapshot_mtime_ns:
            return False
        try:
            raw = sp.read_bytes()
            if not raw:
                return False
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                return False
            built_started_at = float(parsed.get("built_started_at") or parsed.get("updated_at") or 0.0)
            if self._last_patch_at > 0.0 and built_started_at < self._last_patch_at:
                # Stale worker snapshot started before a newer in-memory mutation patch — skip and request rebuild.
                self._snapshot_mtime_ns = m_ns
                self._touch_worker_bump()
                return False
            self._local_state = parsed
            merged = merge_federated_state(parsed, self._peer_snapshots)
            merged["deck_version"] = self.deck_version
            self._reannotate_federated_briefs(merged)
            deck_merged = sanitize_deck_state_payload(merged)
            deck_merged.pop("one_tap", None)
            self._cached_state = merged
            self._cached_state_bytes = json.dumps(merged).encode("utf-8")
            self._cached_deck_bytes = json.dumps(deck_merged).encode("utf-8")
            self._cached_state_sig = self._compute_state_sig(deck_merged)
            self._deck_one_tap_bytes_cache.clear()
            self._deck_one_tap_cache_base_sig = self._cached_state_sig
            self._cached_state_at = time.time()
            self._snapshot_mtime_ns = m_ns
            return True
        except Exception:
            return False

    def _compute_state_sig(self, merged: dict[str, Any]) -> str:
        sig_obj: dict[str, Any] = {
            k: v for k, v in merged.items() if k not in ("updated_at", "built_started_at")
        }
        if isinstance(sig_obj.get("nodes"), list):
            sig_obj["nodes"] = [
                {nk: nv for nk, nv in n.items() if nk not in ("last_seen_at", "checked_at")}
                if isinstance(n, dict)
                else n
                for n in sig_obj["nodes"]
            ]
        if isinstance(sig_obj.get("sessions"), list):
            sig_obj["sessions"] = [
                {sk: sv for sk, sv in s.items() if sk != "idle_seconds"}
                if isinstance(s, dict)
                else s
                for s in sig_obj["sessions"]
            ]
        if isinstance(sig_obj.get("accounts"), list):
            sig_obj["accounts"] = [
                {
                    ak: av
                    for ak, av in a.items()
                    if ak not in ("login_expires_in_sec", "login_expires_text", "five_hour_reset_in_sec", "seven_day_reset_in_sec", "cached_at")
                }
                if isinstance(a, dict)
                else a
                for a in sig_obj["accounts"]
            ]
        if isinstance(sig_obj.get("vault"), dict):
            sig_obj["vault"] = {vk: vv for vk, vv in sig_obj["vault"].items() if vk != "updated_at"}
        if isinstance(sig_obj.get("program_pins"), dict):
            sig_obj["program_pins"] = {
                pk: pv for pk, pv in sig_obj["program_pins"].items() if pk not in ("updated_at", "elapsed_ms")
            }
        if isinstance(sig_obj.get("orphans"), dict):
            sig_obj["orphans"] = {
                ok: ov for ok, ov in sig_obj["orphans"].items() if ok not in ("updated_at", "elapsed_ms")
            }
        if isinstance(sig_obj.get("one_tap"), dict):
            ot = sig_obj["one_tap"]
            sig_obj["one_tap"] = {
                "available": bool(ot.get("available", False)),
                "count": int(ot.get("count") or 0),
                "requests": [
                    {rk: rv for rk, rv in r.items() if rk != "unlocked"}
                    for r in (ot.get("requests") or [])
                    if isinstance(r, dict)
                ],
            }
        if isinstance(sig_obj.get("push"), dict):
            pu = sig_obj["push"]
            lt = pu.get("last_test") if isinstance(pu.get("last_test"), dict) else {}
            sig_obj["push"] = {
                "configured": bool(pu.get("configured")),
                "proven": bool(pu.get("proven")),
                "all_proven": bool(pu.get("all_proven")),
                "proven_count": int(pu.get("proven_count") or 0),
                "summary": pu.get("summary"),
                "status": pu.get("status"),
                "subject_is_placeholder": bool(pu.get("subject_is_placeholder")),
                "subscription_count": int(pu.get("subscription_count") or 0),
                "subscriptions": [
                    (s.get("id"), s.get("label"), bool(s.get("proven")), s.get("last_opened_at"))
                    for s in (pu.get("subscriptions") or [])
                    if isinstance(s, dict)
                ],
                "last_opened_at": pu.get("last_opened_at"),
                "last_test": (
                    lt.get("id"),
                    lt.get("subscription_id"),
                    lt.get("state"),
                    lt.get("sent_at"),
                    lt.get("opened_at"),
                    lt.get("error_code"),
                ),
            }
        return hashlib.sha256(json.dumps(sig_obj, sort_keys=True).encode("utf-8")).hexdigest()

    def _store_state_snapshot(self, payload: dict[str, Any], *, is_patch: bool = False) -> bytes:
        if is_patch:
            self._last_patch_at = max(self._last_patch_at, float(payload.get("updated_at") or time.time()))
        self._local_state = payload
        merged = payload if self.demo_mode else merge_federated_state(payload, self._peer_snapshots)
        merged["deck_version"] = self.deck_version
        self._reannotate_federated_briefs(merged)
        deck_merged = sanitize_deck_state_payload(merged, preserve_demo_links=self.demo_mode)
        if not self.demo_mode:
            deck_merged.pop("one_tap", None)
        raw = json.dumps(merged).encode("utf-8")
        deck_raw = json.dumps(deck_merged).encode("utf-8")
        if self.demo_mode:
            raw = self.backend.guard_response_bytes("/api/state", raw)
            deck_raw = self.backend.guard_response_bytes("/api/state", deck_raw)
        self._cached_state = merged
        self._cached_state_bytes = raw
        self._cached_deck_bytes = deck_raw
        self._cached_state_sig = self._compute_state_sig(deck_merged)
        self._deck_one_tap_bytes_cache.clear()
        self._deck_one_tap_cache_base_sig = self._cached_state_sig
        self._cached_state_at = time.time()
        return deck_raw

    def _remerge_cached_state(self) -> None:
        if isinstance(self._local_state, dict):
            merged = merge_federated_state(self._local_state, self._peer_snapshots)
            merged["deck_version"] = self.deck_version
            self._reannotate_federated_briefs(merged)
            deck_merged = sanitize_deck_state_payload(merged)
            deck_merged.pop("one_tap", None)
            self._cached_state = merged
            self._cached_state_bytes = json.dumps(merged).encode("utf-8")
            self._cached_deck_bytes = json.dumps(deck_merged).encode("utf-8")
            self._cached_state_sig = self._compute_state_sig(deck_merged)
            self._deck_one_tap_bytes_cache.clear()
            self._deck_one_tap_cache_base_sig = self._cached_state_sig
            self._cached_state_at = time.time()

    async def _poll_peers_once(self) -> bool:
        """Poll all enabled peers in parallel with strict 1.5s timeout; never blocks Hub `/api/state`."""
        peers = list_peers(enabled_only=True)
        if not peers:
            if self._peer_snapshots:
                self._peer_snapshots = {}
                save_peer_cache({})
                self._remerge_cached_state()
                return True
            return False

        prev_map = dict(self._peer_snapshots)
        results = await asyncio.gather(
            *(self._to_thread(fetch_peer_snapshot, p, timeout=1.5, previous=prev_map.get(str(p["id"]))) for p in peers),
            return_exceptions=True,
        )
        next_map: dict[str, dict[str, Any]] = {}
        for p, res in zip(peers, results):
            pid = str(p["id"])
            if isinstance(res, dict):
                next_map[pid] = res
            else:
                next_map[pid] = {
                    "id": pid,
                    "label": str(p.get("label") or pid),
                    "base_url": p.get("base_url"),
                    "gpu_label": str(p.get("gpu_label") or ""),
                    "online": False,
                    "latency_ms": None,
                    "last_seen_at": (prev_map.get(pid) or {}).get("last_seen_at"),
                    "checked_at": time.time(),
                    "error": str(res),
                    "sessions": [],
                    "system": (prev_map.get(pid) or {}).get("system") or {},
                }

        def _sig(m: dict[str, dict[str, Any]]) -> str:
            slim = {}
            for k, v in sorted(m.items()):
                slim[k] = {
                    "online": v.get("online"),
                    "error": v.get("error"),
                    "sessions": [
                        (s.get("name"), s.get("state"), s.get("account"), s.get("last_snippet"))
                        for s in (v.get("sessions") or [])
                    ],
                    "disk": (v.get("system") or {}).get("disk_free_gb"),
                    "gpu": (v.get("system") or {}).get("gpu_status"),
                }
            return json.dumps(slim, sort_keys=True)

        changed = _sig(next_map) != _sig(prev_map)
        self._peer_snapshots = next_map
        if changed:
            await self._to_thread(save_peer_cache, next_map)
            self._remerge_cached_state()
            async with self._cond:
                self._cond.notify_all()
        return changed

    async def _peer_poller_loop(self) -> None:
        """Background peer poller (4s when online, 10s backoff when all peers offline). Completely decoupled from Hub state."""
        while True:
            try:
                peers = list_peers(enabled_only=True)
                if not peers:
                    await asyncio.sleep(5.0)
                    continue
                await self._poll_peers_once()
                any_online = any(bool(v.get("online")) for v in self._peer_snapshots.values())
                await asyncio.sleep(4.0 if any_online else 10.0)
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(5.0)

    async def _get_state_bytes(self, *, force_refresh: bool = False, internal: bool = False) -> bytes:
        if self.demo_mode:
            payload = await self._to_thread(self.backend.build_state_payload, force_refresh)
            return self._store_state_snapshot(payload)
        if not force_refresh:
            if self._cached_state_bytes is None and self._use_external_worker:
                self._load_snapshot_from_disk()
            if internal and self._cached_state_bytes is not None:
                return self._cached_state_bytes
            if not internal and self._cached_deck_bytes is not None:
                return self._cached_deck_bytes
        seq_before = self._seq
        payload = await self._to_thread(self.backend.build_state_payload, force_refresh)
        if self._seq != seq_before and self._cached_state_bytes is not None:
            # A mutation patched/bumped state while build_state_payload was in flight; don't clobber patched cache.
            if self._refresh_event is not None:
                self._refresh_event.set()
            return (
                self._cached_state_bytes
                if internal
                else (self._cached_deck_bytes if self._cached_deck_bytes is not None else self._cached_state_bytes)
            )
        deck_raw = self._store_state_snapshot(payload)
        return self._cached_state_bytes if (internal and self._cached_state_bytes is not None) else deck_raw

    async def _notify_waiters(self) -> None:
        if self._closing:
            return
        if self.demo_mode:
            payload = await self._to_thread(self.backend.build_state_payload, False)
            self._store_state_snapshot(payload)
        elif self._use_external_worker:
            self._touch_worker_bump()
        if self._refresh_event is not None:
            self._refresh_event.set()
        async with self._cond:
            self._cond.notify_all()

    def bump(self) -> None:
        if self._closing:
            return
        self._seq += 1
        self._one_tap_cache_at = 0.0
        loop = self._loop
        if loop and not loop.is_closed():
            def _schedule() -> None:
                if not self._closing and not loop.is_closed():
                    self._track_task(loop.create_task(self._notify_waiters()))

            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is loop:
                _schedule()
            else:
                loop.call_soon_threadsafe(_schedule)

    def _is_authenticated(self, headers: dict[str, str], is_loopback: bool) -> bool:
        return check_request_auth(headers, is_loopback, self.owner_token)

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        hdrs = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Cache-Control: no-store",
            "Connection: close",
        ]
        for k, v in extra_headers or []:
            hdrs.append(f"{k}: {v}")
        raw = ("\r\n".join(hdrs) + "\r\n\r\n").encode("utf-8") + body
        writer.write(raw)
        await writer.drain()

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        obj: Any,
        *,
        guard_path: str = "",
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        data = json.dumps(obj).encode("utf-8")
        if getattr(self, "demo_mode", False) and guard_path:
            data = self.backend.guard_response_bytes(guard_path, data)
        await self._send_response(
            writer,
            status,
            "OK" if status < 400 else "Error",
            data,
            "application/json; charset=utf-8",
            extra_headers,
        )

    def _patch_cached_briefs(self, briefs_list: list[dict[str, Any]]) -> dict[str, Any] | None:
        """Update cached state's briefs in-place (<1ms) so SSE pushes immediately without full state rebuild."""
        if isinstance(self._cached_state, dict):
            updated = dict(self._cached_state)
            sessions = updated.get("sessions") if isinstance(updated.get("sessions"), list) else []
            parked = updated.get("parked") if isinstance(updated.get("parked"), list) else []
            annotated = self.backend.annotate_briefs(
                briefs_list,
                live_sessions=sessions,
                parked_sessions=parked,
                project_pauses=self.backend.load_project_pauses(),
            )
            updated["stale_briefs"] = [b for b in annotated if b.get("status") == "open" and b.get("stale")]
            updated["briefs"] = [b for b in annotated if not (b.get("status") == "open" and b.get("stale"))]
            now_ts = time.time()
            updated["updated_at"] = now_ts
            self._last_patch_at = now_ts
            self._store_state_snapshot(updated)
            return updated
        return None

    def _patch_cached_after_park(
        self,
        parked_name: str,
        parked_list: list[dict[str, Any]],
        briefs_list: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        """Immediately remove parked session from cached live sessions, refresh parked list, and re-annotate briefs."""
        if not isinstance(self._cached_state, dict):
            return None
        updated = dict(self._cached_state)
        low = (parked_name or "").strip().lower()
        rem_sessions = [
            s
            for s in (updated.get("sessions") or [])
            if not (isinstance(s, dict) and str(s.get("name") or "").strip().lower() == low)
        ]
        updated["sessions"] = rem_sessions
        updated["parked"] = parked_list
        annotated = self.backend.annotate_briefs(
            briefs_list,
            live_sessions=rem_sessions,
            parked_sessions=parked_list,
            project_pauses=self.backend.load_project_pauses(),
        )
        updated["stale_briefs"] = [b for b in annotated if b.get("status") == "open" and b.get("stale")]
        updated["briefs"] = [b for b in annotated if not (b.get("status") == "open" and b.get("stale"))]
        now_ts = time.time()
        updated["updated_at"] = now_ts
        self._last_patch_at = now_ts
        self._store_state_snapshot(updated)
        return updated

    def _patch_cached_session_pause(self, canon_name: str, paused: bool) -> None:
        """Update cached state's session `paused` flag in-place (<1ms) so SSE reflects pause/resume immediately."""
        if not isinstance(self._cached_state, dict):
            return
        updated = dict(self._cached_state)
        changed = False
        new_sessions: list[dict[str, Any]] = []
        for s in updated.get("sessions") or []:
            if isinstance(s, dict) and str(s.get("name") or "").lower() == canon_name.lower():
                ns = dict(s)
                ns["paused"] = bool(paused)
                new_sessions.append(ns)
                changed = True
            else:
                new_sessions.append(s)
        if changed:
            updated["sessions"] = new_sessions
            now_ts = time.time()
            updated["updated_at"] = now_ts
            self._last_patch_at = now_ts
            self._store_state_snapshot(updated)

    async def _handle_provider_sse(self, writer: asyncio.StreamWriter) -> None:
        """Lightweight live crew & briefs SSE stream for external clients (Sessions Provider v1)."""
        hdrs = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: keep-alive\r\n\r\n"
            "retry: 1500\n\n"
        )
        writer.write(hdrs.encode("utf-8"))
        await writer.drain()
        try:
            last_digest = ""
            last_push_at = time.monotonic()
            while True:
                if writer.is_closing() or (self.server is not None and not self.server.is_serving()):
                    break
                if self._cached_state is None or self.demo_mode:
                    await self._get_state_bytes(force_refresh=False)
                payload = await self._to_thread(
                    build_sessions_provider_payload,
                    self.port,
                    cached_state=self._cached_state,
                    backend=self.backend,
                )
                # Dedupe against payload content excluding volatile updated_at timestamp
                sig_obj = {k: v for k, v in payload.items() if k != "updated_at"}
                digest = hashlib.sha256(json.dumps(sig_obj, sort_keys=True).encode("utf-8")).hexdigest()
                now = time.monotonic()
                if digest != last_digest:
                    raw = json.dumps(payload).encode("utf-8")
                    writer.write(b"data: " + raw + b"\n\n")
                    await writer.drain()
                    last_digest = digest
                    last_push_at = now
                elif (now - last_push_at) >= 15.0:
                    writer.write(b": ping\n\n")
                    await writer.drain()
                    last_push_at = now
                try:
                    async with self._cond:
                        await asyncio.wait_for(self._cond.wait(), timeout=1.0)
                except asyncio.TimeoutError:
                    pass
        except (ConnectionError, BrokenPipeError, asyncio.CancelledError):
            pass

    async def _handle_sse(
        self,
        writer: asyncio.StreamWriter,
        *,
        caller_binding: str = "local",
        tap_cookie_tok: str = "",
    ) -> None:
        hdrs = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: keep-alive\r\n\r\n"
            "retry: 1500\n\n"
        )
        writer.write(hdrs.encode("utf-8"))
        await writer.drain()
        try:
            last_sent_sig = ""
            last_push_at = time.monotonic()
            while True:
                if writer.is_closing() or (self.server is not None and not self.server.is_serving()):
                    break
                raw_bytes = await self._get_state_bytes(force_refresh=False)
                base_sig = self._cached_state_sig or hashlib.sha256(raw_bytes).hexdigest()
                if self.demo_mode:
                    ot_ann = None
                    ot_sig = ""
                    snap_sig = base_sig
                else:
                    ot_raw = await self._get_one_tap_summary_async(force=False)
                    ot_ann = self._annotate_one_tap_for_caller(ot_raw, caller_binding, tap_cookie_tok)
                    ot_sig = self._one_tap_sig(ot_ann)
                    snap_sig = f"{base_sig}:{ot_sig}"
                now = time.monotonic()
                if snap_sig != last_sent_sig or (not self.demo_mode and (now - last_push_at) >= 12.0):
                    if self.demo_mode or ot_ann is None:
                        out_bytes = raw_bytes
                    else:
                        out_bytes = self._splice_one_tap_into_deck_bytes(raw_bytes, base_sig, ot_ann, ot_sig)
                    writer.write(b"data: " + out_bytes + b"\n\n")
                    await writer.drain()
                    last_sent_sig = snap_sig
                    last_push_at = now
                else:
                    if (now - last_push_at) >= (15.0 if self.demo_mode else 10.0):
                        writer.write(b": ping\n\n")
                        await writer.drain()
                        last_push_at = now
                try:
                    async with self._cond:
                        await asyncio.wait_for(self._cond.wait(), timeout=1.0)
                except asyncio.TimeoutError:
                    pass
        except (ConnectionError, BrokenPipeError, asyncio.CancelledError):
            pass

    async def _handle_messages_sse(
        self,
        writer: asyncio.StreamWriter,
        name: str,
        *,
        after_id: str = "",
    ) -> None:
        from .chat_stream import item_digest, read_clean_chat_items, transcript_stat_key

        sess = await self._to_thread(self.backend.find_session, name)
        if not sess:
            await self._send_json(
                writer,
                404,
                {"ok": False, "error": f"Live session not found: {name}", "reason": "session_not_found"},
            )
            return

        hdrs = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream; charset=utf-8\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: keep-alive\r\n\r\n"
            "retry: 1500\n\n"
        )
        writer.write(hdrs.encode("utf-8"))
        await writer.drain()

        seen_hashes: dict[str, str] = {}
        last_stat: tuple[Any, ...] | None = None
        last_push_at = time.monotonic()

        try:
            init_items = await self._to_thread(read_clean_chat_items, sess)
            last_stat = await self._to_thread(transcript_stat_key, sess)
            clean_after = str(after_id or "").strip()
            emit_initial: list[dict[str, Any]] = []
            if clean_after:
                match_idx = -1
                for i, it in enumerate(init_items):
                    if str(it.get("id") or "") == clean_after:
                        match_idx = i
                        break
                if match_idx >= 0:
                    for it in init_items[: match_idx + 1]:
                        seen_hashes[str(it["id"])] = item_digest(it)
                    emit_initial = init_items[match_idx + 1 :]
                else:
                    emit_initial = init_items[-40:]
                    for it in init_items[:-40]:
                        seen_hashes[str(it["id"])] = item_digest(it)
            else:
                for it in init_items:
                    seen_hashes[str(it["id"])] = item_digest(it)

            for it in emit_initial:
                iid = str(it["id"])
                seen_hashes[iid] = item_digest(it)
                payload = json.dumps(it, separators=(",", ":")).encode("utf-8")
                writer.write(b"event: item\ndata: " + payload + b"\n\n")
                last_push_at = time.monotonic()
            if emit_initial:
                await writer.drain()

            while True:
                if writer.is_closing() or (self.server is not None and not self.server.is_serving()):
                    break
                await asyncio.sleep(0.35)
                if writer.is_closing() or (self.server is not None and not self.server.is_serving()):
                    break
                cur_sess = await self._to_thread(self.backend.find_session, name)
                if not cur_sess:
                    break
                cur_stat = await self._to_thread(transcript_stat_key, cur_sess)
                now = time.monotonic()
                if cur_stat != last_stat:
                    last_stat = cur_stat
                    cur_items = await self._to_thread(read_clean_chat_items, cur_sess)
                    changed = False
                    for it in cur_items:
                        iid = str(it["id"])
                        dig = item_digest(it)
                        if seen_hashes.get(iid) != dig:
                            seen_hashes[iid] = dig
                            payload = json.dumps(it, separators=(",", ":")).encode("utf-8")
                            writer.write(b"event: item\ndata: " + payload + b"\n\n")
                            changed = True
                            last_push_at = now
                    if changed:
                        await writer.drain()
                elif (now - last_push_at) >= 15.0:
                    writer.write(b": keepalive\n\n")
                    await writer.drain()
                    last_push_at = now
        except (ConnectionError, BrokenPipeError, asyncio.CancelledError):
            pass

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            peer = writer.get_extra_info("peername")
            sockname = writer.get_extra_info("sockname")
            peer_ip = peer[0] if peer else ""
            peer_port = int(peer[1]) if (peer and len(peer) >= 2) else None
            local_port = int(sockname[1]) if (sockname and len(sockname) >= 2) else self.port
            allowed, is_loopback = is_allowed_ip(peer_ip)
            if self.demo_mode and not is_loopback:
                await self._send_response(writer, 403, "Forbidden", b"Forbidden: loopback only in demo mode\n")
                return
            if not allowed:
                await self._send_response(writer, 403, "Forbidden", b"Forbidden: loopback or Tailscale only\n")
                return

            request_line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not request_line:
                return
            parts = request_line.decode("latin-1").strip().split(" ")
            if len(parts) < 2:
                await self._send_response(writer, 400, "Bad Request", b"Bad Request\n")
                return
            method, target = parts[0].upper(), parts[1]

            headers: dict[str, str] = {}
            raw_headers: list[tuple[str, str]] = []
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=10.0)
                if not line or line in (b"\r\n", b"\n"):
                    break
                if b":" in line:
                    k, v = line.decode("latin-1").split(":", 1)
                    ks, vs = k.strip(), v.strip()
                    raw_headers.append((ks, vs))
                    headers[ks.lower()] = vs

            parsed = urllib.parse.urlparse(target)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            is_upload_chunk = method == "PUT" and path.startswith("/api/uploads/") and path.endswith("/chunk")
            max_body_bytes = MAX_CHUNK_BYTES if is_upload_chunk else 1_048_576
            body_timeout = 120.0 if is_upload_chunk else 10.0

            body_bytes = b""
            clen = int(headers.get("content-length") or "0")
            if clen > 0:
                if clen > max_body_bytes:
                    await self._send_response(writer, 413, "Payload Too Large", b"Too Large\n")
                    return
                body_bytes = await asyncio.wait_for(reader.readexactly(clen), timeout=body_timeout)

            async def _refuse_guard(status_code: int, message: str) -> None:
                if path.startswith("/api/"):
                    await self._send_json(writer, status_code, {"error": message})
                else:
                    reason_phrase = "Unsupported Media Type" if status_code == 415 else "Forbidden"
                    await self._send_response(writer, status_code, reason_phrase, (message + "\n").encode("utf-8"))

            # Rule 1 (DNS rebinding guard): single valid Host header required for EVERY method, reads included.
            host_vals = [v.strip() for k, v in raw_headers if k.lower() == "host"]
            if len(host_vals) != 1 or not host_vals[0]:
                await _refuse_guard(403, "Forbidden: missing or duplicate Host header")
                return
            orig_host = host_vals[0]
            https_dns = None if self.demo_mode else _active_https_dns()

            if not is_loopback:
                if not _is_allowed_host(
                    orig_host,
                    is_loopback=False,
                    via_tailscale_serve=False,
                    https_dns=https_dns,
                    demo_mode=self.demo_mode,
                ):
                    await _refuse_guard(403, "Forbidden: disallowed Host header")
                    return

            # Redirect old plain-HTTP Tailscale IP browser requests to Tailscale HTTPS when active
            # (never redirect authenticated peer-to-peer Tailscale daemon API calls!)
            if not self.demo_mode and not is_loopback and not headers.get("x-fleet-peer-token"):
                if https_dns:
                    loc = f"https://{https_dns}{target if target.startswith('/') else '/' + target}"
                    await self._send_response(
                        writer,
                        302,
                        "Found",
                        b"Redirecting to HTTPS...\n",
                        "text/plain; charset=utf-8",
                        [("Location", loc)],
                    )
                    return

            is_local_req_host = _is_local_host(orig_host)
            if is_loopback and not is_local_req_host and self.demo_mode:
                await _refuse_guard(403, "Forbidden: disallowed Host header")
                return

            # Public static icon, manifest & pairing endpoints (still IP-allowlisted AND Host-validated!)
            if path in ("/manifest.webmanifest", "/icon-180.png", "/icon.svg", "/auth") or path in _SIGN_IN_ASSETS:
                if is_loopback and not is_local_req_host:
                    via_serve_pid = (
                        peer_port is not None
                        and (await self._to_thread(is_tailscale_serve_process, int(peer_port), int(local_port)))[0]
                    )
                    if not (
                        via_serve_pid
                        and _is_allowed_host(
                            orig_host,
                            is_loopback=True,
                            via_tailscale_serve=True,
                            https_dns=https_dns,
                            demo_mode=self.demo_mode,
                        )
                    ):
                        await _refuse_guard(403, "Forbidden: disallowed Host header")
                        return
                if path == "/manifest.webmanifest":
                    mpath = WEB_DIR / "manifest.webmanifest"
                    await self._send_response(
                        writer, 200, "OK", mpath.read_bytes(), "application/manifest+json; charset=utf-8"
                    )
                    return
                if path == "/icon-180.png":
                    await self._send_response(writer, 200, "OK", _touch_icon(), "image/png")
                    return
                if path == "/icon.svg":
                    spath = WEB_DIR / "icon.svg"
                    await self._send_response(writer, 200, "OK", spath.read_bytes(), "image/svg+xml")
                    return
                if path in _SIGN_IN_ASSETS:
                    body = (WEB_DIR / path.lstrip("/")).read_bytes()
                    await self._send_response(writer, 200, "OK", body, _SIGN_IN_ASSETS[path])
                    return
                # Token authentication / pairing route (fallback; Tailscale Serve identity logs owner in automatically)
                tok = (query.get("token") or [""])[0]
                if tok and hmac.compare_digest(tok, self.owner_token):
                    cookie_val = _auth_cookie_header(self.owner_token, headers)
                    await self._send_response(
                        writer,
                        302,
                        "Found",
                        b"",
                        "text/plain",
                        [("Location", "/"), ("Set-Cookie", cookie_val)],
                    )
                    return
                await self._send_response(
                    writer,
                    401,
                    "Unauthorized",
                    _login_screen_html("code").encode("utf-8"),
                    "text/html; charset=utf-8",
                )
                return

            eff_loopback = is_effective_loopback(is_loopback, headers)
            has_valid_cookie = self._is_authenticated(headers, False)
            ts_owner_authed = False
            ts_device: dict[str, Any] | None = None
            if not self.demo_mode and headers.get("tailscale-user-login"):
                ts_check = await self._to_thread(
                    verify_tailscale_serve_request,
                    is_loopback=is_loopback,
                    peer_port=peer_port,
                    local_port=local_port,
                    headers=headers,
                    owner_login=_owner_tailscale_login(),
                    has_valid_cookie=has_valid_cookie,
                )
                if not ts_check["ok"]:
                    st_code = int(ts_check.get("status") or 401)
                    reason_code = str(ts_check.get("reason") or "unauthorized")
                    log_auth_event(
                        {
                            "event": "auth_refused",
                            "path": path,
                            "method": method,
                            "status": st_code,
                            "reason": reason_code,
                            "peer_ip": peer_ip,
                            "peer_port": peer_port,
                            "local_port": local_port,
                            "xff": headers.get("x-forwarded-for") or "",
                            "hdr_login": headers.get("tailscale-user-login") or "",
                            "has_valid_cookie": has_valid_cookie,
                            "peer_pid": ts_check.get("peer_pid"),
                            "peer_exe": ts_check.get("peer_exe"),
                            "stable_id": (ts_check.get("device") or {}).get("stable_id"),
                        }
                    )
                    if reason_code == "device_not_enrolled":
                        dev = ts_check.get("device") or {}
                        msg = (
                            f"Device '{dev.get('host_name') or dev.get('stable_id')}' is not enrolled in Fleet Deck. "
                            "Approve it from an already-trusted device in Settings → Devices (Face ID)."
                        )
                        if path.startswith("/api/"):
                            await self._send_json(writer, 403, {"error": msg, "reason": reason_code, "device": dev})
                        else:
                            await self._send_response(
                                writer,
                                403,
                                "Forbidden",
                                _waiting_page_html(dev).encode("utf-8"),
                                "text/html; charset=utf-8",
                            )
                        return
                    # Forged Tailscale-User-Login from non-IPNExtension peer (without valid enrolled cookie): refuse immediately!
                    if path.startswith("/api/"):
                        await self._send_json(writer, st_code, {"error": f"Unauthorized ({reason_code})", "reason": reason_code})
                    else:
                        await self._send_response(
                            writer, st_code, "Unauthorized", _login_screen_html("device").encode("utf-8"), "text/html; charset=utf-8"
                        )
                    return
                ts_owner_authed = True
                ts_device = ts_check.get("device")

            peer_authed = False
            if not self.demo_mode and headers.get("x-fleet-peer-token"):
                p_check = await self._to_thread(
                    verify_peer_request,
                    peer_ip=peer_ip,
                    headers=headers,
                    expected_token=self.peer_token,
                    owner_login=_owner_tailscale_login(),
                    whois_fn=self._peer_whois_fn,
                    allow_loopback_for_tests=self._allow_loopback_peer_auth,
                )
                if not p_check["ok"]:
                    st_code = int(p_check.get("status") or 401)
                    reason_code = str(p_check.get("reason") or "peer_unauthorized")
                    log_auth_event(
                        {
                            "event": "peer_auth_refused",
                            "path": path,
                            "method": method,
                            "status": st_code,
                            "reason": reason_code,
                            "peer_ip": peer_ip,
                            "from_node": headers.get("x-fleet-from-node") or "",
                            "stable_id": (p_check.get("device") or {}).get("stable_id"),
                        }
                    )
                    await self._send_json(writer, st_code, {"error": f"Peer unauthorized ({reason_code})", "reason": reason_code})
                    return
                peer_authed = True
                ts_device = p_check.get("device")

            # Rule 1 (loopback Host check): non-local Host requires PID-verified Tailscale Serve + verified tailnet name.
            if is_loopback and not _is_allowed_host(
                orig_host,
                is_loopback=True,
                via_tailscale_serve=ts_owner_authed,
                https_dns=https_dns,
                demo_mode=self.demo_mode,
            ):
                await _refuse_guard(403, "Forbidden: disallowed Host header")
                return

            # Rules 2 & 3 (CSRF & Content-Type write guard): refuse cross-origin / non-JSON browser writes BEFORE any action.
            _, _, expected_origin = _resolve_client_origin_and_host(
                orig_host=orig_host,
                headers_map=headers,
                ts_owner_authed=ts_owner_authed,
                https_dns=https_dns,
                https_port=None,
                is_loopback=is_loopback,
                demo_mode=self.demo_mode,
            )
            write_refusal = _check_browser_write_guard(
                method=method,
                path=path,
                raw_headers=raw_headers,
                headers_map=headers,
                expected_origin=expected_origin,
                ts_owner_authed=ts_owner_authed,
                is_loopback=is_loopback,
                peer_authed=peer_authed,
                local_port=local_port,
                allow_fleet_uploads=True,
                allow_binary_uploads=False,
            )
            if write_refusal is not None:
                await _refuse_guard(write_refusal[0], write_refusal[1])
                return

            # A local loopback companion app (behind LocalAppProxy) sets
            # `X-Fleet-Remote-Client: 1` when forwarding a verified remote browser's request:
            # authenticated on loopback, but `eff_loopback` stays False so Face ID step-up STILL applies.
            proxied_remote = (
                is_loopback
                and headers.get("x-fleet-remote-client") == "1"
                and not headers.get("tailscale-user-login")
            )
            authed = ts_owner_authed or peer_authed or proxied_remote or self._is_authenticated(headers, eff_loopback)

            if not authed:
                if not self.demo_mode:
                    log_auth_event(
                        {
                            "event": "auth_refused",
                            "path": path,
                            "method": method,
                            "status": 401,
                            "reason": "missing_auth",
                            "peer_ip": peer_ip,
                            "peer_port": peer_port,
                            "local_port": local_port,
                            "xff": headers.get("x-forwarded-for") or "",
                            "has_valid_cookie": has_valid_cookie,
                        }
                    )
                if path.startswith("/api/"):
                    await self._send_json(writer, 401, {"error": "Unauthorized"})
                else:
                    await self._send_response(
                        writer, 200, "OK", _login_screen_html().encode("utf-8"), "text/html; charset=utf-8"
                    )
                return

            def _webauthn_rp_and_origins() -> tuple[str, set[str]]:
                host_hdr = (headers.get("x-forwarded-host") or headers.get("host") or "").strip()
                rp = host_hdr.split(":", 1)[0] or (None if self.demo_mode else _active_https_dns()) or "localhost"
                proto = "https" if headers.get("x-forwarded-proto", "").lower() == "https" else "http"
                origins = {f"{proto}://{host_hdr}"} if host_hdr else set()
                if rp:
                    origins.add(f"https://{rp}")
                    origins.add(f"https://{rp}:8443")
                    origins.add(f"https://{rp}:8453")
                    origins.add(f"http://{rp}:{self.port}")
                return rp, origins

            def _passkey_rp_mismatch_payload(action_name: str, rp_id: str) -> dict[str, Any] | None:
                if self.demo_mode or not self.backend.has_registered_passkeys():
                    return None
                matched, use_url = self.backend.check_passkey_rp_match(rp_id, https_dns=_active_https_dns())
                if matched:
                    return None
                if use_url:
                    return {
                        "error": f"Your passkey is registered for {use_url}. Open Fleet Deck there to confirm with Face ID / Touch ID.",
                        "passkey_required": True,
                        "passkey_rp_mismatch": True,
                        "use_url": use_url,
                        "action": action_name,
                    }
                return {
                    "error": "Your registered passkey belongs to a different domain. Open Fleet Deck on that domain to confirm or add a passkey for this address.",
                    "passkey_required": True,
                    "passkey_rp_mismatch": True,
                    "use_url": None,
                    "action": action_name,
                }

            body_json: dict[str, Any] = {}
            _peer_probe_done = False
            _peer_probe_result: dict[str, Any] | None = None

            async def _send_peer_check_unavailable() -> None:
                await self._send_json(
                    writer,
                    503,
                    {
                        "ok": False,
                        "reason": "peer_check_unavailable",
                        "error": "Fleet couldn't check who is asking. Try again.",
                    },
                )

            async def _get_loopback_peer() -> dict[str, Any]:
                nonlocal _peer_probe_done, _peer_probe_result
                if _peer_probe_done and _peer_probe_result is not None:
                    return _peer_probe_result
                _peer_probe_done = True
                if (
                    self.demo_mode
                    or not eff_loopback
                    or ts_owner_authed
                    or proxied_remote
                    or not peer_port
                    or not local_port
                ):
                    _peer_probe_result = {"outcome": "owner", "reason": "non_loopback_or_authed"}
                    return _peer_probe_result
                try:
                    raw_cls = await self._to_thread(classify_loopback_peer, int(peer_port), int(local_port))
                except Exception:
                    raw_cls = {"outcome": "could_not_check", "reason": "classifier_exception"}
                if isinstance(raw_cls, dict) and raw_cls.get("outcome") in ("agent", "owner", "could_not_check"):
                    _peer_probe_result = raw_cls
                else:
                    _peer_probe_result = {"outcome": "could_not_check", "reason": "invalid_classifier_result"}
                return _peer_probe_result

            async def _check_agent_origin(*, check_loopback_peer: bool) -> str:
                """Return `'agent'`, `'owner'`, or `'could_not_check'` (fail closed)."""
                caller_kind = (
                    str(headers.get("x-fleet-caller-kind") or body_json.get("caller_kind") or "").strip().lower()
                )
                if caller_kind == "agent" or bool(str(body_json.get("sender_cwd") or "").strip()):
                    return "agent"
                if check_loopback_peer:
                    peer_res = await _get_loopback_peer()
                    out = str(peer_res.get("outcome") or "could_not_check")
                    return out if out in ("agent", "owner", "could_not_check") else "could_not_check"
                return "owner"

            async def _enforce_passkey_stepup(
                action_name: str,
                *,
                always_if_registered: bool = True,
                require_on_loopback: bool = False,
                fail_closed_if_unregistered: bool = False,
            ) -> bool:
                if not require_on_loopback and eff_loopback:
                    return True
                if not self.backend.has_registered_passkeys():
                    if fail_closed_if_unregistered:
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": f"Register a passkey (Face ID / Touch ID) in Fleet Deck Settings before {action_name}",
                                "passkey_setup_required": True,
                                "action": action_name,
                            },
                        )
                        return False
                    if always_if_registered:
                        return True
                proof = headers.get("x-fleet-passkey-proof")
                if self.backend.consume_step_up_proof(proof):
                    return True
                rp_id, _ = _webauthn_rp_and_origins()
                mm = _passkey_rp_mismatch_payload(action_name, rp_id)
                if mm is not None:
                    await self._send_json(writer, 428, mm)
                    return False
                await self._send_json(
                    writer,
                    428,
                    {
                        "error": f"Passkey (Face ID / Touch ID) confirmation required for {action_name}",
                        "passkey_required": True,
                        "action": action_name,
                    },
                )
                return False

            # Sliding 400-day owner cookie renewal on page loads so it never expires
            renew_cookie_hdrs: list[tuple[str, str]] = (
                [("Set-Cookie", _auth_cookie_header(self.owner_token, headers))]
                if (not self.demo_mode and (ts_owner_authed or not eff_loopback))
                else []
            )

            if path == "/pair":
                sys_info = await self._to_thread(lambda: self.backend.build_state_payload(False)["system"])
                ts_ip = sys_info.get("tailscale_ip")
                ts_dns = sys_info.get("tailscale_dns")
                https_active = bool(sys_info.get("tailscale_https_active"))
                if https_active and ts_dns:
                    pair_url = f"https://{ts_dns}/auth?token={self.owner_token}"
                else:
                    host_for_qr = f"{ts_ip}:{self.port}" if ts_ip else f"127.0.0.1:{self.port}"
                    pair_url = f"http://{host_for_qr}/auth?token={self.owner_token}"
                svg = render_svg(pair_url, box_size=7, quiet=4)
                await self._send_response(
                    writer, 200, "OK", _pair_page_html(pair_url, svg, ts_ip).encode("utf-8"), "text/html; charset=utf-8"
                )
                return

            if method == "GET" and path == "/health":
                await self._send_json(writer, 200, self.backend.health_payload(self.port))
                return

            auth_hdr_raw = (headers.get("authorization") or "").strip()
            has_bearer_owner = auth_hdr_raw.startswith("Bearer ") and hmac.compare_digest(
                auth_hdr_raw[7:].strip(), self.owner_token
            )
            want_internal_local = (
                not self.demo_mode
                and eff_loopback
                and (
                    (
                        (query.get("scope") or [""])[0].strip().lower() == "internal"
                        and check_request_auth(headers, False, self.owner_token)
                    )
                    or has_bearer_owner
                )
            )

            if method == "GET" and path == "/api/state":
                raw_bytes = await self._get_state_bytes(force_refresh=False, internal=want_internal_local)
                if not want_internal_local:
                    caller_binding = self._tap_caller_binding(headers, ts_device, eff_loopback)
                    tap_cookie_tok = _tap_session_cookie_value(headers)
                    if self.demo_mode:
                        deck_obj = json.loads(raw_bytes.decode("utf-8"))
                        if isinstance(deck_obj.get("one_tap"), dict):
                            one_tap_raw = _sanitize_one_tap_state(deck_obj["one_tap"])
                        else:
                            one_tap_raw = await self._get_one_tap_summary_async(force=False)
                        deck_obj["one_tap"] = self._annotate_one_tap_for_caller(
                            one_tap_raw, caller_binding, tap_cookie_tok
                        )
                        raw_bytes = self.backend.guard_response_bytes(
                            "/api/state", json.dumps(deck_obj).encode("utf-8")
                        )
                    else:
                        base_sig = self._cached_state_sig or hashlib.sha256(raw_bytes).hexdigest()
                        one_tap_raw = await self._get_one_tap_summary_async(force=False)
                        ot_ann = self._annotate_one_tap_for_caller(one_tap_raw, caller_binding, tap_cookie_tok)
                        ot_sig = self._one_tap_sig(ot_ann)
                        raw_bytes = self._splice_one_tap_into_deck_bytes(raw_bytes, base_sig, ot_ann, ot_sig)
                await self._send_response(writer, 200, "OK", raw_bytes, "application/json; charset=utf-8")
                return

            if method == "GET" and path == "/api/security":
                sec_payload = await self._to_thread(
                    lambda: sanitize_security_details(
                        self.backend.list_passkeys_public(),
                        self.backend.has_registered_passkeys(),
                        self.backend.load_trusted_devices(),
                    )
                )
                await self._send_json(writer, 200, sec_payload, guard_path=path)
                return

            if method == "GET" and path == "/api/workspaces":
                ws = await self._to_thread(self.backend.list_workspaces)
                await self._send_json(writer, 200, {"workspaces": ws}, guard_path=path)
                return

            if method == "GET" and path == "/api/sessions-provider":
                if self.demo_mode:
                    await self._get_state_bytes(force_refresh=False)
                payload = await self._to_thread(
                    build_sessions_provider_payload,
                    self.port,
                    cached_state=self._cached_state,
                    backend=self.backend,
                )
                await self._send_json(writer, 200, payload, guard_path=path)
                return

            if method == "GET" and path == "/api/sessions-provider/events":
                await self._handle_provider_sse(writer)
                return

            if method == "GET" and path == "/api/events":
                caller_binding = self._tap_caller_binding(headers, ts_device, eff_loopback)
                tap_cookie_tok = _tap_session_cookie_value(headers)
                await self._handle_sse(writer, caller_binding=caller_binding, tap_cookie_tok=tap_cookie_tok)
                return

            if method == "GET" and path.startswith("/api/demo/"):
                demo_res = await self._to_thread(self.backend.handle_demo_route, method, path, query, {}, self.port)
                if demo_res is not None:
                    d_status, d_payload, d_bump = demo_res
                    if d_bump:
                        self.bump()
                    await self._send_json(writer, d_status, d_payload, guard_path=path)
                    return
                await self._send_json(writer, 404, {"error": "Not Found"})
                return

            if method == "GET" and path == "/api/briefs":
                status_q = (query.get("status") or [None])[0]
                project_q = (query.get("project") or [None])[0]
                session_q = (query.get("session") or [None])[0]
                kind_q = (query.get("kind") or [None])[0]
                include_stale = (query.get("include_stale") or ["0"])[0].strip().lower() in ("1", "true", "yes")

                def _fetch_briefs_http() -> list[dict[str, Any]]:
                    if not self.demo_mode and isinstance(self._cached_state, dict) and isinstance(self._cached_state.get("sessions"), list):
                        cur_live = self._cached_state["sessions"]
                        cur_parked = self._cached_state.get("parked") or []
                    else:
                        cur_live = self.backend.list_sessions()
                        cur_parked = self.backend.list_parked_sessions(live_sessions=cur_live)
                    p_names: set[str] = set()
                    if not self.demo_mode:
                        for snap in (self._peer_snapshots or load_peer_cache() or {}).values():
                            if isinstance(snap, dict):
                                for ps in snap.get("sessions") or []:
                                    if isinstance(ps, dict) and ps.get("name"):
                                        p_names.add(str(ps["name"]).strip().lower())
                    self_nid = str(self.backend.get_self_node().get("id") or "")
                    self.backend.reconcile_stale_briefs(
                        live_sessions=cur_live,
                        parked_sessions=cur_parked,
                        peer_session_names=p_names,
                        self_node_id=self_nid,
                        persist=True,
                    )
                    want_st = (status_q or "").strip().lower()
                    raw_status = "open" if want_st == "stale" else status_q
                    items = self.backend.list_briefs(
                        status=raw_status,
                        project=project_q,
                        session=session_q,
                        kind=kind_q,
                    )
                    annotated = self.backend.annotate_briefs(
                        items,
                        live_sessions=cur_live,
                        parked_sessions=cur_parked,
                        project_pauses=self.backend.load_project_pauses(),
                    )
                    if want_st == "stale":
                        return [b for b in annotated if b.get("status") == "open" and b.get("stale")]
                    if want_st == "open" and not include_stale:
                        return [b for b in annotated if not b.get("stale")]
                    return annotated

                briefs = await self._to_thread(_fetch_briefs_http)
                await self._send_json(
                    writer, 200, {"briefs": _sanitize_deck_brief_list(briefs), "updated_at": time.time()}, guard_path=path
                )
                return

            if method == "GET" and path == "/api/projects/paused":
                pauses = await self._to_thread(self.backend.load_project_pauses)
                await self._send_json(writer, 200, {"projects": pauses, "updated_at": time.time()}, guard_path=path)
                return

            if method == "GET" and path == "/upload":
                upath = WEB_DIR / "upload.html"
                await self._send_response(
                    writer,
                    200,
                    "OK",
                    upath.read_bytes(),
                    "text/html; charset=utf-8",
                    renew_cookie_hdrs,
                )
                return

            if method == "GET" and path == "/api/uploads":
                ustate = await self._to_thread(self.backend.list_upload_state)
                await self._send_json(writer, 200, ustate, guard_path=path)
                return

            if method == "GET" and path.startswith("/api/uploads/"):
                uid = urllib.parse.unquote(path[len("/api/uploads/") :])
                try:
                    res = await self._to_thread(self.backend.get_upload_status, uid)
                    await self._send_json(writer, 200, res)
                except FileNotFoundError as e:
                    await self._send_json(writer, 404, {"error": str(e)})
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if is_upload_chunk:
                uid = urllib.parse.unquote(path[len("/api/uploads/") : -len("/chunk")])
                try:
                    offset = int((query.get("offset") or ["0"])[0])
                    res = await self._to_thread(self.backend.write_upload_chunk, uid, offset, body_bytes)
                    if res.get("conflict"):
                        await self._send_json(writer, 409, res)
                    else:
                        await self._send_json(writer, 200, res)
                except InsufficientDiskError as e:
                    await self._send_json(writer, 507, {"error": str(e)})
                except FileNotFoundError as e:
                    await self._send_json(writer, 404, {"error": str(e)})
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "DELETE" and path.startswith("/api/uploads/"):
                uid = urllib.parse.unquote(path[len("/api/uploads/") :])
                try:
                    res = await self._to_thread(self.backend.cancel_upload, uid)
                    await self._send_json(writer, 200, res)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "GET" and path == "/api/vault":
                vstate = await self._to_thread(self.backend.collect_vault_state, True)
                await self._send_json(writer, 200, _sanitize_deck_vault(vstate), guard_path=path)
                return

            if method == "GET" and path == "/api/vault/audit":
                try:
                    lim = max(1, min(200, int((query.get("limit") or ["50"])[0] or "50")))
                except ValueError:
                    lim = 50
                verify_q = (query.get("verify") or ["1"])[0].strip().lower() not in ("0", "false", "no")
                ares = await self._to_thread(self.backend.collect_vault_audit, lim, verify_q)
                safe_wrap = _sanitize_deck_vault({"audit": ares.get("entries") or ares.get("audit") or []})
                clean_entries = safe_wrap.get("audit") or []
                out_audit = {
                    **ares,
                    "entries": clean_entries,
                    "audit": clean_entries,
                }
                await self._send_json(writer, 200, out_audit, guard_path=path)
                return

            if method == "GET" and path == "/api/vault/passkeys":
                vpk = await self._to_thread(self.backend.collect_vault_passkeys, False)
                await self._send_json(writer, 200, vpk, guard_path=path)
                return

            if method == "GET" and path == "/api/agent-browser/log":
                lim = int((query.get("limit") or ["80"])[0] or "80")
                status = await self._to_thread(self.backend.agent_browser_status, log_limit=max(1, min(300, lim)))
                await self._send_json(writer, 200, _sanitize_deck_agent_browser(status), guard_path=path)
                return

            if method == "POST" and path == "/api/agent-browser/start":
                try:
                    res = await self._to_thread(self.backend.start_agent_browser)
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/agent-browser/restart":
                try:
                    res = await self._to_thread(self.backend.restart_agent_browser)
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/agent-browser/show":
                try:
                    lkey = legacy_for_owner_key()
                    bdict = body_json if isinstance(body_json, dict) else {}
                    reason = str(
                        bdict.get("for_owner")
                        or (bdict.get(lkey) if lkey else "")
                        or bdict.get("reason")
                        or ""
                    ).strip()
                    res = await self._to_thread(self.backend.show_agent_browser, for_owner=reason)
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/agent-browser/hide":
                try:
                    res = await self._to_thread(self.backend.hide_agent_browser)
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/usage/refresh":
                raw_bytes = await self._get_state_bytes(force_refresh=True)
                await self._send_response(writer, 200, "OK", raw_bytes, "application/json; charset=utf-8")
                return

            if method == "GET" and path == "/api/peer/state":
                # Local-only snapshot for peer polling (never recursive!)
                if self._local_state is None or self.demo_mode:
                    await self._get_state_bytes(force_refresh=False)
                loc = self._local_state if isinstance(self._local_state, dict) else await self._to_thread(self.backend.build_state_payload, False)
                self_node = self.backend.get_self_node()
                await self._send_json(
                    writer,
                    200,
                    {
                        "node": self_node,
                        "sessions": loc.get("sessions") or [],
                        "system": loc.get("system") or {},
                        "updated_at": loc.get("updated_at") or time.time(),
                    },
                    guard_path=path,
                )
                return

            if method == "GET" and path == "/api/nodes":
                if self._cached_state is None or self.demo_mode:
                    await self._get_state_bytes(force_refresh=False)
                self_node = self.backend.get_self_node()
                raw_nodes = (self._cached_state or {}).get("nodes") or [
                    {**self_node, "is_self": True, "online": True}
                ]
                nodes_out = _sanitize_deck_nodes(raw_nodes)
                await self._send_json(writer, 200, {"self_node": self_node.get("id"), "nodes": nodes_out}, guard_path=path)
                return

            if method == "GET" and path == "/api/doctor":
                res = await self._to_thread(self.backend.run_doctor, self.port)
                out_doc = res if want_internal_local else _scrub_deck_nested(res)
                await self._send_json(writer, 200, out_doc, guard_path=path)
                return

            if method == "GET" and path == "/api/bugs":
                lim = int((query.get("limit") or ["100"])[0] or 100)
                res = await self._to_thread(self.backend.get_bug_reports_payload, limit=max(1, min(200, lim)))
                out_bugs = res if want_internal_local else _scrub_deck_nested(res)
                await self._send_json(writer, 200, out_bugs, guard_path=path)
                return

            if method == "GET" and path.startswith("/api/sessions/") and path.endswith("/peek"):
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/peek")])
                lines_arg = int((query.get("lines") or ["80"])[0] or 80)
                sess = await self._to_thread(self.backend.find_session, name)
                if sess:
                    term = await self._to_thread(self.backend.peek_session, sess["name"], lines_arg)
                    term["node"] = self.backend.get_self_node().get("id")
                    await self._send_json(writer, 200, term, guard_path=path)
                    return
                if not self.demo_mode:
                    peer_hit = find_peer_for_session(name, self._peer_snapshots)
                    if peer_hit:
                        pcfg, psess = peer_hit
                        try:
                            pst, pbody = await self._to_thread(
                                peer_http_json,
                                pcfg,
                                "GET",
                                f"/api/sessions/{urllib.parse.quote(str(psess['name']), safe='')}/peek?lines={lines_arg}",
                                None,
                                timeout=10.0,
                            )
                            pbody["node"] = pcfg["id"]
                            await self._send_json(writer, pst, pbody)
                        except PeerUnavailableError as e:
                            await self._send_json(writer, 502, {"error": str(e)})
                        return
                await self._send_json(writer, 404, {"error": f"Live session not found: {name}"})
                return

            if method == "GET" and path == "/api/fs/list":
                if not self.demo_mode and not peer_authed:
                    ag_fs_list = await _check_agent_origin(check_loopback_peer=True)
                    if ag_fs_list == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_fs_list == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {"ok": False, "error": "Refused: file browser is owner-only", "reason": "agent_caller_refused"},
                        )
                        return
                from .owner_send import (
                    MAX_SEND_FILES as _MAX_SEND_FILES,
                    MAX_SEND_TEXT_CHARS as _MAX_SEND_TEXT_CHARS,
                    OwnerSendError as _OwnerSendError,
                    list_allowed_directory as _list_allowed_directory,
                    seat_delivery_capabilities as _seat_delivery_capabilities,
                )

                raw_path_q = (query.get("path") or query.get("root") or [""])[0]
                sess_name_q = (query.get("session") or [""])[0].strip()
                sess_obj = await self._to_thread(self.backend.find_session, sess_name_q) if sess_name_q else None
                sess_cwd = str(sess_obj.get("cwd") or "").strip() or None if isinstance(sess_obj, dict) else None
                try:
                    listing = await self._to_thread(
                        _list_allowed_directory,
                        raw_path_q or None,
                        session_cwd=sess_cwd,
                    )
                    if isinstance(sess_obj, dict):
                        caps = await self._to_thread(_seat_delivery_capabilities, sess_obj)
                    else:
                        caps = {"delivery": "message", "delivery_images": "message", "delivery_files": "message"}
                    listing["delivery"] = caps["delivery"]
                    listing["delivery_images"] = caps["delivery_images"]
                    listing["delivery_files"] = caps["delivery_files"]
                    listing["limits"] = {
                        "max_files": _MAX_SEND_FILES,
                        "max_text_chars": _MAX_SEND_TEXT_CHARS,
                    }
                    await self._send_json(writer, 200, listing, guard_path=path)
                except _OwnerSendError as exc:
                    await self._send_json(writer, exc.status, exc.to_payload())
                except Exception as exc:
                    await self._send_json(writer, 500, {"ok": False, "error": str(exc)})
                return

            if method == "GET" and path == "/api/fs/thumb":
                if not self.demo_mode and not peer_authed:
                    ag_fs_thumb = await _check_agent_origin(check_loopback_peer=True)
                    if ag_fs_thumb == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_fs_thumb == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {"ok": False, "error": "Refused: thumbnails are owner-only", "reason": "agent_caller_refused"},
                        )
                        return
                from .owner_send import (
                    OwnerSendError as _OwnerSendError,
                    generate_thumbnail as _generate_thumbnail,
                )

                raw_path_q = (query.get("path") or [""])[0]
                try:
                    t_bytes, t_ctype = await self._to_thread(_generate_thumbnail, raw_path_q)
                    await self._send_response(
                        writer,
                        200,
                        "OK",
                        t_bytes,
                        content_type=t_ctype,
                        extra_headers=[("Cache-Control", "private, max-age=300")],
                    )
                except _OwnerSendError as exc:
                    await self._send_json(writer, exc.status, exc.to_payload())
                except Exception as exc:
                    await self._send_json(writer, 500, {"ok": False, "error": str(exc)})
                return

            if method == "GET" and path.startswith("/api/sessions/") and path.endswith("/messages/events"):
                if not self.demo_mode and not peer_authed:
                    ag_msg_ev = await _check_agent_origin(check_loopback_peer=True)
                    if ag_msg_ev == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_msg_ev == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {"ok": False, "error": "Refused: clean chat stream is owner-only", "reason": "agent_caller_refused"},
                        )
                        return
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/messages/events")])
                after_q = (query.get("after") or [""])[0]
                await self._handle_messages_sse(writer, name, after_id=after_q)
                return

            if method == "GET" and path.startswith("/api/sessions/") and path.endswith("/messages"):
                if not self.demo_mode and not peer_authed:
                    ag_msgs = await _check_agent_origin(check_loopback_peer=True)
                    if ag_msgs == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_msgs == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {"ok": False, "error": "Refused: clean chat messages are owner-only", "reason": "agent_caller_refused"},
                        )
                        return
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/messages")])
                try:
                    limit_q = max(1, min(200, int((query.get("limit") or ["40"])[0] or "40")))
                except ValueError:
                    limit_q = 40
                before_q = (query.get("before") or [None])[0]
                sess = await self._to_thread(self.backend.find_session, name)
                if not sess:
                    if not self.demo_mode:
                        peer_hit = find_peer_for_session(name, self._peer_snapshots)
                        if peer_hit:
                            pcfg, psess = peer_hit
                            q_parts = [f"limit={limit_q}"]
                            if before_q:
                                q_parts.append(f"before={urllib.parse.quote(str(before_q), safe='')}")
                            try:
                                pst, pbody = await self._to_thread(
                                    peer_http_json,
                                    pcfg,
                                    "GET",
                                    f"/api/sessions/{urllib.parse.quote(str(psess['name']), safe='')}/messages?{'&'.join(q_parts)}",
                                    None,
                                    timeout=10.0,
                                )
                                await self._send_json(writer, pst, pbody, guard_path=path)
                            except PeerUnavailableError as e:
                                await self._send_json(writer, 502, {"ok": False, "error": str(e)})
                            return
                    await self._send_json(
                        writer,
                        404,
                        {"ok": False, "error": f"Live session not found: {name}", "reason": "session_not_found"},
                    )
                    return
                from .chat_stream import get_clean_chat_page as _get_clean_chat_page

                page = await self._to_thread(_get_clean_chat_page, sess, limit=limit_q, before=before_q)
                await self._send_json(writer, 200, page, guard_path=path)
                return

            if method == "GET" and path.startswith("/api/sessions/") and path.endswith("/detail"):
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/detail")])
                chat_only = (query.get("chat_only") or ["0"])[0].strip().lower() in ("1", "true", "yes")
                since_q = (query.get("since") or [None])[0]
                try:
                    limit_q = max(1, min(200, int((query.get("limit") or ["45"])[0] or "45")))
                except ValueError:
                    limit_q = 45
                sess = await self._to_thread(self.backend.find_session, name)
                if not sess:
                    if not self.demo_mode:
                        peer_hit = find_peer_for_session(name, self._peer_snapshots)
                        if peer_hit:
                            pcfg, psess = peer_hit
                            qs_params: dict[str, str] = {}
                            if chat_only:
                                qs_params["chat_only"] = "1"
                            if since_q:
                                qs_params["since"] = str(since_q)
                            if "limit" in query:
                                qs_params["limit"] = str(limit_q)
                            q_suffix = f"?{urllib.parse.urlencode(qs_params)}" if qs_params else ""
                            try:
                                pst, pbody = await self._to_thread(
                                    peer_http_json,
                                    pcfg,
                                    "GET",
                                    f"/api/sessions/{urllib.parse.quote(str(psess['name']), safe='')}/detail{q_suffix}",
                                    None,
                                    timeout=10.0,
                                )
                                if chat_only and pst == 200 and isinstance(pbody, dict):
                                    ps = pbody.get("session") if isinstance(pbody.get("session"), dict) else {}
                                    pbody = {
                                        "session": {
                                            "name": str(ps.get("name") or psess["name"]),
                                            "state": str(ps.get("state") or psess.get("state") or "idle"),
                                            "cli": str(ps.get("cli") or psess.get("cli") or ""),
                                            "role": str(ps.get("role") or psess.get("role") or "worker"),
                                            "project": str(ps.get("project") or psess.get("project") or ""),
                                            "paused": bool(ps.get("paused", psess.get("paused", False))),
                                        },
                                        "chat": _sanitize_chat_only_turns(
                                            pbody.get("chat") if isinstance(pbody.get("chat"), list) else [],
                                            since_raw=since_q,
                                            limit=limit_q,
                                        ),
                                    }
                                elif isinstance(pbody.get("session"), dict):
                                    pbody["session"] = _sanitize_deck_session(pbody["session"])
                                    pbody["session"].setdefault("node", pcfg["id"])
                                    pbody["session"].setdefault("node_label", pcfg.get("label") or pcfg["id"])
                                    if not isinstance(pbody.get("owner_sends"), list):
                                        pbody["owner_sends"] = []
                                await self._send_json(writer, pst, pbody)
                            except PeerUnavailableError as e:
                                await self._send_json(writer, 502, {"error": str(e)})
                            return
                    await self._send_json(writer, 404, {"error": f"Session not found: {name}"})
                    return
                if chat_only:
                    read_lim = max(limit_q, 120) if since_q else limit_q
                    raw_chat = await self._to_thread(self.backend.read_chat_messages, sess, read_lim)
                    safe_chat = _sanitize_chat_only_turns(raw_chat, since_raw=since_q, limit=limit_q)
                    await self._send_json(
                        writer,
                        200,
                        {
                            "session": {
                                "name": str(sess["name"]),
                                "state": str(sess.get("state") or "idle"),
                                "cli": str(sess.get("cli") or ""),
                                "role": str(sess.get("role") or "worker"),
                                "project": str(sess.get("project") or ""),
                                "paused": bool(sess.get("paused", False)),
                            },
                            "chat": safe_chat,
                        },
                        guard_path=path,
                    )
                    return
                owner_sends = await self._to_thread(self.backend.list_owner_sends, str(sess["name"]))
                chat = await self._to_thread(self.backend.read_chat_messages, sess, limit_q)
                term = await self._to_thread(self.backend.peek_session, sess["name"], 120)
                sess_out = _sanitize_deck_session(sess)
                self_node = self.backend.get_self_node()
                sess_out.setdefault("node", self_node.get("id"))
                sess_out.setdefault("node_label", self_node.get("label"))
                await self._send_json(
                    writer,
                    200,
                    {
                        "session": sess_out,
                        "chat": chat,
                        "owner_sends": owner_sends,
                        "terminal_lines": (term or {}).get("lines") or [],
                    },
                    guard_path=path,
                )
                return

            body_json: dict[str, Any] = {}
            if body_bytes:
                try:
                    parsed_body = json.loads(body_bytes.decode("utf-8"))
                    body_json = parsed_body if isinstance(parsed_body, dict) else {}
                except ValueError:
                    await self._send_json(writer, 400, {"error": "Invalid JSON body"})
                    return

            if path.startswith("/api/demo/"):
                demo_res = await self._to_thread(
                    self.backend.handle_demo_route, method, path, query, body_json, self.port
                )
                if demo_res is not None:
                    d_status, d_payload, d_bump = demo_res
                    if d_bump:
                        self.bump()
                    await self._send_json(writer, d_status, d_payload, guard_path=path)
                    return
                await self._send_json(writer, 404, {"error": "Not Found"})
                return

            if method == "POST" and path.startswith("/api/agent-browser/tap/"):
                tap_action = path[len("/api/agent-browser/tap/") :].strip().lower()
                caller_binding = self._tap_caller_binding(headers, ts_device, eff_loopback)
                tap_cookie_tok = _tap_session_cookie_value(headers)

                if tap_action == "pending":
                    pending_raw = await self._get_one_tap_summary_async(force=True)
                    annotated = self._annotate_one_tap_for_caller(pending_raw, caller_binding, tap_cookie_tok)
                    reqs = annotated["requests"]
                    await self._send_json(
                        writer,
                        200,
                        {
                            "ok": True,
                            "available": annotated["available"],
                            "count": annotated["count"],
                            "next": reqs[-1] if reqs else None,
                            "requests": reqs,
                        },
                        guard_path=path,
                    )
                    return

                if tap_action in ("open", "frame"):
                    if not headers.get("origin"):
                        await self._send_json(
                            writer,
                            403,
                            {"error": "One Tap requires opening Fleet Deck in a browser with biometric confirmation."},
                        )
                        return
                    tap_id = str(body_json.get("id") or "").strip()
                    if not tap_id:
                        await self._send_json(writer, 400, {"error": "One Tap request id is required"})
                        return
                    if not self.demo_mode and not self.backend.has_registered_passkeys():
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Register a passkey (Face ID / Touch ID) in Fleet Deck Settings before using One Tap.",
                                "passkey_setup_required": True,
                                "action": f"tap-open:{tap_id}",
                            },
                        )
                        return
                    was_unlocked = self._is_tap_unlocked(tap_id, caller_binding, tap_cookie_tok)
                    if not was_unlocked:
                        if not await _enforce_passkey_stepup(
                            f"tap-open:{tap_id}",
                            require_on_loopback=True,
                            fail_closed_if_unregistered=not self.demo_mode,
                        ):
                            return
                    relay_payload: dict[str, Any] = {"id": tap_id}
                    if body_json.get("queue") is True:
                        relay_payload["queue"] = True
                    st_code, resp = await self._to_thread(
                        self.backend.tap_action, "frame", relay_payload, self.owner_token
                    )
                    if st_code == 200:
                        extra_hdrs: list[tuple[str, str]] | None = None
                        if not was_unlocked:
                            now_ts = time.time()
                            req_exp = float(resp.get("expires") or (now_ts + 180.0))
                            exp_ts = min(req_exp, now_ts + 180.0)
                            ttl_sec = max(1, int(exp_ts - now_ts))
                            tok = tap_cookie_tok or secrets.token_urlsafe(24)
                            self._record_tap_unlock(tap_id, caller_binding, tok, exp_ts)
                            extra_hdrs = [
                                ("Set-Cookie", _tap_session_cookie_header(tok, headers, max_age=ttl_sec))
                            ]
                        await self._send_json(
                            writer,
                            200,
                            {"ok": True, "unlocked": True, **resp},
                            guard_path=path,
                            extra_headers=extra_hdrs,
                        )
                    else:
                        if st_code == 410:
                            self._revoke_tap_unlocks(tap_id)
                        await self._send_json(writer, st_code, resp, guard_path=path)
                    return

                if tap_action == "input":
                    if not headers.get("origin"):
                        await self._send_json(
                            writer,
                            403,
                            {"error": "One Tap requires opening Fleet Deck in a browser with biometric confirmation."},
                        )
                        return
                    tap_id = str(body_json.get("id") or "").strip()
                    if not tap_id:
                        await self._send_json(writer, 400, {"error": "One Tap request id is required"})
                        return
                    if not self.demo_mode and not self.backend.has_registered_passkeys():
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Register a passkey (Face ID / Touch ID) in Fleet Deck Settings before using One Tap.",
                                "passkey_setup_required": True,
                                "action": f"tap-open:{tap_id}",
                            },
                        )
                        return
                    if not self._is_tap_unlocked(tap_id, caller_binding, tap_cookie_tok):
                        rp_id, _ = _webauthn_rp_and_origins()
                        mm = _passkey_rp_mismatch_payload(f"tap-open:{tap_id}", rp_id)
                        if mm is not None:
                            await self._send_json(writer, 428, mm)
                            return
                        await self._send_json(
                            writer,
                            428,
                            {
                                "error": "Passkey (Face ID / Touch ID) confirmation required to open One Tap session",
                                "passkey_required": True,
                                "action": f"tap-open:{tap_id}",
                            },
                        )
                        return
                    relay_payload = {
                        "id": tap_id,
                        "frame": body_json.get("frame"),
                        "x": body_json.get("x"),
                        "y": body_json.get("y"),
                    }
                    st_code, resp = await self._to_thread(
                        self.backend.tap_action, "input", relay_payload, self.owner_token
                    )
                    if st_code == 410:
                        self._revoke_tap_unlocks(tap_id)
                    elif st_code == 200:
                        self.bump()
                    await self._send_json(writer, st_code, resp, guard_path=path)
                    return

                if tap_action == "type":
                    agent_outcome = await _check_agent_origin(check_loopback_peer=True)
                    if agent_outcome == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {"error": "One Tap typing is owner-only.", "reason": "agent_caller_refused"},
                        )
                        return
                    if agent_outcome == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if not headers.get("origin"):
                        await self._send_json(
                            writer,
                            403,
                            {"error": "One Tap requires opening Fleet Deck in a browser with biometric confirmation."},
                        )
                        return
                    tap_id = str(body_json.get("id") or "").strip()
                    if not tap_id:
                        await self._send_json(writer, 400, {"error": "One Tap request id is required"})
                        return
                    if not self.demo_mode and not self.backend.has_registered_passkeys():
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Register a passkey (Face ID / Touch ID) in Fleet Deck Settings before using One Tap.",
                                "passkey_setup_required": True,
                                "action": f"tap-open:{tap_id}",
                            },
                        )
                        return
                    if not self._is_tap_unlocked(tap_id, caller_binding, tap_cookie_tok):
                        rp_id, _ = _webauthn_rp_and_origins()
                        mm = _passkey_rp_mismatch_payload(f"tap-open:{tap_id}", rp_id)
                        if mm is not None:
                            await self._send_json(writer, 428, mm)
                            return
                        await self._send_json(
                            writer,
                            428,
                            {
                                "error": "Passkey (Face ID / Touch ID) confirmation required to open One Tap session",
                                "passkey_required": True,
                                "action": f"tap-open:{tap_id}",
                            },
                        )
                        return
                    relay_payload: dict[str, Any] = {
                        "id": tap_id,
                        "frame": body_json.get("frame"),
                    }
                    if "text" in body_json:
                        relay_payload["text"] = body_json.get("text")
                    if "key" in body_json:
                        relay_payload["key"] = body_json.get("key")
                    st_code, resp = await self._to_thread(
                        self.backend.tap_action, "type", relay_payload, self.owner_token
                    )
                    if st_code == 410:
                        self._revoke_tap_unlocks(tap_id)
                    elif st_code == 200:
                        self.bump()
                    await self._send_json(writer, st_code, resp, guard_path=path)
                    return

                if tap_action == "done":
                    tap_id = str(body_json.get("id") or "").strip()
                    if not tap_id:
                        await self._send_json(writer, 400, {"error": "One Tap request id is required"})
                        return
                    self._revoke_tap_unlocks(tap_id)
                    st_code, resp = await self._to_thread(
                        self.backend.tap_action, "done", {"id": tap_id}, self.owner_token
                    )
                    self.bump()
                    await self._send_json(writer, st_code, resp, guard_path=path)
                    return

                await self._send_json(writer, 404, {"error": "Unknown One Tap action"})
                return

            if method == "POST" and path == "/api/bugs/poll":
                only_app = str(body_json.get("app") or "").strip() or None
                imm = bool(body_json.get("immediate", False))
                try:
                    res = await self._to_thread(
                        self.backend.poll_bug_inboxes,
                        only_app=only_app,
                        immediate=imm,
                        owner_token=self.owner_token,
                    )
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 500, {"ok": False, "error": str(e)})
                return

            if method == "POST" and path == "/api/bugs/triage":
                app_id = str(body_json.get("app") or "").strip()
                rid = str(body_json.get("id") or "").strip()
                st_val = str(body_json.get("status") or "").strip()
                note_val = str(body_json.get("note") or "").strip()
                brief_id = str(body_json.get("brief_id") or "").strip() or None
                notify_cos = bool(body_json.get("notify_cos", True))
                if not app_id or not rid or not st_val:
                    await self._send_json(writer, 400, {"ok": False, "error": "app, id, and status are required"})
                    return
                try:
                    res = await self._to_thread(
                        self.backend.record_bug_triage,
                        app_id,
                        rid,
                        status=st_val,
                        note=note_val,
                        brief_id=brief_id,
                        notify_cos=notify_cos,
                    )
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except (KeyError, ValueError, LookupError) as e:
                    await self._send_json(writer, 400, {"ok": False, "error": str(e)})
                except Exception as e:
                    await self._send_json(writer, 500, {"ok": False, "error": str(e)})
                return

            if method == "POST" and path == "/api/uploads/init":
                try:
                    res = await self._to_thread(
                        self.backend.init_upload,
                        destination=str(body_json.get("destination") or self.backend.default_upload_destination()),
                        filename=str(body_json.get("filename") or ""),
                        size=int(body_json.get("size") or 0),
                        last_modified_ms=body_json.get("last_modified_ms"),
                        subfolder=str(body_json.get("subfolder") or ""),
                        date_str=body_json.get("date") or None,
                    )
                    await self._send_json(writer, 200, res)
                except InsufficientDiskError as e:
                    await self._send_json(writer, 507, {"error": str(e)})
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/uploads/notify":
                try:
                    res = await self._to_thread(
                        self.backend.notify_upload_batch,
                        str(body_json.get("dest_dir") or ""),
                        list(body_json.get("files") or []),
                    )
                    await self._send_json(writer, 200, res)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/uploads/") and path.endswith("/complete"):
                uid = urllib.parse.unquote(path[len("/api/uploads/") : -len("/complete")])
                try:
                    res = await self._to_thread(
                        self.backend.complete_upload,
                        uid,
                        client_sha256=body_json.get("client_sha256") or None,
                    )
                    self.bump()
                    await self._send_json(writer, 200, res)
                except FileNotFoundError as e:
                    await self._send_json(writer, 404, {"error": str(e)})
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/vault/approvals/") and path.endswith("/challenge"):
                vid = urllib.parse.unquote(path[len("/api/vault/approvals/") : -len("/challenge")])
                act = str(body_json.get("action") or "").strip().lower()
                if act not in ("approve", "deny"):
                    await self._send_json(writer, 400, {"error": "action must be 'approve' or 'deny'"})
                    return
                try:
                    ch_res = await self._to_thread(self.backend.get_vault_approval_challenge, vid, action=act)
                    if not ch_res.get("ok"):
                        if ch_res.get("mac_only"):
                            await self._send_json(writer, 403, ch_res)
                            return
                        if ch_res.get("legacy"):
                            await self._send_json(writer, 501, ch_res)
                            return
                        await self._send_json(writer, 400, ch_res)
                        return
                    ch = dict(ch_res["challenge"])
                    if not ch.get("rpId"):
                        ch["rpId"] = _webauthn_rp_and_origins()[0]
                    if not ch.get("credentialIds"):
                        ch["credentialIds"] = [p["id"] for p in self.backend.list_passkeys_public() if p.get("id")]
                    await self._send_json(writer, 200, {"ok": True, "challenge": ch}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/vault/approvals/") and path.endswith("/approve"):
                vid = urllib.parse.unquote(path[len("/api/vault/approvals/") : -len("/approve")])
                proof = body_json.get("proof") if isinstance(body_json.get("proof"), dict) else None
                if proof is not None:
                    try:
                        rp_id, origins = _webauthn_rp_and_origins()
                        self.backend.verify_vault_approval_proof(
                            vid,
                            "approve",
                            proof,
                            expected_rp_id=rp_id,
                            expected_origins=origins,
                        )
                    except Exception as e:
                        await self._send_json(writer, 403, {"error": f"Face ID proof verification failed: {e}"})
                        return
                else:
                    if not await _enforce_passkey_stepup("vault-approve"):
                        return
                try:
                    res = await self._to_thread(self.backend.approve_vault_request, vid, proof=proof)
                    self.bump()
                    raw_vstate = res.get("vault") or await self._to_thread(self.backend.collect_vault_state, True)
                    await self._send_json(
                        writer, 200, _sanitize_deck_vault_action_response(res, raw_vstate), guard_path=path
                    )
                except Exception as e:
                    await self._send_json(writer, 400, {"error": _scrub_deck_text(str(e))})
                return

            if method == "POST" and path.startswith("/api/vault/approvals/") and path.endswith("/deny"):
                vid = urllib.parse.unquote(path[len("/api/vault/approvals/") : -len("/deny")])
                proof = body_json.get("proof") if isinstance(body_json.get("proof"), dict) else None
                if proof is not None:
                    try:
                        rp_id, origins = _webauthn_rp_and_origins()
                        self.backend.verify_vault_approval_proof(
                            vid,
                            "deny",
                            proof,
                            expected_rp_id=rp_id,
                            expected_origins=origins,
                        )
                    except Exception as e:
                        await self._send_json(writer, 403, {"error": f"Face ID proof verification failed: {e}"})
                        return
                else:
                    if not await _enforce_passkey_stepup("vault-deny"):
                        return
                try:
                    res = await self._to_thread(self.backend.deny_vault_request, vid, proof=proof)
                    self.bump()
                    raw_vstate = res.get("vault") or await self._to_thread(self.backend.collect_vault_state, True)
                    await self._send_json(
                        writer, 200, _sanitize_deck_vault_action_response(res, raw_vstate), guard_path=path
                    )
                except Exception as e:
                    await self._send_json(writer, 400, {"error": _scrub_deck_text(str(e))})
                return

            if method == "POST" and path == "/api/vault/freeze":
                reason = str(body_json.get("reason") or "").strip()
                try:
                    res = await self._to_thread(self.backend.freeze_vault, reason=reason or None)
                    self.bump()
                    raw_vstate = res.get("vault") or await self._to_thread(self.backend.collect_vault_state, True)
                    await self._send_json(
                        writer, 200, _sanitize_deck_vault_action_response(res, raw_vstate), guard_path=path
                    )
                except Exception as e:
                    await self._send_json(writer, 400, {"error": _scrub_deck_text(str(e))})
                return

            if method == "POST" and path == "/api/vault/unfreeze":
                try:
                    res = await self._to_thread(self.backend.unfreeze_vault)
                    self.bump()
                    raw_vstate = res.get("vault") or await self._to_thread(self.backend.collect_vault_state, True)
                    await self._send_json(
                        writer, 200, _sanitize_deck_vault_action_response(res, raw_vstate), guard_path=path
                    )
                except Exception as e:
                    await self._send_json(writer, 400, {"error": _scrub_deck_text(str(e))})
                return

            if method == "POST" and path == "/api/vault/agent-mode-on":
                try:
                    res = await self._to_thread(self.backend.turn_agent_mode_on)
                    self.bump()
                    raw_vstate = res.get("vault") or await self._to_thread(self.backend.collect_vault_state, True)
                    await self._send_json(
                        writer, 200, _sanitize_deck_vault_action_response(res, raw_vstate), guard_path=path
                    )
                except Exception as e:
                    await self._send_json(writer, 400, {"error": _scrub_deck_text(str(e))})
                return

            if method == "POST" and path == "/api/vault/agent-mode-off":
                try:
                    res = await self._to_thread(self.backend.turn_agent_mode_off)
                    self.bump()
                    raw_vstate = res.get("vault") or await self._to_thread(self.backend.collect_vault_state, True)
                    await self._send_json(
                        writer, 200, _sanitize_deck_vault_action_response(res, raw_vstate), guard_path=path
                    )
                except Exception as e:
                    await self._send_json(writer, 400, {"error": _scrub_deck_text(str(e))})
                return

            if method == "POST" and path == "/api/usage/probe":
                target_acc = body_json.get("account") or None
                try:
                    probe_res = await self._to_thread(self.backend.probe_all_accounts, target_acc)
                    payload = sanitize_deck_state_payload(
                        await self._to_thread(self.backend.build_state_payload, False),
                        preserve_demo_links=self.demo_mode,
                    )
                    if probe_res.get("probe_errors"):
                        payload["probe_errors"] = probe_res["probe_errors"]
                    self.bump()
                    await self._send_json(writer, 200, payload, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            def _owner_send_source() -> str:
                if peer_authed:
                    return "peer"
                if ts_owner_authed or proxied_remote or not eff_loopback:
                    return "remote-deck"
                if headers.get("origin") or headers.get("sec-fetch-site"):
                    return "local-deck"
                return "local-cli"

            if method == "POST" and path.startswith("/api/sessions/") and (
                path.endswith("/send-files") or path.endswith("/send-as-owner")
            ):
                suffix = "/send-files" if path.endswith("/send-files") else "/send-as-owner"
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len(suffix)])
                # 1. Agent caller refusal FIRST (chief and every agent included) BEFORE Face ID!
                if not self.demo_mode:
                    ag_sf = await _check_agent_origin(check_loopback_peer=True)
                    if ag_sf == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_sf == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {
                                "ok": False,
                                "error": "Refused: sending files as the owner requires the owner directly",
                                "reason": "agent_caller_refused",
                            },
                        )
                        return
                local_target = await self._to_thread(self.backend.find_session, name)
                if not local_target:
                    await self._send_json(
                        writer,
                        404,
                        {"ok": False, "error": f"Live session not found: {name}", "reason": "session_not_found"},
                    )
                    return

                from .owner_send import (
                    OwnerSendError as _OwnerSendError,
                    detect_file_drift_against_action_snapshot as _detect_file_drift,
                    execute_deck_send_files as _execute_deck_send_files,
                    prepare_deck_send_files_payload as _prepare_deck_send_files_payload,
                    remember_send_files_action_snapshot as _remember_action_snap,
                )

                try:
                    prepared = await self._to_thread(
                        _prepare_deck_send_files_payload,
                        local_target,
                        raw_files=body_json.get("files"),
                        raw_text=body_json.get("text"),
                        requested_delivery=body_json.get("delivery"),
                    )
                except _OwnerSendError as exc:
                    await self._send_json(writer, exc.status, exc.to_payload())
                    return
                except Exception as exc:
                    await self._send_json(writer, 400, {"ok": False, "error": str(exc)})
                    return

                action_name = str(prepared["action"])
                # 2. Strict payload-bound Face ID step-up (fail-closed even on loopback!)
                if not self.backend.has_registered_passkeys():
                    await self._send_json(
                        writer,
                        403,
                        {
                            "ok": False,
                            "error": f"Register a passkey (Face ID / Touch ID) in Fleet Deck Settings before sending files",
                            "passkey_setup_required": True,
                            "action": action_name,
                        },
                    )
                    return

                proof = headers.get("x-fleet-passkey-proof")
                if not (proof or "").strip():
                    _remember_action_snap(action_name, prepared)
                    rp_id, _ = _webauthn_rp_and_origins()
                    mm = _passkey_rp_mismatch_payload(action_name, rp_id)
                    if mm is not None:
                        await self._send_json(writer, 428, mm)
                        return
                    await self._send_json(
                        writer,
                        428,
                        {
                            "error": "Passkey (Face ID / Touch ID) confirmation required for this exact send",
                            "passkey_required": True,
                            "action": action_name,
                        },
                    )
                    return

                proof_entry, proof_err, actual_act = self.backend.consume_step_up_proof_detail(
                    proof,
                    expected_action=action_name,
                )
                if proof_entry is None:
                    if proof_err == "proof_payload_mismatch":
                        drifted = _detect_file_drift(actual_act, prepared)
                        if drifted:
                            await self._send_json(
                                writer,
                                409,
                                {
                                    "ok": False,
                                    "error": "A file changed. Pick again.",
                                    "reason": "file_changed",
                                    "changed": drifted,
                                },
                            )
                            return
                        await self._send_json(
                            writer,
                            403,
                            {
                                "ok": False,
                                "error": "Refused: Face ID approval was issued for a different payload",
                                "reason": "proof_payload_mismatch",
                            },
                        )
                        return
                    _remember_action_snap(action_name, prepared)
                    rp_id, _ = _webauthn_rp_and_origins()
                    mm = _passkey_rp_mismatch_payload(action_name, rp_id)
                    if mm is not None:
                        await self._send_json(writer, 428, mm)
                        return
                    await self._send_json(
                        writer,
                        428,
                        {
                            "error": "Passkey (Face ID / Touch ID) confirmation expired or invalid; please confirm again",
                            "passkey_required": True,
                            "action": action_name,
                        },
                    )
                    return

                try:
                    raw_sf_cid = str(body_json.get("client_msg_id") or "").strip()[:80] or None
                    res_sf = await self._to_thread(
                        _execute_deck_send_files,
                        local_target,
                        prepared,
                        credential_id=str(proof_entry.get("credential_id") or ""),
                        owner_send_source=_owner_send_source(),
                        client_msg_id=raw_sf_cid,
                    )
                    self.bump()
                    await self._send_json(writer, 200, res_sf, guard_path=path)
                except _OwnerSendError as exc:
                    await self._send_json(writer, exc.status, exc.to_payload())
                except Exception as exc:
                    await self._send_json(writer, 500, {"ok": False, "error": str(exc)})
                return

            if method == "POST" and path.startswith("/api/sessions/") and path.endswith("/send"):
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/send")])
                msg = str(body_json.get("message") or "")
                if not msg.strip():
                    await self._send_json(writer, 400, {"error": "Message cannot be empty"})
                    return
                if bool(body_json.get("as_owner", False)):
                    from .owner_send import (
                        OwnerSendError as _OwnerSendError,
                        append_owner_send_audit as _append_owner_send_audit,
                        send_as_owner_verbatim as _send_as_owner_verbatim,
                    )

                    owner_ref_str = str(body_json.get("owner_ref") or "").strip()
                    raw_files = body_json.get("files")
                    files_list = (
                        [str(f) for f in raw_files if isinstance(f, str) and str(f).strip()]
                        if isinstance(raw_files, list)
                        else None
                    )
                    if self.demo_mode or not eff_loopback or proxied_remote or peer_authed:
                        await self._to_thread(
                            _append_owner_send_audit,
                            path="verbatim",
                            seat=name,
                            text=msg,
                            caller="non-local-caller",
                            owner_ref=owner_ref_str,
                            result={"ok": False, "reason": "chief_only_refused"},
                        )
                        await self._send_json(
                            writer,
                            403,
                            {
                                "ok": False,
                                "error": "Refused: as_owner is restricted to the local live chief-of-staff seat",
                                "reason": "chief_only_refused",
                            },
                        )
                        return
                    live_all = await self._to_thread(self.backend.list_sessions)
                    chief_sess, chief_err = await self._to_thread(
                        resolve_loopback_peer_chief_seat,
                        peer_port,
                        local_port,
                        live_sessions=live_all,
                    )
                    if chief_sess is None:
                        await self._to_thread(
                            _append_owner_send_audit,
                            path="verbatim",
                            seat=name,
                            text=msg,
                            caller="non-chief-caller",
                            owner_ref=owner_ref_str,
                            result={"ok": False, "reason": "chief_only_refused", "error": chief_err},
                        )
                        await self._send_json(
                            writer,
                            403,
                            {
                                "ok": False,
                                "error": f"Refused: only the live managed keeper-born chief-of-staff seat may send as owner ({chief_err})",
                                "reason": "chief_only_refused",
                            },
                        )
                        return
                    local_target = await self._to_thread(self.backend.find_session, name)
                    if not local_target:
                        await self._send_json(
                            writer,
                            404,
                            {"ok": False, "error": f"Live session not found: {name}", "reason": "session_not_found"},
                        )
                        return
                    try:
                        res_ao = await self._to_thread(
                            _send_as_owner_verbatim,
                            chief_sess=chief_sess,
                            target_sess=local_target,
                            message=msg,
                            owner_ref=owner_ref_str,
                            files=files_list,
                        )
                        self.bump()
                        await self._send_json(writer, 200, res_ao, guard_path=path)
                    except _OwnerSendError as exc:
                        await self._send_json(writer, exc.status, exc.to_payload())
                    except Exception as exc:
                        await self._send_json(writer, 500, {"ok": False, "error": str(exc)})
                    return
                intr = bool(body_json.get("interrupt", False))
                raw_sender = str(body_json.get("sender") or "").strip()
                sender = raw_sender or DEFAULT_OWNER_NAME
                sender_cwd = str(body_json.get("sender_cwd") or "").strip() or None
                caller_kind_send = (
                    str(headers.get("x-fleet-caller-kind") or body_json.get("caller_kind") or "").strip().lower()
                )
                explicit_agent_send = caller_kind_send == "agent" or bool(sender_cwd)
                is_browser_send = bool(headers.get("origin") or headers.get("sec-fetch-site"))
                relabeled_from_owner = False
                relabeled_peer_kind = ""
                is_agent_send = explicit_agent_send
                if is_owner_sender(sender):
                    if explicit_agent_send:
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Refused: agent-originated send cannot use an owner sender alias",
                                "reason": "owner_sender_spoof",
                            },
                        )
                        return
                    peer_res_send = await _get_loopback_peer()
                    peer_out_send = str(peer_res_send.get("outcome") or "could_not_check")
                    if peer_out_send == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if peer_out_send == "agent":
                        if not is_browser_send:
                            await self._send_json(
                                writer,
                                403,
                                {
                                    "error": "Refused: agent-originated send cannot use an owner sender alias",
                                    "reason": "owner_sender_spoof",
                                },
                            )
                            return
                        # Loopback agent browser (managed seat, orphaned/unmanaged CLI, or Fleet agent_browser):
                        # keep the Deck browser lifeline open, but deliver LABELED as that peer — never bare owner!
                        sender = str(peer_res_send.get("label") or "agent-browser").strip() or "agent-browser"
                        relabeled_from_owner = True
                        relabeled_peer_kind = str(peer_res_send.get("kind") or "agent_browser")
                        is_agent_send = True
                    elif peer_out_send != "owner":
                        await _send_peer_check_unavailable()
                        return
                if not self.demo_mode:
                    m_apid = re.match(r"^agent-pid-(\d+)$", sender, re.I)
                    if m_apid and not sender_cwd and eff_loopback and peer_port and local_port:
                        _, sender_cwd = await self._to_thread(
                            resolve_loopback_peer_cwd,
                            peer_port,
                            local_port,
                            parent_pid_hint=int(m_apid.group(1)),
                        )
                    if m_apid and sender_cwd:
                        try:
                            cur_real = os.path.realpath(sender_cwd)
                            live_all = await self._to_thread(self.backend.list_sessions)
                            codex_cwd_hits = [
                                str(s["name"])
                                for s in live_all
                                if str(s.get("cli") or "").lower() == "codex"
                                and str(s.get("cwd") or "").strip()
                                and os.path.realpath(str(s["cwd"])) == cur_real
                            ]
                            if len(codex_cwd_hits) == 1:
                                sender = codex_cwd_hits[0]
                        except OSError:
                            pass
                local_sess = await self._to_thread(self.backend.find_session, name)
                if not local_sess and not self.demo_mode:
                    peer_hit = find_peer_for_session(name, self._peer_snapshots)
                    if peer_hit:
                        pcfg, psess = peer_hit
                        peer_send_body: dict[str, Any] = {"message": msg, "sender": sender, "interrupt": intr}
                        if not is_agent_send and is_owner_sender(sender):
                            peer_send_body["owner_send_source"] = _owner_send_source()
                        try:
                            pst, pbody = await self._to_thread(
                                peer_http_json,
                                pcfg,
                                "POST",
                                f"/api/sessions/{urllib.parse.quote(str(psess['name']), safe='')}/send",
                                peer_send_body,
                                timeout=12.0,
                            )
                            pbody["node"] = pcfg["id"]
                            if pst < 400 and isinstance(pbody, dict):
                                pbody.setdefault("queued", False)
                                pbody.setdefault("delivered_via", f"peer:{pcfg['id']}")
                                if pbody.get("delivered", True):
                                    pbody.setdefault("delivered_at", _utc_iso_now())
                                if relabeled_from_owner:
                                    pbody["sender"] = sender
                                    pbody["relabeled_from_owner"] = True
                                    pbody["peer_kind"] = relabeled_peer_kind
                            await self._send_json(writer, pst, pbody)
                        except PeerUnavailableError as e:
                            await self._send_json(writer, 502, {"error": str(e)})
                        return
                try:
                    res = await self._to_thread(self.backend.send_message, name, msg, sender, intr, sender_cwd=sender_cwd)
                    if isinstance(res, dict):
                        res = dict(res)
                        res.setdefault("node", self.backend.get_self_node().get("id"))
                        res["queued"] = bool(res.get("queued", False))
                        res.setdefault("delivered_via", None)
                        if res.get("delivered", True):
                            res.setdefault("delivered_at", _utc_iso_now())
                        else:
                            res.setdefault("delivered_at", None)
                        if relabeled_from_owner:
                            res["sender"] = sender
                            res["relabeled_from_owner"] = True
                            res["peer_kind"] = relabeled_peer_kind
                    send_accepted = (
                        True
                        if not isinstance(res, dict)
                        else bool(res.get("ok", True) and (res.get("delivered", True) or res.get("queued", False)))
                    )
                    if not is_agent_send and is_owner_sender(sender) and send_accepted:
                        canon_target = str(
                            (local_sess or {}).get("name")
                            or (res.get("to") if isinstance(res, dict) else None)
                            or name
                        )
                        rec_source = _owner_send_source()
                        rec_text = msg.strip()
                        rec_brief = ""
                        if peer_authed:
                            fwd_src = str(body_json.get("owner_send_source") or "").strip()
                            if fwd_src in _VALID_OWNER_SEND_SOURCES:
                                rec_source = fwd_src
                            fwd_text = str(body_json.get("owner_send_text") or "").strip()
                            if fwd_text:
                                rec_text = fwd_text
                            rec_brief = str(body_json.get("owner_send_brief") or "").strip()
                        eff_client_mid = str(body_json.get("client_msg_id") or "").strip()[:80] or f"ow-{secrets.token_hex(8)}"

                        def _call_rec_owner() -> Any:
                            try:
                                return self.backend.record_owner_send(
                                    canon_target,
                                    rec_text,
                                    source=rec_source,
                                    brief=rec_brief,
                                    sent_at=(res.get("delivered_at") if isinstance(res, dict) else None),
                                    client_msg_id=eff_client_mid,
                                )
                            except TypeError:
                                return self.backend.record_owner_send(
                                    canon_target,
                                    rec_text,
                                    source=rec_source,
                                    brief=rec_brief,
                                    sent_at=(res.get("delivered_at") if isinstance(res, dict) else None),
                                )

                        await self._to_thread(_call_rec_owner)
                        if isinstance(res, dict):
                            res["msg_id"] = eff_client_mid
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/sessions/") and path.endswith("/interrupt"):
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/interrupt")])
                local_sess = await self._to_thread(self.backend.find_session, name)
                if not local_sess and not self.demo_mode:
                    peer_hit = find_peer_for_session(name, self._peer_snapshots)
                    if peer_hit:
                        pcfg, psess = peer_hit
                        try:
                            pst, pbody = await self._to_thread(
                                peer_http_json,
                                pcfg,
                                "POST",
                                f"/api/sessions/{urllib.parse.quote(str(psess['name']), safe='')}/interrupt",
                                {},
                                timeout=12.0,
                            )
                            pbody["node"] = pcfg["id"]
                            await self._send_json(writer, pst, pbody)
                        except PeerUnavailableError as e:
                            await self._send_json(writer, 502, {"error": str(e)})
                        return
                try:
                    res = await self._to_thread(self.backend.interrupt_session, name)
                    res.setdefault("node", self.backend.get_self_node().get("id"))
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/sessions/") and path.endswith("/stop-bg"):
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/stop-bg")])
                try:
                    sess = await self._to_thread(self.backend.find_exact_session, name)
                    if not sess:
                        sess = await self._to_thread(self.backend.find_session, name)
                    if not sess:
                        await self._send_json(writer, 404, {"error": f"Session not found: {name}"})
                        return
                    target_pids = body_json.get("pids")
                    res = await self._to_thread(self.backend.stop_bg_procs, sess, target_pids)
                    self.bump()
                    payload = sanitize_deck_state_payload(
                        await self._to_thread(self.backend.build_state_payload, False),
                        preserve_demo_links=self.demo_mode,
                    )
                    await self._send_json(writer, 200, {**res, "state": payload}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/sessions/") and path.endswith("/park"):
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/park")])
                try:
                    res = await self._to_thread(
                        self.backend.park_session,
                        name,
                        owner_token=self.owner_token,
                        handoff_path=body_json.get("handoff_path") or None,
                        force=bool(body_json.get("force", False)),
                        stop_bg=bool(body_json.get("stop_bg", False)),
                    )
                    parked_name = str(res.get("name") or name)
                    cur_sessions = [
                        s
                        for s in ((self._cached_state or {}).get("sessions") or [])
                        if not (isinstance(s, dict) and str(s.get("name") or "").strip().lower() == parked_name.lower())
                    ]
                    parked_now = await self._to_thread(self.backend.list_parked_sessions, live_sessions=cur_sessions)
                    all_briefs = await self._to_thread(self.backend.list_briefs)
                    self._patch_cached_after_park(parked_name, parked_now, all_briefs)
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/sessions/") and path.endswith("/handoff"):
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/handoff")])
                if not await _enforce_passkey_stepup(f"handoff-session:{name}"):
                    return
                target_acc = str(body_json.get("account") or "").strip()
                if not target_acc:
                    await self._send_json(writer, 400, {"error": "Missing target 'account' in request body"})
                    return
                try:
                    res = await self._to_thread(
                        self.backend.handoff_session,
                        name,
                        target_account=target_acc,
                        owner_token=self.owner_token,
                        headless=bool(body_json.get("headless", False)),
                        stop_bg=bool(body_json.get("stop_bg", False)),
                        force=bool(body_json.get("force", True)),
                    )
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except PermissionError as e:
                    await self._send_json(writer, 403, {"error": str(e)})
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/sessions/") and path.endswith("/reopen"):
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/reopen")])
                try:
                    res = await self._to_thread(
                        self.backend.reopen_session,
                        name,
                        owner_token=self.owner_token,
                        cli=body_json.get("cli") or None,
                        account=body_json.get("account") or None,
                        model=body_json.get("model") or None,
                        effort=body_json.get("effort") or None,
                        prompt=body_json.get("prompt") or None,
                        headless=bool(body_json.get("headless", False)),
                    )
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/sessions/spawn":
                if not peer_authed and not await _enforce_passkey_stepup("spawn-session"):
                    return
                if isinstance(body_json.get("no_auto_relaunch"), bool) and not peer_authed:
                    ag_spawn = await _check_agent_origin(check_loopback_peer=True)
                    if ag_spawn == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_spawn == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Refused: setting no_auto_relaunch at spawn is the owner's job",
                                "reason": "agent_caller_refused",
                            },
                        )
                        return
                spawn_name = str(body_json.get("name") or "").strip()
                target_node = str(body_json.get("node") or "").strip().lower()
                self_node_id = str(self.backend.get_self_node().get("id") or "local").strip().lower()
                if not self.demo_mode and target_node and target_node != self_node_id:
                    pcfg = self.backend.get_peer(target_node)
                    if not pcfg or not pcfg.get("enabled", True):
                        await self._send_json(writer, 400, {"error": f"Unknown or disabled peer node: {target_node}"})
                        return
                    if spawn_name and not body_json.get("migrate_from"):
                        if await self._to_thread(self.backend.find_exact_session, spawn_name):
                            await self._send_json(
                                writer,
                                400,
                                {"error": f"Session name '{spawn_name}' is already live on node '{self_node_id}'"},
                            )
                            return
                    fwd_body = {k: v for k, v in body_json.items() if k != "node"}
                    try:
                        pst, pbody = await self._to_thread(
                            peer_http_json, pcfg, "POST", "/api/sessions/spawn", fwd_body, timeout=65.0
                        )
                        pbody["node"] = pcfg["id"]
                        if pst < 400:
                            asyncio.create_task(self._poll_peers_once())
                        await self._send_json(writer, pst, pbody)
                    except PeerUnavailableError as e:
                        await self._send_json(writer, 502, {"error": str(e)})
                    return
                if not self.demo_mode and spawn_name and not body_json.get("migrate_from"):
                    peer_dup = find_peer_for_session(spawn_name, self._peer_snapshots)
                    if peer_dup and str(peer_dup[1].get("name") or "").strip().lower() == spawn_name.lower():
                        await self._send_json(
                            writer,
                            400,
                            {"error": f"Session name '{spawn_name}' is already live on peer node '{peer_dup[0]['id']}'"},
                        )
                        return
                wait_sec = float(body_json.get("wait_sec") or 55.0)
                wait_sec = max(1.0, min(115.0, wait_sec))

                async def _run_spawn_job() -> dict[str, Any]:
                    res = await self._to_thread(
                        self.backend.spawn_session,
                        name=spawn_name,
                        cli=str(body_json.get("cli") or "claude"),
                        account=body_json.get("account") or None,
                        cwd=str(body_json.get("cwd") or ""),
                        role=str(body_json.get("role") or "worker"),
                        prompt=str(body_json.get("prompt") or ""),
                        model=body_json.get("model") or None,
                        effort=body_json.get("effort") or None,
                        remote_control=bool(body_json.get("remote_control", True)),
                        new_window=bool(body_json.get("new_window", False)),
                        resume_id=body_json.get("resume_id") or None,
                        migrate_from=body_json.get("migrate_from") or None,
                        confirm_remote_restart=bool(body_json.get("confirm_remote_restart", False)),
                        extra_env=body_json.get("env") or None,
                        capability_tier=body_json.get("capability_tier") or None,
                        needs_tags=body_json.get("needs_tags") or None,
                        handoff_path=body_json.get("handoff_path") or None,
                        headless=bool(body_json.get("headless", False)),
                        raw_prompt=bool(body_json.get("raw_prompt", False)),
                        owner_token=self.owner_token,
                        node=body_json.get("node") or None,
                        no_auto_relaunch=(
                            bool(body_json["no_auto_relaunch"])
                            if isinstance(body_json.get("no_auto_relaunch"), bool)
                            else None
                        ),
                    )
                    self.bump()
                    new_sess = await self._to_thread(self.backend.find_exact_session, str(res.get("name") or ""))
                    slim_out: dict[str, Any] = dict(res)
                    if new_sess:
                        slim_out["session"] = {
                            "name": new_sess.get("name"),
                            "cli": new_sess.get("cli"),
                            "account": new_sess.get("account"),
                            "role": new_sess.get("role"),
                            "cwd": new_sess.get("cwd"),
                            "state": new_sess.get("state"),
                            "blocked_dialog": new_sess.get("blocked_dialog"),
                            "session_id": new_sess.get("session_id"),
                            "tty": new_sess.get("tty"),
                            "managed": new_sess.get("managed"),
                        }
                    return slim_out

                task = asyncio.create_task(_run_spawn_job())

                def _log_bg_spawn_done(t: asyncio.Task[Any]) -> None:
                    try:
                        exc = t.exception()
                        if exc is not None:
                            sys.stderr.write(
                                f"[fleetd] {time.strftime('%Y-%m-%d %H:%M:%S')} bg spawn '{spawn_name}' raised: {exc!r}\n"
                            )
                            sys.stderr.flush()
                        else:
                            res = t.result()
                            if isinstance(res, dict) and not res.get("ok"):
                                sys.stderr.write(
                                    f"[fleetd] {time.strftime('%Y-%m-%d %H:%M:%S')} bg spawn '{spawn_name}' failed: "
                                    f"{res.get('error') or res}\n"
                                )
                                sys.stderr.flush()
                    except BaseException:
                        pass
                    self.bump()

                task.add_done_callback(_log_bg_spawn_done)
                try:
                    slim_out = await asyncio.wait_for(asyncio.shield(task), timeout=wait_sec)
                    await self._send_json(writer, 200, slim_out)
                except asyncio.TimeoutError:
                    self.bump()
                    await self._send_json(
                        writer,
                        202,
                        {
                            "ok": True,
                            "pending": True,
                            "status": "starting",
                            "state": "starting",
                            "name": spawn_name,
                            "message": (
                                f"Launch of '{spawn_name}' is still running in the background under load "
                                "(visible as 'starting' in fleet_list). Do NOT re-spawn; poll fleet_list."
                            ),
                        },
                    )
                except Exception as e:
                    from .pins import SeatRelaunchLockedError

                    if isinstance(e, SeatRelaunchLockedError):
                        await self._send_json(
                            writer,
                            409,
                            {"error": str(e), "reason": e.kind, "locked": True, "detail": e.detail},
                        )
                    else:
                        await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/briefs":
                try:
                    brief = await self._to_thread(
                        self.backend.post_brief,
                        session=str(body_json.get("session") or "unknown"),
                        title=str(body_json.get("title") or ""),
                        summary=str(body_json.get("summary") or ""),
                        po_link=body_json.get("po_link"),
                        project=body_json.get("project"),
                        options=list(body_json.get("options") or []),
                        choices=body_json.get("choices") if isinstance(body_json.get("choices"), list) else None,
                        refs=body_json.get("refs") if isinstance(body_json.get("refs"), list) else None,
                        kind=body_json.get("kind"),
                        passkey_required=bool(body_json.get("passkey_required", False)),
                        replace_previous=bool(body_json.get("replace_previous", True)),
                    )
                    all_briefs = await self._to_thread(self.backend.list_briefs)
                    payload = self._patch_cached_briefs(all_briefs)
                    self.bump()
                    out: dict[str, Any] = {"ok": True, "brief": brief}
                    if payload is not None and bool(body_json.get("include_state", False)):
                        out["state"] = sanitize_deck_state_payload(payload, preserve_demo_links=self.demo_mode)
                    await self._send_json(writer, 200, out, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/briefs/") and path.endswith("/reopen"):
                bid = urllib.parse.unquote(path[len("/api/briefs/") : -len("/reopen")])
                try:
                    existing = await self._to_thread(self.backend.get_brief, bid)
                    if existing is None:
                        await self._send_json(writer, 404, {"error": f"Brief not found: {bid}"})
                        return
                    if not await _enforce_passkey_stepup(f"reopen-brief:{bid}"):
                        return
                    brief = await self._to_thread(self.backend.reopen_brief, bid)
                    all_briefs = await self._to_thread(self.backend.list_briefs)
                    self._patch_cached_briefs(all_briefs)
                    self.bump()
                    safe_brief = _sanitize_deck_brief_list([brief])[0] if isinstance(brief, dict) else brief
                    await self._send_json(writer, 200, {"ok": True, "brief": safe_brief}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/briefs/") and path.endswith("/resolve"):
                bid = urllib.parse.unquote(path[len("/api/briefs/") : -len("/resolve")])
                try:
                    answer_text = str(body_json.get("answer") or body_json.get("reply") or "").strip()
                    chosen_opt = str(
                        body_json.get("chosen_option") or body_json.get("option") or body_json.get("choice") or ""
                    ).strip()
                    raw_resolved_by = str(body_json.get("resolved_by") or "").strip()
                    raw_source = str(body_json.get("source") or "").strip()
                    raw_sender = str(body_json.get("sender") or "").strip()
                    deliver = bool(body_json.get("deliver", True))

                    if chosen_opt and answer_text and answer_text.lower() != chosen_opt.lower():
                        outgoing = f"{chosen_opt} — {answer_text}"
                    else:
                        outgoing = answer_text or chosen_opt

                    resolver_claims_owner = (
                        (not raw_resolved_by)
                        or is_owner_sender(raw_resolved_by)
                        or (raw_resolved_by.lower() in _UI_OWNER_RESOLVE_SOURCES)
                    )
                    sender_claims_owner = (bool(raw_sender) and is_owner_sender(raw_sender)) or (
                        deliver and bool(outgoing) and is_owner_sender(raw_sender or DEFAULT_OWNER_NAME)
                    )
                    claims_owner = resolver_claims_owner or sender_claims_owner
                    resolve_origin = await _check_agent_origin(check_loopback_peer=claims_owner)
                    if resolve_origin == "could_not_check" and claims_owner:
                        await _send_peer_check_unavailable()
                        return
                    is_agent_resolve = resolve_origin == "agent"
                    if is_agent_resolve and claims_owner:
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Refused: agent-originated brief resolve cannot be recorded or delivered as the owner",
                                "reason": "owner_resolve_spoof",
                            },
                        )
                        return

                    existing = await self._to_thread(self.backend.get_brief, bid)
                    if existing is None:
                        await self._send_json(writer, 404, {"error": f"Brief not found: {bid}"})
                        return
                    if existing.get("status") == "resolved":
                        await self._send_json(
                            writer,
                            409,
                            {
                                "ok": False,
                                "already_resolved": True,
                                "error": "Brief already resolved",
                                "brief": existing,
                            },
                        )
                        return

                    if existing.get("passkey_required"):
                        if not await _enforce_passkey_stepup(f"resolve-brief:{bid}"):
                            return

                    if is_agent_resolve:
                        resolved_by = raw_resolved_by
                        sender = raw_sender or raw_resolved_by
                    else:
                        resolved_by = raw_resolved_by or raw_source or DEFAULT_OWNER_NAME
                        sender = raw_sender or DEFAULT_OWNER_NAME

                    delivery_error = None
                    delivered = False
                    queued = False
                    delivered_via: str | None = None
                    delivered_at: str | None = None
                    delivered_node: str | None = None
                    delivered_via_peer = False
                    if deliver and outgoing:
                        target_sess = existing.get("session")
                        if target_sess and target_sess != "unknown":
                            delivered_msg = format_brief_answer_message(existing, outgoing)
                            local_target = await self._to_thread(self.backend.find_session, target_sess)
                            if local_target is None and not self.demo_mode:
                                peer_hit = find_peer_for_session(target_sess, self._peer_snapshots)
                            else:
                                peer_hit = None
                            if peer_hit is not None:
                                delivered_via_peer = True
                                pcfg, psess = peer_hit
                                peer_brief_body: dict[str, Any] = {
                                    "message": delivered_msg,
                                    "sender": sender,
                                    "interrupt": False,
                                }
                                if (
                                    not is_agent_resolve
                                    and (is_owner_sender(resolved_by) or resolved_by.lower() in _UI_OWNER_RESOLVE_SOURCES)
                                    and is_owner_sender(sender)
                                ):
                                    peer_brief_body["owner_send_source"] = _owner_send_source()
                                    peer_brief_body["owner_send_text"] = outgoing
                                    peer_brief_body["owner_send_brief"] = bid
                                try:
                                    pst, pbody = await self._to_thread(
                                        peer_http_json,
                                        pcfg,
                                        "POST",
                                        f"/api/sessions/{urllib.parse.quote(str(psess['name']), safe='')}/send",
                                        peer_brief_body,
                                        timeout=12.0,
                                    )
                                    if pst < 400 and isinstance(pbody, dict) and pbody.get("ok", True):
                                        delivered = bool(pbody.get("delivered", True))
                                        queued = bool(pbody.get("queued", False))
                                        delivered_via = str(pbody.get("delivered_via") or f"peer:{pcfg['id']}")
                                        delivered_at = str(pbody.get("delivered_at") or _utc_iso_now()) if delivered else None
                                        delivered_node = str(pcfg["id"])
                                    else:
                                        delivery_error = str(
                                            (pbody.get("error") if isinstance(pbody, dict) else None)
                                            or f"Peer HTTP {pst}"
                                        )
                                except PeerUnavailableError as pe:
                                    delivery_error = str(pe)
                            else:
                                try:
                                    send_res = await self._to_thread(self.backend.send_message, target_sess, delivered_msg, sender, False)
                                    if isinstance(send_res, dict):
                                        delivered = bool(send_res.get("delivered", True))
                                        queued = bool(send_res.get("queued", False))
                                        dv = send_res.get("delivered_via")
                                        delivered_via = str(dv) if dv else None
                                        delivered_at = str(send_res.get("delivered_at") or _utc_iso_now()) if delivered else None
                                        delivered_node = str(send_res.get("node") or self.backend.get_self_node().get("id") or "") or None
                                    else:
                                        delivered = True
                                        delivered_at = _utc_iso_now()
                                except Exception as se:
                                    delivery_error = str(se)

                    resolved = await self._to_thread(
                        self.backend.resolve_brief,
                        bid,
                        resolution_note=str(body_json.get("resolution_note") or ""),
                        answer=answer_text,
                        chosen_option=chosen_opt,
                        resolved_by=resolved_by,
                    )
                    if (
                        not delivered_via_peer
                        and not is_agent_resolve
                        and (is_owner_sender(resolved_by) or resolved_by.lower() in _UI_OWNER_RESOLVE_SOURCES)
                        and is_owner_sender(sender)
                        and deliver
                        and outgoing
                        and (delivered or queued)
                        and existing.get("session")
                        and existing.get("session") != "unknown"
                    ):
                        await self._to_thread(
                            self.backend.record_owner_send,
                            str(existing["session"]),
                            outgoing,
                            source=_owner_send_source(),
                            brief=bid,
                            sent_at=delivered_at,
                        )
                    all_briefs = await self._to_thread(self.backend.list_briefs)
                    payload = self._patch_cached_briefs(all_briefs)
                    self.bump()
                    out: dict[str, Any] = {
                        "ok": True,
                        "brief": resolved,
                        "delivered": delivered,
                        "queued": queued,
                        "delivered_via": delivered_via,
                        "delivered_at": delivered_at,
                    }
                    if delivered_node:
                        out["node"] = delivered_node
                    want_state = (
                        bool(body_json.get("include_state", False))
                        or str(body_json.get("source") or "").strip().lower() == "fleet-deck"
                    )
                    if payload is not None and want_state:
                        out["state"] = sanitize_deck_state_payload(payload, preserve_demo_links=self.demo_mode)
                    if delivery_error:
                        out["delivery_error"] = delivery_error
                    await self._send_json(writer, 200, out, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/projects/") and path.endswith("/pause"):
                # Project-level pause is Fleet / chief-of-staff / fleet-usage controlled (never open to remote PO proxy)
                if not eff_loopback and not check_request_auth(headers, False, self.owner_token):
                    await self._send_json(writer, 403, {"error": "Project pause requires local loopback or owner token"})
                    return
                slug = urllib.parse.unquote(path[len("/api/projects/") : -len("/pause")]).strip()
                try:
                    rec = await self._to_thread(
                        self.backend.set_project_pause,
                        slug,
                        bool(body_json.get("paused", True)),
                        reason=str(body_json.get("reason") or ""),
                        by=str(body_json.get("by") or ""),
                    )
                    all_briefs = await self._to_thread(self.backend.list_briefs)
                    self._patch_cached_briefs(all_briefs)
                    self.bump()
                    await self._send_json(writer, 200, {"ok": True, **rec}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/proposals/") and path.endswith("/approve"):
                if not await _enforce_passkey_stepup("approve-proposal"):
                    return
                pid = urllib.parse.unquote(path[len("/api/proposals/") : -len("/approve")])
                try:
                    res = await self._to_thread(
                        self.backend.approve_proposal,
                        pid,
                        owner_token=self.owner_token,
                        overrides=body_json.get("overrides") or {},
                    )
                    self.bump()
                    payload = sanitize_deck_state_payload(
                        await self._to_thread(self.backend.build_state_payload, False),
                        preserve_demo_links=self.demo_mode,
                    )
                    await self._send_json(writer, 200, {**res, "state": payload}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/proposals/") and path.endswith("/reject"):
                pid = urllib.parse.unquote(path[len("/api/proposals/") : -len("/reject")])
                try:
                    res = await self._to_thread(
                        self.backend.reject_proposal,
                        pid,
                        reason=str(body_json.get("reason") or ""),
                        owner_token=self.owner_token,
                    )
                    self.bump()
                    payload = sanitize_deck_state_payload(
                        await self._to_thread(self.backend.build_state_payload, False),
                        preserve_demo_links=self.demo_mode,
                    )
                    await self._send_json(writer, 200, {**res, "state": payload}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/accounts/browser":
                if not await _enforce_passkey_stepup("set-browser-account"):
                    return
                try:
                    actor = str(body_json.get("actor") or f"fleet-deck-ui:{peer_ip}")
                    reason = str(body_json.get("reason") or "browser-account-set")
                    res = await self._to_thread(
                        self.backend.set_browser_account,
                        body_json.get("account"),
                        owner_token=self.owner_token,
                        actor=actor,
                        reason=reason,
                        restart_tagged=bool(body_json.get("restart_tagged", True)),
                        force_restart=bool(body_json.get("force_restart", False)),
                        headless=bool(body_json.get("headless", False)),
                    )
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/sessions/") and path.endswith("/pause"):
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/pause")])
                try:
                    paused_val = bool(body_json.get("paused", True))
                    res = await self._to_thread(self.backend.set_session_paused, name, paused_val)
                    self._patch_cached_session_pause(str(res.get("name") or name), paused_val)
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/sessions/") and path.endswith("/tags"):
                name = urllib.parse.unquote(path[len("/api/sessions/") : -len("/tags")])
                try:
                    res = await self._to_thread(
                        self.backend.set_session_needs_tags,
                        name,
                        list(body_json.get("needs_tags") or []),
                        owner_token=self.owner_token,
                        migrate_if_needed=bool(body_json.get("migrate_if_needed", False)),
                        headless=bool(body_json.get("headless", False)),
                    )
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path.startswith("/api/accounts/") and path.endswith("/toggle"):
                if not await _enforce_passkey_stepup("toggle-account"):
                    return
                aid = urllib.parse.unquote(path[len("/api/accounts/") : -len("/toggle")])
                try:
                    actor = str(body_json.get("actor") or f"fleet-deck-ui:{peer_ip}")
                    reason = str(body_json.get("reason") or "ui-toggle")
                    res = await self._to_thread(
                        self.backend.set_account_enabled,
                        aid,
                        bool(body_json.get("enabled", True)),
                        actor=actor,
                        reason=reason,
                    )
                    self.bump()
                    await self._send_json(writer, 200, {"ok": True, "account": res}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            # WebAuthn / Passkey (Face ID / Touch ID) & Trusted Tailscale Device management
            if method == "POST" and path == "/api/webauthn/register/options":
                if not headers.get("origin"):
                    await self._send_json(
                        writer,
                        403,
                        {"error": "Passkey registration requires opening Fleet Deck in a browser."},
                    )
                    return
                had_passkeys = self.backend.has_registered_passkeys()
                if had_passkeys and not await _enforce_passkey_stepup(
                    "register-passkey", require_on_loopback=True
                ):
                    return
                try:
                    rp_id, _ = _webauthn_rp_and_origins()
                    user_n = DEFAULT_OWNER_NAME if self.demo_mode else (_owner_tailscale_login() or DEFAULT_OWNER_NAME)
                    opts = self.backend.begin_registration(rp_id, user_name=user_n)
                    chal_str = str(opts.get("challenge") or "").strip() if isinstance(opts, dict) else ""
                    if chal_str:
                        now_ts = time.time()
                        self._reg_challenge_stepped_up = {
                            k: v for k, v in self._reg_challenge_stepped_up.items() if v[0] >= now_ts
                        }
                        self._reg_challenge_stepped_up[chal_str] = (now_ts + 180.0, bool(had_passkeys))
                    await self._send_json(writer, 200, {"ok": True, "options": opts}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/webauthn/register/verify":
                if not headers.get("origin"):
                    await self._send_json(
                        writer,
                        403,
                        {"error": "Passkey registration verification requires opening Fleet Deck in a browser."},
                    )
                    return
                try:
                    cred_payload = body_json.get("credential") or body_json
                    chal_str = ""
                    if isinstance(cred_payload, dict):
                        resp_obj = cred_payload.get("response") if isinstance(cred_payload.get("response"), dict) else {}
                        cd_b64 = str(resp_obj.get("clientDataJSON") or "").strip()
                        if cd_b64:
                            pad = "=" * ((4 - len(cd_b64) % 4) % 4)
                            cd_obj = json.loads(base64.urlsafe_b64decode(cd_b64 + pad).decode("utf-8"))
                            if isinstance(cd_obj, dict):
                                chal_str = str(cd_obj.get("challenge") or "").strip()
                    now_ts = time.time()
                    reg_meta = self._reg_challenge_stepped_up.pop(chal_str, None) if chal_str else None
                    if not self.demo_mode and self.backend.has_registered_passkeys():
                        if not reg_meta or reg_meta[0] < now_ts or not reg_meta[1]:
                            await self._send_json(
                                writer,
                                400,
                                {"error": "Registration challenge missing step-up confirmation, expired, or already used"},
                            )
                            return
                    rp_id, origins = _webauthn_rp_and_origins()
                    res = await self._to_thread(
                        self.backend.finish_registration,
                        cred_payload,
                        expected_rp_id=rp_id,
                        expected_origins=origins,
                        label=str(body_json.get("label") or ""),
                    )
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/webauthn/assert/options":
                try:
                    rp_id, _ = _webauthn_rp_and_origins()
                    action_str = str(body_json.get("action") or "high_impact")
                    mm = _passkey_rp_mismatch_payload(action_str, rp_id)
                    if mm is not None:
                        await self._send_json(writer, 428, mm)
                        return
                    opts = self.backend.begin_assertion(rp_id, action=action_str)
                    await self._send_json(writer, 200, {"ok": True, "options": opts}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/webauthn/assert/verify":
                try:
                    rp_id, origins = _webauthn_rp_and_origins()
                    res = await self._to_thread(
                        self.backend.finish_assertion,
                        body_json.get("credential") or body_json,
                        expected_rp_id=rp_id,
                        expected_origins=origins,
                    )
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/webauthn/revoke":
                if self.backend.has_registered_passkeys():
                    if not headers.get("origin"):
                        await self._send_json(
                            writer,
                            403,
                            {"error": "Passkey revocation requires opening Fleet Deck in a browser with biometric confirmation."},
                        )
                        return
                    if not await _enforce_passkey_stepup("revoke-passkey", require_on_loopback=True):
                        return
                try:
                    ok = await self._to_thread(self.backend.revoke_passkey, str(body_json.get("id") or ""))
                    self.bump()
                    await self._send_json(writer, 200, {"ok": ok}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/devices/enroll":
                if self.backend.has_registered_passkeys():
                    if not headers.get("origin"):
                        await self._send_json(
                            writer,
                            403,
                            {"error": "Device enrollment requires opening Fleet Deck in a browser with biometric confirmation."},
                        )
                        return
                    if not await _enforce_passkey_stepup("enroll-device", require_on_loopback=True):
                        return
                try:
                    rec = await self._to_thread(
                        self.backend.enroll_device,
                        str(body_json.get("stable_id") or ""),
                        node_key=str(body_json.get("node_key") or ""),
                        label=str(body_json.get("label") or ""),
                        os_name=str(body_json.get("os") or ""),
                        ip=str(body_json.get("ip") or ""),
                        enrolled_by="passkey" if self.backend.has_registered_passkeys() else "owner",
                    )
                    self.bump()
                    await self._send_json(writer, 200, {"ok": True, "device": rec}, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/devices/revoke":
                if self.backend.has_registered_passkeys():
                    if not headers.get("origin"):
                        await self._send_json(
                            writer,
                            403,
                            {"error": "Device revocation requires opening Fleet Deck in a browser with biometric confirmation."},
                        )
                        return
                    if not await _enforce_passkey_stepup("revoke-device", require_on_loopback=True):
                        return
                try:
                    res = await self._to_thread(self.backend.revoke_device, str(body_json.get("stable_id") or ""))
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/iterm/test-tab":
                try:
                    ok_tab, msg_tab = await self._to_thread(self.backend.test_iterm_tab, True)
                    await self._send_json(writer, 200 if ok_tab else 500, {"ok": bool(ok_tab), "message": msg_tab})
                except Exception as e:
                    await self._send_json(writer, 500, {"ok": False, "error": str(e)})
                return

            if method == "POST" and path == "/api/settings/auto-relaunch":
                if not await _enforce_passkey_stepup("auto-relaunch-setting"):
                    return
                try:
                    enabled = bool(body_json.get("enabled", False))
                    res = await self._to_thread(self.backend.set_auto_relaunch_on_boot, enabled)
                    if isinstance(self._cached_state, dict):
                        updated = dict(self._cached_state)
                        updated["auto_relaunch_on_boot"] = enabled
                        now_ts = time.time()
                        updated["updated_at"] = now_ts
                        self._last_patch_at = now_ts
                        self._store_state_snapshot(updated, is_patch=True)
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/settings/orphan-auto-relaunch":
                if not await _enforce_passkey_stepup("orphan-auto-relaunch-setting"):
                    return
                if not peer_authed:
                    ag_set = await _check_agent_origin(check_loopback_peer=True)
                    if ag_set == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_set == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Refused: changing orphan_auto_relaunch is the owner's job",
                                "reason": "agent_caller_refused",
                            },
                        )
                        return
                raw_mode = body_json.get("mode") if "mode" in body_json else body_json.get("orphan_auto_relaunch")
                if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ("report-only", "on"):
                    await self._send_json(writer, 400, {"error": "mode must be 'report-only' or 'on'"})
                    return
                mode = raw_mode.strip().lower()
                try:
                    res = await self._to_thread(self.backend.set_orphan_auto_relaunch, mode)
                    if isinstance(self._cached_state, dict):
                        updated = dict(self._cached_state)
                        updated["orphan_auto_relaunch"] = mode
                        now_ts = time.time()
                        updated["updated_at"] = now_ts
                        self._last_patch_at = now_ts
                        self._store_state_snapshot(updated, is_patch=True)
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "GET" and path == "/api/push/vapid-key":
                pub_cfg = await self._to_thread(load_vapid_public_config)
                p_st = await self._to_thread(build_push_state_payload)
                await self._send_json(
                    writer,
                    200,
                    {
                        "configured": bool(pub_cfg),
                        "public_key": pub_cfg["public_key"] if pub_cfg else None,
                        "subject_is_placeholder": bool(p_st.get("subject_is_placeholder")),
                        "proven": bool(p_st.get("proven")),
                        "status": p_st.get("status"),
                        "subscription_count": int(p_st.get("subscription_count") or 0),
                    },
                    guard_path=path,
                )
                return

            if method == "GET" and path == "/api/push/status":
                p_st = await self._to_thread(build_push_state_payload)
                await self._send_json(writer, 200, _sanitize_deck_push(p_st), guard_path=path)
                return

            if method == "POST" and path == "/api/push/subscribe":
                if not peer_authed:
                    ag_ps = await _check_agent_origin(check_loopback_peer=True)
                    if ag_ps == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_ps == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {"error": "Refused: enrolling a phone push subscription is the owner's job", "reason": "agent_caller_refused"},
                        )
                        return
                if not await _enforce_passkey_stepup("push-subscribe"):
                    return
                sub_obj = body_json.get("subscription") if isinstance(body_json.get("subscription"), dict) else body_json
                dev_id = str((ts_device or {}).get("stable_id") or body_json.get("device_id") or "").strip()
                enrolled_lbl = ""
                if dev_id:
                    try:
                        td = await self._to_thread(load_trusted_devices)
                        for d_item in (td.get("enrolled") or []):
                            if isinstance(d_item, dict) and str(d_item.get("stable_id") or "").strip() == dev_id:
                                enrolled_lbl = str(d_item.get("label") or "").strip()
                                break
                    except Exception:
                        enrolled_lbl = ""
                lbl = (
                    str(body_json.get("label") or "").strip()
                    or enrolled_lbl
                    or str((ts_device or {}).get("label") or (ts_device or {}).get("host_name") or (ts_device or {}).get("computed_name") or "").strip()
                    or ("This Mac" if (eff_loopback and not ts_device) else "")
                )
                try:
                    reg_sub = await self._to_thread(
                        register_push_subscription,
                        sub_obj,
                        device_id=dev_id,
                        label=lbl,
                    )
                    p_st = await self._to_thread(build_push_state_payload)
                    self._cached_state_bytes = None
                    self._cached_deck_bytes = None
                    self.bump()
                    await self._send_json(
                        writer,
                        200,
                        {
                            "ok": True,
                            "id": reg_sub["id"],
                            "label": reg_sub["label"],
                            "subscription_count": reg_sub["subscription_count"],
                            "proven": bool(p_st.get("proven")),
                            "status": p_st.get("status"),
                        },
                        guard_path=path,
                    )
                except ValueError as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if (method == "DELETE" and path == "/api/push/subscribe") or (method == "POST" and path == "/api/push/unsubscribe"):
                if not peer_authed:
                    ag_pu = await _check_agent_origin(check_loopback_peer=True)
                    if ag_pu == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_pu == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {"error": "Refused: removing a phone push subscription is the owner's job", "reason": "agent_caller_refused"},
                        )
                        return
                if not await _enforce_passkey_stepup("push-unsubscribe"):
                    return
                removed = await self._to_thread(
                    remove_push_subscription,
                    sub_id=body_json.get("id") or (query.get("id") or [None])[0],
                    endpoint=body_json.get("endpoint"),
                    device_id=body_json.get("device_id"),
                )
                p_st = await self._to_thread(build_push_state_payload)
                self._cached_state_bytes = None
                self._cached_deck_bytes = None
                self.bump()
                await self._send_json(
                    writer,
                    200,
                    {"ok": True, "removed": removed, "subscription_count": int(p_st.get("subscription_count") or 0), "proven": bool(p_st.get("proven"))},
                    guard_path=path,
                )
                return

            if method == "POST" and path == "/api/push/test":
                if not peer_authed:
                    ag_pt = await _check_agent_origin(check_loopback_peer=True)
                    if ag_pt == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_pt == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {"error": "Refused: sending a test phone alert is the owner's job", "reason": "agent_caller_refused"},
                        )
                        return
                if not await _enforce_passkey_stepup("push-test-alert"):
                    return
                raw_delay = body_json.get("delay_sec", DEFAULT_TEST_ALERT_DELAY_SEC)
                raw_sub_id = body_json.get("id") or body_json.get("subscription_id") or body_json.get("sub_id")
                try:
                    rec = await self._to_thread(schedule_test_alert, delay_sec=raw_delay, sub_id=raw_sub_id)
                except ValueError as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                    return

                async def _delayed_push_test(tid: str, wait_s: float) -> None:
                    try:
                        if wait_s > 0:
                            await asyncio.sleep(wait_s)
                        if self._closing:
                            return
                        await self._to_thread(deliver_scheduled_test_alert, tid)
                        self._cached_state_bytes = None
                        self._cached_deck_bytes = None
                        self.bump()
                    except asyncio.CancelledError:
                        return
                    except Exception:
                        return

                t_task = asyncio.create_task(_delayed_push_test(str(rec["id"]), float(rec["delay_sec"])))
                self._extra_tasks.add(t_task)
                t_task.add_done_callback(self._extra_tasks.discard)
                self._cached_state_bytes = None
                self._cached_deck_bytes = None
                self.bump()
                p_st = await self._to_thread(build_push_state_payload)
                await self._send_json(
                    writer,
                    200,
                    {
                        "ok": True,
                        "test_id": rec["id"],
                        "subscription_id": rec.get("subscription_id"),
                        "state": rec["state"],
                        "delay_sec": rec["delay_sec"],
                        "scheduled_for": rec["scheduled_for"],
                        "proven": bool(p_st.get("proven")),
                    },
                    guard_path=path,
                )
                return

            if method == "POST" and path == "/api/push/opened":
                if not peer_authed:
                    ag_po = await _check_agent_origin(check_loopback_peer=True)
                    if ag_po == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_po == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {"error": "Refused: only the owner tapping the alert can record opened proof", "reason": "agent_caller_refused"},
                        )
                        return
                tid = str(body_json.get("test_id") or "").strip()
                raw_open_sub_id = body_json.get("subscription_id") or body_json.get("sub_id") or body_json.get("id")
                try:
                    res_open = await self._to_thread(record_test_alert_opened, tid, sub_id=raw_open_sub_id)
                    self._cached_state_bytes = None
                    self._cached_deck_bytes = None
                    self.bump()
                    await self._send_json(writer, 200, res_open, guard_path=path)
                except ValueError as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/settings/chief-self-heal":
                if not peer_authed:
                    ag_csh = await _check_agent_origin(check_loopback_peer=True)
                    if ag_csh == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_csh == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Refused: changing chief_self_heal is the owner's job",
                                "reason": "agent_caller_refused",
                            },
                        )
                        return
                if not await _enforce_passkey_stepup("chief-self-heal-setting"):
                    return
                raw_mode = body_json.get("mode") if "mode" in body_json else body_json.get("chief_self_heal")
                if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ("off", "on"):
                    await self._send_json(writer, 400, {"error": "mode must be 'off' or 'on'"})
                    return
                mode = raw_mode.strip().lower()
                try:
                    res = await self._to_thread(self.backend.set_chief_self_heal, mode)
                    if isinstance(self._cached_state, dict):
                        updated = dict(self._cached_state)
                        updated["chief_self_heal"] = mode
                        now_ts = time.time()
                        updated["updated_at"] = now_ts
                        self._last_patch_at = now_ts
                        self._store_state_snapshot(updated, is_patch=True)
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and (
                (path.startswith("/api/seats/") and path.endswith("/relaunch"))
                or (path.startswith("/api/sessions/") and path.endswith("/relaunch"))
            ):
                pfx = "/api/seats/" if path.startswith("/api/seats/") else "/api/sessions/"
                name = urllib.parse.unquote(path[len(pfx) : -len("/relaunch")]).strip()
                if not name:
                    await self._send_json(writer, 400, {"error": "Missing seat name"})
                    return
                # (A) WHO: Refuse EVERY agent-origin request FIRST, whatever the body says — even with spoofed browser headers.
                if not peer_authed:
                    ag_relaunch = await _check_agent_origin(check_loopback_peer=True)
                    if ag_relaunch == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_relaunch == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Refused: relaunching a session is the owner's or Fleet's own job",
                                "reason": "agent_caller_refused",
                            },
                        )
                        return

                is_chief_target = name.strip().lower() == role_name("supervisor").strip().lower()
                dry_run = bool(body_json.get("dry_run", False))
                confirm_remote = bool(body_json.get("confirm_remote_restart", False))
                force = bool(body_json.get("force", False))
                confirm_force = bool(body_json.get("confirm_force", False))
                try:
                    wait_idle_sec = max(
                        0.0, min(300.0, float(body_json.get("wait_idle") or body_json.get("wait_idle_sec") or 0.0))
                    )
                except (TypeError, ValueError):
                    await self._send_json(writer, 400, {"error": "Invalid wait_idle value"})
                    return

                chief_deck_passkey_verified = False
                if is_chief_target:
                    is_local_bearer_cli = (
                        eff_loopback
                        and not proxied_remote
                        and not ts_owner_authed
                        and has_bearer_owner
                        and not headers.get("origin")
                        and not headers.get("sec-fetch-site")
                    )
                    is_human_tty_cli = is_local_bearer_cli and headers.get("x-fleet-human-tty") == "1"
                    if is_human_tty_cli:
                        pass
                    elif is_local_bearer_cli and not confirm_remote:
                        # Local CLI / Bearer without --i-am-owner falls through to RemoteRestartConfirmationRequiredError (409).
                        pass
                    else:
                        # Deck (remote OR loopback) or unverified confirm_remote on chief ALWAYS requires a fresh passkey!
                        if not await _enforce_passkey_stepup(
                            "relaunch-chief",
                            require_on_loopback=True,
                            fail_closed_if_unregistered=True,
                        ):
                            return
                        chief_deck_passkey_verified = True
                        confirm_remote = True
                else:
                    if not await _enforce_passkey_stepup("relaunch-seat"):
                        return

                # (B) WHEN: --force overrides only from the Deck owner (with explicit confirm_force) or human TTY CLI.
                # For Deck-restarted chief-of-staff, force and wait_idle are never honored (immediate idle-only).
                if force and not chief_deck_passkey_verified:
                    is_deck_owner = bool(
                        ts_owner_authed
                        or headers.get("origin")
                        or headers.get("sec-fetch-site")
                    )
                    is_human_tty_cli = headers.get("x-fleet-human-tty") == "1"
                    if not (is_deck_owner or is_human_tty_cli):
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Refused: force relaunch is only allowed from the Deck owner or an interactive human TTY",
                                "reason": "force_owner_required",
                            },
                        )
                        return
                    if not confirm_force:
                        await self._send_json(
                            writer,
                            409,
                            {
                                "error": "Force relaunch can interrupt an active turn or child process; confirm to proceed",
                                "reason": "force_confirmation_required",
                                "confirm_required": True,
                            },
                        )
                        return

                from .pins import (
                    SeatBusyError,
                    SeatKeeperUnavailableError,
                    SeatLivenessProofError,
                    SeatNotEligibleError,
                    SeatRelaunchLockedError,
                )
                from .spawner import RemoteRestartConfirmationRequiredError

                seat_low_target = name.strip().lower()

                def _set_cached_healing(active: bool, *, clear_orphan: bool = False, seat_res_name: str | None = None) -> None:
                    if not isinstance(self._cached_state, dict):
                        return
                    s_low = str(seat_res_name or name).strip().lower()
                    updated = dict(self._cached_state)
                    if isinstance(updated.get("sessions"), list):
                        new_sessions = []
                        for s in updated["sessions"]:
                            if not isinstance(s, dict) or str(s.get("name") or "").strip().lower() != s_low:
                                new_sessions.append(s)
                                continue
                            ns = dict(s)
                            if active:
                                ns["can_restart"] = False
                                prev_o = ns.get("orphan") if isinstance(ns.get("orphan"), dict) else None
                                if prev_o is not None:
                                    ns["orphan"] = {**prev_o, "healing": True, "can_restart": False}
                                else:
                                    # Merely-idle restart: keep orphaned=False while exposing orphan.healing=True.
                                    ns["orphan"] = {
                                        "reason": "owner_relaunch",
                                        "reasons": ["owner_relaunch"],
                                        "access_lost": False,
                                        "protected": bool(is_chief_target),
                                        "can_restart": False,
                                        "held": False,
                                        "hold_reason": "",
                                        "healing": True,
                                        "will_auto_relaunch": False,
                                        "retry_at": None,
                                        "gave_up": False,
                                        "notice": "",
                                        "since": time.time(),
                                    }
                            elif clear_orphan:
                                ns["orphaned"] = False
                                ns["orphan"] = None
                                if not ns.get("remote_node"):
                                    ns["can_restart"] = True
                            else:
                                prev_o = ns.get("orphan") if isinstance(ns.get("orphan"), dict) else None
                                if prev_o is not None:
                                    if prev_o.get("reason") == "owner_relaunch" and not ns.get("orphaned"):
                                        ns["orphan"] = None
                                    else:
                                        ns["orphan"] = {**prev_o, "healing": False, "can_restart": True}
                                if not ns.get("remote_node"):
                                    ns["can_restart"] = True
                            new_sessions.append(ns)
                        updated["sessions"] = new_sessions
                    if clear_orphan and isinstance(updated.get("orphans"), dict):
                        odict = dict(updated["orphans"])
                        oseats = [
                            sn for sn in (odict.get("orphan_seats") or []) if str(sn).strip().lower() != s_low
                        ]
                        odict["orphan_seats"] = oseats
                        odict["orphan_count"] = len(oseats)
                        odict["ok"] = len(oseats) == 0
                        updated["orphans"] = odict
                    if clear_orphan and isinstance(updated.get("urgent_alerts"), list):
                        updated["urgent_alerts"] = [
                            a
                            for a in updated["urgent_alerts"]
                            if not (isinstance(a, dict) and str(a.get("seat") or "").strip().lower() == s_low)
                        ]
                    now_ts = time.time()
                    updated["updated_at"] = now_ts
                    self._last_patch_at = now_ts
                    self._store_state_snapshot(updated, is_patch=True)
                    self.bump()

                lock_acquired_here = False

                def _on_lock_acquired() -> None:
                    nonlocal lock_acquired_here
                    lock_acquired_here = True
                    loop = self._loop
                    if loop and not loop.is_closed():
                        loop.call_soon_threadsafe(lambda: _set_cached_healing(True))

                async def _run_relaunch_job() -> dict[str, Any]:
                    try:
                        res_inner = await self._to_thread(
                            self.backend.relaunch_seat_in_place,
                            name,
                            owner_token=self.owner_token,
                            dry_run=dry_run,
                            confirm_remote_restart=confirm_remote,
                            wait_idle_sec=(0.0 if chief_deck_passkey_verified else wait_idle_sec),
                            force=(False if chief_deck_passkey_verified else force),
                            source=("deck_chief_relaunch" if chief_deck_passkey_verified else "api"),
                            is_auto=False,
                            require_keeper=chief_deck_passkey_verified,
                            require_resume_id=chief_deck_passkey_verified,
                            reject_wait_idle=chief_deck_passkey_verified,
                            busy_reason_override=("chief_not_idle" if chief_deck_passkey_verified else None),
                            verify_liveness=chief_deck_passkey_verified,
                            on_lock_acquired=(_on_lock_acquired if not dry_run else None),
                        )
                    except Exception:
                        # Only clear cached healing if THIS call actually acquired the lock; never let a
                        # rejected concurrent press (409 in_progress / busy) clobber an active relaunch's healing=True!
                        if not dry_run and lock_acquired_here:
                            _set_cached_healing(False, clear_orphan=False)
                        raise
                    if not dry_run:
                        _set_cached_healing(False, clear_orphan=True, seat_res_name=str(res_inner.get("seat") or seat_low_target))
                    return res_inner

                relaunch_task = self._track_task(asyncio.create_task(_run_relaunch_job()))

                def _consume_bg_exc(t: asyncio.Task[Any]) -> None:
                    if t.cancelled():
                        return
                    try:
                        t.exception()
                    except Exception:
                        pass

                relaunch_task.add_done_callback(_consume_bg_exc)

                try:
                    # Shield from client TCP disconnect (e.g., phone screen lock during 30s liveness proof):
                    # the restart + proof finishes and publishes final state over SSE even if the caller drops.
                    res = await asyncio.shield(relaunch_task)
                    await self._send_json(writer, 200, res, guard_path=path)
                except RemoteRestartConfirmationRequiredError as e:
                    await self._send_json(
                        writer,
                        409,
                        {
                            "error": str(e),
                            "confirm_required": True,
                            "reason": "remote_restart",
                            "detail": {"guard": e.guard_reason},
                        },
                    )
                except SeatKeeperUnavailableError as e:
                    await self._send_json(
                        writer,
                        409,
                        {"error": str(e), "reason": "keeper_unavailable", "detail": e.detail},
                    )
                except SeatNotEligibleError as e:
                    await self._send_json(
                        writer,
                        409,
                        {"error": str(e), "reason": e.code, "detail": e.detail},
                    )
                except SeatLivenessProofError as e:
                    await self._send_json(
                        writer,
                        502,
                        {"ok": False, "error": str(e), "reason": "liveness_proof_failed", "proof": e.proof},
                    )
                except SeatRelaunchLockedError as e:
                    await self._send_json(
                        writer,
                        409,
                        {"error": str(e), "reason": e.kind, "locked": True, "detail": e.detail},
                    )
                except SeatBusyError as e:
                    await self._send_json(
                        writer,
                        409,
                        {"error": str(e), "reason": e.reason, "busy": True, "detail": e.detail},
                    )
                except PermissionError as e:
                    await self._send_json(writer, 403, {"error": str(e)})
                except ValueError as e:
                    msg = str(e)
                    code = 404 if "not found" in msg.lower() else 400
                    await self._send_json(writer, code, {"error": msg})
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and (
                (path.startswith("/api/seats/") and path.endswith("/no-auto-relaunch"))
                or (path.startswith("/api/sessions/") and path.endswith("/no-auto-relaunch"))
            ):
                if not await _enforce_passkey_stepup("seat-no-auto-relaunch"):
                    return
                pfx = "/api/seats/" if path.startswith("/api/seats/") else "/api/sessions/"
                name = urllib.parse.unquote(path[len(pfx) : -len("/no-auto-relaunch")]).strip()
                if not name:
                    await self._send_json(writer, 400, {"error": "Missing seat name"})
                    return
                if "enabled" in body_json:
                    raw_val = body_json.get("enabled")
                elif "no_auto_relaunch" in body_json:
                    raw_val = body_json.get("no_auto_relaunch")
                else:
                    await self._send_json(writer, 400, {"error": "Missing 'enabled' boolean (or null to reset)"})
                    return
                if raw_val is not None and not isinstance(raw_val, bool):
                    await self._send_json(writer, 400, {"error": "'enabled' must be a boolean or null"})
                    return
                # Refuse EVERY agent-origin write (on, off, or default, for any seat — supervisor or not).
                if not peer_authed:
                    ag_nar = await _check_agent_origin(check_loopback_peer=True)
                    if ag_nar == "could_not_check":
                        await _send_peer_check_unavailable()
                        return
                    if ag_nar == "agent":
                        await self._send_json(
                            writer,
                            403,
                            {
                                "error": "Refused: changing no_auto_relaunch is the owner's job",
                                "reason": "agent_caller_refused",
                            },
                        )
                        return
                try:
                    res = await self._to_thread(self.backend.set_seat_no_auto_relaunch, name, raw_val)
                    self.bump()
                    await self._send_json(writer, 200, res, guard_path=path)
                except ValueError as e:
                    msg = str(e)
                    code = 404 if "not found" in msg.lower() else 400
                    await self._send_json(writer, code, {"error": msg})
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            if method == "POST" and path == "/api/sessions/relaunch-all":
                if not await _enforce_passkey_stepup("relaunch-all"):
                    return
                try:
                    only_raw = body_json.get("only")
                    only_set = (
                        {str(x).strip() for x in only_raw if str(x).strip()}
                        if isinstance(only_raw, list) and only_raw
                        else None
                    )
                    include_paused = bool(body_json.get("include_paused", False))
                    dry_run = bool(body_json.get("dry_run", False))
                    batch_size = max(1, min(12, int(body_json.get("batch_size") or 4)))
                    batch_delay = max(0.0, min(15.0, float(body_json.get("batch_delay", 3.0))))
                    prefer_headless = bool(body_json.get("prefer_headless", False))
                    headless_fallback = bool(body_json.get("headless_fallback", True))

                    pending = await self._to_thread(
                        self.backend.list_unstarted_manifest_sessions,
                        None,
                        include_paused=include_paused,
                    )
                    if only_set:
                        only_low = {n.lower() for n in only_set}
                        pending = [p for p in pending if str(p.get("name") or "").lower() in only_low]

                    if self.demo_mode or dry_run or len(pending) <= 8:
                        res = await self._to_thread(
                            self.backend.relaunch_manifest,
                            only=only_set,
                            dry_run=dry_run,
                            owner_token=self.owner_token,
                            batch_size=batch_size,
                            batch_delay=batch_delay,
                            include_paused=include_paused,
                            headless_fallback=headless_fallback,
                            prefer_headless=prefer_headless,
                        )
                        self.bump()
                        await self._send_json(writer, 200, res, guard_path=path)
                    else:
                        async def _bg_relaunch() -> None:
                            try:
                                r = await self._to_thread(
                                    relaunch_manifest,
                                    only=only_set,
                                    dry_run=False,
                                    owner_token=self.owner_token,
                                    batch_size=batch_size,
                                    batch_delay=batch_delay,
                                    include_paused=include_paused,
                                    headless_fallback=headless_fallback,
                                    prefer_headless=prefer_headless,
                                )
                                post_brief(
                                    session=role_name("director"),
                                    title=f"Resumed {len(r.get('launched') or [])} sessions",
                                    kind="info",
                                    summary=(
                                        f"Paced manifest relaunch finished: "
                                        f"**{len(r.get('launched_iterm') or [])}** in iTerm2, "
                                        f"**{len(r.get('launched_headless') or [])}** headless, "
                                        f"**{len(r.get('skipped_live') or [])}** already live, "
                                        f"**{len(r.get('skipped_paused') or [])}** paused skipped, "
                                        f"**{len(r.get('failed') or [])}** failed."
                                    ),
                                    project="fleet-deck",
                                    replace_previous=False,
                                )
                            except Exception:
                                pass
                            finally:
                                self.bump()

                        self._track_task(asyncio.create_task(_bg_relaunch()))
                        await self._send_json(
                            writer,
                            202,
                            {
                                "ok": True,
                                "started": True,
                                "queued_count": len(pending),
                                "names": [str(p["name"]) for p in pending],
                                "message": f"Resuming {len(pending)} unstarted sessions in batches of {batch_size}.",
                            },
                        )
                except Exception as e:
                    await self._send_json(writer, 400, {"error": str(e)})
                return

            # Optional private extension HTTP routes (none in clean public tree)
            if not self.demo_mode and _EXTENSION_HTTP_HANDLERS:
                for ext_handler in list(_EXTENSION_HTTP_HANDLERS):
                    handled = await ext_handler(
                        self,
                        writer,
                        method,
                        path,
                        query,
                        headers,
                        body_json,
                        eff_loopback=eff_loopback,
                        peer_authed=peer_authed,
                    )
                    if handled:
                        return

            # Static web files
            rel = "index.html" if path == "/" else path.lstrip("/")
            if ".." in Path(rel).parts:
                await self._send_response(writer, 403, "Forbidden", b"Forbidden\n")
                return
            fpath = (WEB_DIR / rel).resolve()
            if not str(fpath).startswith(str(WEB_DIR.resolve())) or not fpath.is_file():
                await self._send_response(writer, 404, "Not Found", b"Not Found\n")
                return
            ctype, _ = mimetypes.guess_type(str(fpath))
            if fpath.suffix == ".js":
                ctype = "application/javascript; charset=utf-8"
            elif fpath.suffix == ".css":
                ctype = "text/css; charset=utf-8"
            elif fpath.suffix == ".html":
                ctype = "text/html; charset=utf-8"
            elif fpath.suffix == ".woff2":
                ctype = "font/woff2"
            elif fpath.suffix == ".woff":
                ctype = "font/woff"
            elif fpath.suffix == ".svg":
                ctype = "image/svg+xml"
            raw_bytes = fpath.read_bytes()
            extra_hdrs: list[tuple[str, str]] = []
            if rel == "index.html":
                raw_bytes = raw_bytes.replace(b"__BUILD__", self.deck_version.encode())
                extra_hdrs.extend(renew_cookie_hdrs or [])
            if rel.startswith(("apps/", "avatars/")):
                etag = f'"{hashlib.sha256(raw_bytes).hexdigest()[:16]}"'
                extra_hdrs.append(("ETag", etag))
                if headers.get("if-none-match") == etag:
                    await self._send_response(writer, 304, "Not Modified", b"", ctype or "application/octet-stream", extra_hdrs)
                    return
            await self._send_response(writer, 200, "OK", raw_bytes, ctype or "application/octet-stream", extra_hdrs)

        except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        except Exception as e:
            try:
                await self._send_json(writer, 500, {"error": str(e)})
            except Exception:
                pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _legacy_queue_sweeper(self) -> None:
        from .agent_browser import maybe_auto_hide_agent_browser
        from .messaging import flush_stale_legacy_queues
        from .spawner import reap_headless_procs

        tick = 0
        while True:
            try:
                await asyncio.sleep(6.0)
                tick += 1
                reap_headless_procs()
                if not self._use_external_worker:
                    await self._to_thread(flush_stale_legacy_queues, 5.0)
                    if tick % 3 == 0:
                        await self._to_thread(maybe_auto_hide_agent_browser)
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    async def _watchdog_loop(self) -> None:
        last_orphans_mono = 0.0
        orphans_interval_sec = max(5.0, float(os.environ.get("FLEET_ORPHAN_SWEEP_SEC", "60.0") or 60.0))
        while True:
            try:
                if not self._use_external_worker:
                    now_m = time.monotonic()
                    if last_orphans_mono <= 0.0 or (now_m - last_orphans_mono) >= orphans_interval_sec:
                        last_orphans_mono = now_m
                        await self._to_thread(sweep_orphaned_seats, auto_relaunch=None)
                await asyncio.sleep(25.0)
                if not self._use_external_worker:
                    await self._to_thread(run_watchdog_tick)
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    async def _state_refresher_loop(self) -> None:
        """Keep the /api/state & SSE snapshot warm without blocking the HTTP server's GIL."""
        if self._use_external_worker:
            # Out-of-process nice-10 state_worker builds snapshots; HTTP server only stats/reads one file.
            self._load_snapshot_from_disk()
            self._spawn_state_worker()
            while True:
                try:
                    self._spawn_state_worker()
                    if self._load_snapshot_from_disk():
                        async with self._cond:
                            self._cond.notify_all()
                    if self._refresh_event is not None:
                        if self._refresh_event.is_set():
                            self._refresh_event.clear()
                            self._touch_worker_bump()
                        try:
                            await asyncio.wait_for(self._refresh_event.wait(), timeout=0.6)
                        except asyncio.TimeoutError:
                            pass
                    else:
                        await asyncio.sleep(0.6)
                except asyncio.CancelledError:
                    break
                except Exception:
                    await asyncio.sleep(1.0)
            return

        last_sig: tuple[Any, ...] | None = None
        last_build_mono = 0.0
        while True:
            try:
                now_m = time.monotonic()
                sig = await self._to_thread(_disk_state_signature)
                triggered = bool(self._refresh_event and self._refresh_event.is_set())
                if self._refresh_event is not None:
                    self._refresh_event.clear()
                if self._cached_state_bytes is None or triggered or sig != last_sig or (now_m - last_build_mono) >= 6.0:
                    seq_before = self._seq
                    payload = await self._to_thread(build_state_payload, False)
                    if self._seq != seq_before:
                        # A mutation bumped state while build_state_payload was in flight; don't clobber patched cache.
                        if self._refresh_event is not None:
                            self._refresh_event.set()
                        continue
                    self._store_state_snapshot(payload)
                    last_sig = sig
                    last_build_mono = time.monotonic()
                    async with self._cond:
                        self._cond.notify_all()
                if self._refresh_event is not None:
                    try:
                        await asyncio.wait_for(self._refresh_event.wait(), timeout=3.0)
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(3.0)
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(2.0)

    async def _auto_relaunch_on_boot_once(
        self,
        *,
        settle_delay_sec: float = 30.0,
        max_uptime_sec: float = 600.0,
    ) -> dict[str, Any]:
        """If opted in and host freshly booted with 0 live sessions, run paced manifest relaunch and post a brief."""
        if not get_auto_relaunch_on_boot():
            return {"ran": False, "reason": "disabled"}
        uptime = await self._to_thread(get_system_uptime_sec)
        if uptime is None or uptime >= max_uptime_sec:
            return {"ran": False, "reason": "not_fresh_boot", "uptime_sec": uptime}
        if settle_delay_sec > 0:
            await asyncio.sleep(settle_delay_sec)
        if not get_auto_relaunch_on_boot():
            return {"ran": False, "reason": "disabled_after_settle"}
        live = await self._to_thread(list_sessions)
        if live:
            return {"ran": False, "reason": "already_running", "live_count": len(live)}
        res = await self._to_thread(
            relaunch_manifest,
            owner_token=self.owner_token,
            batch_size=4,
            batch_delay=3.0,
            include_paused=False,
            headless_fallback=True,
        )
        launched = res.get("launched") or []
        if launched or (res.get("failed") or []):
            try:
                await self._to_thread(
                    post_brief,
                    session=role_name("director"),
                    title=f"Auto-resumed {len(launched)} sessions after reboot",
                    kind="info",
                    summary=(
                        f"Mac booted ({int(uptime)}s uptime) with 0 live sessions; auto-relaunch resumed "
                        f"**{len(res.get('launched_iterm') or [])}** in iTerm2, "
                        f"**{len(res.get('launched_headless') or [])}** headless, "
                        f"skipped **{len(res.get('skipped_paused') or [])}** paused and "
                        f"**{len(res.get('skipped_parked') or [])}** parked "
                        f"(**{len(res.get('failed') or [])}** failed)."
                    ),
                    project="fleet-deck",
                    replace_previous=False,
                )
            except Exception:
                pass
        self.bump()
        return {"ran": True, **res}

    async def _bug_watcher_loop(self) -> None:
        """Background bug-report inbox watcher inside fleetd (no session crons)."""
        await asyncio.sleep(12.0)
        while True:
            interval = 180.0
            try:
                cfg = await self._to_thread(load_bug_watcher_config)
                interval = max(30.0, float(cfg.get("poll_interval_sec") or 180.0))
                any_enabled = any(
                    isinstance(a, dict) and a.get("enabled") for a in (cfg.get("apps") or {}).values()
                )
                if any_enabled:
                    res = await self._to_thread(
                        poll_bug_inboxes,
                        immediate=False,
                        owner_token=self.owner_token,
                    )
                    if res.get("wakes") or any(
                        isinstance(v, dict) and v.get("new_seen") for v in (res.get("apps") or {}).values()
                    ):
                        self.bump()
            except asyncio.CancelledError:
                break
            except Exception:
                pass
            await asyncio.sleep(interval)

    async def _demo_clock_loop(self) -> None:
        """Lightweight in-memory ticker for `--demo` mode (zero disk/process/network I/O)."""
        last_sig = self.backend.clock_signature()
        while True:
            try:
                if self.backend.is_clock_paused():
                    if self._refresh_event is not None:
                        await self._refresh_event.wait()
                        self._refresh_event.clear()
                    else:
                        await asyncio.sleep(0.5)
                    last_sig = self.backend.clock_signature()
                    continue
                await asyncio.sleep(0.25)
                cur_sig = self.backend.clock_signature()
                if cur_sig != last_sig:
                    last_sig = cur_sig
                    payload = await self._to_thread(self.backend.build_state_payload, False)
                    self._store_state_snapshot(payload)
                    async with self._cond:
                        self._cond.notify_all()
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(0.5)

    async def _tailscale_bind_loop(self) -> None:
        """Bind a secondary listener strictly to this Mac's Tailscale IP for multi-Mac peer sync (never 0.0.0.0).

        Retries cleanly until Tailscale is up, and rebinds if the tailnet IP ever changes.
        """
        while True:
            try:
                resolver = self._tailscale_ip_fn or _resolve_tailscale_bind_ip
                ts_ip = str((await self._to_thread(resolver)) or "").strip()
                if ts_ip and is_tailscale_ip(ts_ip):
                    if self._tailscale_server is None or self._tailscale_bound_ip != ts_ip:
                        if self._tailscale_server is not None:
                            self._tailscale_server.close()
                            await self._tailscale_server.wait_closed()
                            self._tailscale_server = None
                            self._tailscale_bound_ip = None
                        try:
                            self._tailscale_server = await asyncio.start_server(
                                self._accept_client, ts_ip, self._bound_port
                            )
                            self._tailscale_bound_ip = ts_ip
                        except OSError:
                            self._tailscale_server = None
                            self._tailscale_bound_ip = None
                sleep_s = max(30.0, self._tailscale_retry_sec) if self._tailscale_server is not None else self._tailscale_retry_sec
                await asyncio.sleep(sleep_s)
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(self._tailscale_retry_sec)

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._refresh_event = asyncio.Event()
        if self.demo_mode:
            self._use_external_worker = False
            self.server = await asyncio.start_server(self._accept_client, self.host, self.port)
            if self.port == 0 and self.server.sockets:
                self.port = int(self.server.sockets[0].getsockname()[1])
                self._bound_port = self.port
                if hasattr(self.backend, "port"):
                    self.backend.port = self.port
            payload = await self._to_thread(self.backend.build_state_payload, False)
            self._store_state_snapshot(payload)
            self._state_task = asyncio.create_task(self._demo_clock_loop())
            return

        ensure_dirs()
        if os.environ.get("FLEET_DISABLE_AUTO_VAPID") != "1":
            try:
                ensure_vapid_configured()
            except Exception:
                pass
        isolated = os.environ.get("FLEET_ISOLATED") == "1"
        # Use out-of-process nice-10 worker in production; keep in-process mode when tests patch build_state_payload.
        is_unpatched = getattr(build_state_payload, "__module__", "") == __name__ and getattr(
            build_state_payload, "__name__", ""
        ) == "build_state_payload"
        self._use_external_worker = (
            not isolated
            and os.environ.get("FLEET_INPROCESS_STATE_REFRESH") != "1"
            and is_unpatched
            and self.port != 0
        )
        self.server = await asyncio.start_server(self._accept_client, self.host, self.port)
        if self.server.sockets:
            self._bound_port = int(self.server.sockets[0].getsockname()[1])
        if self.bind_tailscale_peers and not is_tailscale_ip(self.host):
            self._tailscale_bind_task = asyncio.create_task(self._tailscale_bind_loop())
        self._state_task = asyncio.create_task(self._state_refresher_loop())
        if not isolated and os.environ.get("FLEET_DISABLE_PEERS") != "1":
            self._peer_task = asyncio.create_task(self._peer_poller_loop())
        if not isolated and os.environ.get("FLEET_DISABLE_SWEEPER") != "1":
            self._sweeper_task = asyncio.create_task(self._legacy_queue_sweeper())
        if not isolated and os.environ.get("FLEET_DISABLE_WATCHDOG") != "1":
            self._watchdog_task = asyncio.create_task(self._watchdog_loop())
        if not isolated and self.port != 0 and os.environ.get("FLEET_DISABLE_BUG_WATCHER") != "1":
            self._bug_watcher_task = asyncio.create_task(self._bug_watcher_loop())
        if not isolated and self.port != 0 and os.environ.get("FLEET_DISABLE_BOOT_RELAUNCH") != "1":
            self._boot_relaunch_task = asyncio.create_task(self._auto_relaunch_on_boot_once())

    async def close(self) -> None:
        self._closing = True
        if self._tailscale_server is not None:
            self._tailscale_server.close()
        if self.server is not None:
            self.server.close()
        if hasattr(self.backend, "cancel_timers"):
            try:
                self.backend.cancel_timers()
            except Exception:
                pass
        tasks = [
            t
            for t in (
                self._tailscale_bind_task,
                self._state_task,
                self._peer_task,
                self._sweeper_task,
                self._watchdog_task,
                self._bug_watcher_task,
                self._boot_relaunch_task,
                self._one_tap_refresh_task,
                *list(self._extra_tasks),
                *list(self._client_tasks),
            )
            if t is not None and not t.done()
        ]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.to_thread(self._stop_state_worker)
        ex = self._io_executor
        self._io_executor = None
        if ex is not None:
            await asyncio.to_thread(self._drain_io_executor, ex, self._close_drain_timeout_sec)
        if self._tailscale_server is not None:
            await self._tailscale_server.wait_closed()
            self._tailscale_server = None
            self._tailscale_bound_ip = None
        if self.server is not None:
            await self.server.wait_closed()
            self.server = None

    async def serve_forever(self) -> None:
        await self.start()
        assert self.server is not None
        async with self.server:
            await self.server.serve_forever()


_LOCAL_HOST_RE = re.compile(
    r"^(localhost|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+localhost|127\.0\.0\.1|\[::1\])(?::(\d{1,5}))?$",
    re.IGNORECASE,
)
_CORS_SIMPLE_CONTENT_TYPES = frozenset(
    {"text/plain", "multipart/form-data", "application/x-www-form-urlencoded"}
)


def _parse_host_header(raw_host: str | None) -> tuple[str, int | None] | None:
    """Parse an HTTP Host header into (lowercase_hostname, port_or_none), or None if malformed."""
    s = str(raw_host or "").strip()
    if not s or any(ch in s for ch in (" ", "\t", "/", "@", ",", "\\", "\r", "\n")):
        return None
    if s.startswith("["):
        end = s.find("]")
        if end < 2:
            return None
        host = s[1:end].lower()
        rest = s[end + 1 :]
        if not rest:
            return host, None
        if not rest.startswith(":") or not rest[1:].isdigit():
            return None
        port = int(rest[1:])
        return (host, port) if (1 <= port <= 65535) else None
    if s.count(":") > 1:
        return None
    if ":" in s:
        host, port_str = s.rsplit(":", 1)
        if not host or not port_str.isdigit():
            return None
        port = int(port_str)
        if not (1 <= port <= 65535):
            return None
        return host.lower(), port
    return s.lower(), None


def _is_local_host(raw_host: str | None) -> bool:
    """Return True iff `raw_host` is a local host name (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`, optional valid port)."""
    s = str(raw_host or "").strip()
    m = _LOCAL_HOST_RE.match(s)
    if not m:
        return False
    port_s = m.group(2)
    if port_s is not None:
        port = int(port_s)
        if not (1 <= port <= 65535):
            return False
    return True


def _is_allowed_host(
    raw_host: str | None,
    *,
    is_loopback: bool,
    via_tailscale_serve: bool,
    https_dns: str | None,
    demo_mode: bool = False,
) -> bool:
    """Return True iff `raw_host` is permitted (local name, PID-verified Tailscale Serve name, or Tailscale peer IP)."""
    parsed = _parse_host_header(raw_host)
    if parsed is None:
        return False
    if _is_local_host(raw_host):
        return True
    if demo_mode:
        return False
    hostname, _ = parsed
    canon_dns = str(https_dns or "").strip().rstrip(".").lower()
    if via_tailscale_serve:
        if canon_dns:
            return hostname == canon_dns
        # Cold-start fallback before first sys-cache.json write (only on PID-verified Tailscale Serve hop)
        return bool(hostname.endswith(".ts.net") and len(hostname) > 7 and ".." not in hostname)
    if not is_loopback:
        # Genuine direct Tailscale WireGuard peer (100.64.0.0/10 or fd7a:115c:a1e0::/48):
        # allow this node's Tailscale IP literal (peer sync / HTTPS redirect) or configured tailnet DNS only.
        ip_ok, ip_lb = is_allowed_ip(hostname)
        if ip_ok and not ip_lb:
            return True
        if canon_dns and hostname == canon_dns:
            return True
    return False


def _resolve_client_origin_and_host(
    *,
    orig_host: str,
    headers_map: dict[str, str],
    ts_owner_authed: bool,
    https_dns: str | None,
    https_port: int | None,
    is_loopback: bool,
    demo_mode: bool = False,
) -> tuple[str, str, str | None]:
    """Return (client_proto, client_host, expected_origin) using ONLY validated Host / Tailscale Serve headers."""
    if ts_owner_authed:
        raw_xfp = (headers_map.get("x-forwarded-proto") or "").strip().lower()
        client_proto = raw_xfp if raw_xfp in ("http", "https") else ("https" if (https_port or https_dns) else "http")
        raw_xfh = (headers_map.get("x-forwarded-host") or "").strip()
        valid_xfh = (
            raw_xfh
            if (
                raw_xfh
                and _is_allowed_host(
                    raw_xfh,
                    is_loopback=is_loopback,
                    via_tailscale_serve=True,
                    https_dns=https_dns,
                    demo_mode=demo_mode,
                )
            )
            else ""
        )
        client_host = valid_xfh if (valid_xfh and (":" in valid_xfh or ":" not in orig_host)) else (orig_host or valid_xfh)
        if https_dns and (not client_host or _is_local_host(client_host)):
            if https_port and https_port != 443:
                client_host = f"{https_dns}:{https_port}"
            else:
                client_host = https_dns
    else:
        client_proto = "http"
        client_host = orig_host
    expected_origin = (
        _canonical_http_origin(f"{client_proto}://{client_host}")
        if client_host and not any(ch in client_host for ch in (" ", "\t", "/", "@", ","))
        else None
    )
    return client_proto, client_host, expected_origin


def _check_browser_write_guard(
    *,
    method: str,
    path: str,
    raw_headers: list[tuple[str, str]],
    headers_map: dict[str, str],
    expected_origin: str | None,
    ts_owner_authed: bool,
    is_loopback: bool,
    peer_authed: bool = False,
    local_port: int | None,
    allow_fleet_uploads: bool = False,
    allow_binary_uploads: bool = False,
    upload_paths: tuple[str, ...] = (),
) -> tuple[int, str] | None:
    """Return `(status_code, reason)` to refuse a cross-origin or non-JSON browser write, or None if allowed."""
    if method in ("GET", "HEAD", "OPTIONS"):
        return None

    # 1. Sec-Fetch-Site, whenever present, MUST be same-origin.
    sfs_vals = [v.strip().lower() for k, v in raw_headers if k.lower() == "sec-fetch-site" and v.strip()]
    if any(v != "same-origin" for v in sfs_vals):
        return 403, "Forbidden: cross-site write refused"

    # 2. Origin, whenever present, MUST be single, valid, equal expected_origin (and match local_port on local).
    #    Every modern browser sends Sec-Fetch-Site whenever it sends any Sec-Fetch-* header, and Origin on every
    #    cross-origin POST. A request with NEITHER Origin NOR Sec-Fetch-Site (including Node 24 built-in fetch(),
    #    which adds `sec-fetch-mode: cors` alone) counts as a non-browser client (loopback or enrolled peer only).
    origin_vals = [v for k, v in raw_headers if k.lower() == "origin"]
    if origin_vals:
        canon_origins = [_canonical_http_origin(v) for v in origin_vals]
        if (
            len(origin_vals) != 1
            or not canon_origins[0]
            or not expected_origin
            or canon_origins[0] != expected_origin
        ):
            return 403, "Forbidden: origin mismatch refused"
        if not ts_owner_authed and local_port:
            u = urllib.parse.urlsplit(canon_origins[0])
            origin_port = u.port or (443 if u.scheme == "https" else 80)
            if origin_port != int(local_port):
                return 403, "Forbidden: origin port mismatch refused"
    elif sfs_vals:
        # Sec-Fetch-Site present without Origin still counts as a browser (already verified == same-origin above).
        pass
    else:
        # Neither Origin nor Sec-Fetch-Site (CLI, MCP, urllib, Node fetch, server-side relay, peer daemon):
        # accepted only on a loopback socket (with local Host already verified) or an enrolled Tailscale peer.
        if not is_loopback and not peer_authed:
            return 403, "Forbidden: write without Origin refused from non-loopback caller"

    # 3. Any browser write (Origin or Sec-Fetch-Site present) MUST carry application/json (else 415),
    #    except DELETE (never CORS-safelisted) and explicit binary upload routes with non-simple Content-Type.
    has_browser_hdrs = bool(origin_vals) or bool(sfs_vals)
    if has_browser_hdrs:
        ct = (headers_map.get("content-type") or "").split(";", 1)[0].strip().lower()
        if method == "DELETE":
            if ct and ct != "application/json":
                return 415, "Unsupported Media Type: DELETE write must have empty or application/json Content-Type"
            return None
        if allow_fleet_uploads and method == "PUT" and path.startswith("/api/uploads/") and path.endswith("/chunk"):
            if ct == "application/octet-stream":
                return None
            return 415, "Unsupported Media Type: upload chunk requires Content-Type: application/octet-stream"
        if allow_binary_uploads and method in ("POST", "PUT"):
            def _upload_path_ok(p: str) -> bool:
                if p.startswith("re:"):
                    try:
                        return bool(re.match(p[3:], path))
                    except re.error:
                        return False
                return path == p or path.startswith(p.rstrip("*") + "/") or path.startswith(p)

            path_allowed = (not upload_paths) or any(_upload_path_ok(p) for p in upload_paths)
            if path_allowed and ct and ct not in _CORS_SIMPLE_CONTENT_TYPES:
                return None
        if ct != "application/json":
            return 415, "Unsupported Media Type: browser writes require Content-Type: application/json"

    return None


def _canonical_http_origin(raw: str | None) -> str | None:
    """Return canonical lowercase `scheme://host[:port]` for an HTTP(S) Origin, or None if invalid."""
    s = str(raw or "").strip()
    if not s or s.lower() == "null" or s.endswith("/"):
        return None
    try:
        u = urllib.parse.urlsplit(s)
    except ValueError:
        return None
    scheme = (u.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    if not u.hostname or u.username or u.password or u.path or u.query or u.fragment:
        return None
    host = u.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = u.port
    except ValueError:
        return None
    default_port = 443 if scheme == "https" else 80
    if port is None or port == default_port:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


class LocalAppProxy:
    """Authenticated loopback stream proxy forwarding to a user-configured local web app (off unless configured)."""

    def __init__(
        self,
        listen_port: int,
        upstream_port: int,
        fleet_port: int,
        owner_token: str,
        host: str = "127.0.0.1",
        https_port: int | None = None,
        *,
        upstream_host: str = "localhost",
        allow_binary_uploads: bool = False,
        upload_paths: tuple[str, ...] | list[str] = (),
    ) -> None:
        self.listen_port = listen_port
        self.upstream_port = upstream_port
        self.fleet_port = fleet_port
        self.owner_token = owner_token
        self.host = host
        self.https_port = https_port
        self.upstream_connect_host = "127.0.0.1"
        self.upstream_host = (upstream_host or "localhost").strip() or "localhost"
        self.allow_binary_uploads = bool(allow_binary_uploads)
        self.upload_paths = tuple(str(p).strip() for p in (upload_paths or ()) if str(p).strip())
        self.server: asyncio.AbstractServer | None = None

    async def _pipe(self, src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except (ConnectionError, BrokenPipeError, asyncio.CancelledError, OSError):
            pass
        finally:
            try:
                if dst.can_write_eof():
                    dst.write_eof()
            except Exception:
                pass

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_writer: asyncio.StreamWriter | None = None
        try:
            peer = writer.get_extra_info("peername")
            sockname = writer.get_extra_info("sockname")
            peer_ip = peer[0] if peer else ""
            peer_port = int(peer[1]) if (peer and len(peer) >= 2) else None
            local_port = int(sockname[1]) if (sockname and len(sockname) >= 2) else self.listen_port
            allowed, is_loopback = is_allowed_ip(peer_ip)
            if not allowed:
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 10\r\nConnection: close\r\n\r\nForbidden\n")
                await writer.drain()
                return

            request_line = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not request_line:
                return

            raw_headers: list[tuple[str, str]] = []
            headers_map: dict[str, str] = {}
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=15.0)
                if not line or line in (b"\r\n", b"\n"):
                    break
                if b":" in line:
                    k, v = line.decode("latin-1").split(":", 1)
                    raw_headers.append((k.strip(), v.strip()))
                    headers_map[k.strip().lower()] = v.strip()

            # Rule 1 (DNS rebinding guard): require single valid Host header on EVERY method, reads included.
            host_vals = [v.strip() for k, v in raw_headers if k.lower() == "host"]
            if len(host_vals) != 1 or not host_vals[0]:
                body = b"Forbidden: missing or duplicate Host header\n"
                resp = (
                    f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("latin-1") + body
                writer.write(resp)
                await writer.drain()
                return
            orig_host = host_vals[0]

            # Redirect old plain-HTTP Tailscale IP requests to Tailscale HTTPS when active
            https_dns = _active_https_dns()
            if not is_loopback:
                if not _is_allowed_host(
                    orig_host,
                    is_loopback=False,
                    via_tailscale_serve=False,
                    https_dns=https_dns,
                    demo_mode=False,
                ):
                    body = b"Forbidden: disallowed Host header\n"
                    resp = (
                        f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\n"
                        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                    ).encode("latin-1") + body
                    writer.write(resp)
                    await writer.drain()
                    return
                if https_dns and self.https_port:
                    req_parts = request_line.decode("latin-1").strip().split(" ")
                    req_target = req_parts[1] if len(req_parts) >= 2 else "/"
                    loc = f"https://{https_dns}:{self.https_port}{req_target if req_target.startswith('/') else '/' + req_target}"
                    body = b"Redirecting to HTTPS...\n"
                    resp = (
                        f"HTTP/1.1 302 Found\r\nLocation: {loc}\r\n"
                        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                    ).encode("latin-1") + body
                    writer.write(resp)
                    await writer.drain()
                    return

            has_valid_cookie = check_request_auth(headers_map, False, self.owner_token)
            ts_owner_authed = False
            if headers_map.get("tailscale-user-login"):
                ts_check = await asyncio.to_thread(
                    verify_tailscale_serve_request,
                    is_loopback=is_loopback,
                    peer_port=peer_port,
                    local_port=local_port,
                    headers=headers_map,
                    owner_login=_owner_tailscale_login(),
                    has_valid_cookie=has_valid_cookie,
                )
                if not ts_check["ok"]:
                    st_code = int(ts_check.get("status") or 401)
                    reason_code = str(ts_check.get("reason") or "unauthorized")
                    log_auth_event(
                        {
                            "event": "proxy_auth_refused",
                            "listen_port": self.listen_port,
                            "status": st_code,
                            "reason": reason_code,
                            "peer_ip": peer_ip,
                            "peer_port": peer_port,
                            "local_port": local_port,
                            "xff": headers_map.get("x-forwarded-for") or "",
                            "hdr_login": headers_map.get("tailscale-user-login") or "",
                            "has_valid_cookie": has_valid_cookie,
                        }
                    )
                    body = f"Refused ({reason_code})\n".encode("utf-8")
                    reason_txt = "Forbidden" if st_code == 403 else "Unauthorized"
                    resp = (
                        f"HTTP/1.1 {st_code} {reason_txt}\r\nContent-Type: text/plain; charset=utf-8\r\n"
                        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                    ).encode("latin-1") + body
                    writer.write(resp)
                    await writer.drain()
                    return
                ts_owner_authed = True

            # Rule 1 (loopback Host check): non-local Host requires PID-verified Tailscale Serve + verified tailnet name.
            if is_loopback and not _is_allowed_host(
                orig_host,
                is_loopback=True,
                via_tailscale_serve=ts_owner_authed,
                https_dns=https_dns,
                demo_mode=False,
            ):
                body = b"Forbidden: disallowed Host header\n"
                resp = (
                    f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("latin-1") + body
                writer.write(resp)
                await writer.drain()
                return

            eff_loopback = is_effective_loopback(is_loopback, headers_map)
            if not (ts_owner_authed or check_request_auth(headers_map, eff_loopback, self.owner_token)):
                via_https = headers_map.get("x-forwarded-proto", "").lower() == "https"
                req_host = headers_map.get("host", "127.0.0.1").split(":", 1)[0]
                if via_https or https_dns:
                    loc = f"https://{https_dns or req_host}/"
                else:
                    loc = f"http://{req_host}:{self.fleet_port}/"
                body = b"Redirecting to Fleet Deck login...\n"
                resp = (
                    f"HTTP/1.1 302 Found\r\nLocation: {loc}\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("latin-1") + body
                writer.write(resp)
                await writer.drain()
                return

            # Determine verified client scheme & host (trust X-Forwarded-* ONLY from verified Tailscale Serve).
            client_proto, client_host, expected_origin = _resolve_client_origin_and_host(
                orig_host=orig_host,
                headers_map=headers_map,
                ts_owner_authed=ts_owner_authed,
                https_dns=https_dns,
                https_port=self.https_port,
                is_loopback=is_loopback,
                demo_mode=False,
            )

            # Enforce same-origin + Content-Type write guard BEFORE connecting upstream on any non-GET/HEAD/OPTIONS request.
            req_parts = request_line.decode("latin-1").strip().split(" ")
            req_method = (req_parts[0] if req_parts else "").upper()
            req_target = req_parts[1] if len(req_parts) >= 2 else "/"
            req_path = urllib.parse.urlparse(req_target).path
            proxy_refusal = _check_browser_write_guard(
                method=req_method,
                path=req_path,
                raw_headers=raw_headers,
                headers_map=headers_map,
                expected_origin=expected_origin,
                ts_owner_authed=ts_owner_authed,
                is_loopback=is_loopback,
                peer_authed=False,
                local_port=local_port,
                allow_fleet_uploads=False,
                allow_binary_uploads=self.allow_binary_uploads,
                upload_paths=self.upload_paths,
            )
            if proxy_refusal is not None:
                st_code, msg = proxy_refusal
                reason_phrase = "Unsupported Media Type" if st_code == 415 else "Forbidden"
                body = (msg + "\n").encode("utf-8")
                resp = (
                    f"HTTP/1.1 {st_code} {reason_phrase}\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("latin-1") + body
                writer.write(resp)
                await writer.drain()
                return

            try:
                up_reader, up_writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", self.upstream_port),
                    timeout=5.0,
                )
            except Exception:
                body = f"Upstream 127.0.0.1:{self.upstream_port} is not running.\n".encode("utf-8")
                resp = (
                    f"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("latin-1") + body
                writer.write(resp)
                await writer.drain()
                return

            is_upgrade = "upgrade" in headers_map.get("connection", "").lower() or "upgrade" in headers_map
            upstream_host = f"{self.upstream_host}:{self.upstream_port}"
            out_lines = [request_line.decode("latin-1").rstrip("\r\n")]
            forwarded_client_origin = _canonical_http_origin(headers_map.get("origin")) if "origin" in headers_map else None
            origin_verified_same_origin = bool(
                forwarded_client_origin and expected_origin and forwarded_client_origin == expected_origin
            )
            for k, v in raw_headers:
                kl = k.lower()
                # Strip all client-sent remote/proxy/forwarded trust headers before setting verified proxy values.
                if kl in ("x-fleet-remote-client", "x-fleet-proxy") or kl.startswith("x-forwarded-"):
                    continue
                if kl == "host":
                    out_lines.append(f"Host: {upstream_host}")
                elif kl == "origin":
                    # Verify-then-translate: only after proving same-origin with the client, translate Origin to
                    # upstream's own origin (required by live PO & WIP) and carry the real one in X-Forwarded-Origin.
                    if origin_verified_same_origin:
                        out_lines.append(f"Origin: http://{upstream_host}")
                    else:
                        out_lines.append(f"Origin: {v}")
                elif kl == "connection":
                    out_lines.append(f"Connection: {'Upgrade' if is_upgrade else 'close'}")
                else:
                    out_lines.append(f"{k}: {v}")
            out_lines.append("X-Fleet-Proxy: 1")
            if not eff_loopback:
                out_lines.append("X-Fleet-Remote-Client: 1")
            if client_host:
                out_lines.append(f"X-Forwarded-Host: {client_host}")
            out_lines.append(f"X-Forwarded-Proto: {client_proto}")
            if forwarded_client_origin:
                out_lines.append(f"X-Forwarded-Origin: {forwarded_client_origin}")
            if ts_owner_authed and headers_map.get("x-forwarded-for"):
                out_lines.append(f"X-Forwarded-For: {headers_map['x-forwarded-for']}")
            if "connection" not in headers_map:
                out_lines.append("Connection: close")

            up_writer.write(("\r\n".join(out_lines) + "\r\n\r\n").encode("latin-1"))
            await up_writer.drain()

            t_c2u = asyncio.create_task(self._pipe(reader, up_writer))
            t_u2c = asyncio.create_task(self._pipe(up_reader, writer))
            try:
                await t_u2c
            finally:
                if not t_c2u.done():
                    t_c2u.cancel()
                await asyncio.gather(t_c2u, t_u2c, return_exceptions=True)
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        finally:
            for w in (writer, up_writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass

    async def start(self) -> None:
        self.server = await asyncio.start_server(self.handle_client, self.host, self.listen_port)


def raise_nofile_limit(target: int = 8192) -> tuple[int, int]:
    """Raise soft RLIMIT_NOFILE above macOS launchd's 256 default so queued requests never hit Errno 24."""
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return (0, 0)
    if soft >= target:
        return (soft, hard)
    # macOS rejects RLIM_INFINITY as a soft limit and caps per-proc at kern.maxfilesperproc (~10240+).
    cap = target if hard == resource.RLIM_INFINITY else min(target, hard)
    for cand in (cap, 4096, 2048, 1024):
        if cand <= soft:
            break
        if hard != resource.RLIM_INFINITY and cand > hard:
            continue
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (cand, hard))
            return resource.getrlimit(resource.RLIMIT_NOFILE)
        except (OSError, ValueError):
            continue
    return (soft, hard)


def build_configured_local_proxies(fleet_port: int, owner_token: str) -> list[LocalAppProxy]:
    """Instantiate LocalAppProxy servers strictly from settings.json['local_proxies'] (empty / OFF by default)."""
    proxies: list[LocalAppProxy] = []
    for cfg in get_local_proxies():
        proxies.append(
            LocalAppProxy(
                int(cfg["listen_port"]),
                int(cfg["upstream_port"]),
                fleet_port,
                owner_token,
                host="127.0.0.1",
                https_port=cfg.get("https_port"),
                upstream_host=str(cfg.get("upstream_host") or "localhost"),
                allow_binary_uploads=bool(cfg.get("allow_binary_uploads", False)),
                upload_paths=tuple(cfg.get("upload_paths") or ()),
            )
        )
    return proxies


def _compute_state_sig(merged: dict[str, Any]) -> str:
    """Compute stable SSE state signature ignoring wall-clock timestamp churn."""
    return FleetHTTPServer._compute_state_sig(None, merged)  # type: ignore[arg-type]


def run_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> None:
    pin_self()
    soft_nofile, hard_nofile = raise_nofile_limit()
    hard_lbl = "unlimited" if hard_nofile == resource.RLIM_INFINITY else str(hard_nofile)
    print(f"[fleetd] pid={os.getpid()} nofile soft={soft_nofile} hard={hard_lbl}", file=sys.stderr, flush=True)
    try:
        srv = FleetHTTPServer(host=host, port=port)
    except ValueError as e:
        print(
            f"[fleetd] Cannot start with FLEET_HOST={host!r}: {e} "
            "Remove FLEET_HOST (or set FLEET_HOST=127.0.0.1) in your launchd plist / env, and set "
            '"bind_tailscale_peers": true in settings.json (or run `fleet nodes bind-tailscale on`) for multi-Mac peer sync.',
            file=sys.stderr,
            flush=True,
        )
        raise SystemExit(2) from None
    disable_proxies = os.environ.get("FLEET_ISOLATED") == "1" or os.environ.get("FLEET_DISABLE_PROXIES") == "1"
    proxies = [] if disable_proxies else build_configured_local_proxies(port, srv.owner_token)
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    def _on_stop_signal() -> None:
        srv._closing = True
        loop.stop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _on_stop_signal)
        except NotImplementedError:
            pass

    async def _boot() -> None:
        await srv.start()
        for px in proxies:
            try:
                await px.start()
            except OSError as e:
                print(f"[fleetd] proxy :{px.listen_port}->:{px.upstream_port} skipped: {e}", file=sys.stderr)

    try:
        loop.run_until_complete(_boot())
        if not srv._closing:
            loop.run_forever()
    except (KeyboardInterrupt, RuntimeError, SystemExit):
        pass
    finally:
        srv._closing = True
        try:
            if not loop.is_closed():
                loop.run_until_complete(srv.close())
        except Exception:
            pass
        srv._stop_state_worker()
        _stop_all_state_workers()
        for obj in [srv, *proxies]:
            if obj.server:
                obj.server.close()
        if getattr(srv, "_tailscale_server", None):
            srv._tailscale_server.close()
        loop.close()


load_extensions()


if __name__ == "__main__":
    _cli_args = sys.argv[1:]
    if "--demo" in _cli_args or any(a.startswith("--demo=") for a in _cli_args):
        from .demo_server import main as _demo_main

        raise SystemExit(_demo_main(_cli_args))
    _demo_only = ("--overlay", "--var", "--clock-time", "--clock-paused", "--clock-run", "--clock-speed", "--no-auto-reply")
    for _a in _cli_args:
        if any(_a == _fl or _a.startswith(_fl + "=") for _fl in _demo_only):
            sys.stderr.write(f"error: {_a} is only valid with --demo <fixture>\n")
            raise SystemExit(2)
    p = int(_cli_args[0]) if len(_cli_args) > 0 else DEFAULT_PORT
    run_server(port=p)
