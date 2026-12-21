"""Vault CLI integration for Fleet Deck (metadata & phoneOK approvals; never secret values)."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import ensure_dirs, get_state_dir, read_json, state_lock, write_json_atomic
from .owner import normalize_owner_label as _owner_normalize_label
from .owner import owner_sender_aliases

VAULT_BIN = os.environ.get("FLEET_VAULT_BIN", str(Path.home() / ".local" / "bin" / "vault"))
VAULT_INSTALL_HINT = (
    "Install Vault alongside Fleet to approve key requests with Face ID, manage Agent Mode, and inspect the audit log."
)
_VAULT_FORBIDDEN_VALUE_KEYS = frozenset({"value", "secret", "secretValue", "secret_value", "plaintext", "raw_value"})


def _resolve_vault_bin() -> str | None:
    """Return executable path to `vault` CLI, or None if not installed."""
    env_bin = os.environ.get("FLEET_VAULT_BIN")
    if env_bin is not None:
        p = env_bin.strip()
        return p if (p and os.path.exists(p)) else None
    if os.path.exists(VAULT_BIN):
        return VAULT_BIN
    return shutil.which("vault")


def _normalize_owner_label(raw: Any) -> str:
    """Normalize legacy personal-name labels (e.g. '<User> (iPhone, Face ID)') to generic 'owner (...)'."""
    s = " ".join(str(raw or "").split()).strip()
    if not s:
        return ""
    return _owner_normalize_label(s)

_VAULT_CACHE: dict[str, Any] = {"at": 0.0, "data": None}
_VAULT_AUDIT_CACHE: dict[str, Any] = {"at": 0.0, "entries": [], "verified": {"ok": False, "message": ""}}
_VAULT_PASSKEYS_LOCK = threading.Lock()
_VAULT_PASSKEYS_CACHE: dict[str, Any] = {"at": 0.0, "known": False, "entries": None}
_CACHE_TTL_SEC = 5.0
_AUDIT_CACHE_TTL_SEC = 30.0
_PASSKEYS_CACHE_TTL_SEC = 5.0
_PASSKEYS_TIMEOUT_SEC = 3.0
_NOTIFY_NON_SESSION_REQUESTERS = frozenset({"", "unknown", "human", "owner", "local", "fleet-deck"}) | owner_sender_aliases()
_NOTIFY_MAX_RECENT_DECIDED_AGE_SEC = 600.0
_NOTIFY_HISTORY_CAP = 1000


def _approval_notify_path() -> Path:
    ensure_dirs()
    return get_state_dir() / "vault_approval_notify.json"


def _parse_iso_ts(raw: Any) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    txt = str(raw).strip()
    if not txt:
        return None
    try:
        return datetime.fromisoformat(txt.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


_VAULT_GRANT_ID_RE = re.compile(r"\b(gr-[0-9a-fA-F]{4,})\b")
_VAULT_SECRET_VALUE_RE = re.compile(
    r"(?:(?:sk|pk|rk|ak|whsec|ghp|gho|ghu|ghs|glpat|xox[baprs]|AIza|AKIA)[-_A-Za-z0-9]{10,}|Bearer\s+[A-Za-z0-9._~+/=-]{12,})",
    re.IGNORECASE,
)
_VAULT_REVOKE_RE = re.compile(
    r"^\s*(?:[•*-]\s*)?Revoke\s+grant\s+(gr-[0-9a-fA-F]+)\s*\(\s*([^\s()]+)\s+on\s+([^()]+?)\s*\)\s*$",
    re.IGNORECASE,
)
_VAULT_GRANT_RE = re.compile(
    r"^\s*(?:[•*-]\s*)?Let\s+([^\s]+)\s+use(?:\s+and\s+push)?\s+([^\s]+)(?:\s+directly\s*\([^)]*\))?(?:\s+for\s+([^—–\n]+?))?(?:\s*[—–-]\s*.*)?$",
    re.IGNORECASE,
)
_VAULT_PUSH_RE = re.compile(
    r"^\s*(?:[•*-]\s*)?Push\s+([^\s]+)\s+to\s+([^\s(]+)(?:\s*\([^)]*\))?(.*)$",
    re.IGNORECASE,
)
_VAULT_DEST_ADD_RE = re.compile(
    r"^\s*(?:[•*-]\s*)?Let\s+destination\s+([^\s]+)\s+authenticate\s+with\s+([^\s]+)",
    re.IGNORECASE,
)


def _scrub_vault_secret_tokens(text: str) -> str:
    """Ensure no part of any secret value or host home path can ever appear in Vault copy."""
    s = _VAULT_SECRET_VALUE_RE.sub("[redacted]", str(text or ""))
    s = re.sub(r"/(?:Users|home)/[^/\s'\")\]>]+", "~", s)
    s = re.sub(r"\(\s*value\s+[^)]*\)", "", s, flags=re.IGNORECASE)
    s = re.sub(r"\s{2,}", " ", s).strip()
    return s


def _sanitize_vault_detail_obj(d: Any) -> dict[str, Any] | None:
    """Keep structured Vault approval detail fields while dropping any forbidden secret-value keys."""
    if not isinstance(d, dict):
        return None
    out: dict[str, Any] = {}
    for k, v in d.items():
        if k in _VAULT_FORBIDDEN_VALUE_KEYS:
            continue
        if isinstance(v, str):
            out[k] = _scrub_vault_secret_tokens(v)
        elif isinstance(v, list):
            out[k] = [_scrub_vault_secret_tokens(x) if isinstance(x, str) else x for x in v]
        else:
            out[k] = v
    return out


def _format_from_detail_entry(
    entry: dict[str, Any],
    *,
    requested_by: str,
    keys_by_name: dict[str, dict[str, Any]],
) -> tuple[str, str, str | None] | None:
    """Render plain-English (headline, target, grant_id) from one Vault `details[]` object."""
    op = str(entry.get("op") or "").strip().lower()
    if not op:
        return None
    raw_keys = [str(k).strip() for k in (entry.get("keys") or []) if str(k).strip()] if isinstance(entry.get("keys"), list) else []
    first_raw = raw_keys[0] if raw_keys else ""
    proj = str(entry.get("project") or "").strip()
    if "/" in first_raw:
        kp, bare_key = _split_project_key(first_raw)
        proj = proj or kp
        first_key = f"{kp}/{bare_key}" if kp else bare_key
    elif proj and first_raw:
        bare_key = first_raw
        first_key = f"{proj}/{first_raw}"
    else:
        bare_key = first_raw
        first_key = first_raw
    extra_keys = max(0, len(raw_keys) - 1)
    dest = str(entry.get("destination") or "").strip()
    src_from = str(entry.get("from") or "").strip()
    session = str(entry.get("session") or requested_by or "").strip()
    actor_lbl = session if (session and session.lower() != "unknown") else "session"
    actions = [str(a).strip().lower() for a in (entry.get("actions") or []) if str(a).strip()] if isinstance(entry.get("actions"), list) else []
    hours = entry.get("hours")
    standing = bool(entry.get("standing"))
    gid = str(entry.get("grantId") or "").strip() or None
    job_lbl = str(entry.get("label") or entry.get("job") or "").strip()
    cmd = _scrub_vault_secret_tokens(str(entry.get("command") or "").strip())

    def _hint_sfx(kname: str) -> str:
        _, bk = _split_project_key(kname)
        kmeta = keys_by_name.get(kname) or (keys_by_name.get(bk) if bk else None)
        hint = str((kmeta or {}).get("hint") or "").strip()
        return f" ({hint})" if hint else ""

    def _key_tgt(kname: str) -> str:
        if kname:
            sfx = f" · {proj}" if (proj and "/" not in kname) else ""
            return f"{kname}{_hint_sfx(kname)}{sfx}"
        return proj or actor_lbl

    if op == "unfreeze":
        reason = _scrub_vault_secret_tokens(str(entry.get("reason") or "").strip())
        return "Unfreeze Vault", (f"Frozen: {reason}" if reason else "Restore normal key approvals"), gid
    if op == "agent-mode-on":
        delegates = entry.get("delegates") if isinstance(entry.get("delegates"), dict) else {}
        cap = entry.get("capPerHour")
        parts = []
        if delegates:
            names = ", ".join(sorted(str(k) for k in delegates.keys())[:3])
            if len(delegates) > 3:
                names += f" (+{len(delegates) - 3})"
            parts.append(f"Delegates: {names}")
        if cap is not None:
            parts.append(f"cap {cap}/hr")
        return "Turn agent mode back on", (" · ".join(parts) if parts else "Restore previous delegates & hourly cap"), gid
    if op == "push":
        k_disp = first_key or (f"{proj} keys" if proj else "keys")
        hl = f"Push {k_disp} to {dest}" if dest else f"Push {k_disp}"
        if extra_keys:
            hl = f"{hl} (+{extra_keys} more)"
        proj_sfx = f" · {proj}" if (first_key and dest and proj and "/" not in first_key) else ""
        tgt = (f"{first_key}{_hint_sfx(first_key)} → {dest}" if first_key and dest else (dest or _key_tgt(first_key))) + proj_sfx
        return hl, tgt, gid
    if op == "repush":
        k_disp = first_key or (f"{proj} keys" if proj else "keys")
        hl = f"Re-push {k_disp} to {dest}" if dest else f"Re-push {k_disp}"
        if extra_keys:
            hl = f"{hl} (+{extra_keys} more)"
        tgt = f"{src_from} → {dest}" if (src_from and dest) else (f"{first_key}{_hint_sfx(first_key)} → {dest}" if first_key and dest else _key_tgt(first_key))
        return hl, tgt, gid
    if op == "grant":
        act_word = "use and push" if ("use" in actions and "push" in actions) else (actions[0] if actions else "use")
        k_disp = first_key or (f"{proj} keys" if proj else "keys")
        dur_sfx = " (standing)" if standing else (f" for {hours}h" if hours is not None else "")
        hl = f"Let {actor_lbl} {act_word} {k_disp}{dur_sfx}"
        if extra_keys:
            hl = f"{hl} (+{extra_keys} more)"
        return hl, _key_tgt(first_key), gid
    if op == "revoke":
        hl = f"Revoke access for {actor_lbl}"
        return hl, _key_tgt(first_key), gid
    if op == "dest-add":
        hl = f"Add deploy destination {dest}" if dest else "Add deploy destination"
        proj_sfx = f" · {proj}" if (first_key and dest and proj and "/" not in first_key) else ""
        tgt = (f"{first_key}{_hint_sfx(first_key)} → {dest}" if first_key and dest else (dest or _key_tgt(first_key))) + proj_sfx
        return hl, tgt, gid
    if op == "dest-rm":
        return (f"Remove deploy destination {dest}" if dest else "Remove deploy destination"), (dest or _key_tgt(first_key)), gid
    if op == "service-add":
        hl = f"Allow background job {job_lbl}" if job_lbl else (f"Allow background job to use {first_key}" if first_key else "Allow background job")
        tgt = cmd[:90] if cmd else _key_tgt(first_key)
        return hl, tgt, gid
    if op == "service-rm":
        return (f"Remove background job {job_lbl}" if job_lbl else "Remove background job"), (cmd[:90] if cmd else (job_lbl or _key_tgt(first_key))), gid
    if op in ("run", "http"):
        if job_lbl:
            hl = f"Run background job {job_lbl}"
        elif first_key:
            hl = f"Run command with {first_key}" if op == "run" else f"Send request with {first_key}"
        else:
            hl = "Run with Vault key" if op == "run" else "HTTP request with Vault key"
        if extra_keys:
            hl = f"{hl} (+{extra_keys} more)"
        return hl, (cmd[:90] if cmd else _key_tgt(first_key)), gid
    if op in ("rotate", "set", "mint", "rm", "mv", "undo-replace", "import", "delete-copies"):
        verbs = {
            "rotate": "Rotate",
            "set": "Update",
            "mint": "Mint",
            "rm": "Remove",
            "mv": "Move",
            "undo-replace": "Restore previous value of",
            "import": "Import",
            "delete-copies": "Delete plaintext copies for",
        }
        k_disp = first_key or (f"{proj} keys" if proj else "Vault key")
        hl = f"{verbs[op]} {k_disp}"
        if extra_keys:
            hl = f"{hl} (+{extra_keys} more)"
        return hl, _key_tgt(first_key), gid
    if op == "release-request":
        bld = str(entry.get("build") or entry.get("commit") or "").strip()[:24]
        return "Approve Vault release", (f"Build {bld}" if bld else "Vault release"), gid
    if op == "release-rm":
        return "Remove Vault release", (proj or "Vault release"), gid
    if op == "passkey-trust":
        return "Trust passkey for Vault", (actor_lbl or "Passkey"), gid
    if op == "passkey-rm":
        return "Remove trusted Vault passkey", (actor_lbl or "Passkey"), gid
    if op in ("directors", "all-keys", "policy-set", "policy-apply"):
        labels = {
            "directors": "Update Vault delegates",
            "all-keys": "Approve all-keys Vault action",
            "policy-set": "Update Vault policy",
            "policy-apply": "Apply Vault policy",
        }
        return labels[op], (proj or _key_tgt(first_key)), gid
    return None


def _format_from_structured_fields(
    item: dict[str, Any],
    *,
    keys_by_name: dict[str, dict[str, Any]],
) -> tuple[str, str, str | None] | None:
    """Build (headline, target, grant_id) from Vault's structured `details[]` (or legacy flat fields) without regex drift."""
    raw_details = item.get("details")
    req_by = str(item.get("requestedBy") or "").strip()
    if isinstance(raw_details, list) and raw_details:
        first_dict = next((d for d in raw_details if isinstance(d, dict)), None)
        if first_dict is not None:
            res = _format_from_detail_entry(first_dict, requested_by=req_by, keys_by_name=keys_by_name)
            if res is not None:
                hl, tgt, gid = res
                if not gid:
                    for d in raw_details:
                        if isinstance(d, dict) and d.get("grantId"):
                            gid = str(d["grantId"]).strip() or None
                            break
                extra_ops = max(0, len([d for d in raw_details if isinstance(d, dict)]) - 1)
                if extra_ops > 0:
                    hl = f"{hl} (+{extra_ops} more)"
                return hl, tgt, gid

    kind = str(item.get("kind") or "").strip().lower()
    raw_keys = item.get("keys") if isinstance(item.get("keys"), list) else []
    first_key = str(
        item.get("key")
        or item.get("keyName")
        or item.get("key_name")
        or (raw_keys[0] if raw_keys else "")
        or ""
    ).strip()
    proj = str(item.get("project") or "").strip()
    if "/" in first_key:
        kp, kn = _split_project_key(first_key)
        proj = proj or kp
        first_key = f"{kp}/{kn}" if kp else kn
    elif proj and first_key:
        first_key = f"{proj}/{first_key}"
    dest = str(item.get("destination") or item.get("dest") or "").strip()
    who = str(item.get("who") or item.get("delegate") or item.get("grantee") or item.get("session") or req_by or "").strip()
    dur = str(item.get("duration") or item.get("ttl") or "").strip()
    gid = str(item.get("grantId") or item.get("grant_id") or "").strip() or None
    cmd = _scrub_vault_secret_tokens(str(item.get("command") or "").strip())
    first_time = bool(item.get("firstTime") or item.get("first_time"))
    extra_keys = max(0, len([k for k in raw_keys if str(k).strip()]) - 1)

    def _hint_sfx(kname: str) -> str:
        _, bk = _split_project_key(kname)
        kmeta = keys_by_name.get(kname) or (keys_by_name.get(bk) if bk else None)
        hint = str((kmeta or {}).get("hint") or "").strip()
        return f" ({hint})" if hint else ""

    if kind == "unfreeze":
        return "Unfreeze Vault", "Restore normal key approvals", gid
    if kind in ("agent-mode", "agent_mode", "agent-mode-on"):
        return "Turn agent mode back on", "Restore previous delegates & hourly cap", gid
    if kind == "push" and first_key and dest:
        hl = f"Allow first push of {first_key} to {dest}" if first_time else f"Push {first_key} to {dest}"
        if extra_keys:
            hl = f"{hl} (+{extra_keys} more)"
        tgt = f"{first_key}{_hint_sfx(first_key)} → {dest}" + (f" · {proj}" if proj else "")
        return hl, tgt, gid
    if kind in ("destination-add", "destination", "dest-add") and dest:
        hl = f"Add deploy destination {dest}"
        tgt = (f"{first_key}{_hint_sfx(first_key)} → {dest}" if first_key else dest) + (f" · {proj}" if proj else "")
        return hl, tgt, gid
    if kind == "revoke" and (first_key or gid):
        actor_lbl = who if (who and who.lower() != "unknown") else "session"
        hl = f"Revoke temporary access for {actor_lbl}"
        tgt = (f"{first_key}{_hint_sfx(first_key)}" if first_key else (proj or actor_lbl)) + (f" · {proj}" if (first_key and proj) else "")
        return hl, tgt, gid
    if kind == "grant" and first_key:
        actor_lbl = who if (who and who.lower() != "unknown") else "session"
        hl = f"Let {actor_lbl} use {first_key}" + (f" for {dur}" if dur else "")
        if extra_keys:
            hl = f"{hl} (+{extra_keys} more)"
        tgt = f"{first_key}{_hint_sfx(first_key)}" + (f" · {proj}" if proj else "")
        return hl, tgt, gid
    if kind in ("job", "service", "background-job", "pin") and (first_key or cmd):
        hl = f"Allow background job to use {first_key}" if first_key else "Allow background job"
        tgt = cmd[:90] if cmd else (f"{first_key}{_hint_sfx(first_key)}" + (f" · {proj}" if proj else ""))
        return hl, tgt, gid
    return None


def _split_project_key(raw: str) -> tuple[str, str]:
    tok = str(raw or "").strip().strip(".,;:")
    if "/" in tok:
        proj, kname = tok.split("/", 1)
        return proj.strip(), kname.strip()
    return "", tok


def format_vault_approval_plain(
    item: dict[str, Any],
    *,
    keys_by_name: dict[str, dict[str, Any]] | None = None,
) -> dict[str, str | None]:
    """Build plain-English `headline` + `target` with `grant_id` secondary and ZERO secret values."""
    kind = str(item.get("kind") or "action").strip().lower()
    raw_summary = _scrub_vault_secret_tokens(str(item.get("summary") or ""))
    lines = [ln.strip().lstrip("•*- ").strip() for ln in raw_summary.splitlines() if ln.strip()]
    primary = lines[0] if lines else ""
    extra_count = max(0, len(lines) - 1)
    m_gid = _VAULT_GRANT_ID_RE.search(raw_summary)
    grant_id = m_gid.group(1) if m_gid else None
    kmap = keys_by_name or {}

    def _key_hint_suffix(kname: str) -> str:
        _, bk = _split_project_key(kname)
        kmeta = kmap.get(kname) or (kmap.get(bk) if bk else None)
        hint = str((kmeta or {}).get("hint") or "").strip()
        return f" ({hint})" if hint else ""

    headline = ""
    target = ""

    structured = _format_from_structured_fields(item, keys_by_name=kmap)
    if structured is not None:
        headline, target, struct_gid = structured
        if struct_gid:
            grant_id = struct_gid
        if len(headline) > 120:
            headline = headline[:117].rstrip() + "…"
        if len(target) > 120:
            target = target[:117].rstrip() + "…"
        return {
            "headline": headline,
            "target": target,
            "grant_id": grant_id,
        }

    m_rev = _VAULT_REVOKE_RE.match(primary)
    if m_rev:
        grant_id = m_rev.group(1)
        who = m_rev.group(2).strip()
        proj, kname = _split_project_key(m_rev.group(3))
        full_k = f"{proj}/{kname}" if (proj and kname) else kname
        headline = f"Revoke temporary access for {who}"
        if full_k and not _VAULT_GRANT_ID_RE.match(kname):
            target = f"{full_k}{_key_hint_suffix(full_k)}"
        else:
            target = proj or who
    elif _VAULT_PUSH_RE.match(primary):
        m_push = _VAULT_PUSH_RE.match(primary)
        assert m_push is not None
        proj, kname = _split_project_key(m_push.group(1))
        full_k = f"{proj}/{kname}" if (proj and kname) else kname
        dest = m_push.group(2).strip()
        tail = m_push.group(3) or ""
        first_time = "first time" in tail.lower()
        headline = (
            f"Allow first push of {full_k} to {dest}"
            if first_time
            else f"Push {full_k} to {dest}"
        )
        target = f"{full_k}{_key_hint_suffix(full_k)} → {dest}"
    elif _VAULT_DEST_ADD_RE.match(primary):
        m_da = _VAULT_DEST_ADD_RE.match(primary)
        assert m_da is not None
        dest = m_da.group(1).strip()
        proj, kname = _split_project_key(m_da.group(2))
        full_k = f"{proj}/{kname}" if (proj and kname) else kname
        headline = f"Add deploy destination {dest}"
        target = f"{full_k}{_key_hint_suffix(full_k)} → {dest}"
    elif _VAULT_GRANT_RE.match(primary):
        m_gr = _VAULT_GRANT_RE.match(primary)
        assert m_gr is not None
        who = m_gr.group(1).strip()
        proj, kname = _split_project_key(m_gr.group(2))
        full_k = f"{proj}/{kname}" if (proj and kname) else kname
        dur = (m_gr.group(3) or "").strip()
        if _VAULT_GRANT_ID_RE.match(kname):
            headline = f"Allow {who} temporary key access" + (f" for {dur}" if dur else "")
            target = proj or who
        else:
            headline = f"Let {who} use {full_k}" + (f" for {dur}" if dur else "")
            target = f"{full_k}{_key_hint_suffix(full_k)}"
    else:
        # Generic fallback: strip leading grant IDs so raw gr-xxxx never headlines a card
        cleaned = _VAULT_GRANT_ID_RE.sub("grant", primary)
        cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
        if not cleaned:
            req_by = str(item.get("requestedBy") or "session").strip()
            cleaned = f"Approve Vault {kind} from {req_by}"
        headline = cleaned
        req_by = str(item.get("requestedBy") or "").strip()
        target = f"{kind} · {req_by}" if req_by and req_by != "unknown" else kind

    if extra_count > 0:
        headline = f"{headline} (+{extra_count} more)"
    if len(headline) > 120:
        headline = headline[:117].rstrip() + "…"
    if len(target) > 120:
        target = target[:117].rstrip() + "…"

    return {
        "headline": headline,
        "target": target,
        "grant_id": grant_id,
    }


def format_vault_approval_decision_line(item: dict[str, Any]) -> str:
    """Format one-line wake message: '<id> <status> by <decidedBy>: <summary>'."""
    aid = str(item.get("id") or "").strip() or "ap-unknown"
    raw_st = str(item.get("status") or "").strip().lower()
    if raw_st in ("done", "approved"):
        status_word = "approved"
    elif raw_st in ("denied", "failed", "expired"):
        status_word = raw_st
    else:
        status_word = raw_st or "decided"
    decided_by = " ".join(str(item.get("decidedBy") or "").split())
    summary = " ".join(str(item.get("summary") or "").split())
    if len(summary) > 360:
        summary = summary[:357] + "…"
    if not summary:
        summary = str(item.get("kind") or "vault approval")
    if decided_by:
        return f"{aid} {status_word} by {decided_by}: {summary}"
    return f"{aid} {status_word}: {summary}"


def notify_decided_vault_approvals(
    approvals_out: list[dict[str, Any]],
    history_out: list[dict[str, Any]],
    *,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Detect approvals leaving `pending` (Deck or Mac) and send requestedBy one wake line (deduplicated)."""
    if os.environ.get("FLEET_VAULT_NO_NOTIFY"):
        return []
    ts_now = time.time() if now is None else float(now)
    path = _approval_notify_path()
    to_deliver: list[tuple[str, str, str]] = []  # (aid, requestedBy, message_line)

    with state_lock("vault_approval_notify"):
        st = read_json(path, {}) or {}
        if not isinstance(st, dict):
            st = {}
        initialized = bool(st.get("initialized"))
        pending_map = st.get("pending") if isinstance(st.get("pending"), dict) else {}
        notified_list = [str(x) for x in (st.get("notified") or []) if str(x)]
        notified_set = set(notified_list)

        cur_pending_ids: set[str] = set()
        for ap in approvals_out:
            if not isinstance(ap, dict):
                continue
            aid = str(ap.get("id") or "").strip()
            if not aid:
                continue
            cur_pending_ids.add(aid)
            pending_map[aid] = {
                "requestedBy": str(ap.get("requestedBy") or "").strip(),
                "kind": str(ap.get("kind") or "").strip(),
                "summary": str(ap.get("summary") or "").strip(),
            }

        if not initialized:
            # First run: baseline all already-decided history so old approvals are never re-sent.
            for item in history_out:
                if not isinstance(item, dict):
                    continue
                aid = str(item.get("id") or "").strip()
                if aid and aid not in notified_set:
                    notified_list.append(aid)
                    notified_set.add(aid)
                    pending_map.pop(aid, None)
            st_out = {
                "initialized": True,
                "pending": pending_map,
                "notified": notified_list[-_NOTIFY_HISTORY_CAP:],
                "updated_at": ts_now,
            }
            write_json_atomic(path, st_out, mode=0o600)
            return []

        changed = False
        for item in history_out:
            if not isinstance(item, dict):
                continue
            aid = str(item.get("id") or "").strip()
            if not aid or aid in notified_set:
                continue
            st_low = str(item.get("status") or "").strip().lower()
            if st_low == "pending":
                continue

            was_pending = aid in pending_map
            prev_meta = pending_map.pop(aid, None) if was_pending else None
            notified_list.append(aid)
            notified_set.add(aid)
            changed = True

            # Fast approvals created & decided between two polls are caught if decidedAt is recent.
            if not was_pending:
                decided_ts = _parse_iso_ts(item.get("decidedAt"))
                if decided_ts is None or (ts_now - decided_ts) > _NOTIFY_MAX_RECENT_DECIDED_AGE_SEC:
                    continue

            req_by = str(item.get("requestedBy") or (prev_meta or {}).get("requestedBy") or "").strip()
            if req_by.lower() in _NOTIFY_NON_SESSION_REQUESTERS:
                continue
            line = format_vault_approval_decision_line(item)
            to_deliver.append((aid, req_by, line))

        # Prune any pending IDs no longer in approvals_out AND not in history_out (e.g. purged)
        if not changed:
            # Still persist newly discovered pending IDs so a decision after restart is tracked
            if len(pending_map) != len(st.get("pending") or {}) or any(
                aid not in (st.get("pending") or {}) for aid in cur_pending_ids
            ):
                changed = True

        if changed:
            st_out = {
                "initialized": True,
                "pending": pending_map,
                "notified": notified_list[-_NOTIFY_HISTORY_CAP:],
                "updated_at": ts_now,
            }
            write_json_atomic(path, st_out, mode=0o600)

    if not to_deliver:
        return []

    from .messaging import find_exact_session, send_message

    results: list[dict[str, Any]] = []
    for aid, req_by, line in to_deliver:
        try:
            sess = find_exact_session(req_by)
            if not sess:
                sys.stderr.write(
                    f"[fleetd.vault] approval {aid} decided; requester '{req_by}' is not a live session\n"
                )
                sys.stderr.flush()
                results.append({"id": aid, "requestedBy": req_by, "delivered": False, "reason": "session_not_live"})
                continue
            target_name = str(sess.get("name") or req_by)
            res = send_message(target_name, line, sender="vault", interrupt=False)
            results.append({"id": aid, "requestedBy": target_name, "delivered": bool(res.get("ok")), "line": line})
        except Exception as exc:
            sys.stderr.write(f"[fleetd.vault] failed to notify '{req_by}' for {aid}: {exc!r}\n")
            sys.stderr.flush()
            results.append({"id": aid, "requestedBy": req_by, "delivered": False, "error": str(exc)})
    return results


def invalidate_vault_cache() -> None:
    _VAULT_CACHE["at"] = 0.0
    _VAULT_CACHE["data"] = None
    _VAULT_AUDIT_CACHE["at"] = 0.0
    with _VAULT_PASSKEYS_LOCK:
        _VAULT_PASSKEYS_CACHE["at"] = 0.0
        _VAULT_PASSKEYS_CACHE["known"] = False
        _VAULT_PASSKEYS_CACHE["entries"] = None


def _normalize_passkey_host(raw: Any) -> str:
    """Normalize a WebAuthn rp_id hostname (lowercase, no scheme/path/whitespace/trailing dot)."""
    s = str(raw or "").strip().lower().rstrip(".")
    if not s or "://" in s or "/" in s or any(ch.isspace() for ch in s):
        return ""
    return s


def _is_loopback_or_localhost_host(host: str) -> bool:
    """True for localhost, *.localhost, 127.0.0.0/8, ::1, or empty hostnames."""
    h = _normalize_passkey_host(host)
    if not h or h in {"localhost", "127.0.0.1", "::1", "[::1]"} or h.endswith(".localhost"):
        return True
    bare = h[1:-1] if (h.startswith("[") and h.endswith("]")) else h
    try:
        return ipaddress.ip_address(bare).is_loopback
    except ValueError:
        return False


def list_vault_trusted_passkeys(
    *,
    force_refresh: bool = False,
    timeout: float = _PASSKEYS_TIMEOUT_SEC,
) -> list[dict[str, Any]] | None:
    """Read-only cached call to `vault passkey ls --json`.

    Returns:
      - list of `{credentialId, label, rpId, trustedAt}` dicts when Vault succeeds (`ok: true`, list `data`)
      - `None` ("unknown") when isolated (`FLEET_ISOLATED=1`), Vault is missing, times out,
        returns `ok: false`, or returns unreadable output.

    Never logs `credentialId` and never modifies Vault trust state.
    """
    if os.environ.get("FLEET_ISOLATED") == "1":
        return None
    now = time.time()
    if not force_refresh:
        with _VAULT_PASSKEYS_LOCK:
            cached_at = float(_VAULT_PASSKEYS_CACHE.get("at") or 0.0)
            if cached_at > 0.0 and (now - cached_at) < _PASSKEYS_CACHE_TTL_SEC:
                if not _VAULT_PASSKEYS_CACHE.get("known"):
                    return None
                cached_entries = _VAULT_PASSKEYS_CACHE.get("entries")
                if isinstance(cached_entries, list):
                    return [dict(e) for e in cached_entries]

    rc, data = _run_vault(["passkey", "ls", "--json"], timeout=max(0.5, float(timeout)))
    raw_list = data.get("data") if (rc == 0 and isinstance(data, dict) and data.get("ok") is True) else None
    if not isinstance(raw_list, list):
        with _VAULT_PASSKEYS_LOCK:
            _VAULT_PASSKEYS_CACHE["at"] = time.time()
            _VAULT_PASSKEYS_CACHE["known"] = False
            _VAULT_PASSKEYS_CACHE["entries"] = None
        return None

    parsed: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            with _VAULT_PASSKEYS_LOCK:
                _VAULT_PASSKEYS_CACHE["at"] = time.time()
                _VAULT_PASSKEYS_CACHE["known"] = False
                _VAULT_PASSKEYS_CACHE["entries"] = None
            return None
        cid = str(item.get("credentialId") or "").strip()
        rp_id = _normalize_passkey_host(item.get("rpId"))
        if not cid or not rp_id:
            continue
        parsed.append(
            {
                "credentialId": cid,
                "label": str(item.get("label") or ""),
                "rpId": rp_id,
                "trustedAt": item.get("trustedAt"),
            }
        )
    with _VAULT_PASSKEYS_LOCK:
        _VAULT_PASSKEYS_CACHE["at"] = time.time()
        _VAULT_PASSKEYS_CACHE["known"] = True
        _VAULT_PASSKEYS_CACHE["entries"] = parsed
    return [dict(e) for e in parsed]


def collect_vault_passkeys(
    *,
    force_refresh: bool = False,
    passkeys_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the read-only `GET /api/vault/passkeys` payload comparing Fleet's non-loopback passkeys against Vault.

    - Returns `{"known": False, "passkeys": []}` whenever Vault is missing, times out, or returns an error
      (never reports `trusted: False` when Vault trust state is unknown).
    - Lists only Fleet passkeys with a non-loopback `rp_id` (omits legacy passkeys lacking `rp_id` and localhost/loopback).
    - Marks `trusted: True` only when BOTH `credentialId == id` AND `rpId == host` match a Vault entry.
    """
    trusted_entries = list_vault_trusted_passkeys(force_refresh=force_refresh)
    if trusted_entries is None:
        return {"known": False, "passkeys": []}

    trusted_pairs: set[tuple[str, str]] = {
        (str(e.get("credentialId") or "").strip(), _normalize_passkey_host(e.get("rpId")))
        for e in trusted_entries
        if str(e.get("credentialId") or "").strip() and _normalize_passkey_host(e.get("rpId"))
    }

    if passkeys_items is None:
        from .webauthn import load_passkeys

        fleet_pks = load_passkeys()
    else:
        fleet_pks = [p for p in passkeys_items if isinstance(p, dict)]

    out_rows: list[dict[str, Any]] = []
    for p in fleet_pks:
        if not isinstance(p, dict):
            continue
        cid = str(p.get("id") or "").strip()
        if not cid:
            continue
        host = _normalize_passkey_host(p.get("rp_id"))
        if not host or _is_loopback_or_localhost_host(host):
            continue
        out_rows.append(
            {
                "id": cid,
                "label": str(p.get("label") or "Passkey"),
                "host": host,
                "created_at": p.get("created_at"),
                "trusted": (cid, host) in trusted_pairs,
            }
        )
    return {"known": True, "passkeys": out_rows}


def collect_vault_audit(limit: int = 50, verify: bool = True) -> dict[str, Any]:
    """Fetch Vault audit log entries (newest-first, scrubbed, no HMAC fields) and optional chain verification."""
    lim = max(1, min(200, int(limit or 50)))
    vbin = _resolve_vault_bin()
    installed = bool(vbin)
    if os.environ.get("FLEET_ISOLATED") == "1":
        msg = "Vault disabled in isolated mode"
        return {
            "ok": True,
            "installed": installed,
            "install_hint": "" if installed else VAULT_INSTALL_HINT,
            "available": False,
            "entries": [],
            "audit": [],
            "verified": {"ok": False, "message": msg},
            "audit_verified": {"ok": False, "message": msg},
        }
    if not installed:
        msg = "Vault is not installed"
        return {
            "ok": True,
            "installed": False,
            "install_hint": VAULT_INSTALL_HINT,
            "available": False,
            "entries": [],
            "audit": [],
            "verified": {"ok": False, "message": msg},
            "audit_verified": {"ok": False, "message": msg},
        }
    rc_aud, aud_json = _run_vault(["audit", "-n", str(lim), "--json"], timeout=5.0)
    entries = _normalize_audit_entries(rc_aud, aud_json)[:lim]
    if verify:
        rc_ver, ver_json = _run_vault(["audit", "--verify", "--json"], timeout=5.0)
        verified = _normalize_audit_verify(rc_ver, ver_json)
    else:
        verified = None
    avail = rc_aud == 0 and bool(isinstance(aud_json, dict) and aud_json.get("ok"))
    return {
        "ok": True,
        "installed": True,
        "install_hint": "",
        "available": avail,
        "entries": entries,
        "audit": entries,
        "verified": verified,
        "audit_verified": verified,
    }


def compute_vault_approval_challenge(
    approval_id: str,
    summary_sha256: str,
    nonce: str,
    action: str,
) -> str:
    """Compute Vault's exact bound WebAuthn challenge: b64url(SHA256('vault-<approve|deny>-v1\\n' + id + '\\n' + hash + '\\n' + nonce))."""
    act = str(action or "").strip().lower()
    if act not in ("approve", "deny"):
        raise ValueError(f"Action must be 'approve' or 'deny' (got {act!r})")
    raw = f"vault-{act}-v1\n{approval_id}\n{summary_sha256}\n{nonce}".encode("utf-8")
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")


def _run_vault(args: list[str], timeout: float = 6.0, stdin_text: str | None = None) -> tuple[int, dict[str, Any]]:
    """Run the `vault` CLI directly from `fleetd.server` (process tree proves Fleet Deck identity to Vault)."""
    vbin = _resolve_vault_bin()
    if not vbin:
        return 127, {"ok": False, "error": "vault CLI not installed"}
    try:
        r = subprocess.run(
            [vbin, *args],
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 124, {"ok": False, "error": "vault command timed out"}
    except OSError as e:
        return 127, {"ok": False, "error": str(e)}

    raw = (r.stdout or "").strip() or (r.stderr or "").strip()
    try:
        parsed = json.loads(raw) if raw else {}
    except ValueError:
        parsed = {"ok": r.returncode == 0, "raw": raw}
    if not isinstance(parsed, dict):
        parsed = {"ok": r.returncode == 0, "data": parsed}
    return r.returncode, parsed


def _normalize_audit_entries(rc_aud: int, aud_json: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize `vault audit -n N --json` (oldest-first -> newest-first), scrubbing paths/tokens and omitting raw HMAC fields."""
    if rc_aud != 0 or not isinstance(aud_json, dict) or not aud_json.get("ok"):
        return []
    raw = aud_json.get("data")
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in reversed(raw):
        if not isinstance(item, dict):
            continue
        raw_keys = item.get("keys") if isinstance(item.get("keys"), list) else []
        clean_keys = [_scrub_vault_secret_tokens(str(k)) for k in raw_keys if str(k).strip()]
        raw_detail = str(item.get("detail") or "").strip()
        clean_detail = _scrub_vault_secret_tokens(raw_detail) if raw_detail else ""
        entry: dict[str, Any] = {
            "seq": item.get("seq"),
            "ts": item.get("ts"),
            "actor": _normalize_owner_label(item.get("actor") or ""),
            "action": str(item.get("action") or "").strip(),
            "result": str(item.get("result") or "").strip(),
            "keys": clean_keys,
            "destination": str(item.get("destination") or "").strip() or None,
            "has_detail": bool(clean_detail),
        }
        if clean_detail:
            entry["detail"] = clean_detail
        out.append(entry)
    return out[:200]


def _normalize_audit_verify(rc_ver: int, ver_json: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(ver_json, dict):
        return {"ok": False, "message": "Audit verification unavailable"}
    ok = rc_ver == 0 and bool(ver_json.get("ok"))
    msg = str(
        ver_json.get("message")
        or ver_json.get("error")
        or ver_json.get("reason")
        or ("Audit chain intact." if ok else "Audit verification failed.")
    ).strip()
    return {"ok": ok, "message": _scrub_vault_secret_tokens(msg)}


def _normalize_digest_data(rc_dig: int, dig_json: dict[str, Any]) -> dict[str, Any]:
    """Normalize `vault digest --json` across both new object shape (6 arrays) and legacy list shape."""
    empty = {
        "message": "",
        "auto": [],
        "delegated": [],
        "decided": [],
        "firstUse": [],
        "alerts": [],
        "agentMode": [],
    }
    if rc_dig != 0 or not isinstance(dig_json, dict):
        return empty
    msg = str(dig_json.get("message") or "").strip()
    raw = dig_json.get("data")
    if isinstance(raw, list):
        auto = [item for item in reversed(raw) if isinstance(item, dict)][:30]
        return {**empty, "message": msg, "auto": auto}
    if not isinstance(raw, dict):
        return {**empty, "message": msg}

    def _recent(key: str) -> list[dict[str, Any]]:
        arr = raw.get(key)
        if not isinstance(arr, list):
            return []
        return [item for item in reversed(arr) if isinstance(item, dict)][:30]

    return {
        "message": msg,
        "auto": _recent("auto"),
        "delegated": _recent("delegated"),
        "decided": _recent("decided"),
        "firstUse": _recent("firstUse"),
        "alerts": _recent("alerts"),
        "agentMode": _recent("agentMode"),
    }


def _normalize_agent_mode(status_data: dict[str, Any], policy_data: dict[str, Any]) -> dict[str, Any]:
    raw_am = policy_data.get("agentMode") if isinstance(policy_data.get("agentMode"), dict) else {}
    raw_del = raw_am.get("delegates") if isinstance(raw_am.get("delegates"), dict) else {}
    delegates: dict[str, list[str]] = {}
    for k, v in raw_del.items():
        if isinstance(v, list):
            delegates[str(k)] = [str(p) for p in v if str(p)]
    on = bool(status_data.get("agentMode")) or bool(raw_am.get("on"))
    cap_val = raw_am.get("capPerHour")
    try:
        cap = int(cap_val) if cap_val is not None else None
    except (TypeError, ValueError):
        cap = None
    return {
        "on": on,
        "delegates": delegates,
        "capPerHour": cap,
        "changedBy": _normalize_owner_label(raw_am.get("changedBy") or ""),
        "changedAt": raw_am.get("changedAt"),
    }


def collect_vault_state(force_refresh: bool = False) -> dict[str, Any]:
    """Return Vault status, policy/agent-mode/freeze state, alerts, key metadata (never values), approvals, audit log, and digest."""
    now = time.time()
    vbin = _resolve_vault_bin()
    installed = bool(vbin)
    if os.environ.get("FLEET_ISOLATED") == "1":
        return {
            "installed": installed,
            "install_hint": "" if installed else VAULT_INSTALL_HINT,
            "available": False,
            "error": "Vault disabled in isolated mode",
            "status": {},
            "policy": {},
            "agent_mode": {"on": False, "delegates": {}, "capPerHour": None, "changedBy": "", "changedAt": None},
            "frozen": False,
            "frozen_info": None,
            "alerts": [],
            "alerts_count": 0,
            "keys": [],
            "approvals": [],
            "history": [],
            "audit": [],
            "audit_verified": {"ok": False, "message": "Vault disabled in isolated mode"},
            "digest": [],
            "digest_data": _normalize_digest_data(1, {}),
            "due": [],
            "pending_count": 0,
            "done_count": 0,
            "digest_count": 0,
            "attention_count": 0,
            "updated_at": now,
        }
    if not force_refresh and _VAULT_CACHE["data"] is not None and (now - float(_VAULT_CACHE["at"])) < _CACHE_TTL_SEC:
        return dict(_VAULT_CACHE["data"])

    if not installed:
        out = {
            "installed": False,
            "install_hint": VAULT_INSTALL_HINT,
            "available": False,
            "error": "Vault is not installed",
            "status": {},
            "policy": {},
            "agent_mode": {"on": False, "delegates": {}, "capPerHour": None, "changedBy": "", "changedAt": None},
            "frozen": False,
            "frozen_info": None,
            "alerts": [],
            "alerts_count": 0,
            "keys": [],
            "approvals": [],
            "history": [],
            "audit": [],
            "audit_verified": {"ok": False, "message": "Vault is not installed"},
            "digest": [],
            "digest_data": _normalize_digest_data(1, {}),
            "due": [],
            "pending_count": 0,
            "done_count": 0,
            "digest_count": 0,
            "attention_count": 0,
            "updated_at": now,
        }
        _VAULT_CACHE["at"] = now
        _VAULT_CACHE["data"] = out
        return dict(out)

    rc_st, st_json = _run_vault(["status", "--json"], timeout=4.0)
    if rc_st != 0 or not st_json.get("ok"):
        out = {
            "installed": True,
            "install_hint": "",
            "available": False,
            "error": str(st_json.get("error") or "Vault unavailable"),
            "status": {},
            "policy": {},
            "agent_mode": {"on": False, "delegates": {}, "capPerHour": None, "changedBy": "", "changedAt": None},
            "frozen": False,
            "frozen_info": None,
            "alerts": [],
            "alerts_count": 0,
            "keys": [],
            "approvals": [],
            "history": [],
            "audit": [],
            "audit_verified": {"ok": False, "message": "Vault unavailable"},
            "digest": [],
            "digest_data": _normalize_digest_data(1, {}),
            "due": [],
            "pending_count": 0,
            "done_count": 0,
            "digest_count": 0,
            "attention_count": 0,
            "updated_at": now,
        }
        _VAULT_CACHE["at"] = now
        _VAULT_CACHE["data"] = out
        return dict(out)

    _, ls_json = _run_vault(["ls", "--json"], timeout=5.0)
    rc_ap, ap_json = _run_vault(["approvals", "--all", "--json"], timeout=4.0)
    _, due_json = _run_vault(["due", "--days", "30", "--json"], timeout=4.0)
    rc_dig, dig_json = _run_vault(["digest", "--hours", "24", "--json"], timeout=4.0)
    rc_pol, pol_json = _run_vault(["policy", "--json"], timeout=4.0)
    rc_al, al_json = _run_vault(["alerts", "--hours", "24", "--json"], timeout=4.0)
    if force_refresh or _VAULT_AUDIT_CACHE["at"] <= 0.0 or (now - float(_VAULT_AUDIT_CACHE["at"])) >= _AUDIT_CACHE_TTL_SEC:
        rc_aud, aud_json = _run_vault(["audit", "-n", "50", "--json"], timeout=4.0)
        rc_ver, ver_json = _run_vault(["audit", "--verify", "--json"], timeout=4.0)
        audit_out = _normalize_audit_entries(rc_aud, aud_json)[:50]
        audit_verified = _normalize_audit_verify(rc_ver, ver_json)
        _VAULT_AUDIT_CACHE["at"] = now
        _VAULT_AUDIT_CACHE["entries"] = audit_out
        _VAULT_AUDIT_CACHE["verified"] = audit_verified
    else:
        audit_out = list(_VAULT_AUDIT_CACHE["entries"])
        audit_verified = dict(_VAULT_AUDIT_CACHE["verified"])

    status_data = st_json.get("data") if isinstance(st_json.get("data"), dict) else {}
    policy_data = pol_json.get("data") if (rc_pol == 0 and isinstance(pol_json.get("data"), dict)) else {}
    raw_keys = ls_json.get("data") if isinstance(ls_json.get("data"), list) else []
    raw_approvals = ap_json.get("data") if isinstance(ap_json.get("data"), list) else []
    raw_due = due_json.get("data") if isinstance(due_json.get("data"), list) else []
    raw_alerts = al_json.get("data") if (rc_al == 0 and isinstance(al_json.get("data"), list)) else []
    digest_data = _normalize_digest_data(rc_dig, dig_json)
    agent_mode = _normalize_agent_mode(status_data, policy_data)
    frozen_info = policy_data.get("frozen") if isinstance(policy_data.get("frozen"), dict) else None
    frozen_flag = bool(status_data.get("frozen")) or (frozen_info is not None)

    due_names: set[str] = set()
    for d in raw_due:
        if isinstance(d, dict):
            if d.get("name"):
                due_names.add(str(d["name"]))
            if d.get("id"):
                due_names.add(str(d["id"]))

    keys_out: list[dict[str, Any]] = []
    attention_count = 0
    for k in raw_keys:
        if not isinstance(k, dict):
            continue
        k_ver = k.get("version")
        deps = k.get("deployments") if isinstance(k.get("deployments"), list) else []
        stale_deps = [
            dep
            for dep in deps
            if isinstance(dep, dict)
            and k_ver is not None
            and dep.get("version") is not None
            and int(dep["version"]) < int(k_ver)
        ]
        is_due = (str(k.get("name") or "") in due_names) or (str(k.get("id") or "") in due_names)
        needs_attn = bool(stale_deps or is_due)
        if needs_attn:
            attention_count += 1
        keys_out.append(
            {
                "id": k.get("id"),
                "name": k.get("name"),
                "envName": k.get("envName"),
                "project": k.get("project") or "unassigned",
                "provider": k.get("provider") or "",
                "purpose": k.get("purpose") or "",
                "kind": k.get("kind") or "token",
                "hint": k.get("hint") or "",
                "agentUse": bool(k.get("agentUse")),
                "version": k_ver,
                "addedAt": k.get("addedAt"),
                "rotatedAt": k.get("rotatedAt"),
                "expiresAt": k.get("expiresAt"),
                "rotateEveryDays": k.get("rotateEveryDays"),
                "deployments": deps,
                "stale_deployments": len(stale_deps),
                "is_due": is_due,
                "needs_attention": needs_attn,
            }
        )

    keys_by_name = {
        str(k["name"]): k
        for k in keys_out
        if isinstance(k, dict) and k.get("name")
    }

    approvals_indexed: list[tuple[int, dict[str, Any]]] = []
    history_indexed: list[tuple[int, dict[str, Any]]] = []
    for idx, a in enumerate(raw_approvals):
        if not isinstance(a, dict):
            continue
        st_str = str(a.get("status") or "pending").lower()
        plain_meta = format_vault_approval_plain(a, keys_by_name=keys_by_name)
        raw_details = a.get("details")
        clean_details = (
            [cd for cd in (_sanitize_vault_detail_obj(d) for d in raw_details) if cd is not None]
            if isinstance(raw_details, list)
            else None
        )
        item = {
            "id": a.get("id"),
            "kind": a.get("kind") or "action",
            "requestedBy": a.get("requestedBy") or "unknown",
            "createdAt": a.get("createdAt"),
            "decidedAt": a.get("decidedAt"),
            "decidedBy": a.get("decidedBy") or "",
            "status": st_str,
            # Keep full summary text verbatim & unshortened: this exact sentence is what Face ID proof signs.
            "summary": str(a.get("summary") or ""),
            "details": clean_details,
            "headline": plain_meta["headline"],
            "target": plain_meta["target"],
            "grant_id": plain_meta["grant_id"],
            "result": a.get("result") or "",
            "phoneOK": bool(a.get("phoneOK")),
            "delegable": bool(a.get("delegable")),
        }
        if st_str == "pending":
            approvals_indexed.append((idx, item))
        else:
            history_indexed.append((idx, item))

    approvals_indexed.sort(
        key=lambda pair: (str(pair[1].get("createdAt") or ""), pair[0]),
        reverse=True,
    )
    history_indexed.sort(
        key=lambda pair: (str(pair[1].get("decidedAt") or pair[1].get("createdAt") or ""), pair[0]),
        reverse=True,
    )
    approvals_out = [item for _, item in approvals_indexed]
    history_out = [item for _, item in history_indexed[:50]]

    # Preserve Vault's newest-last order with stable IDs for alerts
    alerts_out: list[dict[str, Any]] = []
    seen_alert_ids: set[str] = set()
    for al in raw_alerts:
        if not isinstance(al, dict):
            continue
        aid = str(al.get("id") or "").strip()
        if not aid or aid in seen_alert_ids:
            continue
        seen_alert_ids.add(aid)
        alerts_out.append(
            {
                "id": aid,
                "at": al.get("at"),
                "text": str(al.get("text") or "").strip(),
                "session": al.get("session") or None,
            }
        )

    digest_out = digest_data["auto"]
    digest_total = (
        len(digest_data["auto"])
        + len(digest_data["delegated"])
        + len(digest_data["firstUse"])
        + len(digest_data["alerts"])
        + len(digest_data["agentMode"])
    )

    out = {
        "installed": True,
        "install_hint": "",
        "available": True,
        "status": status_data,
        "policy": policy_data,
        "agent_mode": agent_mode,
        "frozen": frozen_flag,
        "frozen_info": frozen_info,
        "alerts": alerts_out,
        "alerts_count": len(alerts_out),
        "keys": keys_out,
        "approvals": approvals_out,
        "history": history_out,
        "audit": audit_out,
        "audit_verified": audit_verified,
        "digest": digest_out,
        "digest_data": digest_data,
        "due": raw_due,
        "pending_count": len(approvals_out),
        "done_count": len(history_out),
        "digest_count": digest_total,
        "attention_count": attention_count,
        "updated_at": now,
    }
    _VAULT_CACHE["at"] = now
    _VAULT_CACHE["data"] = out
    if rc_ap == 0 and ap_json.get("ok"):
        try:
            notify_decided_vault_approvals(approvals_out, history_out, now=now)
        except Exception:
            pass
    return dict(out)


def get_vault_approval_challenge(approval_id: str, *, action: str) -> dict[str, Any]:
    """Request a fresh single-use 120s action-bound WebAuthn challenge from Vault for `approval_id` (fails closed)."""
    aid = (approval_id or "").strip()
    if not aid:
        raise ValueError("Approval ID is required")
    act = str(action or "").strip().lower()
    if act not in ("approve", "deny"):
        raise ValueError(f"Action must be 'approve' or 'deny' (got {act!r})")
    args = ["approval-challenge", aid, "--for", act, "--json"]
    rc, data = _run_vault(args, timeout=8.0)
    if rc != 0 or not data.get("ok"):
        err_msg = str(data.get("error") or data.get("raw") or f"Vault approval-challenge failed (exit {rc})")
        low = err_msg.lower()
        if "mac only" in low or "mac-only" in low:
            return {"ok": False, "mac_only": True, "error": "Use the Vault menu on the Mac"}
        if "unknown" in low or "usage:" in low:
            return {"ok": False, "legacy": True, "error": err_msg}
        raise ValueError(err_msg)
    payload = data.get("data") if isinstance(data.get("data"), dict) else data
    if isinstance(payload, dict) and not payload.get("action"):
        payload = {**payload, "action": act}
    return {"ok": True, "challenge": payload}


def _validate_proof_envelope(approval_id: str, proof: dict[str, Any], expected_action: str) -> dict[str, Any]:
    if not isinstance(proof, dict):
        raise ValueError("WebAuthn proof must be a JSON object")
    act = (expected_action or "").strip().lower()
    if act not in ("approve", "deny"):
        raise ValueError(f"Unsupported Vault approval action: {act!r}")
    proof_act = str(proof.get("action") or "").strip().lower()
    if proof_act != act:
        raise ValueError(f"Proof action {proof_act!r} does not match command {act!r}")
    required = ("approvalId", "summarySha256", "nonce", "credentialId", "clientDataJSON", "authenticatorData", "signature")
    missing = [k for k in required if not str(proof.get(k) or "").strip()]
    if missing:
        raise ValueError(f"Proof missing required fields: {', '.join(missing)}")
    if str(proof["approvalId"]).strip() != approval_id:
        raise ValueError("Proof approvalId does not match request URL")
    return {
        "version": int(proof.get("version") or 1),
        "action": act,
        "approvalId": approval_id,
        "summarySha256": str(proof["summarySha256"]).strip(),
        "nonce": str(proof["nonce"]).strip(),
        "credentialId": str(proof["credentialId"]).strip(),
        "clientDataJSON": str(proof["clientDataJSON"]).strip(),
        "authenticatorData": str(proof["authenticatorData"]).strip(),
        "signature": str(proof["signature"]).strip(),
    }


def _extract_vault_message(data: dict[str, Any], approval_item: dict[str, Any] | None = None) -> str:
    """Return Vault's exact plain-language multi-line outcome message (preferring Vault's top-level/data message & result)."""
    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    for candidate in (
        data.get("message"),
        inner.get("message"),
        approval_item.get("result") if isinstance(approval_item, dict) else None,
        inner.get("result"),
        data.get("result"),
        data.get("error"),
        data.get("raw"),
    ):
        txt = str(candidate or "").strip()
        if txt:
            return txt
    return ""


def _finalize_vault_decision(
    aid: str,
    rc: int,
    data: dict[str, Any],
    *,
    action_label: str,
    default_status: str,
    allow_queued: bool = False,
) -> dict[str, Any]:
    """Refresh Vault state and return the exact decided outcome (using Vault's message and data.carriedOut)."""
    invalidate_vault_cache()
    vstate = collect_vault_state(force_refresh=True)
    decided_item: dict[str, Any] | None = None
    for h in vstate.get("history") or []:
        if isinstance(h, dict) and str(h.get("id") or "") == aid:
            decided_item = h
            break

    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    carried_out = inner.get("carriedOut") if "carriedOut" in inner else None
    msg = _extract_vault_message(data, decided_item)
    if decided_item is not None:
        st = str(decided_item.get("status") or default_status).lower()
        if carried_out is False and st == "done":
            st = "failed"
        return {
            "ok": True,
            "decided": True,
            "status": st,
            "carried_out": carried_out,
            "exit_code": rc,
            "queued": False,
            "message": msg,
            "approval": decided_item,
            "result": data,
            "vault": vstate,
        }

    if rc == 0 or (allow_queued and rc == 3):
        st = "queued" if (allow_queued and rc == 3) else ("failed" if carried_out is False else default_status)
        return {
            "ok": True,
            "decided": True,
            "status": st,
            "carried_out": carried_out,
            "exit_code": rc,
            "queued": bool(allow_queued and rc == 3),
            "message": msg,
            "approval": None,
            "result": data,
            "vault": vstate,
        }

    err_txt = str(data.get("error") or msg or f"Vault {action_label} failed (exit {rc})").strip()
    raise ValueError(err_txt)


def approve_vault_request(approval_id: str, *, proof: dict[str, Any] | None = None) -> dict[str, Any]:
    """Approve a pending Vault request via `vault approve <id> --via deck [--proof-stdin] --json`."""
    aid = (approval_id or "").strip()
    if not aid:
        raise ValueError("Approval ID is required")
    if proof is not None:
        env = _validate_proof_envelope(aid, proof, "approve")
        rc, data = _run_vault(
            ["approve", aid, "--via", "deck", "--proof-stdin", "--json"],
            timeout=15.0,
            stdin_text=json.dumps(env),
        )
    else:
        rc, data = _run_vault(["approve", aid, "--via", "deck", "--json"], timeout=15.0)
    return _finalize_vault_decision(aid, rc, data, action_label="approve", default_status="done", allow_queued=True)


def deny_vault_request(approval_id: str, *, proof: dict[str, Any] | None = None) -> dict[str, Any]:
    """Deny any pending Vault approval via `vault deny <id> [--via deck --proof-stdin] --json`."""
    aid = (approval_id or "").strip()
    if not aid:
        raise ValueError("Approval ID is required")
    if proof is not None:
        env = _validate_proof_envelope(aid, proof, "deny")
        rc, data = _run_vault(
            ["deny", aid, "--via", "deck", "--proof-stdin", "--json"],
            timeout=10.0,
            stdin_text=json.dumps(env),
        )
    else:
        rc, data = _run_vault(["deny", aid, "--json"], timeout=10.0)
    return _finalize_vault_decision(aid, rc, data, action_label="deny", default_status="denied", allow_queued=False)


def freeze_vault(*, reason: str | None = None) -> dict[str, Any]:
    """Freeze Vault immediately (refuses every agent request and turns agent mode off; pinned jobs keep running)."""
    clean_reason = str(reason or "").strip()[:200]
    args = ["freeze"]
    if clean_reason:
        args += ["--reason", clean_reason]
    args.append("--json")
    rc, data = _run_vault(args, timeout=8.0)
    if rc != 0 or not data.get("ok"):
        err_txt = str(data.get("error") or data.get("raw") or f"Vault freeze failed (exit {rc})").strip()
        raise ValueError(err_txt)
    invalidate_vault_cache()
    vstate = collect_vault_state(force_refresh=True)
    return {
        "ok": True,
        "message": _extract_vault_message(data) or "Vault is frozen.",
        "result": data,
        "vault": vstate,
    }


def unfreeze_vault() -> dict[str, Any]:
    """Queue an unfreeze approval (kind 'unfreeze', decided only by the owner's Face ID / Touch ID)."""
    rc, data = _run_vault(["unfreeze", "--json"], timeout=8.0)
    pending_id = str(data.get("pending") or "").strip()
    if rc not in (0, 3) and not pending_id:
        err_txt = str(data.get("error") or data.get("raw") or f"Vault unfreeze failed (exit {rc})").strip()
        raise ValueError(err_txt)
    invalidate_vault_cache()
    vstate = collect_vault_state(force_refresh=True)
    if not pending_id:
        for ap in vstate.get("approvals") or []:
            if isinstance(ap, dict) and str(ap.get("kind") or "").lower() == "unfreeze":
                pending_id = str(ap.get("id") or "").strip()
                if pending_id:
                    break
    return {
        "ok": True,
        "queued": bool(rc == 3 or pending_id),
        "pending": pending_id or None,
        "approval_id": pending_id or None,
        "message": _extract_vault_message(data) or ("Unfreeze approval queued." if pending_id else "Vault is not frozen."),
        "result": data,
        "vault": vstate,
    }


def turn_agent_mode_on() -> dict[str, Any]:
    """Ask Vault to turn Agent Mode back on with previous delegates/cap (decided only by owner's Face ID)."""
    rc, data = _run_vault(["agent-mode", "on", "--json"], timeout=8.0)
    pending_id = str(data.get("pending") or "").strip()
    if (rc not in (0, 3) or data.get("ok") is False) and not pending_id:
        err_txt = str(data.get("error") or _extract_vault_message(data) or f"Vault agent-mode on failed (exit {rc})").strip()
        raise ValueError(err_txt)
    invalidate_vault_cache()
    vstate = collect_vault_state(force_refresh=True)
    return {
        "ok": True,
        "queued": bool(pending_id),
        "pending": pending_id or None,
        "approval_id": pending_id or None,
        "message": _extract_vault_message(data) or ("Confirm with Face ID to turn Agent Mode on." if pending_id else "Agent mode is already on."),
        "result": data,
        "vault": vstate,
    }


def turn_agent_mode_off() -> dict[str, Any]:
    """Switch Vault agent mode off immediately (anyone can turn it off; only the owner's Face ID turns it back on)."""
    rc, data = _run_vault(["agent-mode", "off", "--json"], timeout=8.0)
    if rc != 0 or not data.get("ok"):
        err_txt = str(data.get("error") or data.get("raw") or f"Vault agent-mode off failed (exit {rc})").strip()
        raise ValueError(err_txt)
    invalidate_vault_cache()
    vstate = collect_vault_state(force_refresh=True)
    return {
        "ok": True,
        "message": _extract_vault_message(data) or "Agent mode is OFF.",
        "result": data,
        "vault": vstate,
    }
