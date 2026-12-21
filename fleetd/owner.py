"""Generic owner identity & dynamic local-username wire-alias helpers (pure stdlib, zero personal literals)."""
from __future__ import annotations

import argparse
import getpass
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_OWNER_NAME = "owner"
DEFAULT_ROLES: dict[str, str] = {
    "supervisor": "chief-of-staff",
    "usage": "fleet-usage",
    "director": "fleet-director",
}

_GENERIC_USERNAMES = frozenset({"", "owner", "root", "user", "human", "runner", "ci", "nobody", "daemon"})
_OUTSIDE_FLEET_RE = re.compile(r"^outside-fleet(?:\[([^\]]+)\])?\s*$", re.IGNORECASE)
_PID_SUFFIX_RE = re.compile(r"\s+\bpid\s+\d+\b", re.IGNORECASE)


def get_roles() -> dict[str, str]:
    """Return configurable core role session names from settings.json['roles']."""
    from .config import load_settings

    out = dict(DEFAULT_ROLES)
    raw = load_settings().get("roles")
    if isinstance(raw, dict):
        for k in DEFAULT_ROLES:
            v = str(raw.get(k) or "").strip()
            if v:
                out[k] = v
    return out


def role_name(key: str) -> str:
    """Return the configured session name for a core role ('supervisor', 'usage', or 'director')."""
    return get_roles()[key]


def meta_role_names() -> frozenset[str]:
    """Lowercase set of all configured core role session names."""
    return frozenset(v.lower() for v in get_roles().values())


def local_owner_username() -> str:
    """Return the local OS account username in lowercase (for backward-compatible wire aliases only)."""
    try:
        u = (getpass.getuser() or "").strip().lower()
        if u:
            return u
    except Exception:
        pass
    try:
        name = Path.home().name.strip().lower()
        if name:
            return name
    except Exception:
        pass
    return DEFAULT_OWNER_NAME


def owner_sender_aliases() -> frozenset[str]:
    """Sender strings recognized on the wire as the owner (always includes 'owner', 'the owner', 'human', and the local OS username)."""
    base = {"owner", "the owner", "human", ""}
    local_u = local_owner_username()
    if local_u and local_u not in _GENERIC_USERNAMES:
        base.add(local_u)
    return frozenset(base)


def is_owner_sender(sender: str | None) -> bool:
    """True when `sender` refers to the human owner (supports canonical 'owner' and dynamic local username alias)."""
    return (sender or "").strip().lower() in owner_sender_aliases()


def normalize_owner_label(text: str | None) -> str:
    """Normalize legacy personal-username prefixes (e.g. '<User> (iPhone, Face ID)') to 'owner (...)'."""
    s = str(text or "").strip()
    if not s:
        return ""
    local_u = local_owner_username()
    if local_u and local_u not in _GENERIC_USERNAMES:
        s = re.sub(rf"^\s*{re.escape(local_u)}\b", DEFAULT_OWNER_NAME, s, flags=re.IGNORECASE)
    return s


def format_outside_fleet_requester(text: str | None) -> str:
    """Reword Vault's `outside-fleet[Python pid N]` into honest plain English without leaking a raw PID.

    Never turns an outside-fleet requester into "Fleet Deck" or a session name, since any local process
    can pass an arbitrary name — preserving the warning signal before Face ID confirmation.
    """
    s = str(text or "").strip()
    if not s:
        return ""
    m = _OUTSIDE_FLEET_RE.match(s)
    if not m:
        return s
    bracket = (m.group(1) or "").strip()
    prog = _PID_SUFFIX_RE.sub("", bracket).strip()
    if prog:
        return f"a program outside Fleet ({prog})"
    return "a program outside Fleet"


def legacy_for_owner_key() -> str | None:
    """Return legacy `for_<username>` parameter/body key when the local OS username differs from 'owner'."""
    local_u = local_owner_username()
    if local_u and local_u not in _GENERIC_USERNAMES and re.fullmatch(r"[a-z0-9_]+", local_u):
        return f"for_{local_u}"
    return None


def add_owner_cli_flag(
    parser: argparse.ArgumentParser,
    canonical_flag: str,
    *,
    alias_prefix: str,
    dest: str,
    **kwargs: Any,
) -> None:
    """Register a public `--*-owner` CLI flag plus a hidden local-username alias sharing `dest` for reload compat."""
    parser.add_argument(canonical_flag, dest=dest, **kwargs)
    local_u = local_owner_username()
    if local_u and local_u not in _GENERIC_USERNAMES and re.fullmatch(r"[a-z0-9_-]+", local_u):
        alias_flag = f"--{alias_prefix}-{local_u}"
        if alias_flag != canonical_flag:
            alias_kw = dict(kwargs)
            alias_kw["help"] = argparse.SUPPRESS
            parser.add_argument(alias_flag, dest=dest, **alias_kw)


OWNER_SENDS_MAX_PER_SESSION = 50
OWNER_SENDS_MAX_SESSIONS = 200
OWNER_SENDS_MAX_TEXT = 65536


def _owner_sends_file() -> Path:
    from .config import get_state_dir

    return get_state_dir() / "owner_sends.json"


def _utc_iso_from_ms(at_ms: int) -> str:
    return datetime.fromtimestamp(at_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_ms(raw: str | None) -> int | None:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except ValueError:
        return None


def record_owner_send(
    session: str,
    text: str,
    *,
    source: str = "local-deck",
    brief: str = "",
    at_ms: int | None = None,
    sent_at: str | None = None,
    client_msg_id: str | None = None,
    files: list[dict[str, Any]] | None = None,
    display_text: str | None = None,
) -> dict[str, Any]:
    """Persist one verified owner send (recorded only after the agent-origin check passes)."""
    from .config import ensure_dirs, read_json, state_lock, write_json_atomic

    clean_sess = str(session or "").strip()
    clean_text = str(text or "").strip()[:OWNER_SENDS_MAX_TEXT]
    if not clean_sess or not clean_text:
        return {}
    if at_ms is not None:
        now_ms = int(at_ms)
    else:
        parsed_ms = _parse_iso_ms(sent_at)
        now_ms = parsed_ms if parsed_ms is not None else int(time.time() * 1000)
    sent_at_iso = str(sent_at or "").strip() or _utc_iso_from_ms(now_ms)
    clean_mid = str(client_msg_id or "").strip()[:80]
    clean_files: list[dict[str, Any]] = []
    if isinstance(files, list):
        for f in files[:20]:
            if not isinstance(f, dict):
                continue
            fname = str(f.get("name") or "").strip()[:240]
            if fname:
                clean_files.append({"name": fname, "is_image": bool(f.get("is_image"))})
    entry: dict[str, Any] = {
        "session": clean_sess,
        "text": clean_text,
        "at": now_ms,
        "sent_at": sent_at_iso,
        "source": str(source or "local-deck").strip() or "local-deck",
        "brief": str(brief or "").strip(),
    }
    if clean_mid:
        entry["client_msg_id"] = clean_mid
    if clean_files:
        entry["files"] = clean_files
    if display_text is not None:
        entry["display_text"] = str(display_text).strip()[:OWNER_SENDS_MAX_TEXT]
    key = clean_sess.lower()
    ensure_dirs()
    path = _owner_sends_file()
    with state_lock("owner_sends"):
        raw = read_json(path, {})
        store: dict[str, Any] = raw if isinstance(raw, dict) else {}
        sessions_map = store.get("sessions")
        if not isinstance(sessions_map, dict):
            sessions_map = {}
        rows = sessions_map.get(key)
        if not isinstance(rows, list):
            rows = []
        rows = [r for r in rows if isinstance(r, dict)]
        rows.append(entry)
        sessions_map[key] = rows[-OWNER_SENDS_MAX_PER_SESSION:]
        if len(sessions_map) > OWNER_SENDS_MAX_SESSIONS:
            # Trim oldest-touched sessions first
            ordered = sorted(
                sessions_map.items(),
                key=lambda kv: int((kv[1][-1].get("at") if kv[1] else 0) or 0),
            )
            sessions_map = dict(ordered[-OWNER_SENDS_MAX_SESSIONS:])
        store["sessions"] = sessions_map
        store["updated_at"] = now_ms
        write_json_atomic(path, store, mode=0o600)
    return dict(entry)


def list_owner_sends(session: str, *, limit: int = OWNER_SENDS_MAX_PER_SESSION) -> list[dict[str, Any]]:
    """Return recorded verified owner sends for `session`, oldest to newest (capped to `limit`)."""
    from .config import read_json

    key = str(session or "").strip().lower()
    if not key:
        return []
    raw = read_json(_owner_sends_file(), {})
    if not isinstance(raw, dict):
        return []
    sessions_map = raw.get("sessions")
    if not isinstance(sessions_map, dict):
        return []
    rows = sessions_map.get(key)
    if not isinstance(rows, list):
        return []
    lim = max(1, min(OWNER_SENDS_MAX_PER_SESSION, int(limit or OWNER_SENDS_MAX_PER_SESSION)))
    out: list[dict[str, Any]] = []
    for r in rows[-lim:]:
        if not isinstance(r, dict) or not r.get("text"):
            continue
        item = {
            "session": str(r.get("session") or session),
            "text": str(r.get("text") or ""),
            "at": int(r.get("at") or 0),
            "sent_at": str(r.get("sent_at") or r.get("ts") or ""),
            "source": str(r.get("source") or ""),
            "brief": str(r.get("brief") or ""),
        }
        if r.get("client_msg_id"):
            item["client_msg_id"] = str(r["client_msg_id"])
        if isinstance(r.get("files"), list) and r["files"]:
            item["files"] = [
                {"name": str(f.get("name") or ""), "is_image": bool(f.get("is_image"))}
                for f in r["files"]
                if isinstance(f, dict) and f.get("name")
            ]
        if "display_text" in r and r["display_text"] is not None:
            item["display_text"] = str(r["display_text"])
        out.append(item)
    return out
