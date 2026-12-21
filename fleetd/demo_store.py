"""Pure-stdlib in-memory Fleet Deck demo engine, scripted clock, and privacy leak scanner.

This module intentionally imports ONLY Python standard library modules so demo mode
provably never triggers PTYs, iTerm2, Keychain, Tailscale, Vault CLI, usage probes,
browser automation, or reads/writes under `~/.ip-fleet` or any real session directory.
"""
from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import json
import re
import secrets
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

DEFAULT_DEMO_PORT = 7499
DEFAULT_BASE_EPOCH = 1797264000.0  # 2026-12-14T16:00:00Z

DEMO_UPLOAD_CHUNK_SIZE = 4 * 1024 * 1024
DEMO_UPLOAD_MAX_CHUNK_BYTES = 16 * 1024 * 1024
DEMO_UPLOAD_RESERVE_GB = 10.0


class DemoInsufficientDiskError(RuntimeError):
    """Raised by in-memory DemoStore uploads when a synthetic upload exceeds demo free space."""

BRIEF_KINDS = ("question", "blocker", "info")
MAX_BRIEF_CHOICES = 8
MAX_BRIEF_REFS = 16

_PO_URI_RE = re.compile(r"po://([\w-]+)(?:/([\w-]+))?(?:/([\w-]+))?(?:/([\w-]+))?(?:@\d+)?")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

# --- Leak & privacy scanner patterns -----------------------------------------
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_USERS_PATH_RE = re.compile(r"(?i)(?:/users/|\\users\\|~/)")
_TAILNET_RE = re.compile(r"(?i)\b[a-z0-9-]+\.ts\.net\b")
_IP_100X_RE = re.compile(r"\b100\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
_SECRET_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{12,}|sk_live_[A-Za-z0-9]+|sk_test_[A-Za-z0-9]{12,}|"
    r"ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{20,}|"
    r"xox[baprs]-[0-9A-Za-z-]{12,}|AKIA[0-9A-Z]{16}|"
    r"eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,})\b"
)
_UUID_SESSION_ID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_MULTI_CLAUDE_TEXT_RE = re.compile(r"(?i)\bclaude[\s-]*(?:[1-9]\s*[–-]\s*[2-9]|[2-9])\b|\bclaude-[1-4]\b|\bc[1-4]\b")
_LOCAL_OWNER_USER = Path.home().name.strip()
_OWNER_NAME_RE = (
    re.compile(rf"\b{re.escape(_LOCAL_OWNER_USER)}\b", re.IGNORECASE)
    if len(_LOCAL_OWNER_USER) >= 3 and _LOCAL_OWNER_USER.lower() not in ("root", "user", "admin", "owner", "home")
    else None
)


def is_owner_alias(name: str) -> bool:
    low = str(name or "").strip().lower()
    if low in ("", "owner", "user", "human"):
        return True
    return bool(_LOCAL_OWNER_USER and low == _LOCAL_OWNER_USER.lower())
_ANY_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9:/])/(?:Users|home|workspace|var|tmp|etc|opt|usr|Library|Applications|Volumes|private|root|srv|mnt|bin|sbin|dev|proc|sys|Documents|Desktop|Downloads|GitHub)\b[^\s\"'<>)]*|"
    r"(?<![A-Za-z0-9:/])/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+|"
    r"(?<![A-Za-z0-9:/])\.\.?/[A-Za-z0-9._/-]+|"
    r"\b[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*/(?:\.[A-Za-z0-9._-]+|[A-Za-z0-9._-]+\.(?:lock|json|ts|tsx|js|mjs|cjs|py|md|sh|yml|yaml|toml|env|log|sock|txt|cfg|conf|ini|db|sqlite|png|jpg|jpeg|svg|mp4|mov|mkv|css|html))\b|"
    r"\b[A-Za-z]:\\[^\s\"'<>)]+)"
)
_IP_ANY_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_HOST_PORT_RE = re.compile(
    r"\b(?:localhost|127\.0\.0\.1|[a-z0-9-]+\.(?:local|localhost|lan|home|internal|net|com|dev|io)):\d{2,5}\b",
    re.IGNORECASE,
)
_PASSKEY_ID_RE = re.compile(r"\bdemo-pk[a-z0-9_-]*\b", re.IGNORECASE)
_EXTERNAL_REF_RE = re.compile(r"\bpo://\S+|\bPO\s*↗", re.IGNORECASE)
_FILM_META_WORD_RE = re.compile(r"(?:\bdemo\b(?!/([A-Za-z0-9_]+\b|\*))|\b(?:simulated|test|fixture)\b)", re.IGNORECASE)
_VAULT_DEMO_SCOPE_KEYS = frozenset({"project", "target", "delegates", "directors", "atlas-lead", "demo"})
_STATIC_ASSET_URL_KEYS = frozenset({"icon", "banner", "art", "image_url", "page_url"})
_FILM_META_EXEMPT_KEYS = frozenset(
    {"demo", "fixture", "mode", "delivered_via", "launch_mode", "frame", "id", "icon", "banner", "art", "image_url", "page_url", "source", "testMode", "simulated"}
)
_STATIC_ASSET_PREFIXES = ("/apps/demo/", "/avatars/")
_SPECIES_META: dict[str, dict[str, str]] = {
    "ember": {"icon": "/avatars/ember.svg", "color": "#FF9548"},
    "cloud": {"icon": "/avatars/cloud.svg", "color": "#4AA2FF"},
    "wave": {"icon": "/avatars/wave.svg", "color": "#2B84FF"},
}

CLAUDE_MODELS = [
    {"id": "", "label": "Default (profile)"},
    {"id": "fable", "label": "Fable (latest)"},
    {"id": "claude-fable-5-2", "label": "Claude Fable 5.2"},
    {"id": "opus", "label": "Opus (latest)"},
    {"id": "claude-opus-5-5", "label": "Claude Opus 5.5"},
    {"id": "sonnet", "label": "Sonnet (latest)"},
    {"id": "haiku", "label": "Haiku"},
]

CODEX_MODELS = [
    {"id": "", "label": "Default (gpt-6.2-astra)"},
    {"id": "gpt-6.2-astra", "label": "GPT-6.2 Astra"},
    {"id": "gpt-6.1-sol", "label": "GPT-6.1 Sol"},
    {"id": "gpt-5.5", "label": "GPT-5.5"},
]

AGY_MODELS = [
    {"id": "", "label": "Default"},
    {"id": "gemini-4-neon-high", "label": "Gemini 4 Neon (High)"},
    {"id": "gemini-4-neon-xhigh", "label": "Gemini 4 Neon (XHigh)"},
    {"id": "gemini-pro-orchestrator-neon", "label": "Orchestrator (Neon)"},
    {"id": "gemini-4-carbon-high", "label": "Gemini 4 Carbon (High)"},
    {"id": "gemini-3.8-flash-high", "label": "Gemini 3.8 Flash (High)"},
]


def iso_from_epoch(ts: float) -> str:
    return dt.datetime.fromtimestamp(float(ts), tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fmt_countdown(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    sec = max(0, int(round(seconds)))
    if sec == 0:
        return "now"
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d > 0:
        return f"{d}d {h}h"
    if h > 0:
        return f"{h}h {m:02d}m"
    return f"{m}m"


def _normalize_brief_kind(raw: Any, *, strict: bool = False) -> str:
    if raw is None:
        return "question"
    s = str(raw).strip().lower()
    if not s:
        return "question"
    if s in BRIEF_KINDS:
        return s
    if strict:
        raise ValueError(f"Invalid brief kind '{raw}' (expected one of {', '.join(BRIEF_KINDS)})")
    return "question"


def _sanitize_choice_image_url(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if not s or any(ord(ch) < 32 for ch in s):
        return ""
    low = s.lower()
    if low.startswith(("po://", "https://", "http://")):
        return s
    if s.startswith("/") and not s.startswith("//"):
        return s
    return ""


def _normalize_choices(
    choices: list[Any] | None = None,
    options: list[Any] | None = None,
) -> tuple[list[dict[str, str]], list[str]]:
    norm_choices: list[dict[str, str]] = []
    if isinstance(choices, (list, tuple)) and len(choices) > 0:
        for item in choices:
            if len(norm_choices) >= MAX_BRIEF_CHOICES:
                break
            if isinstance(item, dict):
                label = str(item.get("label") or "").strip()
                if not label:
                    continue
                entry: dict[str, str] = {"label": label}
                img = _sanitize_choice_image_url(item.get("image_url"))
                if img:
                    entry["image_url"] = img
                norm_choices.append(entry)
            elif isinstance(item, str):
                label = item.strip()
                if label:
                    norm_choices.append({"label": label})
    elif isinstance(options, (list, tuple)) and len(options) > 0:
        for opt in options:
            if len(norm_choices) >= MAX_BRIEF_CHOICES:
                break
            label = str(opt).strip()
            if label:
                norm_choices.append({"label": label})
    return norm_choices, [c["label"] for c in norm_choices]


def _normalize_refs(refs: list[Any] | None = None) -> list[str]:
    if not isinstance(refs, (list, tuple)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in refs:
        if len(out) >= MAX_BRIEF_REFS:
            break
        if not isinstance(item, str):
            continue
        s = item.strip()
        if not s or any(ord(ch) < 32 for ch in s) or s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out


def _normalize_po_link(raw: str | None = None, summary: str = "") -> str:
    cand = (raw or "").strip()
    if not cand and summary:
        m_uri = _PO_URI_RE.search(summary)
        if m_uri:
            cand = m_uri.group(0)
    if not cand:
        return ""
    m = _PO_URI_RE.fullmatch(cand) or _PO_URI_RE.search(cand)
    if m and cand.startswith("po://"):
        project, board, piece = m.group(1), m.group(2), m.group(3)
        route = f"#/{project}"
        if board:
            route += f"/{board}"
        if piece:
            route += f"?piece={piece}"
        return route
    if cand.startswith("/#/"):
        return "#" + cand[2:]
    if cand.startswith("#/"):
        return cand
    if cand.startswith("#"):
        return "#/" + cand.lstrip("#/")
    clean_slug = cand.strip("/")
    if re.fullmatch(r"[\w-]+(?:/[\w-]+)*(?:\?[^\s]+)?", clean_slug):
        return f"#/{clean_slug}"
    return ""


def format_brief_answer_message(brief: dict[str, Any], reply_text: str) -> str:
    body = (reply_text or "").strip()
    if not body:
        return ""
    bid = str(brief.get("id") or "").strip()
    title = str(brief.get("title") or "").strip()
    refs = _normalize_refs(brief.get("refs"))
    if bid and title:
        header = f'[Brief {bid} answered: "{title}"]'
    elif bid:
        header = f"[Brief {bid} answered]"
    else:
        header = ""
    msg = f"{header} {body}".strip() if header else body
    if refs:
        msg = f"{msg}\nRefs: {', '.join(refs)}"
    return msg


_PEER_MSG_PREFIX_RE = re.compile(r"^\[(?:Message|Fleet interrupt) from [^\]]+\]:?\s*")
_BRIEF_ANSWER_WIRE_RE = re.compile(
    r'^\[Brief\s+[^\]]+?\s+answered(?::\s*"(.*?)")?\]\s*(.*)$',
    re.DOTALL,
)


def _trim_at_word(text: str, limit: int) -> str:
    clean = " ".join(str(text or "").split())
    if len(clean) <= limit:
        return clean
    cut = clean[: max(1, limit - 1)].rstrip(" ,;:-—")
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0].rstrip(" ,;:-—")
    return f"{cut}…"


def _build_demo_auto_reply(last_user: str) -> str:
    """Build a natural session reply from the owner/peer's own words, never raw brief wire framing."""
    raw = str(last_user or "").strip()
    if raw:
        raw = _PEER_MSG_PREFIX_RE.sub("", raw, count=1).strip()
    bm = _BRIEF_ANSWER_WIRE_RE.match(raw) if raw else None
    if bm:
        body = bm.group(2).strip()
        lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
        while lines and lines[-1].startswith("Refs:"):
            lines.pop()
        answer_body = " ".join(lines).strip()
        if not answer_body:
            return "Got it — moving ahead on that and re-running the check."
        choice = _trim_at_word(answer_body, 64)
        end_punct = "" if choice[-1] in ".!?…" else "."
        return f"Got it: {choice}{end_punct} Applying that now and re-running the check."
    first_line = next((ln.strip() for ln in raw.splitlines() if ln.strip()), "")
    preview = _trim_at_word(first_line, 64) if first_line else "your note"
    return f'Got it — updated the local branch based on "{preview}" and re-ran the check.'


def _compute_vault_challenge(approval_id: str, summary_sha256: str, nonce: str, action: str) -> str:
    raw = f"vault-{action}-v1\n{approval_id}\n{summary_sha256}\n{nonce}".encode("utf-8")
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")


def _species_for_cli(cli: str, account: str = "") -> str:
    c = (cli or "").lower()
    a = (account or "").lower()
    if c == "codex" or a.startswith("codex"):
        return "cloud"
    if c == "agy" or a.startswith("agy"):
        return "wave"
    return "ember"


def fmt_mmss(seconds: float | None) -> str:
    if seconds is None:
        return "0:00"
    sec = max(0, int(round(seconds)))
    m, s = divmod(sec, 60)
    return f"{m}:{s:02d}"


def scan_for_leaks(
    obj: Any,
    *,
    path: str = "$",
    forbidden_literals: set[str] | None = None,
    check_film_rules: bool = False,
    allow_po_refs: bool = False,
) -> list[dict[str, str]]:
    """Recursively inspect any JSON/string payload for emails, paths, tailnet names, IPs, host:port, PO refs, secrets, or real IDs."""
    violations: list[dict[str, str]] = []
    literals = [s for s in (forbidden_literals or set()) if isinstance(s, str) and len(s) >= 5]
    strict_fleet_film = bool(check_film_rules and not allow_po_refs)

    def _scan_str(val: str, loc: str, *, key_name: str = "", in_capabilities: bool = False) -> None:
        if not val:
            return
        if _EMAIL_RE.search(val):
            violations.append({"path": loc, "rule": "email", "sample": _EMAIL_RE.search(val).group(0)})
        if _USERS_PATH_RE.search(val):
            violations.append({"path": loc, "rule": "users_path", "sample": val[:120]})
        if _TAILNET_RE.search(val):
            violations.append({"path": loc, "rule": "tailnet_name", "sample": _TAILNET_RE.search(val).group(0)})
        if _IP_100X_RE.search(val):
            violations.append({"path": loc, "rule": "ip_100x", "sample": _IP_100X_RE.search(val).group(0)})
        if _SECRET_RE.search(val):
            violations.append({"path": loc, "rule": "secret_pattern", "sample": _SECRET_RE.search(val).group(0)[:24]})
        if _UUID_SESSION_ID_RE.search(val):
            violations.append({"path": loc, "rule": "uuid_session_id", "sample": _UUID_SESSION_ID_RE.search(val).group(0)})
        if check_film_rules:
            if _MULTI_CLAUDE_TEXT_RE.search(val):
                violations.append({"path": loc, "rule": "film_multi_claude_text", "sample": _MULTI_CLAUDE_TEXT_RE.search(val).group(0)})
            if _OWNER_NAME_RE is not None and _OWNER_NAME_RE.search(val):
                violations.append({"path": loc, "rule": "film_owner_name", "sample": _OWNER_NAME_RE.search(val).group(0)})
        if strict_fleet_film:
            if _PASSKEY_ID_RE.search(val):
                violations.append({"path": loc, "rule": "film_passkey_id", "sample": _PASSKEY_ID_RE.search(val).group(0)})
            if _IP_ANY_RE.search(val):
                violations.append({"path": loc, "rule": "film_ip_any", "sample": _IP_ANY_RE.search(val).group(0)})
            if _HOST_PORT_RE.search(val):
                violations.append({"path": loc, "rule": "film_host_port", "sample": _HOST_PORT_RE.search(val).group(0)})
            if _EXTERNAL_REF_RE.search(val):
                violations.append({"path": loc, "rule": "film_external_ref", "sample": _EXTERNAL_REF_RE.search(val).group(0)})
            is_allowed_asset = (
                key_name in _STATIC_ASSET_URL_KEYS
                and any(val.startswith(pref) for pref in _STATIC_ASSET_PREFIXES)
                and ".." not in val
            )
            is_allowed_demo_upload_path = (
                loc.startswith("/api/uploads")
                and key_name in ("display_path", "path")
                and val.startswith("uploads/")
                and ".." not in val
            )
            if not is_allowed_asset and not is_allowed_demo_upload_path and not in_capabilities:
                m_path = _ANY_PATH_RE.search(val)
                if m_path:
                    violations.append({"path": loc, "rule": "film_any_path", "sample": m_path.group(0)[:120]})
            in_vault = (".vault." in loc) or loc.startswith("/api/vault.") or loc.startswith("/api/vault/")
            is_vault_demo_scope = (
                val.strip().lower() == "demo"
                and (
                    ".delegates." in loc
                    or ".directors" in loc
                    or (in_vault and key_name in _VAULT_DEMO_SCOPE_KEYS)
                )
            )
            if key_name not in _FILM_META_EXEMPT_KEYS and not in_capabilities and not is_allowed_asset and not is_vault_demo_scope:
                check_val = val
                if in_vault and key_name == "target":
                    # Vault's real enrich_approvals formats target with the Vault project name "demo" (e.g. "MAPS_TILE_KEY · demo → atlas-preview").
                    check_val = re.sub(r"(?:^|\b)demo(?:\b|$)", "", check_val, flags=re.IGNORECASE)
                m_meta = _FILM_META_WORD_RE.search(check_val)
                if m_meta:
                    violations.append({"path": loc, "rule": "film_meta_word", "sample": m_meta.group(0)})
        for lit in literals:
            if lit in val:
                violations.append({"path": loc, "rule": "real_live_identifier", "sample": lit[:32]})

    def _walk(node: Any, loc: str, *, key_name: str = "", in_capabilities: bool = False) -> None:
        if isinstance(node, str):
            _scan_str(node, loc, key_name=key_name, in_capabilities=in_capabilities)
        elif isinstance(node, dict):
            for k, v in node.items():
                ks = str(k)
                _scan_str(ks, f"{loc}.{ks}[key]", key_name=ks, in_capabilities=in_capabilities)
                _walk(v, f"{loc}.{ks}", key_name=ks, in_capabilities=in_capabilities or (ks == "capabilities"))
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{loc}[{idx}]", key_name=key_name, in_capabilities=in_capabilities)

    _walk(obj, path)

    if check_film_rules and isinstance(obj, dict) and isinstance(obj.get("accounts"), list):
        by_cli: dict[str, list[dict[str, Any]]] = {}
        for a in obj["accounts"]:
            if not isinstance(a, dict):
                continue
            cli = str(a.get("cli") or "").lower()
            by_cli.setdefault(cli, []).append(a)
            aid = str(a.get("id") or "")
            if re.match(r"^(?:claude|codex|agy)-\d+$", aid, re.I):
                violations.append({"path": f"{path}.accounts[{aid}]", "rule": "film_numbered_account_id", "sample": aid})
            if a.get("email") or a.get("email_hint"):
                violations.append({"path": f"{path}.accounts[{aid}]", "rule": "film_account_email", "sample": str(a.get("email") or a.get("email_hint"))})
        for cli, lst in by_cli.items():
            if len(lst) > 1:
                violations.append({"path": f"{path}.accounts", "rule": "film_multiple_accounts_per_cli", "sample": f"{cli}:{len(lst)}"})

    return violations


def resolve_fixture_path(spec: str | Path, repo_root: Path | None = None) -> Path:
    """Resolve a fixture path or shorthand name (e.g. 'real-shaped', 'film') to a JSON file."""
    p = Path(spec)
    if p.is_file():
        return p.resolve()
    root = repo_root or Path(__file__).resolve().parent.parent
    cands = [
        root / "fixtures" / str(spec),
        root / "fixtures" / f"{spec}.json",
        root / str(spec),
    ]
    for c in cands:
        if c.is_file():
            return c.resolve()
    raise FileNotFoundError(f"Demo fixture not found: {spec}")


_PLACEHOLDER_RE = re.compile(r"\{\{([a-zA-Z0-9_.-]+)\}\}")
_PO_REF_LINK_RE = re.compile(r"^po://([^/#?]+)/([^/#?]+)/([^/#?@]+)")


def _parse_epoch_or_iso(val: Any) -> float | None:
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val or "").strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    try:
        if s.endswith(("Z", "z")):
            s = s[:-1] + "+00:00"
        parsed_dt = dt.datetime.fromisoformat(s)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=dt.timezone.utc)
        return float(parsed_dt.timestamp())
    except ValueError:
        return None


def apply_fixture_overlay(
    fixture_data: dict[str, Any],
    overlay: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Apply optional external overlay values (refs, media URLs, real run copy, clock epoch) to a fixture.

    Resolves `{{key}}` placeholders across strings using `fixture.overlay_defaults` overridden by `overlay`.
    Never mutates `fixture_data` in place.
    """
    data = copy.deepcopy(fixture_data)
    defaults = data.get("overlay_defaults") if isinstance(data.get("overlay_defaults"), dict) else {}
    ov = dict(overlay) if isinstance(overlay, dict) else {}
    # Also accept nested {"vars": {...}} inside an overlay JSON file
    if isinstance(ov.get("vars"), dict):
        nested = dict(ov.pop("vars"))
        nested.update(ov)
        ov = nested

    merged: dict[str, Any] = dict(defaults)
    for k, v in ov.items():
        if v is not None:
            merged[str(k)] = v

    # Convenience derivations so capture scripts only need to specify the minimum keys:
    # 1. If choice_b_label is overridden without an explicit answer_option, keep answer_option synced.
    if "choice_b_label" in ov and "answer_option" not in ov and "answer_option" in merged:
        merged["answer_option"] = merged["choice_b_label"]
    # 2. If question_ref is overridden without an explicit question_po_link, derive #/<proj>/<kind>?piece=<id>.
    if "question_ref" in ov and "question_po_link" not in ov:
        m_po = _PO_REF_LINK_RE.match(str(merged.get("question_ref") or "").strip())
        if m_po:
            merged["question_po_link"] = f"#/{m_po.group(1)}/{m_po.group(2)}?piece={m_po.group(3)}"

    # Apply optional clock epoch / offset overrides to meta
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    if "base_epoch" in ov and ov["base_epoch"] is not None:
        ep = _parse_epoch_or_iso(ov["base_epoch"])
        if ep is not None:
            meta["base_epoch"] = ep
            data["meta"] = meta
    if "now" in ov and ov["now"] is not None and "base_epoch" not in ov:
        ep = _parse_epoch_or_iso(ov["now"])
        if ep is not None:
            meta["base_epoch"] = ep
            data["meta"] = meta
    if "utc_offset_minutes" in ov and ov["utc_offset_minutes"] is not None:
        meta["utc_offset_minutes"] = int(ov["utc_offset_minutes"])
        data["meta"] = meta

    str_vars = {k: str(v) for k, v in merged.items() if not isinstance(v, (dict, list))}
    if str_vars:
        def _subst(node: Any) -> Any:
            if isinstance(node, str):
                if "{{" not in node:
                    return node
                return _PLACEHOLDER_RE.sub(lambda m: str_vars.get(m.group(1), m.group(0)), node)
            if isinstance(node, list):
                return [_subst(x) for x in node]
            if isinstance(node, dict):
                return {k: (_subst(v) if k != "overlay_defaults" else v) for k, v in node.items()}
            return node

        out = _subst(data)
    else:
        out = data

    # Optional structured overlay patches (e.g., stills-only states: signed-out session, extra One Tap queue)
    sess_patches = ov.get("session_patches")
    if isinstance(sess_patches, dict) and isinstance(out, dict) and isinstance(out.get("sessions"), list):
        for s in out["sessions"]:
            if not isinstance(s, dict):
                continue
            sname = str(s.get("name") or "")
            patch = sess_patches.get(sname)
            if isinstance(patch, dict):
                for pk, pv in patch.items():
                    s[pk] = copy.deepcopy(pv)
                if s.get("blocked_auth") or s.get("state") == "blocked:auth":
                    s["work_log"] = []

    extra_taps = ov.get("extra_tap_requests")
    if isinstance(extra_taps, list) and isinstance(out, dict):
        cleaned_taps: list[dict[str, Any]] = []
        for item in extra_taps:
            if isinstance(item, dict) and item.get("id"):
                cleaned_taps.append(copy.deepcopy(item))
        out["extra_tap_requests"] = cleaned_taps

    if isinstance(out, dict):
        out["overlay_defaults"] = merged
    return out


class DemoStore:
    """Thread-safe in-memory Fleet Deck state with scripted timeline and deterministic clock."""

    def __init__(
        self,
        fixture_data: dict[str, Any],
        *,
        fixture_name: str = "custom",
        clock_t: float | None = None,
        clock_paused: bool | None = None,
        clock_speed: float | None = None,
        strict_scan: bool = True,
        overlay: dict[str, Any] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._fixture_name = fixture_name
        self._raw = apply_fixture_overlay(fixture_data, overlay)
        meta = self._raw.get("meta") if isinstance(self._raw.get("meta"), dict) else {}
        self._mode = str(meta.get("mode") or ("film" if meta.get("film_mode") else "real-shaped"))
        self._film_mode = bool(meta.get("film_mode", self._mode == "film"))
        self._allow_po_refs = bool(meta.get("allow_po_refs", False))
        self._single_account_mode = bool(meta.get("single_account_mode", self._film_mode))
        self._hide_account_switchers = bool(meta.get("hide_account_switchers", self._film_mode))
        self._hide_agent_browser_card = bool(meta.get("hide_agent_browser_card", self._film_mode))
        self._base_epoch = float(meta.get("base_epoch", DEFAULT_BASE_EPOCH))
        self._utc_offset_minutes = int(meta.get("utc_offset_minutes", -300))
        self._story_sessions: list[str] = [str(x) for x in (meta.get("story_sessions") or []) if str(x).strip()]
        self._live_count_target = int(meta.get("live_count_target") or 0)
        self._duration_sec = float(meta.get("duration_sec", 0.0))
        self._auto_reply_delay_sec: float | None = (
            float(meta["auto_reply_delay_sec"]) if meta.get("auto_reply_delay_sec") is not None else None
        )

        # Clock state
        default_t = float(meta.get("initial_clock_t", 0.0))
        default_paused = bool(meta.get("clock_paused", self._film_mode))
        default_speed = float(meta.get("clock_speed", 1.0))
        self._clock_fps = max(1.0, float(meta.get("fps", 60.0)))
        self._clock_frame: int | None = None
        self._clock_t = float(default_t if clock_t is None else clock_t)
        self._clock_paused = bool(default_paused if clock_paused is None else clock_paused)
        self._clock_speed = max(0.0, float(default_speed if clock_speed is None else clock_speed))
        self._clock_anchor_mono = time.monotonic()

        # Timeline, work-log stream steps, scripted toasts & curves
        raw_tl = self._raw.get("timeline") if isinstance(self._raw.get("timeline"), list) else []
        self._timeline: list[tuple[float, int, dict[str, Any]]] = sorted(
            [(float(ev.get("at", 0.0)), idx, copy.deepcopy(ev)) for idx, ev in enumerate(raw_tl) if isinstance(ev, dict)],
            key=lambda x: (x[0], x[1]),
        )
        # Collect optional per-session progressive work_log entries so phone chat & floor terminal
        # advance together as a pure function of t (never polluting named markers).
        work_events: list[tuple[float, int, dict[str, Any]]] = []
        w_seq = 0
        for raw_s in self._raw.get("sessions") or []:
            if not isinstance(raw_s, dict) or not raw_s.get("name"):
                continue
            wlog = raw_s.get("work_log")
            if not isinstance(wlog, list):
                continue
            sname = str(raw_s["name"])
            for entry in wlog:
                if not isinstance(entry, dict) or not entry.get("text"):
                    continue
                work_events.append(
                    (
                        float(entry.get("at", 0.0)),
                        w_seq,
                        {
                            "op": "session_work_step",
                            "session": sname,
                            "text": str(entry["text"]),
                            "snippet": str(entry.get("snippet") or ""),
                            "tool": str(entry.get("tool") or ""),
                            "tool_detail": str(entry.get("tool_detail") or ""),
                            "role": str(entry.get("role") or "assistant"),
                            "terminal_line": str(entry.get("terminal_line") or ""),
                            "chat": bool(entry.get("chat", True)),
                        },
                    )
                )
                w_seq += 1
        # Interleave timeline events and work_log steps chronologically (timeline events run after
        # same-timestamp work steps so story beats always take precedence at exact marker times).
        # If an `account_usage_resume` event specifies `stagger_frames > 0`, expand it into per-session
        # staggered wake sub-events so each waiting window lights up on the exact frame its card arrives.
        expanded_tl: list[tuple[float, int, int, dict[str, Any]]] = []
        migrated_before: list[tuple[float, str, str]] = [
            (t_m, str(e_m.get("session") or "").lower(), str(e_m.get("account") or e_m.get("cli") or "").lower())
            for t_m, _, e_m in self._timeline
            if str(e_m.get("op") or "") == "session_migrate"
        ]
        for at, idx, ev in self._timeline:
            if str(ev.get("op") or "") == "account_usage_resume" and float(ev.get("stagger_frames") or 0) > 0:
                aid = str(ev.get("account") or "").strip().lower()
                excl = {str(x).strip().lower() for x in (ev.get("exclude_sessions") or [])}
                from_s = str(ev.get("from_session") or "").strip().lower()
                if from_s:
                    excl.add(from_s)
                explicit = [str(x) for x in (ev.get("sessions") or [])] if ev.get("sessions") else None
                stagger_f = float(ev.get("stagger_frames") or 4)
                flight_f = float(ev.get("flight_frames") or 45)
                targets: list[str] = []
                for raw_s in self._raw.get("sessions") or []:
                    if not isinstance(raw_s, dict) or not raw_s.get("name"):
                        continue
                    sn = str(raw_s["name"])
                    sn_low = sn.lower()
                    if sn_low in excl:
                        continue
                    if explicit is not None:
                        if sn not in explicit:
                            continue
                    else:
                        eff_acc = str(raw_s.get("account") or raw_s.get("cli") or "").strip().lower()
                        for t_m, m_sn, m_acc in migrated_before:
                            if m_sn == sn_low and t_m <= at + 1e-9:
                                eff_acc = m_acc
                        if aid and eff_acc != aid:
                            continue
                    targets.append(sn)
                for rank, sn in enumerate(targets):
                    sub = copy.deepcopy(ev)
                    sub.pop("stagger_frames", None)
                    sub.pop("flight_frames", None)
                    sub["sessions"] = [sn]
                    sub["exclude_sessions"] = []
                    wake_at = round(at + (flight_f + stagger_f * rank) / self._clock_fps, 6)
                    expanded_tl.append((wake_at, 1, idx * 1000 + rank, sub))
            else:
                expanded_tl.append((at, 1, idx * 1000, ev))

        self._combined_timeline: list[tuple[float, int, int, dict[str, Any]]] = sorted(
            [(at, 0, idx, ev) for at, idx, ev in work_events] + expanded_tl,
            key=lambda x: (x[0], x[1], x[2]),
        )
        self._curves: list[dict[str, Any]] = [
            copy.deepcopy(c) for c in (self._raw.get("curves") or []) if isinstance(c, dict)
        ]
        self._scripted_toasts: list[dict[str, Any]] = self._build_scripted_toasts()
        self._markers: list[dict[str, Any]] = self._build_markers()

        # Runtime state populated by _rebuild_at_t
        self._state: dict[str, Any] = {}
        self._chats: dict[str, list[dict[str, Any]]] = {}
        self._terminals: dict[str, list[str]] = {}
        self._tap_cards: list[dict[str, Any]] = []
        self._extra_tap_requests: list[dict[str, Any]] = []
        self._done_extra_tap_ids: set[str] = set()
        self._quota_stopped_at: dict[str, float] = {}
        self._project_pauses: dict[str, dict[str, Any]] = {}
        self._projects: list[dict[str, Any]] = []
        self._project_catalog: dict[str, dict[str, Any]] = {}
        self._pending_challenges: dict[str, dict[str, Any]] = {}
        self._step_up_proofs: dict[str, float] = {}
        self._vault_last_outcome: dict[str, Any] | None = None
        self._blocked_device_card: dict[str, Any] | None = None
        self._face_id_sheet: dict[str, Any] | None = None
        self._move_flow: dict[str, Any] | None = None
        self._vault_confirm: dict[str, Any] | None = None
        self._onetap: dict[str, Any] | None = None
        self._brief_selection: dict[str, Any] | None = None
        self._briefs_open: bool | None = None
        self._proposal_picker: dict[str, Any] | None = None
        self._post_pair_arrival: dict[str, Any] | None = None
        self._team_quiet_state: dict[str, Any] | None = None
        self._uploads: dict[str, dict[str, Any]] = {}
        self._upload_buffers: dict[str, bytearray] = {}
        self._applied_event_count = 0
        self._applied_combined_count = 0
        self._seq = 0
        self._strict_scan = strict_scan

        self._rebuild_at_t(self._clock_t)
        if strict_scan:
            leaks: list[dict[str, str]] = []
            if overlay:
                leaks.extend(scan_for_leaks(overlay, path="$overlay", check_film_rules=self._film_mode, allow_po_refs=self._allow_po_refs))
            leaks.extend(scan_for_leaks(self._raw, path="$fixture", check_film_rules=self._film_mode, allow_po_refs=self._allow_po_refs))
            leaks.extend(self.scan_all())
            if leaks:
                raise ValueError(f"Demo fixture failed privacy scan ({len(leaks)} violations): {leaks[:5]}")

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        clock_t: float | None = None,
        clock_paused: bool | None = None,
        clock_speed: float | None = None,
        strict_scan: bool = True,
        overlay: dict[str, Any] | str | Path | None = None,
    ) -> "DemoStore":
        fpath = resolve_fixture_path(path)
        data = json.loads(fpath.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Demo fixture must be a JSON object: {fpath}")
        ov_dict: dict[str, Any] | None = None
        if isinstance(overlay, (str, Path)):
            ov_path = Path(overlay).expanduser().resolve()
            loaded_ov = json.loads(ov_path.read_text(encoding="utf-8"))
            if not isinstance(loaded_ov, dict):
                raise ValueError(f"Demo overlay must be a JSON object: {ov_path}")
            ov_dict = loaded_ov
        elif isinstance(overlay, dict):
            ov_dict = dict(overlay)
        return cls(
            data,
            fixture_name=fpath.stem,
            clock_t=clock_t,
            clock_paused=clock_paused,
            clock_speed=clock_speed,
            strict_scan=strict_scan,
            overlay=ov_dict,
        )

    @property
    def fixture_name(self) -> str:
        return self._fixture_name

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def film_mode(self) -> bool:
        return self._film_mode

    @property
    def allow_po_refs(self) -> bool:
        return self._allow_po_refs

    def _build_scripted_toasts(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for idx, raw_t in enumerate(self._raw.get("toasts") or []):
            if not isinstance(raw_t, dict) or not raw_t.get("message"):
                continue
            out.append(
                {
                    "id": str(raw_t.get("id") or f"toast-{idx}"),
                    "at": float(raw_t.get("at", 0.0)),
                    "duration": max(0.5, float(raw_t.get("duration", 4.0))),
                    "message": str(raw_t["message"]),
                    "is_error": bool(raw_t.get("is_error", False)),
                    "tone": str(raw_t.get("tone") or ("negative" if raw_t.get("is_error") else "positive")),
                }
            )
        for at, idx, ev in self._timeline:
            if str(ev.get("op") or "") == "toast" and ev.get("message"):
                out.append(
                    {
                        "id": str(ev.get("id") or f"tl-toast-{idx}"),
                        "at": at,
                        "duration": max(0.5, float(ev.get("duration", 4.0))),
                        "message": str(ev["message"]),
                        "is_error": bool(ev.get("is_error", False)),
                        "tone": str(ev.get("tone") or ("negative" if ev.get("is_error") else "positive")),
                    }
                )
            elif isinstance(ev.get("toast"), dict) and ev["toast"].get("message"):
                td = ev["toast"]
                out.append(
                    {
                        "id": str(td.get("id") or f"ev-toast-{idx}"),
                        "at": float(td.get("at", at)),
                        "duration": max(0.5, float(td.get("duration", 4.0))),
                        "message": str(td["message"]),
                        "is_error": bool(td.get("is_error", False)),
                        "tone": str(td.get("tone") or ("negative" if td.get("is_error") else "positive")),
                    }
                )
            elif str(ev.get("op") or "") == "vault_alert_add" and isinstance(ev.get("alert"), dict):
                al = ev["alert"]
                dur = float(ev.get("toast_duration", 4.5))
                if dur > 0:
                    out.append(
                        {
                            "id": f"vault-alert-toast-{al.get('id') or idx}",
                            "at": at,
                            "duration": dur,
                            "message": f"Vault alert: {al.get('text') or al.get('id')}",
                            "is_error": True,
                            "tone": "negative",
                        }
                    )
        out.sort(key=lambda x: x["at"])
        return out

    def _active_toast_at(self, t: float) -> dict[str, Any] | None:
        active: dict[str, Any] | None = None
        for item in self._scripted_toasts:
            start = float(item["at"])
            end = start + float(item["duration"])
            if start <= t + 1e-9 and t < end - 1e-9:
                active = dict(item)
        return active

    def _format_clock_display(self, epoch_sec: float) -> tuple[str, str]:
        shifted = int(round(epoch_sec)) + self._utc_offset_minutes * 60
        sec_in_day = shifted % 86400
        hh24 = sec_in_day // 3600
        mm = (sec_in_day % 3600) // 60
        ampm = "AM" if hh24 < 12 else "PM"
        hh12 = hh24 % 12
        if hh12 == 0:
            hh12 = 12
        return f"{hh12}:{mm:02d} {ampm}", f"{hh24:02d}:{mm:02d}"

    def _build_markers(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for m in self._raw.get("markers") or []:
            if isinstance(m, dict) and m.get("id"):
                mid = str(m["id"])
                seen.add(mid)
                out.append({"t": float(m.get("t", 0.0)), "id": mid, "label": str(m.get("label") or mid)})
        for at, _, ev in self._timeline:
            mid = str(ev.get("id") or "").strip()
            if mid and mid not in seen:
                seen.add(mid)
                out.append({"t": at, "id": mid, "label": str(ev.get("label") or mid)})
        out.sort(key=lambda x: x["t"])
        return out

    # --- Clock helpers --------------------------------------------------------
    def _world_elapsed_at(self, t: float) -> float:
        """Map film timeline seconds `t` to in-world elapsed seconds since `base_epoch`.

        Supports an optional curve with `target == "clock"` and `field == "world_elapsed_sec"`
        so the film can visually fast-forward the wall clock (e.g. 3:36 AM -> 5:18 AM over 2 s)
        while every countdown, timestamp, and meter agrees to the second.
        """
        for c in self._curves:
            if str(c.get("target") or "") == "clock" and str(c.get("field") or "") == "world_elapsed_sec":
                pts = c.get("points")
                if not isinstance(pts, list) or not pts:
                    continue
                pts_sorted = sorted((float(p[0]), float(p[1])) for p in pts)
                if t <= pts_sorted[0][0]:
                    return float(pts_sorted[0][1])
                if t >= pts_sorted[-1][0]:
                    return float(pts_sorted[-1][1])
                for (t0, v0), (t1, v1) in zip(pts_sorted, pts_sorted[1:]):
                    if t0 <= t <= t1:
                        frac = 0.0 if t1 == t0 else (t - t0) / (t1 - t0)
                        return float(v0 + (v1 - v0) * frac)
        return float(t)

    def _is_clock_fast_forwarding(self, t: float) -> bool:
        for c in self._curves:
            if str(c.get("target") or "") == "clock" and str(c.get("field") or "") == "world_elapsed_sec":
                pts = c.get("points")
                if not isinstance(pts, list) or len(pts) < 2:
                    continue
                pts_sorted = sorted((float(p[0]), float(p[1])) for p in pts)
                for (t0, v0), (t1, v1) in zip(pts_sorted, pts_sorted[1:]):
                    if t0 <= t < t1 and (t1 - t0) > 1e-6:
                        if ((v1 - v0) / (t1 - t0)) > 5.0:
                            return True
        return False

    def current_t(self) -> float:
        with self._lock:
            if self._clock_paused or self._clock_speed <= 0.0:
                return self._clock_t
            elapsed = max(0.0, time.monotonic() - self._clock_anchor_mono) * self._clock_speed
            t = self._clock_t + elapsed
            if self._duration_sec > 0.0:
                t = min(t, self._duration_sec)
            return t

    def now_epoch(self) -> float:
        return self._base_epoch + self._world_elapsed_at(self.current_t())

    def _sync_live_clock_locked(self) -> bool:
        """If clock is running unpaused, apply any newly crossed timeline events & curves."""
        if self._clock_paused:
            return False
        t = self.current_t()
        changed = False
        while self._applied_combined_count < len(self._combined_timeline):
            at, kind_pri, _, ev = self._combined_timeline[self._applied_combined_count]
            if at <= t + 1e-9:
                self._apply_event_locked(ev, self._base_epoch + self._world_elapsed_at(at))
                self._applied_combined_count += 1
                if kind_pri == 1:
                    self._applied_event_count += 1
                changed = True
            else:
                break
        if self._curves:
            if self._apply_curves_locked(t):
                changed = True
        self._refresh_derived_locked(t)
        if changed:
            self._seq += 1
        return changed

    def get_clock(self) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            t = round(self.current_t(), 6)
            world_t = round(self._world_elapsed_at(t), 6)
            now = round(self._base_epoch + world_t, 6)
            clk_12, clk_24 = self._format_clock_display(now)
            cur_frame = self._clock_frame if self._clock_frame is not None else int(round(t * self._clock_fps))
            return {
                "ok": True,
                "fixture": self._fixture_name,
                "mode": self._mode,
                "film_mode": self._film_mode,
                "t": t,
                "world_elapsed_sec": world_t,
                "clock_fast_forwarding": self._is_clock_fast_forwarding(t),
                "frame": cur_frame,
                "fps": self._clock_fps,
                "paused": self._clock_paused,
                "speed": self._clock_speed,
                "base_epoch": self._base_epoch,
                "now_epoch": now,
                "clock_display": clk_12,
                "clock_24h": clk_24,
                "duration_sec": self._duration_sec,
                "events_total": len(self._timeline),
                "events_applied": self._applied_event_count,
                "active_toast": self._active_toast_at(t),
                "markers": list(self._markers),
            }

    def set_clock(
        self,
        *,
        t: float | None = None,
        frame: int | None = None,
        fps: float | None = None,
        delta: float | None = None,
        paused: bool | None = None,
        speed: float | None = None,
        marker: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            cur_t = self.current_t()
            if fps is not None:
                eff_fps = float(fps)
                if eff_fps <= 0.0:
                    raise ValueError("fps must be positive")
                self._clock_fps = eff_fps
            exact_frame: int | None = None
            if marker:
                hit = next((m for m in self._markers if m["id"] == marker), None)
                if not hit:
                    raise ValueError(f"Unknown timeline marker: {marker}")
                target_t = float(hit["t"])
                do_seek = True
            elif frame is not None:
                exact_frame = max(0, int(frame))
                target_t = exact_frame / self._clock_fps
                do_seek = True
            elif t is not None:
                target_t = max(0.0, float(t))
                do_seek = True
            elif delta is not None:
                target_t = max(0.0, cur_t + float(delta))
                do_seek = True
            else:
                target_t = cur_t
                do_seek = False

            if self._duration_sec > 0.0 and do_seek:
                target_t = min(target_t, self._duration_sec)
                if exact_frame is not None and target_t >= self._duration_sec:
                    exact_frame = int(round(target_t * self._clock_fps))

            if paused is not None:
                self._clock_paused = bool(paused)
            if speed is not None:
                self._clock_speed = max(0.0, float(speed))

            self._clock_t = target_t
            self._clock_frame = exact_frame if do_seek else self._clock_frame
            self._clock_anchor_mono = time.monotonic()

            if do_seek:
                self._rebuild_at_t(target_t)
            else:
                self._sync_live_clock_locked()
                self._seq += 1
            return self.get_clock()

    def reset(self, *, t: float | None = None) -> dict[str, Any]:
        with self._lock:
            meta = self._raw.get("meta") if isinstance(self._raw.get("meta"), dict) else {}
            target_t = float(meta.get("initial_clock_t", 0.0)) if t is None else max(0.0, float(t))
            self._clock_t = target_t
            self._clock_frame = None
            self._clock_anchor_mono = time.monotonic()
            self._rebuild_at_t(target_t)
            return self.get_clock()

    # --- Materialization & Timeline Replay ------------------------------------
    def _materialize_ts(self, rec: dict[str, Any], offset_key: str, target_key: str, *, iso: bool = False) -> None:
        if offset_key in rec:
            off = rec.pop(offset_key)
            if off is None:
                rec[target_key] = None
            else:
                val = self._base_epoch + float(off)
                rec[target_key] = iso_from_epoch(val) if iso else val

    def _materialize_session(self, raw_s: dict[str, Any]) -> dict[str, Any]:
        s = copy.deepcopy(raw_s)
        self._materialize_ts(s, "started_offset_sec", "started_at")
        self._materialize_ts(s, "last_active_offset_sec", "last_active_at")
        self._materialize_ts(s, "last_output_offset_sec", "last_output_at")
        self._materialize_ts(s, "parked_offset_sec", "parked_at")

        # Extract embedded chat/terminal/work_log if given inside session entry
        chat_raw = s.pop("chat", None)
        term_raw = s.pop("terminal_lines", None)
        s.pop("work_log", None)
        name = str(s["name"])

        cli = str(s.get("cli") or "claude").lower()
        account = str(s.get("account") or cli)
        strict_paths = self._film_mode and not self._allow_po_refs
        s.setdefault("cli", cli)
        s.setdefault("account", account)
        s.setdefault("role", "worker")
        s.setdefault("project", "studio-hq")
        s.setdefault("cwd", "" if strict_paths else f"/workspace/{s['project']}")
        s.setdefault("state", "idle")
        s.setdefault("managed", True)
        s.setdefault("can_interrupt", True)
        s.setdefault("paused", False)
        s.setdefault("stalled", False)
        s.setdefault("stalled_idle_min", 0)
        s.setdefault("stalled_reason", "")
        s.setdefault("pending_question", None)
        s.setdefault("bg_procs", [])
        s.setdefault("cron_suspect", False)
        s.setdefault("cron_reason", "")
        s.setdefault("api_error_status", None)
        s.setdefault("blocked_auth", False)
        s.setdefault("blocked_dialog", None)
        if s.get("blocked_auth") or s.get("state") == "blocked:auth":
            s["limit"] = None
        else:
            s.setdefault("limit", None)
        s.setdefault("needs_tags", [])
        s.setdefault("needs_chrome_ext", "needs:chrome-ext" in (s.get("needs_tags") or []))
        s.setdefault("can_drive_chrome", False)
        s.setdefault("chrome_needs_restart", False)
        s.setdefault("queue_len", 0)
        s.setdefault("remote_control", False)
        s.setdefault("sock_ok", True)
        s.setdefault("sock_error", None)
        s.setdefault("sock_path", "" if strict_paths else f"/workspace/.sandbox/socks/{name}.sock")
        s.setdefault("session_id", (f"sid-{hashlib.sha256(name.encode()).hexdigest()[:12]}" if strict_paths else f"demo-sid-{hashlib.sha256(name.encode()).hexdigest()[:12]}"))
        s.setdefault("tty", f"ttys{100 + (abs(hash(name)) % 899):03d}")
        s.setdefault("host_pid", 41000 + (abs(hash(name)) % 9000))
        s.setdefault("child_pid", 51000 + (abs(hash(name)) % 9000))
        s.setdefault("config_dir", "" if strict_paths else f"/workspace/.profiles/{account}")
        s.setdefault("session_dir", "" if strict_paths else f"/workspace/.profiles/{account}/sessions")
        s.setdefault("transcript_path", "" if strict_paths else f"/workspace/.transcripts/{name}.jsonl")
        s.setdefault("messaging_socket_path", None)
        s.setdefault("bridge_session_id", None)
        s.setdefault("handoff_path", None)
        s.setdefault("capability_tier", None)
        s.setdefault("model", "")
        s.setdefault("effort", "")
        s.setdefault("started_at", self._base_epoch - 3600.0)
        s.setdefault("last_active_at", self._base_epoch - 120.0)
        s.setdefault("last_output_at", s["last_active_at"])
        s.setdefault("last_snippet", "Ready for next task.")
        s.setdefault("activity_summary", s["last_snippet"])
        s.setdefault("node", self._state_self_node_id())
        s.setdefault("node_label", self._state_self_node_label())
        s.setdefault("remote_node", s["node"] != self._state_self_node_id())
        if "story_cast" in s:
            s["story_cast"] = bool(s["story_cast"])
        if "pending_enter_draft" in s and s["pending_enter_draft"] is not None:
            s["pending_enter_draft"] = str(s["pending_enter_draft"])

        if isinstance(chat_raw, list):
            self._chats[name] = self._materialize_chat_list(chat_raw)
        elif name not in self._chats:
            self._chats[name] = self._default_chat_for_session(s)

        if isinstance(term_raw, list):
            self._terminals[name] = [str(ln) for ln in term_raw]
        elif name not in self._terminals:
            self._terminals[name] = self._default_terminal_for_session(s)

        return s

    def _materialize_chat_list(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            m = copy.deepcopy(item)
            self._materialize_ts(m, "ts_offset_sec", "ts", iso=True)
            m.setdefault("role", "assistant")
            m.setdefault("text", "")
            m.setdefault("thinking", "")
            m.setdefault("tool_calls", [])
            m.setdefault("tools", [tc.get("name") for tc in m["tool_calls"] if isinstance(tc, dict) and tc.get("name")])
            m.setdefault("ts", iso_from_epoch(self._base_epoch - 60.0))
            out.append(m)
        return out

    def _default_chat_for_session(self, s: dict[str, Any]) -> list[dict[str, Any]]:
        proj = str(s.get("project") or "studio-hq")
        name = str(s.get("name") or "worker")
        role = str(s.get("role") or "worker")
        snippet = str(s.get("last_snippet") or "Ready for next task.")
        t0 = float(s.get("started_at") or (self._base_epoch - 1800.0))
        t1 = float(s.get("last_active_at") or (self._base_epoch - 120.0))
        if self._film_mode and not self._allow_po_refs:
            return [
                {
                    "role": "user",
                    "text": f"[Message from studio-lead]: Pick up {proj} milestone checks and report when ready.",
                    "thinking": "",
                    "tool_calls": [],
                    "tools": [],
                    "ts": iso_from_epoch(t0 + 15.0),
                },
                {
                    "role": "assistant",
                    "text": snippet,
                    "thinking": f"Checked {proj} notes and verified local build artifacts.",
                    "tool_calls": [
                        {"name": "read_file", "label": "Read", "detail": f"{proj} project notes"},
                        {"name": "run_command", "label": "Run", "detail": "Verify unit checks"},
                    ],
                    "tools": ["read_file", "run_command"],
                    "ts": iso_from_epoch(t1),
                },
            ]
        return [
            {
                "role": "user",
                "text": f"[Message from studio-lead]: Pick up the {proj} milestone checks as {role} ({name}) and report when ready.",
                "thinking": "",
                "tool_calls": [],
                "tools": [],
                "ts": iso_from_epoch(t0 + 15.0),
            },
            {
                "role": "assistant",
                "text": snippet,
                "thinking": f"Checked workspace `/workspace/{proj}` and verified local build artifacts.",
                "tool_calls": [
                    {"name": "read_file", "label": "Read", "detail": f"/workspace/{proj}/README.md"},
                    {"name": "run_command", "label": "Bash", "detail": "npm run check"},
                ],
                "tools": ["read_file", "run_command"],
                "ts": iso_from_epoch(t1),
            },
        ]

    @staticmethod
    def _clean_floor_line(text: str, max_cols: int = 43) -> str:
        """Fit a floor terminal line within `max_cols` on a clean word boundary (zero mid-word or dangling cuts)."""
        s = " ".join(str(text or "").split())
        if len(s) <= max_cols:
            return s
        cut = s[:max_cols]
        if len(s) > max_cols and s[max_cols] != " " and " " in cut:
            cut = cut.rsplit(" ", 1)[0]
        dangling_re = re.compile(
            r"(?:\s(?:a|an|the|and|or|but|of|to|in|on|for|with|from|into|onto|at|by|as|across|under|over|between|through|about|against|during|without|within|per)|[,;:\-])$",
            re.IGNORECASE,
        )
        while cut:
            cleaned = dangling_re.sub("", cut).rstrip()
            if cleaned == cut:
                break
            cut = cleaned
        return cut

    def _default_terminal_for_session(self, s: dict[str, Any]) -> list[str]:
        cli = str(s.get("cli") or "claude")
        proj = str(s.get("project") or "studio-hq")
        name = str(s.get("name") or "worker")
        snippet = str(s.get("last_snippet") or "Ready.")
        if self._film_mode and not self._allow_po_refs:
            if s.get("state") == "working":
                return [self._clean_floor_line(f"● {snippet}", 43), "⠋ working…"]
            return [self._clean_floor_line(f"● {snippet}", 43)]
        proj_label = str(s.get("project_label") or proj.replace("-", " ").title())
        return [
            f"$ fleet attach {name}",
            f"[{cli}] workspace: {proj_label}",
            f"● {snippet}",
            "❯ " if s.get("state") != "working" else "⠋ working…",
        ]

    def _state_self_node_id(self) -> str:
        nodes = self._raw.get("nodes")
        if isinstance(nodes, list):
            for n in nodes:
                if isinstance(n, dict) and n.get("is_self"):
                    return str(n.get("id") or "workstation")
        return str(self._raw.get("self_node") or "workstation")

    def _state_self_node_label(self) -> str:
        nodes = self._raw.get("nodes")
        if isinstance(nodes, list):
            for n in nodes:
                if isinstance(n, dict) and n.get("is_self"):
                    return str(n.get("label") or n.get("id") or "Workstation")
        return "Workstation"

    def _materialize_brief(self, raw_b: dict[str, Any]) -> dict[str, Any]:
        b = copy.deepcopy(raw_b)
        self._materialize_ts(b, "created_offset_sec", "created_at")
        self._materialize_ts(b, "updated_offset_sec", "updated_at")
        self._materialize_ts(b, "resolved_offset_sec", "resolved_at")
        norm_choices, norm_options = _normalize_choices(b.get("choices"), b.get("options"))
        norm_refs = _normalize_refs(b.get("refs"))
        if self._film_mode and not self._allow_po_refs:
            norm_refs = [r for r in norm_refs if not r.lower().startswith("po://")]
        b["choices"] = norm_choices
        b["options"] = norm_options
        b["refs"] = norm_refs
        b["kind"] = _normalize_brief_kind(b.get("kind"), strict=False)
        b.setdefault("id", f"brief-{uuid.uuid4().hex[:8]}")
        b.setdefault("session", "unknown")
        b.setdefault("project", "")
        b.setdefault("project_slug", b.get("project") or "studio-hq")
        b.setdefault("title", "Untitled brief")
        b.setdefault("summary", "")
        if self._film_mode and not self._allow_po_refs:
            b["po_link"] = ""
        else:
            po_hint = b.get("po_link") or (norm_refs[0] if norm_refs else "")
            b["po_link"] = _normalize_po_link(po_hint, str(b.get("summary") or ""))
        b.setdefault("status", "open")
        b.setdefault("created_at", self._base_epoch - 300.0)
        b.setdefault("updated_at", b["created_at"])
        b.setdefault("resolved_at", None)
        b.setdefault("answer", "")
        b.setdefault("chosen_option", "")
        b.setdefault("resolution_note", "")
        b.setdefault("resolved_by", "")
        return b

    def _materialize_vault(self, raw_v: dict[str, Any] | None) -> dict[str, Any]:
        v = copy.deepcopy(raw_v) if isinstance(raw_v, dict) else {}
        if not v:
            v = {"available": False}
        v.setdefault("available", True)
        status = v.setdefault("status", {})
        if isinstance(status, dict):
            self._materialize_ts(status, "lastBackup_offset_sec", "lastBackup", iso=True)
            status.setdefault("version", "demo-1.0")
            status.setdefault("testMode", True)
            status.setdefault("you", "owner")
        policy = v.setdefault("policy", {})
        am = v.setdefault("agent_mode", {"on": False, "delegates": {}, "capPerHour": None, "changedBy": "", "changedAt": None})
        if isinstance(am, dict):
            self._materialize_ts(am, "changedAt_offset_sec", "changedAt", iso=True)
        if isinstance(v.get("frozen_info"), dict):
            self._materialize_ts(v["frozen_info"], "at_offset_sec", "at", iso=True)
        v.setdefault("frozen", False)
        v.setdefault("frozen_info", None)

        approvals: list[dict[str, Any]] = []
        for a in v.get("approvals") or []:
            if not isinstance(a, dict):
                continue
            item = copy.deepcopy(a)
            self._materialize_ts(item, "created_offset_sec", "createdAt", iso=True)
            self._materialize_ts(item, "decided_offset_sec", "decidedAt", iso=True)
            item.setdefault("status", "pending")
            item.setdefault("decidedBy", "")
            item.setdefault("result", "")
            item.setdefault("phoneOK", True)
            item.setdefault("delegable", False)
            approvals.append(item)
        v["approvals"] = approvals

        history: list[dict[str, Any]] = []
        for h in v.get("history") or []:
            if not isinstance(h, dict):
                continue
            item = copy.deepcopy(h)
            self._materialize_ts(item, "created_offset_sec", "createdAt", iso=True)
            self._materialize_ts(item, "decided_offset_sec", "decidedAt", iso=True)
            item.setdefault("status", "done")
            item.setdefault("decidedBy", "owner (iPhone, Face ID)")
            item.setdefault("result", "")
            item.setdefault("phoneOK", True)
            item.setdefault("delegable", False)
            history.append(item)
        v["history"] = history

        alerts: list[dict[str, Any]] = []
        for al in v.get("alerts") or []:
            if not isinstance(al, dict):
                continue
            item = copy.deepcopy(al)
            self._materialize_ts(item, "at_offset_sec", "at", iso=True)
            alerts.append(item)
        v["alerts"] = alerts

        dig = v.get("digest_data")
        if not isinstance(dig, dict):
            dig = {"message": "", "auto": [], "delegated": [], "decided": [], "firstUse": [], "alerts": [], "agentMode": []}
        for bucket in ("auto", "delegated", "decided", "firstUse", "alerts", "agentMode"):
            rows = []
            for r in dig.get(bucket) or []:
                if isinstance(r, dict):
                    rc = copy.deepcopy(r)
                    self._materialize_ts(rc, "at_offset_sec", "at", iso=True)
                    rows.append(rc)
            dig[bucket] = rows
        dig.setdefault("message", "")
        v["digest_data"] = dig
        v["digest"] = list(dig["auto"])

        keys_out: list[dict[str, Any]] = []
        for k in v.get("keys") or []:
            if not isinstance(k, dict):
                continue
            kc = copy.deepcopy(k)
            self._materialize_ts(kc, "addedAt_offset_sec", "addedAt", iso=True)
            self._materialize_ts(kc, "rotatedAt_offset_sec", "rotatedAt", iso=True)
            self._materialize_ts(kc, "expiresAt_offset_sec", "expiresAt", iso=True)
            kc.setdefault("deployments", [])
            kc.setdefault("stale_deployments", 0)
            kc.setdefault("is_due", False)
            kc.setdefault("needs_attention", bool(kc["stale_deployments"] or kc["is_due"]))
            keys_out.append(kc)
        v["keys"] = keys_out
        v.setdefault("due", [])
        v.setdefault("installed", bool(v.get("available", True)))
        v.setdefault("audit_verified", True)
        return v

    def _rebuild_at_t(self, target_t: float) -> None:
        raw = self._raw
        self._chats = {}
        self._terminals = {}
        self._tap_cards = copy.deepcopy(raw.get("tap_cards") or [])
        self._extra_tap_requests = copy.deepcopy(raw.get("extra_tap_requests") or [])
        self._done_extra_tap_ids = set()
        self._quota_stopped_at = {}
        self._pending_challenges = {}
        self._vault_last_outcome = None
        self._blocked_device_card = None
        self._face_id_sheet = None
        self._move_flow = None
        self._vault_confirm = None
        init_ot = raw.get("initial_onetap")
        if isinstance(init_ot, dict) and init_ot.get("id"):
            ttl_ot = float(init_ot.get("ttl_sec", 180.0))
            self._onetap = {
                "active": True,
                "id": str(init_ot["id"]),
                "session": str(init_ot.get("session") or "browser"),
                "title": str(init_ot.get("title") or "A page needs your tap"),
                "why": str(init_ot.get("why") or "Confirm you're human check waiting in agent browser"),
                "page_title": str(init_ot.get("page_title") or "Preview Check"),
                "page_url": str(init_ot.get("page_url") or "/apps/demo/onetap-check.html"),
                "opened_at": self._base_epoch,
                "ttl_sec": ttl_ot,
                "expires_at": self._base_epoch + ttl_ot,
                "remaining_sec": ttl_ot,
                "countdown_text": fmt_mmss(ttl_ot),
                "zoom": float(init_ot.get("zoom", 1.0)),
                "panX": float(init_ot.get("panX", 0.0)),
                "panY": float(init_ot.get("panY", 0.0)),
                "tap_point": None,
                "tapped": False,
                "verified": False,
                "done": False,
                "tap_only": True,
                "tabs": copy.deepcopy(init_ot.get("tabs") or [{"title": "Preview Check", "active": True}, {"title": "Build Docs", "active": False}]),
            }
        else:
            self._onetap = None
        self._brief_selection = None
        self._briefs_open = None
        self._proposal_picker = None
        self._post_pair_arrival = None
        self._team_quiet_state = None
        self._uploads = {}
        self._upload_buffers = {}
        strict_paths = self._film_mode and not self._allow_po_refs

        # Pre-seed explicit chat/terminal maps if present
        for sname, turns in (raw.get("chats") or {}).items():
            if isinstance(turns, list):
                self._chats[str(sname)] = self._materialize_chat_list(turns)
        for sname, lines in (raw.get("terminals") or {}).items():
            if isinstance(lines, list):
                self._terminals[str(sname)] = [str(ln) for ln in lines]

        # Projects & dynamic catalog
        self._projects = []
        self._project_catalog = {}
        for p in raw.get("projects") or []:
            if not isinstance(p, dict) or not p.get("slug"):
                continue
            pc = copy.deepcopy(p)
            slug = str(pc["slug"])
            icon = str(pc.get("icon") or f"/apps/demo/{slug}.svg")
            banner = str(pc.get("banner") or pc.get("art") or icon)
            color = str(pc.get("color") or pc.get("tint") or "#7aa8ff")
            title = str(pc.get("title") or pc.get("name") or slug)
            short_name = str(pc.get("shortName") or title)
            self._projects.append(
                {
                    "slug": slug,
                    "title": title,
                    "folder": str(pc.get("folder") or slug),
                    "icon": icon,
                    "banner": banner,
                    "color": color,
                }
            )
            self._project_catalog[slug] = {
                "id": slug,
                "name": title,
                "shortName": short_name,
                "icon": icon,
                "art": banner,
                "tint": color,
                "subkind": str(pc.get("subkind") or ""),
                "poRoute": "" if strict_paths else str(pc.get("poRoute") or f"#/{slug}"),
            }

        # Project pauses
        self._project_pauses = {}
        for slug, pr in (raw.get("project_pauses") or {}).items():
            if isinstance(pr, dict) and pr.get("paused"):
                rec = copy.deepcopy(pr)
                self._materialize_ts(rec, "paused_offset_sec", "paused_at")
                self._project_pauses[str(slug)] = {
                    "paused": True,
                    "paused_at": rec.get("paused_at", self._base_epoch - 600.0),
                    "paused_reason": str(rec.get("paused_reason") or rec.get("reason") or ""),
                    "paused_by": str(rec.get("paused_by") or rec.get("by") or "owner"),
                }

        # Accounts
        accounts: list[dict[str, Any]] = []
        for a in raw.get("accounts") or []:
            if not isinstance(a, dict):
                continue
            ac = copy.deepcopy(a)
            ac.setdefault("email", None)
            ac.setdefault("enabled", True)
            ac.setdefault("logged_in", True)
            ac.setdefault("is_browser_account", False)
            ac.setdefault("scoped_limits", [])
            ac.setdefault("note", "")
            ac.setdefault("source", "local" if strict_paths else "demo")
            ac.setdefault("unprobed", False)
            ac["_base_five_reset_sec"] = ac.get("five_hour_reset_in_sec")
            ac["_base_seven_reset_sec"] = ac.get("seven_day_reset_in_sec")
            accounts.append(ac)

        # Sessions & parked
        sessions = [self._materialize_session(s) for s in (raw.get("sessions") or []) if isinstance(s, dict)]
        parked: list[dict[str, Any]] = []
        for p in raw.get("parked") or []:
            if not isinstance(p, dict):
                continue
            pc = copy.deepcopy(p)
            self._materialize_ts(pc, "parked_offset_sec", "parked_at")
            pc.setdefault("state", "parked")
            pc.setdefault("parked_at", self._base_epoch - 5400.0)
            pc.setdefault("session_id", (f"sid-{hashlib.sha256(str(pc.get('name')).encode()).hexdigest()[:12]}" if strict_paths else f"demo-sid-{hashlib.sha256(str(pc.get('name')).encode()).hexdigest()[:12]}"))
            pc.setdefault("cwd", "" if strict_paths else f"/workspace/{pc.get('project') or 'studio-hq'}")
            if strict_paths:
                pc["cwd"] = ""
                pc["handoff_path"] = ""
            pc.setdefault("needs_tags", [])
            parked.append(pc)

        # Briefs & proposals
        briefs = [self._materialize_brief(b) for b in (raw.get("briefs") or []) if isinstance(b, dict)]
        proposals: list[dict[str, Any]] = []
        for pr in raw.get("proposals") or []:
            if not isinstance(pr, dict):
                continue
            prc = copy.deepcopy(pr)
            self._materialize_ts(prc, "created_offset_sec", "created_at")
            self._materialize_ts(prc, "decided_offset_sec", "decided_at")
            prc.setdefault("status", "pending")
            prc.setdefault("created_at", self._base_epoch - 240.0)
            prc.setdefault("decided_at", None)
            prc.setdefault("spawned", [])
            prc.setdefault("errors", [])
            proposals.append(prc)

        # Security
        sec = copy.deepcopy(raw.get("security") or {})
        for pk in sec.get("passkeys") or []:
            if isinstance(pk, dict):
                self._materialize_ts(pk, "created_offset_sec", "created_at")
                self._materialize_ts(pk, "last_used_offset_sec", "last_used_at")
        td = sec.setdefault("trusted_devices", {"enrolled": [], "pending": [], "updated_at": self._base_epoch})
        for bucket in ("enrolled", "pending"):
            for dev in td.get(bucket) or []:
                if isinstance(dev, dict):
                    self._materialize_ts(dev, "enrolled_offset_sec", "enrolled_at")
                    self._materialize_ts(dev, "last_seen_offset_sec", "last_seen_at")
        sec.setdefault("passkeys", [])
        sec.setdefault("passkey_enforced", bool(sec["passkeys"]))

        # Agent browser (None if hidden in film mode)
        ab_raw = raw.get("agent_browser")
        if ab_raw is None:
            ab = None
        else:
            ab = copy.deepcopy(ab_raw)
            for row in ab.get("recent_log") or []:
                if isinstance(row, dict):
                    self._materialize_ts(row, "ts_offset_sec", "ts")
                    row.setdefault("iso", iso_from_epoch(float(row.get("ts") or self._base_epoch)))

        # Watchdog
        wd = copy.deepcopy(raw.get("watchdog") or {"stalled_teams": [], "stale_locks": [], "recent_actions": []})
        for act in wd.get("recent_actions") or []:
            if isinstance(act, dict):
                self._materialize_ts(act, "ts_offset_sec", "ts")

        # Bug reports
        bugs = copy.deepcopy(
            raw.get("bug_reports")
            or {"ok": True, "poll_interval_sec": 180.0, "open_count": 0, "total_count": 0, "apps": {}, "reports": [], "updated_at": self._base_epoch}
        )

        # System & Nodes
        sys_info = copy.deepcopy(
            raw.get("system")
            or {
                "disk_free_gb": 512.0,
                "disk_total_gb": 2000.0,
                "caffeinate_running": True,
                "tailscale_ip": None,
                "tailscale_dns": None,
                "tailscale_owner_login": None,
                "tailscale_https_capable": False,
                "tailscale_https_active": False,
                "gpu_status": "Mac GPU free",
                "gpu": {"available": True, "updated": "0:00", "order": [], "hold": None, "holder": None, "warnings": [], "modal": {"on": False, "max": 0, "running": [], "waiting": []}, "parallel": {"max": 8, "running": [], "waiting": []}, "queue": []},
            }
        )
        # Never allow tailscale leaks in demo system block
        sys_info["tailscale_ip"] = None
        sys_info["tailscale_dns"] = None
        sys_info["tailscale_owner_login"] = None
        sys_info["tailscale_https_capable"] = False
        sys_info["tailscale_https_active"] = False

        nodes = copy.deepcopy(raw.get("nodes") or [{"id": "workstation", "label": "Studio Desk", "role": "hub", "is_self": True, "online": True, "latency_ms": 0, "gpu_label": "M-series Ultra", "system": {}}])

        self._state = {
            "sessions": sessions,
            "parked": parked,
            "project_meta": copy.deepcopy(raw.get("project_meta") or {}),
            "project_catalog": copy.deepcopy(self._project_catalog),
            "proposals": proposals,
            "briefs": briefs,
            "accounts": accounts,
            "browser_account": raw.get("browser_account"),
            "browser_account_changed_at": None,
            "auto_relaunch_on_boot": bool(raw.get("auto_relaunch_on_boot", False)),
            "unstarted_manifest_count": int(raw.get("unstarted_manifest_count", 0)),
            "agent_browser": ab,
            "vault": self._materialize_vault(raw.get("vault")),
            "bug_reports": bugs,
            "watchdog": wd,
            "security": sec,
            "system": sys_info,
            "workspaces": [] if strict_paths else list(raw.get("workspaces") or ["/workspace/studio"]),
            "models": {
                "claude": CLAUDE_MODELS,
                "codex": CODEX_MODELS,
                "agy": AGY_MODELS,
            },
            "self_node": self._state_self_node_id(),
            "nodes": nodes,
            "updated_at": self._base_epoch + self._world_elapsed_at(target_t),
        }

        # Apply interleaved work_log steps and timeline events up to target_t
        self._applied_event_count = 0
        self._applied_combined_count = 0
        for at, kind_pri, _, ev in self._combined_timeline:
            if at <= target_t + 1e-9:
                self._apply_event_locked(ev, self._base_epoch + self._world_elapsed_at(at))
                self._applied_combined_count += 1
                if kind_pri == 1:
                    self._applied_event_count += 1
            else:
                break

        self._apply_curves_locked(target_t)
        self._refresh_derived_locked(target_t)
        self._seq += 1

    def _apply_curves_locked(self, t: float) -> bool:
        changed = False
        for c in self._curves:
            pts = c.get("points")
            if not isinstance(pts, list) or not pts:
                continue
            pts_sorted = sorted((float(p[0]), float(p[1])) for p in pts)
            if t <= pts_sorted[0][0]:
                val = pts_sorted[0][1]
            elif t >= pts_sorted[-1][0]:
                val = pts_sorted[-1][1]
            else:
                val = pts_sorted[-1][1]
                for (t0, v0), (t1, v1) in zip(pts_sorted, pts_sorted[1:]):
                    if t0 <= t <= t1:
                        frac = 0.0 if t1 == t0 else (t - t0) / (t1 - t0)
                        val = v0 + (v1 - v0) * frac
                        break
            val = round(val, 1)
            target = str(c.get("target") or "account")
            tid = str(c.get("id") or "")
            field = str(c.get("field") or "")
            if target == "account":
                for a in self._state["accounts"]:
                    if a.get("id") == tid:
                        if a.get(field) != val:
                            a[field] = val
                            changed = True
                        break
            elif target == "onetap" and isinstance(self._onetap, dict):
                if not tid or str(self._onetap.get("id") or "") == tid:
                    if self._onetap.get(field) != val:
                        self._onetap[field] = val
                        changed = True
        return changed

    def _apply_event_locked(self, ev: dict[str, Any], ev_epoch: float) -> None:
        op = str(ev.get("op") or "").strip()
        if op == "session_work_step":
            sname = str(ev.get("session") or "")
            s = self._find_session_locked(sname)
            if not sname:
                return
            if s and not ev.get("force"):
                if (
                    s.get("stalled")
                    or s.get("paused")
                    or s.get("blocked_auth")
                    or s.get("state") in ("needs-you", "waiting", "stalled", "paused", "blocked", "blocked:auth", "blocked:dialog")
                    or s.get("api_error_status")
                    or s.get("pending_enter_draft")
                ):
                    return
            txt = str(ev.get("text") or "").strip()
            snippet = str(ev.get("snippet") or txt).strip()
            tool_name = str(ev.get("tool") or "").strip()
            tool_detail = str(ev.get("tool_detail") or "").strip()
            role = str(ev.get("role") or "assistant")
            term_line = str(ev.get("terminal_line") or "").strip()
            if not term_line:
                if role == "user":
                    term_line = f"❯ {txt}"
                elif tool_name:
                    term_line = f"[{tool_name}] {tool_detail or txt}"
                else:
                    term_line = f"● {txt}"
            term = self._terminals.setdefault(sname, [])
            term.append(term_line)
            if len(term) > 300:
                del term[:-300]
            if ev.get("chat", True):
                tcalls = (
                    [{"name": tool_name, "label": tool_name, "detail": tool_detail}]
                    if tool_name
                    else []
                )
                self._chats.setdefault(sname, []).append(
                    {
                        "role": role,
                        "text": txt,
                        "thinking": "",
                        "tool_calls": tcalls,
                        "tools": [tool_name] if tool_name else [],
                        "ts": iso_from_epoch(ev_epoch),
                    }
                )
            if s:
                if snippet:
                    s["last_snippet"] = snippet[:140]
                    s["activity_summary"] = snippet[:140]
                s["last_active_at"] = ev_epoch
                s["last_output_at"] = ev_epoch
        elif op == "session_update":
            sname = str(ev.get("session") or "")
            s = self._find_session_locked(sname)
            if s:
                patch = ev.get("patch") if isinstance(ev.get("patch"), dict) else {}
                for k, v in patch.items():
                    s[k] = copy.deepcopy(v)
                if "last_snippet" in patch and "activity_summary" not in patch:
                    s["activity_summary"] = str(patch["last_snippet"])
                if ev.get("terminal_lines"):
                    self._terminals.setdefault(sname, []).extend(str(ln) for ln in ev["terminal_lines"])
                s["last_active_at"] = ev_epoch
                s["last_output_at"] = ev_epoch
        elif op == "tap_card_add":
            card = copy.deepcopy(ev.get("card") or {})
            if card.get("id"):
                self._tap_cards = [c for c in self._tap_cards if c.get("id") != card["id"]]
                card.setdefault("expires", ev_epoch + 600.0)
                self._tap_cards.append(card)
        elif op == "tap_card_clear":
            cid = str(ev.get("card_id") or ev.get("tap_id") or "")
            if cid:
                self._tap_cards = [c for c in self._tap_cards if c.get("id") != cid]
            else:
                self._tap_cards = []
        elif op == "session_chat":
            sname = str(ev.get("session") or "")
            s = self._find_session_locked(sname)
            turns = ev.get("messages") if isinstance(ev.get("messages"), list) else ([ev["message"]] if isinstance(ev.get("message"), dict) else [])
            if sname:
                chat = self._chats.setdefault(sname, [])
                for raw_m in turns:
                    m = copy.deepcopy(raw_m)
                    m.setdefault("ts", iso_from_epoch(ev_epoch))
                    m.setdefault("thinking", "")
                    m.setdefault("tool_calls", [])
                    m.setdefault("tools", [tc.get("name") for tc in m["tool_calls"] if isinstance(tc, dict) and tc.get("name")])
                    chat.append(m)
                if ev.get("terminal_lines"):
                    self._terminals.setdefault(sname, []).extend(str(ln) for ln in ev["terminal_lines"])
                if s:
                    if ev.get("last_snippet"):
                        s["last_snippet"] = str(ev["last_snippet"])
                        s["activity_summary"] = str(ev["last_snippet"])
                    elif turns and turns[-1].get("text"):
                        snip = str(turns[-1]["text"])[:118]
                        s["last_snippet"] = snip
                        s["activity_summary"] = snip
                    if ev.get("state"):
                        s["state"] = str(ev["state"])
                    if ev.get("clear_pending_enter_draft"):
                        s["pending_enter_draft"] = None
                    s["last_active_at"] = ev_epoch
                    s["last_output_at"] = ev_epoch
        elif op == "session_migrate":
            sname = str(ev.get("session") or "")
            s = self._find_session_locked(sname)
            if s:
                old_cli = s.get("cli")
                old_acc = s.get("account")
                new_cli = str(ev.get("cli") or "codex")
                new_acc = str(ev.get("account") or new_cli)
                s["cli"] = new_cli
                s["account"] = new_acc
                if ev.get("model") is not None:
                    s["model"] = str(ev["model"])
                s["state"] = str(ev.get("state") or "working")
                s["stalled"] = False
                s["stalled_idle_min"] = 0
                s["stalled_reason"] = ""
                s["blocked_auth"] = False
                s["blocked_dialog"] = None
                s["api_error_status"] = None
                s["limit"] = None
                s["handoff_from"] = (
                    copy.deepcopy(ev["handoff_from"])
                    if ev.get("handoff_from") is not None
                    else {
                        "cli": str(old_cli or "claude"),
                        "account": str(old_acc or old_cli or "claude"),
                        "at": ev_epoch,
                    }
                )
                self._quota_stopped_at.pop(sname, None)
                s["last_snippet"] = str(ev.get("last_snippet") or f"Resumed from {old_cli} handoff on {new_cli}")
                s["activity_summary"] = s["last_snippet"]
                s["last_active_at"] = ev_epoch
                s["last_output_at"] = ev_epoch
                handoff_note = str(ev.get("handoff_note") or f"Migrated from {old_cli} to {new_cli} via handoff notes — continuing work.")
                detail_str = "Saved handoff notes" if (self._film_mode and not self._allow_po_refs) else f"docs/handoffs/{sname}.md"
                self._chats.setdefault(sname, []).append(
                    {
                        "role": "assistant",
                        "text": handoff_note,
                        "thinking": f"Loaded handoff state after {old_cli} usage limit.",
                        "tool_calls": [{"name": "read_file", "label": "Read", "detail": detail_str}],
                        "tools": ["read_file"],
                        "ts": iso_from_epoch(ev_epoch),
                    }
                )
                term_msg = str(ev.get("terminal_line") or f"Moved {sname} to {new_cli} with handoff notes")
                self._terminals.setdefault(sname, []).append(term_msg)
                if self._move_flow is not None:
                    self._move_flow = {
                        **self._move_flow,
                        "visible": True,
                        "phase": "done",
                        "session": sname,
                        "from_cli": str(old_cli or "claude"),
                        "to_cli": new_cli,
                        "stage": "active",
                        "stage_label": f"Active on {new_cli.title()} under the same name",
                        "progress": 1.0,
                    }
                self._face_id_sheet = None
        elif op == "session_add":
            if isinstance(ev.get("session"), dict):
                ns = self._materialize_session(ev["session"])
                ns["started_at"] = ev_epoch
                ns["last_active_at"] = ev_epoch
                ns["last_output_at"] = ev_epoch
                self._state["sessions"].append(ns)
        elif op == "brief_post":
            if isinstance(ev.get("brief"), dict):
                b = self._materialize_brief(ev["brief"])
                b["created_at"] = ev_epoch
                b["updated_at"] = ev_epoch
                self._state["briefs"].insert(0, b)
                s = self._find_session_locked(str(b.get("session") or ""))
                if s:
                    s["last_active_at"] = ev_epoch
                    if ev.get("session_state"):
                        s["state"] = str(ev["session_state"])
                    if ev.get("session_snippet"):
                        s["last_snippet"] = str(ev["session_snippet"])
        elif op == "brief_resolve":
            bid = str(ev.get("brief_id") or "")
            for b in self._state["briefs"]:
                if b.get("id") == bid:
                    b["status"] = "resolved"
                    b["resolved_at"] = ev_epoch
                    b["updated_at"] = ev_epoch
                    b["chosen_option"] = str(ev.get("chosen_option") or "")
                    b["answer"] = str(ev.get("answer") or ev.get("chosen_option") or "")
                    b["resolution_note"] = b["answer"]
                    b["resolved_by"] = str(ev.get("resolved_by") or "owner")
                    if self._brief_selection and self._brief_selection.get("brief_id") == bid:
                        self._brief_selection = None
                    s = self._find_session_locked(str(b.get("session") or ""))
                    if s:
                        s["state"] = "working"
                        s["last_active_at"] = ev_epoch
                        if ev.get("session_snippet"):
                            s["last_snippet"] = str(ev["session_snippet"])
                        self._chats.setdefault(s["name"], []).append(
                            {
                                "role": "user",
                                "text": format_brief_answer_message(b, b["answer"]),
                                "thinking": "",
                                "tool_calls": [],
                                "tools": [],
                                "ts": iso_from_epoch(ev_epoch),
                            }
                        )
                    break
        elif op == "proposal_add":
            if isinstance(ev.get("proposal"), dict):
                pr = copy.deepcopy(ev["proposal"])
                pr["created_at"] = ev_epoch
                pr.setdefault("status", "pending")
                pr.setdefault("decided_at", None)
                pr.setdefault("spawned", [])
                pr.setdefault("errors", [])
                self._state["proposals"].insert(0, pr)
        elif op == "proposal_approve":
            pid = str(ev.get("proposal_id") or "")
            self._approve_proposal_locked(pid, overrides=None, at_epoch=ev_epoch)
            if isinstance(self._face_id_sheet, dict) and self._face_id_sheet.get("kind") == "proposal_approve":
                self._face_id_sheet = None
        elif op == "proposal_mark_approved":
            pid = str(ev.get("proposal_id") or "")
            for pr in self._state["proposals"]:
                if pr.get("id") == pid:
                    pr["status"] = "approved"
                    pr["decided_at"] = ev_epoch
                    break
            if isinstance(self._face_id_sheet, dict) and self._face_id_sheet.get("kind") == "proposal_approve":
                self._face_id_sheet = None
        elif op == "session_add_from_proposal":
            pid = str(ev.get("proposal_id") or "")
            idx = int(ev.get("item_index", 0))
            if isinstance(self._face_id_sheet, dict) and self._face_id_sheet.get("kind") == "proposal_approve":
                self._face_id_sheet = None
            if isinstance(self._proposal_picker, dict) and self._proposal_picker.get("proposal_id") == pid:
                self._proposal_picker["show_face_id"] = False
            pr = next((p for p in self._state["proposals"] if p.get("id") == pid), None)
            if pr and 0 <= idx < len(pr.get("items") or []):
                it = pr["items"][idx]
                sname = str(it.get("name") or f"worker-{idx+1}")
                if not self._find_session_locked(sname):
                    strict_paths = self._film_mode and not self._allow_po_refs
                    proj_slug = str(it.get("project") or (Path(str(it.get("cwd") or "studio-hq")).name if it.get("cwd") else "studio-hq"))
                    ns = self._materialize_session(
                        {
                            "name": sname,
                            "cli": str(it.get("cli") or "claude"),
                            "account": str(it.get("account") or it.get("cli") or "claude"),
                            "role": str(it.get("role") or "worker"),
                            "project": proj_slug,
                            "cwd": "" if strict_paths else str(it.get("cwd") or "/workspace/studio"),
                            "state": "working",
                            "story_cast": bool(ev.get("story_cast", True)),
                            "last_snippet": str(it.get("prompt") or f"Started {sname} from approved proposal."),
                            "started_at": ev_epoch,
                            "last_active_at": ev_epoch,
                            "last_output_at": ev_epoch,
                        }
                    )
                    self._state["sessions"].insert(0, ns)
                    pr.setdefault("spawned", []).append(sname)
                    pr["status"] = "approved"
                    pr["decided_at"] = ev_epoch
                    if idx + 1 >= len(pr.get("items") or []):
                        self._proposal_picker = None
        elif op == "vault_approval_add":
            if isinstance(ev.get("approval"), dict):
                ap = copy.deepcopy(ev["approval"])
                ap["createdAt"] = iso_from_epoch(ev_epoch)
                ap.setdefault("status", "pending")
                ap.setdefault("phoneOK", True)
                ap.setdefault("delegable", False)
                ap.setdefault("decidedBy", "")
                ap.setdefault("result", "")
                self._state["vault"]["approvals"].insert(0, ap)
        elif op == "vault_approval_decide":
            vid = str(ev.get("approval_id") or "")
            st_val = str(ev.get("status") or "done")
            decided_by = str(ev.get("decidedBy") or "owner (iPhone, Face ID)")
            result_txt = str(ev.get("result") or "Approved from iPhone — completed.")
            self._decide_vault_approval_locked(
                vid,
                status=st_val,
                decided_by=decided_by,
                result_text=result_txt,
                at_epoch=ev_epoch,
                set_outcome_banner=bool(ev.get("set_outcome_banner", True)),
            )
            self._vault_confirm = None
            self._face_id_sheet = None
            if ev.get("resume_session"):
                rs = self._find_session_locked(str(ev["resume_session"]))
                if rs:
                    rs["state"] = "working"
                    rs["stalled"] = False
                    if ev.get("resume_snippet"):
                        rs["last_snippet"] = str(ev["resume_snippet"])
                        rs["activity_summary"] = str(ev["resume_snippet"])
                    if ev.get("resume_terminal_lines"):
                        self._terminals.setdefault(rs["name"], []).extend(str(ln) for ln in ev["resume_terminal_lines"])
        elif op == "vault_confirm_open":
            vid = str(ev.get("approval_id") or "")
            ap = next((a for a in (self._state["vault"].get("approvals") or []) if a.get("id") == vid), None)
            ttl = float(ev.get("ttl_sec", 120.0))
            issued = float(ev.get("issued_at_offset", 0.0))
            issued_epoch = ev_epoch - max(0.0, issued)
            phase = str(ev.get("phase") or "challenge")
            summary = str(ev.get("summary") or (ap.get("summary") if ap else "") or "")
            self._vault_confirm = {
                "visible": True,
                "approval_id": vid,
                "kind": str(ev.get("kind") or (ap.get("kind") if ap else "push")),
                "action": str(ev.get("action") or "approve"),
                "phase": phase,
                "key_name": str(ev.get("key_name") or (ap.get("keyName") if ap else "") or ""),
                "destination": str(ev.get("destination") or (ap.get("destination") if ap else "") or ""),
                "requested_by": str(ev.get("requested_by") or (ap.get("requestedBy") if ap else "") or ""),
                "summary": summary,
                "issued_at": issued_epoch,
                "ttl_sec": ttl,
                "expires_at": issued_epoch + ttl,
                "remaining_sec": ttl,
                "countdown_text": fmt_mmss(ttl),
            }
            if phase == "face_id":
                self._face_id_sheet = {
                    "visible": True,
                    "kind": "vault_approval",
                    "title": str(ev.get("face_id_title") or "Approve with Face ID"),
                    "subtitle": str(ev.get("face_id_subtitle") or summary.splitlines()[0] if summary else "Confirm Vault request"),
                    "approval_id": vid,
                    "expires_at": issued_epoch + ttl,
                }
        elif op == "vault_confirm_clear":
            self._vault_confirm = None
            self._face_id_sheet = None
        elif op == "vault_audit_add":
            entries = ev.get("entries") if isinstance(ev.get("entries"), list) else ([ev["entry"]] if isinstance(ev.get("entry"), dict) else [])
            v_aud = self._state["vault"].setdefault("audit", [])
            for raw_ent in entries:
                if not isinstance(raw_ent, dict):
                    continue
                ent = {k: copy.deepcopy(v) for k, v in raw_ent.items() if k not in ("mac", "prev")}
                ent.setdefault("ts", iso_from_epoch(ev_epoch))
                ent.setdefault("keys", [])
                ent.setdefault("destination", "")
                ent.setdefault("detail", "")
                v_aud.insert(0, ent)
        elif op == "vault_alert_add":
            if isinstance(ev.get("alert"), dict):
                al = copy.deepcopy(ev["alert"])
                al["at"] = iso_from_epoch(ev_epoch)
                self._state["vault"]["alerts"].append(al)
        elif op == "vault_alerts_clear":
            self._state["vault"]["alerts"] = []
        elif op == "vault_freeze":
            self._vault_last_outcome = None
            self._vault_freeze_locked(
                reason=str(ev.get("reason") or "Vault is FROZEN: every session's requests are refused and agent mode is off. Background jobs the owner approved keep running. Only the owner unfreezes it (vault unfreeze, then Face ID or Touch ID)."),
                at_epoch=ev_epoch,
                by=str(ev.get("by") or "Fleet Deck"),
                add_alert=bool(ev.get("add_alert", True)),
            )
            self._vault_confirm = None
            self._face_id_sheet = None
        elif op == "vault_unfreeze_request":
            v = self._state["vault"]
            aid = str(ev.get("approval_id") or "ap-f7b5bc1889")
            req_by = str(ev.get("requestedBy") or "Fleet Deck")
            summary = str(ev.get("summary") or "Unfreeze Vault (frozen by Fleet Deck, Fri 18 Dec at 3:34 AM). Agent mode stays off until you turn it on again.")
            if not any(a.get("id") == aid for a in (v.get("approvals") or [])):
                v["approvals"].insert(
                    0,
                    {
                        "id": aid,
                        "kind": "unfreeze",
                        "requestedBy": req_by,
                        "createdAt": iso_from_epoch(ev_epoch),
                        "decidedAt": None,
                        "decidedBy": "",
                        "status": "pending",
                        "summary": summary,
                        "details": [{"op": "unfreeze", "frozenBy": "Fleet Deck"}],
                        "result": "",
                        "approve_result": "Vault is unfrozen. Agent mode stays off until the owner turns it on.",
                        "phoneOK": True,
                        "delegable": False,
                    },
                )
            ttl = float(ev.get("ttl_sec", 120.0))
            self._vault_confirm = {
                "visible": True,
                "approval_id": aid,
                "kind": "unfreeze",
                "action": "approve",
                "phase": str(ev.get("phase") or "face_id"),
                "key_name": "",
                "destination": "",
                "requested_by": req_by,
                "summary": summary,
                "issued_at": ev_epoch,
                "ttl_sec": ttl,
                "expires_at": ev_epoch + ttl,
                "remaining_sec": ttl,
                "countdown_text": fmt_mmss(ttl),
            }
            self._face_id_sheet = {
                "visible": True,
                "kind": "vault_unfreeze",
                "title": "Unfreeze Vault",
                "subtitle": "Confirm with Face ID to resume key requests",
                "approval_id": aid,
                "expires_at": ev_epoch + ttl,
            }
        elif op == "vault_unfreeze_complete":
            aid = str(ev.get("approval_id") or "ap-f7b5bc1889")
            v = self._state["vault"]
            if any(a.get("id") == aid for a in (v.get("approvals") or [])):
                self._decide_vault_approval_locked(
                    aid,
                    status="done",
                    decided_by=str(ev.get("decidedBy") or "owner (iPhone, Face ID)"),
                    result_text=str(ev.get("result") or "Vault is unfrozen. Agent mode stays off until the owner turns it on."),
                    at_epoch=ev_epoch,
                    set_outcome_banner=bool(ev.get("set_outcome_banner", True)),
                )
            else:
                v["frozen"] = False
                v["frozen_info"] = None
            if isinstance(v.get("policy"), dict):
                v["policy"]["frozen"] = None
            self._vault_confirm = None
            self._face_id_sheet = None
        elif op == "vault_agent_mode":
            on = bool(ev.get("on", False))
            am = self._state["vault"]["agent_mode"]
            am["on"] = on
            if "delegates" in ev:
                am["delegates"] = copy.deepcopy(ev["delegates"])
            if "capPerHour" in ev:
                am["capPerHour"] = ev["capPerHour"]
            am["changedBy"] = str(ev.get("changedBy") or ("owner" if on else "Fleet Deck"))
            am["changedAt"] = iso_from_epoch(ev_epoch)
            self._state["vault"]["status"]["agentMode"] = on
            if isinstance(self._state["vault"].get("policy"), dict) and isinstance(self._state["vault"]["policy"].get("agentMode"), dict):
                self._state["vault"]["policy"]["agentMode"]["on"] = on
                self._state["vault"]["policy"]["agentMode"]["changedBy"] = am["changedBy"]
                self._state["vault"]["policy"]["agentMode"]["changedAt"] = am["changedAt"]
                if "delegates" in ev:
                    self._state["vault"]["policy"]["agentMode"]["delegates"] = copy.deepcopy(ev["delegates"])
                if "capPerHour" in ev:
                    self._state["vault"]["policy"]["agentMode"]["capPerHour"] = ev["capPerHour"]
            if ev.get("clear_outcome_banner", False):
                self._vault_last_outcome = None
            self._vault_confirm = None
            self._face_id_sheet = None
        elif op == "vault_agent_mode_on_prompt":
            v = self._state["vault"]
            aid = str(ev.get("approval_id") or "ap-831df8c0b8")
            delegate = str(ev.get("delegate") or "atlas-lead")
            delegates = copy.deepcopy(ev.get("delegates") or {delegate: ["demo"]})
            cap = int(ev.get("capPerHour") or 12)
            req_by = str(ev.get("requestedBy") or "Fleet Deck")
            summary = str(
                ev.get("summary")
                or (
                    "AGENT MODE ON: these sessions may approve on your behalf, without asking you:\n"
                    f"• {delegate}: demo/* only\n"
                    "They may decide: lending keys to sessions (also with no end) and taking them back; commands, web calls and pushes with keys; Fleet's background jobs (com.imaginativeprompting.*); lifting a do-not-push.\n"
                    "Never: Vault builds, passkeys, agent mode itself, unfreezing, deleting keys, who directs a project, copying or viewing a key. Requests from outside Fleet still come to you.\n"
                    f"At most {cap} an hour, then they come to you. Each one is logged and in your daily digest.\n"
                    "Anyone can switch it off or freeze Vault. Only you turn it back on."
                )
            )
            if not any(a.get("id") == aid for a in (v.get("approvals") or [])):
                v["approvals"].insert(
                    0,
                    {
                        "id": aid,
                        "kind": "policy",
                        "requestedBy": req_by,
                        "createdAt": iso_from_epoch(ev_epoch),
                        "decidedAt": None,
                        "decidedBy": "",
                        "status": "pending",
                        "summary": summary,
                        "details": [{"op": "agent-mode-on", "delegates": delegates, "capPerHour": cap}],
                        "result": "",
                        "approve_result": f"Agent mode is ON:\n• {delegate}: demo/* only\nCap: {cap} delegate approvals an hour.",
                        "phoneOK": True,
                        "delegable": False,
                    },
                )
            ttl = float(ev.get("ttl_sec", 120.0))
            self._vault_confirm = {
                "visible": True,
                "approval_id": aid,
                "kind": "policy",
                "action": "approve",
                "phase": str(ev.get("phase") or "face_id"),
                "key_name": "",
                "destination": "",
                "requested_by": req_by,
                "summary": summary,
                "issued_at": ev_epoch,
                "ttl_sec": ttl,
                "expires_at": ev_epoch + ttl,
                "remaining_sec": ttl,
                "countdown_text": fmt_mmss(ttl),
            }
            self._face_id_sheet = {
                "visible": True,
                "kind": "vault_agent_mode_on",
                "title": "Turn Agent Mode On",
                "subtitle": f"Delegate {delegate} · up to {cap} per hour",
                "approval_id": aid,
                "expires_at": ev_epoch + ttl,
            }
        elif op == "vault_agent_mode_on_complete":
            aid = str(ev.get("approval_id") or "ap-831df8c0b8")
            delegate = str(ev.get("delegate") or "atlas-lead")
            delegates = copy.deepcopy(ev.get("delegates") or {delegate: ["demo"]})
            cap = int(ev.get("capPerHour") or 12)
            v = self._state["vault"]
            if any(a.get("id") == aid for a in (v.get("approvals") or [])):
                self._decide_vault_approval_locked(
                    aid,
                    status="done",
                    decided_by=str(ev.get("decidedBy") or "owner (iPhone, Face ID)"),
                    result_text=str(ev.get("result") or f"Agent mode is ON:\n• {delegate}: demo/* only\nCap: {cap} delegate approvals an hour."),
                    at_epoch=ev_epoch,
                    set_outcome_banner=bool(ev.get("set_outcome_banner", True)),
                )
            am = v["agent_mode"]
            am["on"] = True
            am["delegates"] = delegates
            am["capPerHour"] = cap
            am["changedBy"] = str(ev.get("changedBy") or "owner")
            am["changedAt"] = iso_from_epoch(ev_epoch)
            v["status"]["agentMode"] = True
            if isinstance(v.get("policy"), dict) and isinstance(v["policy"].get("agentMode"), dict):
                v["policy"]["agentMode"]["on"] = True
                v["policy"]["agentMode"]["delegates"] = copy.deepcopy(delegates)
                v["policy"]["agentMode"]["capPerHour"] = cap
                v["policy"]["agentMode"]["changedBy"] = am["changedBy"]
                v["policy"]["agentMode"]["changedAt"] = am["changedAt"]
            self._vault_confirm = None
            self._face_id_sheet = None
        elif op == "device_blocked_add":
            td = self._state["security"]["trusted_devices"]
            dev = copy.deepcopy(ev.get("device") or {})
            sid = str(dev.get("stable_id") or ev.get("device_id") or "device-new-laptop")
            label = str(dev.get("label") or ev.get("label") or "your laptop")
            os_name = str(dev.get("os") or ev.get("os") or "macOS")
            rec = {
                "stable_id": sid,
                "label": label,
                "os": os_name,
                "first_seen_at": ev_epoch,
                "last_seen_at": ev_epoch,
            }
            td["pending"] = [d for d in (td.get("pending") or []) if d.get("stable_id") != sid]
            td["pending"].insert(0, rec)
            td["updated_at"] = ev_epoch
            self._blocked_device_card = {
                "visible": True,
                "phase": "alert",
                "title": str(ev.get("title") or "A new device tried to open Fleet"),
                "device_id": sid,
                "label": label,
                "os": os_name,
                "at": ev_epoch,
            }
        elif op == "device_enroll_prompt":
            card = self._blocked_device_card or {}
            sid = str(ev.get("device_id") or card.get("device_id") or "device-new-laptop")
            label = str(ev.get("label") or card.get("label") or "your laptop")
            os_name = str(ev.get("os") or card.get("os") or "macOS")
            self._blocked_device_card = {
                "visible": True,
                "phase": "face_id",
                "title": "A new device tried to open Fleet",
                "device_id": sid,
                "label": label,
                "os": os_name,
                "at": ev_epoch,
            }
            self._face_id_sheet = {
                "visible": True,
                "kind": "device_enroll",
                "title": "Allow new device",
                "subtitle": f"{label} ({os_name})",
                "device_id": sid,
                "expires_at": ev_epoch + 120.0,
            }
        elif op == "device_enroll_decide":
            td = self._state["security"]["trusted_devices"]
            card = self._blocked_device_card or {}
            sid = str(ev.get("device_id") or card.get("device_id") or "device-new-laptop")
            allow = bool(ev.get("allow", True))
            pend = next((d for d in (td.get("pending") or []) if d.get("stable_id") == sid), None)
            td["pending"] = [d for d in (td.get("pending") or []) if d.get("stable_id") != sid]
            label = str(ev.get("label") or (pend or {}).get("label") or card.get("label") or "your laptop")
            os_name = str(ev.get("os") or (pend or {}).get("os") or card.get("os") or "macOS")
            if allow:
                td["enrolled"] = [d for d in (td.get("enrolled") or []) if d.get("stable_id") != sid]
                td["enrolled"].append(
                    {
                        "stable_id": sid,
                        "label": label,
                        "os": os_name,
                        "enrolled_at": ev_epoch,
                        "enrolled_by": "passkey",
                    }
                )
            td["updated_at"] = ev_epoch
            self._blocked_device_card = {
                "visible": True,
                "phase": "enrolled" if allow else "denied",
                "title": f"{label} allowed" if allow else f"{label} turned away",
                "device_id": sid,
                "label": label,
                "os": os_name,
                "at": ev_epoch,
            }
            self._face_id_sheet = None
        elif op == "device_blocked_clear":
            self._blocked_device_card = None
            self._face_id_sheet = None
        elif op == "move_picker_open":
            sname = str(ev.get("session") or "")
            self._move_flow = {
                "visible": True,
                "phase": "picker",
                "session": sname,
                "from_cli": str(ev.get("from_cli") or "claude"),
                "options": list(ev.get("options") or ["Codex", "Antigravity"]),
                "selected": None,
                "requires_passkey": True,
                "stage": "pick",
                "stage_label": "Pick where to move this session",
                "progress": 0.0,
            }
        elif op == "move_picker_select":
            sname = str(ev.get("session") or (self._move_flow or {}).get("session") or "")
            target_cli = str(ev.get("to_cli") or "codex")
            self._move_flow = {
                "visible": True,
                "phase": "confirm",
                "session": sname,
                "from_cli": str(ev.get("from_cli") or "claude"),
                "to_cli": target_cli,
                "options": list(ev.get("options") or ["Codex", "Antigravity"]),
                "selected": target_cli,
                "requires_passkey": True,
                "stage": "face_id",
                "stage_label": f"Confirm moving {sname} to {target_cli.title()}",
                "progress": 0.15,
            }
            if ev.get("show_face_id", True):
                self._face_id_sheet = {
                    "visible": True,
                    "kind": "session_move",
                    "title": f"Move {sname} to {target_cli.title()}",
                    "subtitle": "Stops old session and hands off notes under the same name",
                    "session": sname,
                    "expires_at": ev_epoch + 120.0,
                }
        elif op == "move_in_progress":
            sname = str(ev.get("session") or (self._move_flow or {}).get("session") or "")
            target_cli = str(ev.get("to_cli") or "codex")
            stage = str(ev.get("stage") or "handoff")
            default_labels = {
                "stopping": "Stopping old session",
                "handoff": "Passing handoff note",
                "opening": f"Opening on {target_cli.title()} under the same name",
            }
            self._move_flow = {
                "visible": True,
                "phase": "moving",
                "session": sname,
                "from_cli": str(ev.get("from_cli") or "claude"),
                "to_cli": target_cli,
                "options": list(ev.get("options") or ["Codex", "Antigravity"]),
                "selected": target_cli,
                "stage": stage,
                "stage_label": str(ev.get("stage_label") or default_labels.get(stage, "Moving session")),
                "progress": float(ev.get("progress", 0.5)),
            }
            self._face_id_sheet = None
        elif op == "move_flow_clear":
            self._move_flow = None
            self._face_id_sheet = None
        elif op == "onetap_request":
            card = copy.deepcopy(ev.get("card") or ev)
            tid = str(card.get("id") or "tap-film-01")
            ttl = float(card.get("ttl_sec", 180.0))
            sname = str(card.get("session") or ev.get("session") or "quartz-ui")
            self._vault_last_outcome = None
            self._face_id_sheet = None
            self._onetap = {
                "active": True,
                "unlocked": False,
                "phase": "pending",
                "id": tid,
                "session": sname,
                "title": str(card.get("title") or "A page needs your tap"),
                "why": str(card.get("why") or "Confirm you're human check waiting in agent browser"),
                "page_title": str(card.get("page_title") or "Preview Check"),
                "page_url": str(card.get("page_url") or "/apps/demo/onetap-check.html"),
                "opened_at": ev_epoch,
                "ttl_sec": ttl,
                "expires_at": ev_epoch + ttl,
                "remaining_sec": ttl,
                "countdown_text": fmt_mmss(ttl),
                "zoom": 1.0,
                "panX": 0.0,
                "panY": 0.0,
                "frame_seq": 1,
                "tap_point": None,
                "tapped": False,
                "refused": False,
                "moved": False,
                "refused_message": "",
                "verified": False,
                "done": False,
                "tap_only": True,
                "tabs": copy.deepcopy(card.get("tabs") or [{"title": "Preview Check", "active": True}, {"title": "Build Docs", "active": False}, {"title": "Staging Notes", "active": False}]),
            }
            self._tap_cards = [
                {
                    "id": tid,
                    "title": self._onetap["title"],
                    "why": self._onetap["why"],
                    "expires": ev_epoch + ttl,
                    "unlocked": False,
                }
            ]
        elif op == "onetap_faceid":
            if self._onetap is not None:
                self._onetap["phase"] = "face_id"
                self._onetap["unlocked"] = False
            tid = str(ev.get("tap_id") or ev.get("id_ref") or (self._onetap or {}).get("id") or "tap-film-01")
            sname = str(ev.get("session") or (self._onetap or {}).get("session") or "quartz-ui")
            self._face_id_sheet = {
                "visible": True,
                "kind": "onetap_open",
                "title": str(ev.get("title") or "Open One Tap"),
                "subtitle": str(ev.get("subtitle") or f"Unlock live browser view for {sname}"),
                "tap_id": tid,
                "expires_at": ev_epoch + 120.0,
            }
        elif op == "onetap_open":
            card = copy.deepcopy(ev.get("card") or ev)
            tid = str(card.get("id") or (self._onetap or {}).get("id") or "tap-film-01")
            ttl = float(card.get("ttl_sec", 180.0))
            sname = str(card.get("session") or ev.get("session") or (self._onetap or {}).get("session") or "quartz-ui")
            self._vault_last_outcome = None
            self._face_id_sheet = None
            self._onetap = {
                "active": True,
                "unlocked": True,
                "phase": "open",
                "id": tid,
                "session": sname,
                "title": str(card.get("title") or "A page needs your tap"),
                "why": str(card.get("why") or "Confirm you're human check waiting in agent browser"),
                "page_title": str(card.get("page_title") or "Preview Check"),
                "page_url": str(card.get("page_url") or "/apps/demo/onetap-check.html"),
                "opened_at": ev_epoch,
                "ttl_sec": ttl,
                "expires_at": ev_epoch + ttl,
                "remaining_sec": ttl,
                "countdown_text": fmt_mmss(ttl),
                "zoom": float(card.get("zoom", 1.0)),
                "panX": float(card.get("panX", 0.0)),
                "panY": float(card.get("panY", 0.0)),
                "frame_seq": int(card.get("frame_seq", 1)),
                "tap_point": None,
                "tapped": False,
                "refused": False,
                "moved": False,
                "refused_message": "",
                "verified": False,
                "done": False,
                "tap_only": True,
                "tabs": copy.deepcopy(card.get("tabs") or [{"title": "Preview Check", "active": True}, {"title": "Build Docs", "active": False}, {"title": "Staging Notes", "active": False}]),
            }
            self._tap_cards = [
                {
                    "id": tid,
                    "title": self._onetap["title"],
                    "why": self._onetap["why"],
                    "expires": ev_epoch + ttl,
                    "unlocked": True,
                }
            ]
        elif op == "onetap_viewport":
            if self._onetap is not None:
                if "zoom" in ev:
                    self._onetap["zoom"] = float(ev["zoom"])
                if "panX" in ev:
                    self._onetap["panX"] = float(ev["panX"])
                if "panY" in ev:
                    self._onetap["panY"] = float(ev["panY"])
                if "frame_seq" in ev:
                    self._onetap["frame_seq"] = int(ev["frame_seq"])
                if ev.get("clear_refused", False):
                    self._onetap["refused"] = False
                    self._onetap["moved"] = False
                    self._onetap["refused_message"] = ""
                    self._onetap["tap_point"] = None
                    self._onetap["phase"] = "open"
        elif op == "onetap_tap_refused":
            if self._onetap is not None:
                pt = ev.get("point") if isinstance(ev.get("point"), dict) else {"x": 0.36, "y": 0.54}
                self._onetap["tap_point"] = {"x": float(pt.get("x", 0.36)), "y": float(pt.get("y", 0.54))}
                self._onetap["refused"] = True
                self._onetap["moved"] = bool(ev.get("moved", True))
                self._onetap["refused_message"] = str(ev.get("refused_message") or "Page moved since that picture — tap refused, refreshing")
                self._onetap["frame_seq"] = int(ev.get("frame_seq") or (int(self._onetap.get("frame_seq") or 1) + 1))
                self._onetap["phase"] = "refused"
                self._onetap["tapped"] = False
        elif op == "onetap_tap":
            if self._onetap is not None:
                pt = ev.get("point") if isinstance(ev.get("point"), dict) else {"x": 195, "y": 422}
                self._onetap["tap_point"] = {"x": float(pt.get("x", 195)), "y": float(pt.get("y", 422))}
                self._onetap["tapped"] = True
                self._onetap["refused"] = False
                self._onetap["moved"] = False
                self._onetap["refused_message"] = ""
                self._onetap["phase"] = "tapped"
                self._onetap["tapped_at"] = ev_epoch
        elif op == "onetap_verified":
            if self._onetap is not None:
                self._onetap["tapped"] = True
                self._onetap["tap_point"] = None
                self._onetap["refused"] = False
                self._onetap["moved"] = False
                self._onetap["refused_message"] = ""
                self._onetap["phase"] = "verified"
                self._onetap["verified"] = True
                self._onetap["verified_at"] = ev_epoch
            sname = str(ev.get("session") or (self._onetap or {}).get("session") or "")
            if sname:
                s = self._find_session_locked(sname)
                if s:
                    s["state"] = "working"
                    s["stalled"] = False
                    s["blocked_dialog"] = None
                    if ev.get("resume_snippet"):
                        s["last_snippet"] = str(ev["resume_snippet"])
                        s["activity_summary"] = str(ev["resume_snippet"])
                    if ev.get("terminal_lines"):
                        self._terminals.setdefault(sname, []).extend(str(ln) for ln in ev["terminal_lines"])
        elif op == "onetap_done":
            if self._onetap is not None:
                self._onetap["active"] = False
                self._onetap["done"] = True
                self._onetap["done_at"] = ev_epoch
            self._tap_cards = []
        elif op == "brief_select":
            self._brief_selection = {
                "brief_id": str(ev.get("brief_id") or ""),
                "choice_label": str(ev.get("choice_label") or ev.get("chosen_option") or ""),
                "at": ev_epoch,
            }
            self._briefs_open = True
        elif op == "briefs_drawer":
            self._briefs_open = bool(ev.get("open", True))
        elif op == "proposal_picker_select":
            self._proposal_picker = {
                "proposal_id": str(ev.get("proposal_id") or ""),
                "account": str(ev.get("account") or "claude"),
                "options": list(ev.get("options") or ["Claude", "Codex", "Antigravity"]),
                "overrides": copy.deepcopy(ev.get("overrides")) if isinstance(ev.get("overrides"), dict) else {},
                "approved_tap": bool(ev.get("approved_tap", False)),
                "at": ev_epoch,
            }
        elif op == "proposal_faceid":
            pid = str(ev.get("proposal_id") or "")
            if self._proposal_picker is not None:
                self._proposal_picker["phase"] = "face_id"
                self._proposal_picker["show_face_id"] = True
            self._face_id_sheet = {
                "visible": True,
                "kind": "proposal_approve",
                "proposal_id": pid,
                "at": ev_epoch,
            }
        elif op == "net_error":
            sname = str(ev.get("session") or "")
            s = self._find_session_locked(sname)
            err_txt = str(ev.get("text") or "Network connection interrupted")
            if s:
                s["state"] = "idle"
                s["stalled"] = True
                s["stalled_reason"] = err_txt
                s["api_error_status"] = {"state": "network_error", "message": err_txt}
                s["last_snippet"] = str(ev.get("last_snippet") or f"Paused on network error: {err_txt}")
                s["activity_summary"] = s["last_snippet"]
                s["last_active_at"] = ev_epoch
                s["last_output_at"] = ev_epoch
            if sname:
                lines = ev.get("terminal_lines") or [f"⚠ {err_txt}"]
                self._terminals.setdefault(sname, []).extend(str(ln) for ln in lines)
        elif op == "watchdog_continue":
            sname = str(ev.get("session") or "")
            s = self._find_session_locked(sname)
            if s:
                s["state"] = "working"
                s["api_error_status"] = None
                s["stalled"] = False
                s["last_snippet"] = str(ev.get("last_snippet") or "Continuing after automatic 1-minute retry.")
                s["activity_summary"] = s["last_snippet"]
                s["last_active_at"] = ev_epoch
                s["last_output_at"] = ev_epoch
            if sname:
                lines = ev.get("terminal_lines") or ["[fleet] auto-continue after 1m wait", "● Resuming task cleanly."]
                self._terminals.setdefault(sname, []).extend(str(ln) for ln in lines)
                self._state["watchdog"].setdefault("recent_actions", []).insert(
                    0,
                    {"kind": "auto_continue", "session": sname, "note": "Continued after network error", "ts": ev_epoch},
                )
        elif op == "team_quiet":
            team = str(ev.get("team") or ev.get("project") or "")
            members = list(ev.get("members") or [])
            for mname in members:
                ms = self._find_session_locked(str(mname))
                if ms:
                    ms["state"] = "idle"
                    ms["last_snippet"] = str(ev.get("quiet_snippet") or "Waiting on team lead update.")
                    ms["activity_summary"] = ms["last_snippet"]
            self._team_quiet_state = {"team": team, "phase": "quiet", "at": ev_epoch}
        elif op == "team_nudge":
            lead = str(ev.get("lead") or "")
            ls = self._find_session_locked(lead)
            if ls:
                ls["state"] = "working"
                ls["last_snippet"] = str(ev.get("nudge_snippet") or "Received quiet-team nudge — restarting team.")
                ls["activity_summary"] = ls["last_snippet"]
                self._terminals.setdefault(lead, []).append("[fleet] quiet-team nudge sent to lead")
            self._team_quiet_state = {"team": str(ev.get("team") or ""), "phase": "nudged", "lead": lead, "at": ev_epoch}
        elif op == "team_resume":
            members = list(ev.get("members") or [])
            for mname in members:
                ms = self._find_session_locked(str(mname))
                if ms:
                    ms["state"] = "working"
                    ms["stalled"] = False
                    ms["last_snippet"] = str(ev.get("resume_snippet") or "Back to work after team lead check-in.")
                    ms["activity_summary"] = ms["last_snippet"]
            self._team_quiet_state = None
        elif op == "post_pair_arrival":
            self._post_pair_arrival = {
                "active": bool(ev.get("active", True)),
                "phase": str(ev.get("phase") or "arrived"),
                "arrived_at": ev_epoch,
            }
        elif op == "account_update":
            aid = str(ev.get("account") or "")
            patch = ev.get("patch") if isinstance(ev.get("patch"), dict) else {}
            for a in self._state["accounts"]:
                if a.get("id") == aid:
                    a.update(copy.deepcopy(patch))
                    break
        elif op == "account_usage_limit":
            aid = str(ev.get("account") or "").strip().lower()
            exclude = {str(x).strip().lower() for x in (ev.get("exclude_sessions") or [])}
            reset_label = str(ev.get("reset_label") or "5:17am").strip()
            default_snip = str(ev.get("last_snippet") or f"You've hit your limit · resets {reset_label}")
            default_reason = str(ev.get("stalled_reason") or f"Quota-limited: You've hit your limit · resets {reset_label}")
            default_lines = [str(ln) for ln in (ev.get("terminal_lines") or [f"⚠ 5h limit · resets {reset_label}"])]
            per_lines = ev.get("per_session_lines") if isinstance(ev.get("per_session_lines"), dict) else {}
            per_snips = ev.get("per_session_snippets") if isinstance(ev.get("per_session_snippets"), dict) else {}
            add_chat = bool(ev.get("add_chat", True))
            ev_state = str(ev.get("state") or "idle")
            ev_api_err = ev.get("api_error_status", None)
            ev_blocked_auth = bool(ev.get("blocked_auth", False))
            ev_blocked_dialog = ev.get("blocked_dialog", None)
            ev_limit_kind = str(ev.get("limit_kind") or "5h")
            acc_obj = next((a for a in self._state["accounts"] if str(a.get("id") or "").lower() == aid), None)
            if ev.get("resets_at_offset_sec") is not None:
                reset_off = float(ev["resets_at_offset_sec"])
            elif isinstance(acc_obj, dict) and acc_obj.get("_base_five_reset_sec") is not None:
                reset_off = float(acc_obj["_base_five_reset_sec"])
            else:
                reset_off = 6424.0
            limit_resets_at = round(self._base_epoch + reset_off, 1)
            for s in self._state["sessions"]:
                sacc = str(s.get("account") or s.get("cli") or "").strip().lower()
                sname = str(s.get("name") or "")
                if not aid or sacc != aid or sname.lower() in exclude:
                    continue
                s["state"] = ev_state
                s["api_error_status"] = ev_api_err
                s["blocked_auth"] = ev_blocked_auth
                s["blocked_dialog"] = ev_blocked_dialog
                s["stalled"] = True
                s["stalled_idle_min"] = int(ev.get("stalled_idle_min") or 0)
                s["stalled_reason"] = default_reason
                s["limit"] = {
                    "account": aid,
                    "kind": ev_limit_kind,
                    "resets_at": limit_resets_at,
                    "reset_text": reset_label,
                    "since": round(ev_epoch, 1),
                }
                self._quota_stopped_at[sname] = ev_epoch
                snip = str(per_snips.get(sname) or default_snip)
                s["last_snippet"] = snip
                s["activity_summary"] = snip
                s["last_active_at"] = ev_epoch
                s["last_output_at"] = ev_epoch
                lines_to_add = [str(ln) for ln in (per_lines.get(sname) or default_lines)]
                term = self._terminals.setdefault(sname, [])
                for ln in lines_to_add:
                    if not term or term[-1] != ln:
                        term.append(ln)
                if add_chat:
                    self._chats.setdefault(sname, []).append(
                        {
                            "role": "assistant",
                            "text": snip,
                            "thinking": "",
                            "tool_calls": [],
                            "tools": [],
                            "ts": iso_from_epoch(ev_epoch),
                        }
                    )
        elif op == "account_usage_resume":
            aid = str(ev.get("account") or "").strip().lower()
            target_names = {str(x).strip().lower() for x in (ev.get("sessions") or []) if str(x).strip()}
            exclude = {str(x).strip().lower() for x in (ev.get("exclude_sessions") or [])}
            force = bool(ev.get("force", False))
            default_snip = str(ev.get("last_snippet") or "")
            default_lines = [str(ln) for ln in (ev.get("terminal_lines") or [])]
            per_lines = ev.get("per_session_lines") if isinstance(ev.get("per_session_lines"), dict) else {}
            per_snips = ev.get("per_session_snippets") if isinstance(ev.get("per_session_snippets"), dict) else {}
            from_sess = str(ev.get("from_session") or "").strip()
            msg_text = str(ev.get("message") or "").strip()
            for s in self._state["sessions"]:
                sname = str(s.get("name") or "")
                sacc = str(s.get("account") or s.get("cli") or "").strip().lower()
                if sname.lower() in exclude:
                    continue
                if target_names:
                    if sname.lower() not in target_names:
                        continue
                elif aid and sacc != aid:
                    continue
                is_quota_stopped = (
                    s.get("limit") is not None
                    or s.get("api_error_status") == "usage_limit"
                    or s.get("state") == "blocked:auth"
                    or (bool(s.get("stalled")) and str(s.get("stalled_reason") or "").lower().startswith("quota-limited:"))
                )
                if not force and not is_quota_stopped:
                    continue
                s["state"] = str(ev.get("state") or "working")
                s["api_error_status"] = None
                s["blocked_auth"] = False
                s["blocked_dialog"] = None
                s["stalled"] = False
                s["stalled_idle_min"] = 0
                s["stalled_reason"] = ""
                s["limit"] = None
                self._quota_stopped_at.pop(sname, None)
                snip = str(per_snips.get(sname) or default_snip)
                if snip:
                    s["last_snippet"] = snip
                    s["activity_summary"] = snip
                s["last_active_at"] = ev_epoch
                s["last_output_at"] = ev_epoch
                lines_to_add = [str(ln) for ln in (per_lines.get(sname) or default_lines)]
                if lines_to_add:
                    term = self._terminals.setdefault(sname, [])
                    for ln in lines_to_add:
                        if not term or term[-1] != ln:
                            term.append(ln)
                if msg_text:
                    self._chats.setdefault(sname, []).append(
                        {
                            "role": "user",
                            "text": f"[Message from {from_sess}]: {msg_text}" if from_sess else msg_text,
                            "thinking": "",
                            "tool_calls": [],
                            "tools": [],
                            "ts": iso_from_epoch(ev_epoch),
                        }
                    )
                    if snip:
                        self._chats.setdefault(sname, []).append(
                            {
                                "role": "assistant",
                                "text": snip,
                                "thinking": "",
                                "tool_calls": [],
                                "tools": [],
                                "ts": iso_from_epoch(ev_epoch),
                            }
                        )
        elif op == "gpu_update":
            patch = ev.get("patch") if isinstance(ev.get("patch"), dict) else {}
            gpu = self._state["system"].setdefault("gpu", {})
            gpu.update(copy.deepcopy(patch))

    def _refresh_derived_locked(self, t: float) -> None:
        world_t = self._world_elapsed_at(t)
        now = self._base_epoch + world_t
        self._state["updated_at"] = now

        # Update account countdown timers relative to in-world elapsed time
        browser_acc = self._state.get("browser_account")
        for a in self._state["accounts"]:
            a["is_browser_account"] = bool(browser_acc and a.get("id") == browser_acc)
            a["updated_at"] = now
            base5 = a.get("_base_five_reset_sec")
            if base5 is not None:
                b5 = float(base5)
                if world_t < b5:
                    rem5 = b5 - world_t
                elif (world_t - b5) < 1.0:
                    rem5 = 0.0
                else:
                    rem5 = 18000.0 - ((world_t - b5) % 18000.0)
                a["five_hour_reset_in_sec"] = round(rem5, 1)
                a["five_hour_reset_text"] = fmt_countdown(rem5)
                a["five_hour_resets_at"] = iso_from_epoch(now + rem5)
            base7 = a.get("_base_seven_reset_sec")
            if base7 is not None:
                b7 = float(base7)
                if world_t < b7:
                    rem7 = b7 - world_t
                elif (world_t - b7) < 1.0:
                    rem7 = 0.0
                else:
                    rem7 = 604800.0 - ((world_t - b7) % 604800.0)
                a["seven_day_reset_in_sec"] = round(rem7, 1)
                a["seven_day_reset_text"] = fmt_countdown(rem7)
                a["seven_day_resets_at"] = iso_from_epoch(now + rem7)

        # Chrome extension capability flags + keep active/limit-frozen sessions stable across fast-forward jumps
        for s in self._state["sessions"]:
            sname = str(s.get("name") or "")
            if sname in self._quota_stopped_at and s.get("stalled"):
                stopped_at = self._quota_stopped_at[sname]
                s["stalled_idle_min"] = max(0, int((now - stopped_at) // 60))
                # Keep last_active_at within the idle window so floor visualState stays steady
                # through the 2-second fast-forward (no spurious idle -> sleeping keyframe mid-reset).
                if (now - stopped_at) > 1200.0:
                    s["last_active_at"] = now - 1200.0
                    s["last_output_at"] = s["last_active_at"]
            if isinstance(s.get("limit"), dict):
                ra = s["limit"].get("resets_at")
                if ra is not None and now >= float(ra):
                    s["limit"] = None
            on_browser = bool(s.get("cli") == "claude" and browser_acc and s.get("account") == browser_acc)
            s["needs_chrome_ext"] = "needs:chrome-ext" in [str(x).lower() for x in (s.get("needs_tags") or [])]
            s["can_drive_chrome"] = on_browser and not bool(s.get("chrome_needs_restart"))
            if (
                s.get("state") in ("working", "busy")
                and not s.get("stalled")
                and not s.get("paused")
                and not s.get("api_error_status")
                and not s.get("pending_enter_draft")
            ):
                last_act = float(s.get("last_active_at") or 0.0)
                if (now - last_act) > 30.0:
                    s["last_active_at"] = now - 4.0
                    s["last_output_at"] = now - 4.0

        # Vault counts
        v = self._state["vault"]
        if isinstance(v, dict):
            v.setdefault("installed", bool(v.get("available", True)))
            v.setdefault("install_hint", "")
            v.setdefault("audit", [])
            v.setdefault("audit_verified", {"ok": True, "message": "audit log intact"})
            approvals = v.get("approvals") or []
            history = v.get("history") or []
            alerts = v.get("alerts") or []
            keys = v.get("keys") or []
            dig = v.get("digest_data") or {}
            v["pending_count"] = len(approvals)
            v["done_count"] = len(history)
            v["alerts_count"] = len(alerts)
            v["digest_count"] = sum(
                len(dig.get(k) or []) for k in ("auto", "delegated", "firstUse", "alerts", "agentMode")
            )
            v["attention_count"] = sum(1 for k in keys if k.get("needs_attention"))
            v["updated_at"] = now
            if isinstance(v.get("status"), dict):
                v["status"]["pendingApprovals"] = len(approvals)
                v["status"]["keys"] = len(keys)
                v["status"]["frozen"] = bool(v.get("frozen"))
                v["status"]["agentMode"] = bool((v.get("agent_mode") or {}).get("on"))
            if self._vault_last_outcome is not None:
                v["last_outcome"] = copy.deepcopy(self._vault_last_outcome)
            else:
                v.pop("last_outcome", None)

        # Update dynamic countdowns for clock-driven Vault challenge (120 s) & One Tap (180 s)
        if isinstance(self._vault_confirm, dict):
            rem_v = max(0.0, float(self._vault_confirm.get("expires_at") or now) - now)
            self._vault_confirm["remaining_sec"] = round(rem_v, 2)
            self._vault_confirm["countdown_text"] = fmt_mmss(rem_v)
        if isinstance(self._onetap, dict):
            rem_ot = max(0.0, float(self._onetap.get("expires_at") or now) - now)
            self._onetap["remaining_sec"] = round(rem_ot, 2)
            self._onetap["countdown_text"] = fmt_mmss(rem_ot)

        # Node session counts
        sessions = self._state["sessions"]
        self_id = self._state["self_node"]
        for n in self._state.get("nodes") or []:
            nid = n.get("id")
            nsess = [s for s in sessions if (s.get("node") or self_id) == nid]
            n["session_count"] = len(nsess)
            n["working_count"] = sum(1 for s in nsess if s.get("state") in ("working", "busy"))
            if n.get("online"):
                n["last_seen_at"] = now

        # Sort briefs newest-updated first
        self._state["briefs"].sort(key=lambda b: float(b.get("updated_at") or b.get("created_at") or 0.0), reverse=True)

    # --- Helpers for finding entities -----------------------------------------
    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            self._sync_live_clock_locked()
            return copy.deepcopy(self._state["sessions"])

    def list_parked_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            self._sync_live_clock_locked()
            return copy.deepcopy(self._state["parked"])

    def find_session(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            self._sync_live_clock_locked()
            hit = self._find_session_locked(name)
            return copy.deepcopy(hit) if hit is not None else None

    def find_exact_session(self, name: str) -> dict[str, Any] | None:
        return self.find_session(name)

    def get_self_node(self) -> dict[str, Any]:
        with self._lock:
            for n in self._state.get("nodes") or []:
                if isinstance(n, dict) and n.get("is_self"):
                    return copy.deepcopy(n)
            return {"id": self._state_self_node_id(), "label": self._state_self_node_label(), "is_self": True}

    def get_project_catalog(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._projects)

    def get_brief(self, brief_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._sync_live_clock_locked()
            hit = next((b for b in self._state["briefs"] if b.get("id") == brief_id), None)
            return copy.deepcopy(hit) if hit is not None else None

    def _find_session_locked(self, name: str) -> dict[str, Any] | None:
        needle = (name or "").strip().lower()
        if not needle:
            return None
        for s in self._state["sessions"]:
            if str(s.get("name") or "").lower() == needle:
                return s
        return None

    def _find_parked_locked(self, name: str) -> dict[str, Any] | None:
        needle = (name or "").strip().lower()
        if not needle:
            return None
        for p in self._state["parked"]:
            if str(p.get("name") or "").lower() == needle:
                return p
        return None

    def _project_slug_for_session_locked(self, s: dict[str, Any]) -> str:
        proj = str(s.get("project") or "").strip().lower()
        if proj in self._project_catalog:
            return proj
        return proj or (self._projects[0]["slug"] if self._projects else "studio-hq")

    # --- Public Read Builders -------------------------------------------------
    def build_state_payload(self, port: int = DEFAULT_DEMO_PORT) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            t = round(self.current_t(), 6)
            world_t = round(self._world_elapsed_at(t), 6)
            now = round(self._base_epoch + world_t, 6)
            out = copy.deepcopy(self._state)
            # Strip private helper keys from accounts
            for a in out.get("accounts") or []:
                a.pop("_base_five_reset_sec", None)
                a.pop("_base_seven_reset_sec", None)
            strict_fleet_film = self._film_mode and not self._allow_po_refs
            if strict_fleet_film:
                out["host_links"] = {
                    "https_active": False,
                    "tailscale_dns": None,
                }
            else:
                base_url = f"http://127.0.0.1:{port}"
                out["host_links"] = {
                    "fleet_deck": base_url,
                    "https_active": False,
                    "tailscale_dns": None,
                }
            clk_12, clk_24 = self._format_clock_display(now)
            cur_frame = self._clock_frame if self._clock_frame is not None else int(round(t * self._clock_fps))

            # Normalize any local-user owner aliases in demo briefs defensively.
            for b in out.get("briefs") or []:
                rb = str(b.get("resolved_by") or "").strip()
                if rb and is_owner_alias(rb):
                    b["resolved_by"] = "owner"

            # Ensure Vault audit + verification metadata ride synchronously on /api/state in demo mode
            # so film captures stay bit-exact without a 20s wall-clock async audit fetch race.
            if isinstance(out.get("vault"), dict):
                v_out = out["vault"]
                stored_audit = [
                    {k: val for k, val in e.items() if k not in ("mac", "prev")}
                    for e in (v_out.get("audit") or [])
                    if isinstance(e, dict)
                ]
                if stored_audit:
                    v_out["audit"] = stored_audit[:50]
                elif v_out.get("history"):
                    v_out["audit"] = [
                        {
                            "seq": idx,
                            "ts": str(h.get("decidedAt") or h.get("createdAt") or ""),
                            "actor": str(h.get("decidedBy") or h.get("requestedBy") or "owner"),
                            "action": str(h.get("kind") or "approve"),
                            "result": "ok" if str(h.get("status") or "done").lower() == "done" else str(h.get("status") or "ok"),
                            "keys": [str(h["keyName"])] if h.get("keyName") else [],
                            "destination": str(h.get("destination") or ""),
                            "detail": str(h.get("result") or h.get("summary") or ""),
                        }
                        for idx, h in enumerate(list(v_out.get("history") or [])[:50], start=1)
                        if isinstance(h, dict)
                    ]
                else:
                    v_out["audit"] = []
                if not isinstance(v_out.get("audit_verified"), dict):
                    v_out["audit_verified"] = {"ok": True, "message": "audit log intact"}

            # Capabilities so Fleet Deck enables integrated One Tap, Hand Off, per-session Limit & Owner Sends natively in demo mode.
            caps = out.get("capabilities") if isinstance(out.get("capabilities"), dict) else {}
            caps["one_tap_in_deck"] = True
            caps["claude_handoff"] = True
            caps["session_limit"] = True
            caps["owner_sends"] = True
            out["capabilities"] = caps

            # One Tap unified contract (`state.one_tap` + `state.demo.tap_view`).
            one_tap_reqs: list[dict[str, Any]] = []
            tap_view: dict[str, Any] | None = None
            primary_ot_active = bool(isinstance(self._onetap, dict) and self._onetap.get("active"))
            if primary_ot_active:
                ot = self._onetap
                if ot.get("verified"):
                    frame_img = "/apps/demo/onetap-frame-verified.svg"
                elif ot.get("moved") or ot.get("refused"):
                    frame_img = "/apps/demo/onetap-frame-moved.svg"
                elif ot.get("tapped"):
                    frame_img = "/apps/demo/onetap-frame-tapped.svg"
                else:
                    frame_img = "/apps/demo/onetap-frame-idle.svg"
                is_unlocked = bool(ot.get("unlocked", True))
                req_item = {
                    "id": str(ot.get("id") or "tap-film-01"),
                    "who": str(ot.get("session") or "browser"),
                    "why": str(ot.get("why") or ot.get("title") or "A page needs your tap"),
                    "expires": float(ot.get("expires_at") or (now + 180.0)),
                    "taps": 1 if ot.get("tapped") else 0,
                    "unlocked": is_unlocked,
                    "image_url": frame_img,
                }
                one_tap_reqs.append(req_item)
                ripple = None
                tp = ot.get("tap_point")
                if isinstance(tp, dict):
                    rx = float(tp.get("x", 0.36))
                    ry = float(tp.get("y", 0.54))
                    if rx > 1.0 or ry > 1.0:
                        rx = round(max(0.0, min(1.0, rx / 390.0)), 4)
                        ry = round(max(0.0, min(1.0, ry / 844.0)), 4)
                    ripple = {"x": rx, "y": ry}
                tap_view = {
                    "id": req_item["id"],
                    "phase": str(ot.get("phase") or ("open" if is_unlocked else "pending")),
                    "unlocked": is_unlocked,
                    "frame_seq": int(ot.get("frame_seq") or 1),
                    "zoom": float(ot.get("zoom", 1.0)),
                    "panX": float(ot.get("panX", 0.0)),
                    "panY": float(ot.get("panY", 0.0)),
                    "ripple": ripple,
                    "refused": bool(ot.get("refused", False)),
                    "moved": bool(ot.get("moved", False)),
                    "refused_message": str(ot.get("refused_message") or ""),
                    "verified": bool(ot.get("verified", False)),
                    "image_url": frame_img,
                }
            seen_tap_ids = {r["id"] for r in one_tap_reqs}
            for ex in self._extra_tap_requests:
                ex_id = str(ex.get("id") or "")
                if not ex_id or ex_id in seen_tap_ids or ex_id in self._done_extra_tap_ids:
                    continue
                if not primary_ot_active and not ex.get("always_active"):
                    continue
                seen_tap_ids.add(ex_id)
                ttl_ex = float(ex.get("ttl_sec", 180.0))
                one_tap_reqs.append(
                    {
                        "id": ex_id,
                        "who": str(ex.get("who") or ex.get("session") or "browser"),
                        "why": str(ex.get("why") or ex.get("title") or "A page needs your tap"),
                        "expires": float(ex.get("expires") or (now + ttl_ex)),
                        "taps": int(ex.get("taps") or 0),
                        "unlocked": bool(ex.get("unlocked", False)),
                        "image_url": str(ex.get("image_url") or "/apps/demo/onetap-frame-idle.svg"),
                    }
                )
            out["one_tap"] = {
                "available": True,
                "count": len(one_tap_reqs),
                "next": one_tap_reqs[0] if one_tap_reqs else None,
                "requests": one_tap_reqs,
            }

            # Clock-driven sheet descriptors consumed by the Deck UI (`syncDemoClockSheets`).
            vault_confirm_challenge: dict[str, Any] | None = None
            if isinstance(self._vault_confirm, dict) and self._vault_confirm.get("visible"):
                vc = self._vault_confirm
                vault_confirm_challenge = {
                    "id": str(vc.get("approval_id") or ""),
                    "action": str(vc.get("action") or "approve"),
                    "kind": str(vc.get("kind") or "push"),
                    "summary": str(vc.get("summary") or ""),
                    "requestedBy": str(vc.get("requested_by") or ""),
                    "keys": [str(vc["key_name"])] if vc.get("key_name") else [],
                    "destination": str(vc.get("destination") or ""),
                    "expiresAt": float(vc.get("expires_at") or (now + 120.0)),
                    "phoneOK": True,
                }
            enroll_device: dict[str, Any] | None = None
            if (
                isinstance(self._face_id_sheet, dict)
                and self._face_id_sheet.get("visible")
                and self._face_id_sheet.get("kind") == "device_enroll"
            ):
                bdc = self._blocked_device_card or {}
                sid = str(self._face_id_sheet.get("device_id") or bdc.get("device_id") or "device-new-laptop")
                enroll_device = {
                    "stable_id": sid,
                    "id": sid,
                    "label": str(bdc.get("label") or "your laptop"),
                    "os": str(bdc.get("os") or "macOS"),
                }
            handoff_ui: dict[str, Any] | None = None
            if isinstance(self._move_flow, dict) and self._move_flow.get("visible") and self._move_flow.get("phase") in ("picker", "confirm", "moving"):
                mf = self._move_flow
                handoff_ui = {
                    "session": str(mf.get("session") or ""),
                    "account": str(mf.get("from_cli") or "claude"),
                    "target_account": str(mf.get("selected") or mf.get("to_cli") or ""),
                    "busy": mf.get("phase") == "moving",
                }
            open_sheet: str | None = None
            if vault_confirm_challenge:
                open_sheet = "vault-confirm"
            elif enroll_device:
                open_sheet = "enroll"
            elif isinstance(self._face_id_sheet, dict) and self._face_id_sheet.get("visible") and self._face_id_sheet.get("kind") == "onetap_open":
                open_sheet = "onetap-faceid"
            elif isinstance(self._face_id_sheet, dict) and self._face_id_sheet.get("visible") and self._face_id_sheet.get("kind") == "proposal_approve":
                open_sheet = "proposal-faceid"
            elif handoff_ui:
                open_sheet = "handoff"

            out["demo"] = {
                "enabled": True,
                "fixture": self._fixture_name,
                "mode": self._mode,
                "film_mode": self._film_mode,
                "hide_external_links": strict_fleet_film,
                "single_account_mode": self._single_account_mode,
                "hide_account_switchers": self._hide_account_switchers,
                "hide_agent_browser_card": self._hide_agent_browser_card,
                "clock_t": t,
                "world_elapsed_sec": world_t,
                "clock_fast_forwarding": self._is_clock_fast_forwarding(t),
                "frame": cur_frame,
                "fps": self._clock_fps,
                "clock_paused": self._clock_paused,
                "clock_speed": self._clock_speed,
                "base_epoch": self._base_epoch,
                "now_epoch": now,
                "clock_display": clk_12,
                "clock_24h": clk_24,
                "duration_sec": self._duration_sec,
                "active_toast": self._active_toast_at(t),
                "tap_cards": copy.deepcopy(self._tap_cards),
                "tap_view": tap_view,
                "blocked_device_card": copy.deepcopy(self._blocked_device_card),
                "face_id_sheet": copy.deepcopy(self._face_id_sheet),
                "move_flow": copy.deepcopy(self._move_flow),
                "vault_confirm": copy.deepcopy(self._vault_confirm),
                "vault_confirm_challenge": vault_confirm_challenge,
                "enroll_device": enroll_device,
                "handoff_ui": handoff_ui,
                "open_sheet": open_sheet,
                "briefs_open": self._briefs_open,
                "onetap": copy.deepcopy(self._onetap),
                "brief_selection": copy.deepcopy(self._brief_selection),
                "proposal_picker": copy.deepcopy(self._proposal_picker),
                "post_pair_arrival": copy.deepcopy(self._post_pair_arrival),
                "team_quiet": copy.deepcopy(self._team_quiet_state),
                "story_sessions": list(self._story_sessions),
                "live_count_target": self._live_count_target,
            }
            return out

    def build_sessions_provider_payload(self, port: int = DEFAULT_DEMO_PORT) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            now = self.now_epoch()
            home_url = "fleet://deck" if (self._film_mode and not self._allow_po_refs) else f"http://127.0.0.1:{port}"
            sessions = self._state["sessions"]
            parked = self._state["parked"]
            all_briefs = self._state["briefs"]

            open_briefs = [b for b in all_briefs if b.get("status") == "open"]
            recent_resolved = [b for b in all_briefs if b.get("status") == "resolved"][:15]
            open_counts: dict[str, int] = {}
            for b in open_briefs:
                bs = str(b.get("session") or "")
                if bs:
                    open_counts[bs] = open_counts.get(bs, 0) + 1
            open_set = set(open_counts.keys())

            proj_titles = {p["slug"]: p["title"] for p in self._projects}
            out_sessions: list[dict[str, Any]] = []
            sess_proj_map: dict[str, str] = {}

            for s in sessions:
                sname = str(s["name"])
                slug = self._project_slug_for_session_locked(s)
                sess_proj_map[sname] = slug
                species = _species_for_cli(str(s.get("cli") or "claude"), str(s.get("account") or ""))
                smeta = _SPECIES_META[species]
                raw_st = str(s.get("state") or "idle")
                if sname in open_set or s.get("pending_question") or raw_st == "blocked:dialog":
                    st_word = "waiting"
                elif raw_st in ("working", "busy"):
                    st_word = "working"
                else:
                    st_word = raw_st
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
                        "state": st_word,
                        "paused": bool(s.get("paused", False)),
                        "has_brief": sname in open_set,
                        "open_brief_count": open_counts.get(sname, 0),
                        "last_activity_at": s.get("last_active_at"),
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
                slug = self._project_slug_for_session_locked(p)
                sess_proj_map.setdefault(pname, slug)
                species = _species_for_cli(str(p.get("cli") or "claude"), str(p.get("account") or ""))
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
                        "has_brief": pname in open_set,
                        "open_brief_count": open_counts.get(pname, 0),
                        "last_activity_at": p.get("parked_at"),
                        "icon": smeta["icon"],
                        "color": smeta["color"],
                        "link": chat_link,
                        "chat_url": chat_link,
                    }
                )

            def _shape_brief(b: dict[str, Any]) -> dict[str, Any]:
                bsess = str(b.get("session") or "unknown")
                norm_choices, norm_options = _normalize_choices(b.get("choices"), b.get("options"))
                norm_refs = _normalize_refs(b.get("refs"))
                pslug = str(b.get("project_slug") or sess_proj_map.get(bsess) or b.get("project") or "studio-hq")
                return {
                    "id": str(b.get("id") or ""),
                    "session": bsess,
                    "project": str(b.get("project") or pslug),
                    "project_slug": pslug,
                    "kind": _normalize_brief_kind(b.get("kind"), strict=False),
                    "title": str(b.get("title") or ""),
                    "summary": str(b.get("summary") or ""),
                    "po_link": str(b.get("po_link") or ""),
                    "refs": norm_refs,
                    "options": norm_options,
                    "choices": norm_choices,
                    "status": str(b.get("status") or "open"),
                    "created_at": b.get("created_at"),
                    "updated_at": b.get("updated_at"),
                    "resolved_at": b.get("resolved_at"),
                    "answer": str(b.get("answer") or ""),
                    "chosen_option": str(b.get("chosen_option") or ""),
                    "resolution_note": str(b.get("resolution_note") or ""),
                    "resolved_by": str(b.get("resolved_by") or ""),
                    "session_link": f"{home_url}/?session={urllib.parse.quote(bsess, safe='')}",
                }

            out_projects: list[dict[str, Any]] = []
            seen_slugs: set[str] = set()
            for p in self._projects:
                pslug = p["slug"]
                seen_slugs.add(pslug)
                pr = self._project_pauses.get(pslug) or {}
                is_p = bool(pr.get("paused", False))
                out_projects.append(
                    {
                        **p,
                        "paused": is_p,
                        "paused_at": pr.get("paused_at") if is_p else None,
                        "paused_reason": str(pr.get("paused_reason") or "") if is_p else "",
                        "paused_by": str(pr.get("paused_by") or "") if is_p else "",
                    }
                )
            for extra_slug, pr in sorted(self._project_pauses.items()):
                if extra_slug in seen_slugs or not pr.get("paused"):
                    continue
                out_projects.append(
                    {
                        "slug": extra_slug,
                        "title": extra_slug,
                        "folder": extra_slug,
                        "icon": "/apps/demo/studio-hq.svg",
                        "banner": "/apps/demo/studio-hq.svg",
                        "color": "#7aa8ff",
                        "paused": True,
                        "paused_at": pr.get("paused_at"),
                        "paused_reason": str(pr.get("paused_reason") or ""),
                        "paused_by": str(pr.get("paused_by") or ""),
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
                    "webauthn_assert_options": "/api/webauthn/assert/options",
                    "webauthn_assert_verify": "/api/webauthn/assert/verify",
                },
                "updated_at": iso_from_epoch(now),
                "projects": out_projects,
                "sessions": out_sessions,
                "briefs": [_shape_brief(b) for b in open_briefs],
                "recent_resolved_briefs": [_shape_brief(b) for b in recent_resolved],
            }

    def get_session_detail(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            self._sync_live_clock_locked()
            s = self._find_session_locked(name)
            if not s:
                return None
            cname = str(s["name"])
            return {
                "session": copy.deepcopy(s),
                "chat": copy.deepcopy(self._chats.get(cname) or []),
                "terminal_lines": list(self._terminals.get(cname) or []),
            }

    def get_session_peek(self, name: str, lines: int = 80) -> dict[str, Any] | None:
        with self._lock:
            self._sync_live_clock_locked()
            s = self._find_session_locked(name)
            if not s:
                return None
            cname = str(s["name"])
            lim = max(1, min(500, int(lines)))
            term = list(self._terminals.get(cname) or [])[-lim:]
            return {
                "ok": True,
                "name": cname,
                "lines": term,
                "node": s.get("node") or self._state["self_node"],
            }

    # --- Interactive Mutations (All In-Memory) --------------------------------
    def send_message(self, name: str, message: str, *, sender: str = "owner", interrupt: bool = False) -> dict[str, Any]:
        clean_msg = (message or "").strip()
        if not clean_msg:
            raise ValueError("Message cannot be empty")
        with self._lock:
            self._sync_live_clock_locked()
            s = self._find_session_locked(name)
            if not s:
                if self._find_parked_locked(name):
                    raise LookupError(f"Session '{name}' is parked — reopen it before sending messages")
                raise LookupError(f"Live session not found: {name}")
            cname = str(s["name"])
            now = self.now_epoch()
            clean_sender = (sender or "owner").strip() or "owner"
            if is_owner_alias(clean_sender):
                rendered_text = clean_msg
            else:
                rendered_text = f"[Message from {clean_sender}]: {clean_msg}"

            self._chats.setdefault(cname, []).append(
                {
                    "role": "user",
                    "text": rendered_text,
                    "thinking": "",
                    "tool_calls": [],
                    "tools": [],
                    "ts": iso_from_epoch(now),
                }
            )
            term = self._terminals.setdefault(cname, [])
            if interrupt:
                term.append("[turn interrupted]")
            term.append(f"❯ {clean_msg}")
            term.append("⠋ working on message…")
            if len(term) > 300:
                del term[:-300]

            s["pending_question"] = None
            s["stalled"] = False
            s["stalled_idle_min"] = 0
            s["stalled_reason"] = ""
            s["state"] = "working"
            s["last_active_at"] = now
            s["last_output_at"] = now
            # Real fleetd (_session_activity_summary) only reads assistant output —
            # keep last_snippet/activity_summary at the session's own last output until it replies.
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {
                "ok": True,
                "delivered": True,
                "queued": False,
                "to": cname,
                "cli": s.get("cli") or "claude",
                "delivered_via": "demo-memory",
                "delivered_at": iso_from_epoch(now),
                "interrupted": bool(interrupt),
                "node": s.get("node") or self._state["self_node"],
            }

    def post_demo_assistant_reply(self, name: str, text: str | None = None) -> dict[str, Any] | None:
        """Append a contextual simulated assistant reply and transition session back to idle."""
        with self._lock:
            s = self._find_session_locked(name)
            if not s:
                return None
            cname = str(s["name"])
            now = self.now_epoch()
            prev_active = float(s.get("last_active_at") or 0.0)
            if now <= prev_active + 0.5:
                now = prev_active + 1.0
            if not text:
                last_user = ""
                for turn in reversed(self._chats.get(cname) or []):
                    if turn.get("role") == "user":
                        last_user = str(turn.get("text") or "").strip()
                        break
                text = _build_demo_auto_reply(last_user)
            reply_detail = "Updated project view" if (self._film_mode and not self._allow_po_refs) else f"/workspace/{s.get('project')}/src/view.js"
            self._chats.setdefault(cname, []).append(
                {
                    "role": "assistant",
                    "text": text,
                    "thinking": "Applied requested update and verified output cleanly.",
                    "tool_calls": [{"name": "edit_file", "label": "Edit", "detail": reply_detail}],
                    "tools": ["edit_file"],
                    "ts": iso_from_epoch(now),
                }
            )
            self._terminals.setdefault(cname, []).extend([f"● {text}", "❯ "])
            s["state"] = "idle+bg" if (s.get("bg_procs") or []) else "idle"
            s["last_active_at"] = now
            s["last_output_at"] = now
            snip = _trim_at_word(text, 118)
            s["last_snippet"] = snip
            s["activity_summary"] = snip
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {"ok": True, "name": cname, "reply": text}

    def interrupt_session(self, name: str) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            s = self._find_session_locked(name)
            if not s:
                if self._find_parked_locked(name):
                    raise LookupError(f"Session '{name}' is parked — reopen it before sending messages")
                raise LookupError(f"Live session not found: {name}")
            cname = str(s["name"])
            now = self.now_epoch()
            s["state"] = "idle+bg" if (s.get("bg_procs") or []) else "idle"
            s["last_active_at"] = now
            self._terminals.setdefault(cname, []).extend(["[turn interrupted]", "❯ "])
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {"ok": True, "name": cname, "interrupted": True, "node": s.get("node") or self._state["self_node"]}

    def pause_session(self, name: str, paused: bool) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            s = self._find_session_locked(name)
            if not s:
                raise LookupError(f"Session not found: {name}")
            s["paused"] = bool(paused)
            if s["paused"]:
                s["stalled"] = False
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {"ok": True, "name": s["name"], "paused": s["paused"]}

    def park_session(self, name: str, *, handoff_path: str | None = None, force: bool = False, stop_bg: bool = False) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            s = self._find_session_locked(name)
            if not s:
                if self._find_parked_locked(name):
                    raise LookupError(f"Session '{name}' is parked — reopen it before sending messages")
                raise LookupError(f"Live session not found: {name}")
            if not force and s.get("state") in ("working", "busy"):
                raise ValueError(f"Session '{s['name']}' is currently working (pass force=true to park)")
            now = self.now_epoch()
            if stop_bg:
                s["bg_procs"] = []
            self._state["sessions"] = [x for x in self._state["sessions"] if x["name"] != s["name"]]
            strict_paths = self._film_mode and not self._allow_po_refs
            parked_rec = {
                "name": s["name"],
                "cli": s.get("cli") or "claude",
                "account": s.get("account") or s.get("cli") or "claude",
                "role": s.get("role") or "worker",
                "project": s.get("project") or "studio-hq",
                "cwd": "" if strict_paths else (s.get("cwd") or f"/workspace/{s.get('project') or 'studio-hq'}"),
                "model": s.get("model") or "",
                "effort": s.get("effort") or "",
                "capability_tier": s.get("capability_tier"),
                "needs_tags": list(s.get("needs_tags") or []),
                "session_id": s.get("session_id"),
                "handoff_path": "" if strict_paths else (handoff_path or s.get("handoff_path") or f"docs/handoffs/{s['name']}.md"),
                "parked_at": now,
                "state": "parked",
            }
            self._state["parked"].insert(0, parked_rec)
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {"ok": True, "name": s["name"], "parked": True, "session_id": parked_rec["session_id"]}

    def reopen_session(
        self,
        name: str,
        *,
        cli: str | None = None,
        account: str | None = None,
        model: str | None = None,
        effort: str | None = None,
        prompt: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            p = self._find_parked_locked(name)
            if not p:
                raise LookupError(f"Parked session not found: {name}")
            now = self.now_epoch()
            self._state["parked"] = [x for x in self._state["parked"] if x["name"] != p["name"]]
            new_cli = str(cli or p.get("cli") or "claude").lower()
            new_acc = str(account or (p.get("account") if new_cli == p.get("cli") else self._default_account_for_cli_locked(new_cli)))
            reopened = self._materialize_session(
                {
                    "name": p["name"],
                    "cli": new_cli,
                    "account": new_acc,
                    "role": p.get("role") or "worker",
                    "project": p.get("project") or "studio-hq",
                    "cwd": "" if (self._film_mode and not self._allow_po_refs) else (p.get("cwd") or f"/workspace/{p.get('project') or 'studio-hq'}"),
                    "model": model if model is not None else (p.get("model") or ""),
                    "effort": effort if effort is not None else (p.get("effort") or ""),
                    "needs_tags": list(p.get("needs_tags") or []),
                    "session_id": p.get("session_id"),
                    "handoff_path": p.get("handoff_path"),
                    "state": "working" if prompt else "idle",
                    "last_snippet": (prompt[:118] if prompt else f"Reopened on {new_cli} ({new_acc})"),
                    "started_at": now,
                    "last_active_at": now,
                    "last_output_at": now,
                }
            )
            self._state["sessions"].insert(0, reopened)
            if prompt:
                self._chats.setdefault(reopened["name"], []).append(
                    {"role": "user", "text": prompt, "thinking": "", "tool_calls": [], "tools": [], "ts": iso_from_epoch(now)}
                )
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {
                "ok": True,
                "name": reopened["name"],
                "resumed": True,
                "cli": new_cli,
                "account": new_acc,
                "session": copy.deepcopy(reopened),
            }

    def _default_account_for_cli_locked(self, cli: str) -> str:
        c = (cli or "claude").lower()
        for a in self._state["accounts"]:
            if str(a.get("cli") or "").lower() == c and a.get("enabled", True) and a.get("logged_in", True):
                return str(a["id"])
        return c

    def stop_bg_procs(self, name: str, pids: list[int] | None = None) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            s = self._find_session_locked(name)
            if not s:
                raise LookupError(f"Session not found: {name}")
            cur = list(s.get("bg_procs") or [])
            if pids:
                pid_set = {int(x) for x in pids}
                stopped = [p for p in cur if int(p.get("pid") or 0) in pid_set]
                kept = [p for p in cur if int(p.get("pid") or 0) not in pid_set]
            else:
                stopped = cur
                kept = []
            s["bg_procs"] = kept
            if not kept and s.get("state") == "idle+bg":
                s["state"] = "idle"
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {"ok": True, "name": s["name"], "stopped": stopped}

    def set_session_tags(self, name: str, needs_tags: list[str], *, migrate_if_needed: bool = False) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            s = self._find_session_locked(name)
            if not s:
                raise LookupError(f"Session not found: {name}")
            clean = [str(t).strip() for t in needs_tags if str(t).strip()]
            s["needs_tags"] = clean
            migrated = False
            b_acc = self._state.get("browser_account")
            if migrate_if_needed and "needs:chrome-ext" in [t.lower() for t in clean] and s.get("cli") == "claude" and b_acc and s.get("account") != b_acc:
                s["account"] = b_acc
                migrated = True
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {
                "ok": True,
                "name": s["name"],
                "needs_tags": clean,
                "migrated": migrated,
                "deferred": False,
                "browser_account": b_acc,
            }

    def spawn_session(
        self,
        *,
        name: str,
        cli: str = "claude",
        account: str | None = None,
        cwd: str = "",
        role: str = "worker",
        prompt: str = "",
        model: str | None = None,
        effort: str | None = None,
        migrate_from: str | None = None,
        needs_tags: list[str] | None = None,
        node: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            now = self.now_epoch()
            clean_name = (name or migrate_from or "").strip()
            if not clean_name:
                raise ValueError("Session name is required")
            # Validate paths don't leak real /Users/
            clean_cwd = (cwd or "").strip()
            strict_paths = self._film_mode and not self._allow_po_refs
            if strict_paths:
                clean_cwd = ""
            elif _USERS_PATH_RE.search(clean_cwd):
                clean_cwd = f"/workspace/{clean_name}"

            if migrate_from:
                existing = self._find_session_locked(migrate_from)
                if not existing:
                    raise LookupError(f"Session to migrate not found: {migrate_from}")
                old_cli = existing.get("cli")
                new_cli = str(cli or old_cli or "claude").lower()
                new_acc = str(account or self._default_account_for_cli_locked(new_cli))
                existing["cli"] = new_cli
                existing["account"] = new_acc
                if model is not None:
                    existing["model"] = model
                if effort is not None:
                    existing["effort"] = effort
                existing["state"] = "working"
                existing["stalled"] = False
                existing["last_active_at"] = now
                existing["last_output_at"] = now
                existing["last_snippet"] = (prompt[:118] if prompt else f"Migrated from {old_cli} to {new_cli}")
                self._chats.setdefault(existing["name"], []).append(
                    {
                        "role": "assistant",
                        "text": f"Migrated from {old_cli} to {new_cli} ({new_acc}) with handoff loaded.",
                        "thinking": "",
                        "tool_calls": [],
                        "tools": [],
                        "ts": iso_from_epoch(now),
                    }
                )
                self._refresh_derived_locked(self.current_t())
                self._seq += 1
                return {"ok": True, "name": existing["name"], "launch_mode": "demo-migrate", "session": copy.deepcopy(existing)}

            if self._find_session_locked(clean_name):
                raise ValueError(f"Session name '{clean_name}' is already live")

            new_cli = str(cli or "claude").lower()
            new_acc = str(account or self._default_account_for_cli_locked(new_cli))
            proj_guess = Path(clean_cwd).name if clean_cwd else (self._projects[0]["slug"] if self._projects else "studio-hq")
            if proj_guess not in self._project_catalog:
                for slug in self._project_catalog:
                    if clean_name.lower().startswith(slug) or slug in clean_cwd.lower():
                        proj_guess = slug
                        break
            ns = self._materialize_session(
                {
                    "name": clean_name,
                    "cli": new_cli,
                    "account": new_acc,
                    "role": role or "worker",
                    "project": proj_guess,
                    "cwd": "" if strict_paths else (clean_cwd or f"/workspace/{proj_guess}"),
                    "model": model or "",
                    "effort": effort or "",
                    "needs_tags": list(needs_tags or []),
                    "node": node or self._state["self_node"],
                    "state": "working" if prompt else "idle",
                    "last_snippet": (prompt[:118] if prompt else f"Launched {clean_name}"),
                    "started_at": now,
                    "last_active_at": now,
                    "last_output_at": now,
                }
            )
            self._state["sessions"].insert(0, ns)
            if prompt:
                self._chats[clean_name] = [
                    {"role": "user", "text": prompt, "thinking": "", "tool_calls": [], "tools": [], "ts": iso_from_epoch(now)},
                ]
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {"ok": True, "name": clean_name, "launch_mode": "demo", "session": copy.deepcopy(ns)}

    # --- Briefs ---------------------------------------------------------------
    def list_briefs(
        self,
        *,
        status: str | None = None,
        project: str | None = None,
        session: str | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            self._sync_live_clock_locked()
            items = [copy.deepcopy(b) for b in self._state["briefs"]]
            if status and status.lower() != "all":
                want_st = status.strip().lower()
                items = [b for b in items if str(b.get("status") or "").lower() == want_st]
            if project:
                want_p = project.strip().lower()
                items = [
                    b
                    for b in items
                    if str(b.get("project") or "").lower() == want_p
                    or str(b.get("project_slug") or "").lower() == want_p
                ]
            if session:
                want_s = session.strip().lower()
                items = [b for b in items if str(b.get("session") or "").lower() == want_s]
            if kind:
                want_k = kind.strip().lower()
                items = [b for b in items if str(b.get("kind") or "question").lower() == want_k]
            items.sort(key=lambda b: float(b.get("updated_at") or b.get("created_at") or 0.0), reverse=True)
            return items

    def post_brief(
        self,
        *,
        session: str,
        title: str,
        summary: str,
        po_link: str | None = None,
        project: str | None = None,
        options: list[str] | None = None,
        choices: list[Any] | None = None,
        refs: list[str] | None = None,
        kind: str | None = None,
        passkey_required: bool = False,
        replace_previous: bool = True,
    ) -> dict[str, Any]:
        clean_session = (session or "").strip() or "unknown"
        clean_title = (title or "").strip()
        clean_summary = (summary or "").strip()
        if not clean_title:
            raise ValueError("Brief title is required")
        if not clean_summary:
            raise ValueError("Brief summary is required")
        clean_kind = _normalize_brief_kind(kind, strict=True)
        norm_choices, norm_options = _normalize_choices(choices, options)
        norm_refs = _normalize_refs(refs)

        with self._lock:
            self._sync_live_clock_locked()
            now = self.now_epoch()
            sess = self._find_session_locked(clean_session)
            pslug = (project or "").strip().lower()
            if not pslug and sess:
                pslug = self._project_slug_for_session_locked(sess)
            if not pslug and norm_refs:
                m = _PO_URI_RE.match(norm_refs[0])
                if m and m.group(1):
                    pslug = m.group(1).lower()
            if not pslug:
                pslug = self._projects[0]["slug"] if self._projects else "studio-hq"

            po_hint = po_link if (po_link and str(po_link).strip()) else (norm_refs[0] if norm_refs else "")
            entry = {
                "id": f"brief-{uuid.uuid4().hex[:8]}",
                "session": clean_session,
                "project": (project or pslug).strip(),
                "project_slug": pslug,
                "kind": clean_kind,
                "passkey_required": bool(passkey_required),
                "title": clean_title,
                "summary": clean_summary,
                "po_link": _normalize_po_link(po_hint, clean_summary),
                "refs": norm_refs,
                "options": norm_options,
                "choices": norm_choices,
                "status": "open",
                "created_at": now,
                "updated_at": now,
                "resolved_at": None,
                "answer": "",
                "chosen_option": "",
                "resolution_note": "",
                "resolved_by": "",
            }
            if replace_previous and clean_session != "unknown":
                for b in self._state["briefs"]:
                    if b.get("session") == clean_session and b.get("status") == "open":
                        b["status"] = "superseded"
                        b["updated_at"] = now
            self._state["briefs"].insert(0, entry)
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return copy.deepcopy(entry)

    def resolve_brief(
        self,
        brief_id: str,
        *,
        answer: str = "",
        chosen_option: str = "",
        resolution_note: str = "",
        resolved_by: str = "owner",
        sender: str = "owner",
        deliver: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            self._sync_live_clock_locked()
            existing = next((b for b in self._state["briefs"] if b.get("id") == brief_id), None)
            if existing is None:
                return 404, {"error": f"Brief not found: {brief_id}"}
            if existing.get("status") == "resolved":
                return 409, {
                    "ok": False,
                    "already_resolved": True,
                    "error": "Brief already resolved",
                    "brief": copy.deepcopy(existing),
                }

            clean_answer = (answer or "").strip()
            clean_option = (chosen_option or "").strip()
            clean_note = (resolution_note or "").strip()
            if clean_option and clean_answer and clean_answer.lower() != clean_option.lower():
                outgoing = f"{clean_option} — {clean_answer}"
            else:
                outgoing = clean_answer or clean_option
            if not clean_note:
                clean_note = outgoing

            delivered = False
            delivery_error: str | None = None
            target_sess = str(existing.get("session") or "")
            if deliver and outgoing and target_sess and target_sess != "unknown":
                live_s = self._find_session_locked(target_sess)
                if live_s:
                    msg_text = format_brief_answer_message(existing, outgoing)
                    self.send_message(target_sess, msg_text, sender=sender, interrupt=False)
                    delivered = True
                else:
                    parked_s = self._find_parked_locked(target_sess)
                    delivery_error = (
                        f"Session '{target_sess}' is parked"
                        if parked_s
                        else f"Live session not found: {target_sess}"
                    )

            now = self.now_epoch()
            existing["status"] = "resolved"
            existing["force_open"] = False
            existing["resolved_at"] = now
            existing["updated_at"] = now
            if clean_answer:
                existing["answer"] = clean_answer
            if clean_option:
                existing["chosen_option"] = clean_option
            if clean_note:
                existing["resolution_note"] = clean_note
            clean_rb = str(resolved_by or "").strip()
            if is_owner_alias(clean_rb):
                clean_rb = "owner"
            existing["resolved_by"] = clean_rb
            self._refresh_derived_locked(self.current_t())
            self._seq += 1

            out: dict[str, Any] = {"ok": True, "brief": copy.deepcopy(existing), "delivered": delivered}
            if delivery_error:
                out["delivery_error"] = delivery_error
            return 200, out

    def reopen_brief(self, brief_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock:
            self._sync_live_clock_locked()
            existing = next((b for b in self._state["briefs"] if b.get("id") == brief_id), None)
            if existing is None:
                return 404, {"error": f"Brief not found: {brief_id}"}
            now = self.now_epoch()
            existing["status"] = "open"
            existing["force_open"] = True
            existing["reopened_at"] = now
            existing["updated_at"] = now
            existing["superseded_at"] = None
            existing["superseded_reason"] = ""
            existing["resolved_at"] = None
            existing["resolution_note"] = ""
            existing["answer"] = ""
            existing["chosen_option"] = ""
            existing["resolved_by"] = ""
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return 200, {"ok": True, "brief": copy.deepcopy(existing)}

    # --- Project Pauses -------------------------------------------------------
    def get_project_pauses(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._project_pauses)

    def set_project_pause(self, slug: str, paused: bool, *, reason: str = "", by: str = "") -> dict[str, Any]:
        clean = (slug or "").strip().lower().replace("_", "-")
        if not clean or not _SLUG_RE.fullmatch(clean):
            raise ValueError(f"Invalid project slug: {slug}")
        with self._lock:
            now = self.now_epoch()
            if paused:
                rec = {
                    "paused": True,
                    "paused_at": now,
                    "paused_reason": (reason or "").strip(),
                    "paused_by": (by or "owner").strip(),
                }
                self._project_pauses[clean] = rec
            else:
                self._project_pauses.pop(clean, None)
                rec = {"paused": False, "paused_at": None, "paused_reason": "", "paused_by": ""}
            self._seq += 1
            return {"slug": clean, **rec}

    # --- Proposals ------------------------------------------------------------
    def _approve_proposal_locked(
        self,
        pid: str,
        *,
        overrides: dict[str, Any] | None,
        at_epoch: float,
    ) -> dict[str, Any]:
        prop = next((p for p in self._state["proposals"] if p.get("id") == pid), None)
        if not prop:
            raise LookupError(f"Proposal not found: {pid}")
        if prop.get("status") != "pending":
            raise ValueError(f"Proposal {pid} is already {prop.get('status')}")
        ov = overrides or {}
        spawned_names: list[str] = []
        errors: list[str] = []
        for idx, item in enumerate(prop.get("items") or []):
            if not isinstance(item, dict):
                continue
            item_ov = ov.get(str(idx)) or ov.get(str(item.get("name") or "")) or {}
            if not isinstance(item_ov, dict):
                item_ov = {}
            try:
                res = self.spawn_session(
                    name=str(item_ov.get("name") or item.get("name") or f"worker-{idx}"),
                    cli=str(item_ov.get("cli") or item.get("cli") or "claude"),
                    account=item_ov.get("account") or item.get("account"),
                    cwd=str(item_ov.get("cwd") or item.get("cwd") or ""),
                    role=str(item_ov.get("role") or item.get("role") or "worker"),
                    prompt=str(item_ov.get("prompt") or item.get("prompt") or ""),
                    model=item_ov.get("model") or item.get("model"),
                )
                spawned_names.append(str(res["name"]))
            except Exception as e:
                errors.append(str(e))
        prop["status"] = "approved"
        prop["decided_at"] = at_epoch
        prop["spawned"] = spawned_names
        prop["errors"] = errors
        self._refresh_derived_locked(self.current_t())
        self._seq += 1
        return {"ok": len(errors) == 0, "proposal": copy.deepcopy(prop), "spawned": spawned_names, "errors": errors}

    def approve_proposal(self, pid: str, *, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            return self._approve_proposal_locked(pid, overrides=overrides, at_epoch=self.now_epoch())

    def reject_proposal(self, pid: str, *, reason: str = "") -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            prop = next((p for p in self._state["proposals"] if p.get("id") == pid), None)
            if not prop:
                raise LookupError(f"Proposal not found: {pid}")
            prop["status"] = "rejected"
            prop["decided_at"] = self.now_epoch()
            if reason:
                prop["reject_reason"] = reason
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {"ok": True, "proposal": copy.deepcopy(prop)}

    # --- Vault (Simulated Face ID) --------------------------------------------
    def get_vault(self) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            return copy.deepcopy(self._state["vault"])

    def vault_challenge(self, vid: str, *, action: str) -> tuple[int, dict[str, Any]]:
        act = (action or "").strip().lower()
        if act not in ("approve", "deny"):
            return 400, {"ok": False, "error": "action must be 'approve' or 'deny'"}
        with self._lock:
            self._sync_live_clock_locked()
            ap = next((a for a in (self._state["vault"].get("approvals") or []) if a.get("id") == vid), None)
            if not ap:
                return 404, {"ok": False, "error": f"Pending Vault approval not found: {vid}"}
            if act == "approve" and ap.get("phoneOK") is False:
                return 403, {"ok": False, "mac_only": True, "error": "Use the Vault menu on the Mac"}
            summary = str(ap.get("summary") or "")
            summary_sha = hashlib.sha256(summary.encode("utf-8")).hexdigest()
            nonce = secrets.token_urlsafe(16)
            chal = _compute_vault_challenge(vid, summary_sha, nonce, act)
            expires = self.now_epoch() + 120.0
            ch = {
                "id": vid,
                "action": act,
                "kind": ap.get("kind") or "approval",
                "requestedBy": ap.get("requestedBy") or "agent",
                "phoneOK": bool(ap.get("phoneOK", True)),
                "summary": summary,
                "summarySha256": summary_sha,
                "nonce": nonce,
                "challenge": chal,
                "rpId": "localhost",
                "credentialIds": [p["id"] for p in (self._state["security"].get("passkeys") or []) if p.get("id")],
                "expiresAt": expires,
                "simulated": True,
            }
            self._pending_challenges[f"{vid}:{act}:{nonce}"] = ch
            return 200, {"ok": True, "challenge": ch}

    def _decide_vault_approval_locked(
        self,
        vid: str,
        *,
        status: str,
        decided_by: str,
        result_text: str,
        at_epoch: float,
        set_outcome_banner: bool = False,
    ) -> dict[str, Any]:
        v = self._state["vault"]
        approvals = v.get("approvals") or []
        ap = next((a for a in approvals if a.get("id") == vid), None)
        if not ap:
            raise LookupError(f"Pending Vault approval not found: {vid}")
        v["approvals"] = [a for a in approvals if a.get("id") != vid]
        decided = copy.deepcopy(ap)
        decided["status"] = status
        decided["decidedAt"] = iso_from_epoch(at_epoch)
        decided["decidedBy"] = decided_by
        decided["result"] = result_text
        v["history"].insert(0, decided)

        # Side effects for unfreeze / agent-mode approvals
        if status == "done":
            kind_low = str(ap.get("kind") or "").lower()
            if kind_low == "unfreeze":
                v["frozen"] = False
                v["frozen_info"] = None
            elif str(ap.get("summary") or "").strip().startswith("AGENT MODE ON"):
                v["agent_mode"]["on"] = True

        if set_outcome_banner:
            self._vault_last_outcome = {
                "id": vid,
                "status": status,
                "carriedOut": status == "done",
                "message": result_text,
                "summary": decided.get("summary") or "",
                "decidedBy": decided_by,
                "kind": decided.get("kind") or "Vault",
                "at": int(at_epoch * 1000),
            }

        # Notify requesting session chat if live
        req_by = str(ap.get("requestedBy") or "").strip()
        if req_by:
            s = self._find_session_locked(req_by)
            if s:
                verb = "approved" if status == "done" else status
                line = f"{vid} {verb} by {decided_by}: {str(ap.get('summary') or '').splitlines()[0]}"
                self._chats.setdefault(s["name"], []).append(
                    {
                        "role": "user",
                        "text": f"[Message from vault]: {line}",
                        "thinking": "",
                        "tool_calls": [],
                        "tools": [],
                        "ts": iso_from_epoch(at_epoch),
                    }
                )
        self._refresh_derived_locked(self.current_t())
        self._seq += 1
        return {
            "ok": True,
            "decided": True,
            "status": status,
            "carried_out": status == "done",
            "exit_code": 0,
            "queued": False,
            "message": result_text,
            "approval": copy.deepcopy(decided),
            "vault": copy.deepcopy(v),
        }

    def vault_approve(self, vid: str, *, proof: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            ap = next((a for a in (self._state["vault"].get("approvals") or []) if a.get("id") == vid), None)
            if not ap:
                raise LookupError(f"Pending Vault approval not found: {vid}")
            if ap.get("phoneOK") is False:
                raise ValueError("Use the Vault menu on the Mac")
            if proof is not None:
                if str(proof.get("action") or "").lower() != "approve":
                    raise ValueError("Proof action must be 'approve'")
                nonce = str(proof.get("nonce") or "")
                key = f"{vid}:approve:{nonce}"
                if nonce and key in self._pending_challenges:
                    self._pending_challenges.pop(key, None)
            res_msg = str(ap.get("approve_result") or f"Approved from iPhone (Face ID) — {ap.get('kind') or 'request'} completed.")
            return self._decide_vault_approval_locked(
                vid,
                status="done",
                decided_by="owner (iPhone, Face ID)",
                result_text=res_msg,
                at_epoch=self.now_epoch(),
                set_outcome_banner=False,
            )

    def vault_deny(self, vid: str, *, proof: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            if proof is not None and str(proof.get("action") or "").lower() != "deny":
                raise ValueError("Proof action must be 'deny'")
            return self._decide_vault_approval_locked(
                vid,
                status="denied",
                decided_by="owner (iPhone, Face ID)",
                result_text="Denied from iPhone (Face ID).",
                at_epoch=self.now_epoch(),
                set_outcome_banner=False,
            )

    def _vault_freeze_locked(
        self,
        *,
        reason: str | None,
        at_epoch: float,
        by: str = "Fleet Deck",
        add_alert: bool = False,
    ) -> dict[str, Any]:
        v = self._state["vault"]
        v["frozen"] = True
        v["frozen_info"] = {
            "by": by,
            "at": iso_from_epoch(at_epoch),
            "reason": (reason or "Vault is FROZEN: every session's requests are refused and agent mode is off. Background jobs the owner approved keep running. Only the owner unfreezes it (vault unfreeze, then Face ID or Touch ID).").strip(),
        }
        if isinstance(v.get("policy"), dict):
            v["policy"]["frozen"] = {"at": iso_from_epoch(at_epoch), "by": by}
        if isinstance(v.get("agent_mode"), dict):
            v["agent_mode"]["on"] = False
            v["agent_mode"]["changedBy"] = by
            v["agent_mode"]["changedAt"] = iso_from_epoch(at_epoch)
        if isinstance(v.get("policy"), dict) and isinstance(v["policy"].get("agentMode"), dict):
            v["policy"]["agentMode"]["on"] = False
        if add_alert:
            v.setdefault("alerts", []).append(
                {
                    "id": "al-2e5b9b4bf3",
                    "at": iso_from_epoch(at_epoch),
                    "text": "Vault FROZEN by Fleet Deck. Every session's requests are refused until you unfreeze it.",
                }
            )
        self._refresh_derived_locked(self.current_t())
        self._seq += 1
        return {
            "ok": True,
            "message": "Vault is FROZEN: every session's requests are refused and agent mode is off. Background jobs the owner approved keep running. Only the owner unfreezes it (vault unfreeze, then Face ID or Touch ID).",
            "vault": copy.deepcopy(v),
        }

    def vault_freeze(self, *, reason: str | None = None) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            return self._vault_freeze_locked(reason=reason, at_epoch=self.now_epoch(), add_alert=True)

    def vault_unfreeze(self) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            v = self._state["vault"]
            if not v.get("frozen"):
                return {"ok": True, "queued": False, "pending": None, "message": "Vault is not frozen.", "vault": copy.deepcopy(v)}
            existing = next((a for a in (v.get("approvals") or []) if str(a.get("kind") or "").lower() == "unfreeze"), None)
            if existing:
                aid = str(existing["id"])
            else:
                aid = f"ap-unfreeze-{uuid.uuid4().hex[:6]}"
                v["approvals"].insert(
                    0,
                    {
                        "id": aid,
                        "kind": "unfreeze",
                        "requestedBy": "Fleet Deck",
                        "createdAt": iso_from_epoch(self.now_epoch()),
                        "decidedAt": None,
                        "decidedBy": "",
                        "status": "pending",
                        "summary": "Unfreeze Vault (frozen by Fleet Deck, Fri 18 Dec at 3:34 AM). Agent mode stays off until you turn it on again.",
                        "details": [{"op": "unfreeze", "frozenBy": "Fleet Deck"}],
                        "result": "",
                        "approve_result": "Vault is unfrozen. Agent mode stays off until the owner turns it on.",
                        "phoneOK": True,
                        "delegable": False,
                    },
                )
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {
                "ok": True,
                "queued": True,
                "pending": aid,
                "approval_id": aid,
                "message": f"Waiting for the owner to approve ({aid}): Unfreeze Vault (frozen by Fleet Deck, Fri 18 Dec at 3:34 AM). Agent mode stays off until you turn it on again.",
                "vault": copy.deepcopy(v),
            }

    def vault_agent_mode_off(self) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            v = self._state["vault"]
            if isinstance(v.get("agent_mode"), dict):
                v["agent_mode"]["on"] = False
                v["agent_mode"]["changedBy"] = "Fleet Deck"
                v["agent_mode"]["changedAt"] = iso_from_epoch(self.now_epoch())
            if isinstance(v.get("policy"), dict) and isinstance(v["policy"].get("agentMode"), dict):
                v["policy"]["agentMode"]["on"] = False
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {
                "ok": True,
                "message": "Agent mode is OFF. Only the owner can turn it back on (vault agent-mode on, then Face ID or Touch ID).",
                "vault": copy.deepcopy(v),
            }

    def vault_agent_mode_on(self) -> dict[str, Any]:
        """Mirror `vault agent-mode on` (no args): queue a Face ID approval using last delegates & cap."""
        with self._lock:
            self._sync_live_clock_locked()
            v = self._state["vault"]
            am = v.get("agent_mode") if isinstance(v.get("agent_mode"), dict) else {}
            if am.get("on"):
                return {"ok": True, "queued": False, "pending": None, "message": "Agent mode is already ON.", "vault": copy.deepcopy(v)}
            existing = next(
                (a for a in (v.get("approvals") or []) if str(a.get("summary") or "").strip().startswith("AGENT MODE ON")),
                None,
            )
            if existing:
                aid = str(existing["id"])
            else:
                aid = f"ap-agent-mode-{uuid.uuid4().hex[:6]}"
                dels = am.get("delegates") if isinstance(am.get("delegates"), dict) and am.get("delegates") else {"atlas-lead": ["demo"]}
                cap = int(am.get("capPerHour") or 12)
                scope_lines = []
                for dk in sorted(str(k) for k in dels.keys()):
                    dv = dels.get(dk)
                    if isinstance(dv, list) and dv:
                        sc = ", ".join(f"{p}/*" for p in dv)
                    else:
                        sc = "demo/*"
                    scope_lines.append(f"• {dk}: {sc} only")
                scope_block = "\n".join(scope_lines)
                summary_txt = (
                    "AGENT MODE ON: these sessions may approve on your behalf, without asking you:\n"
                    f"{scope_block}\n"
                    "They may decide: lending keys to sessions (also with no end) and taking them back; commands, web calls and pushes with keys; Fleet's background jobs (com.imaginativeprompting.*); lifting a do-not-push.\n"
                    "Never: Vault builds, passkeys, agent mode itself, unfreezing, deleting keys, who directs a project, copying or viewing a key. Requests from outside Fleet still come to you.\n"
                    f"At most {cap} an hour, then they come to you. Each one is logged and in your daily digest.\n"
                    "Anyone can switch it off or freeze Vault. Only you turn it back on."
                )
                v["approvals"].insert(
                    0,
                    {
                        "id": aid,
                        "kind": "policy",
                        "requestedBy": "Fleet Deck",
                        "createdAt": iso_from_epoch(self.now_epoch()),
                        "decidedAt": None,
                        "decidedBy": "",
                        "status": "pending",
                        "summary": summary_txt,
                        "details": [{"op": "agent-mode-on", "delegates": copy.deepcopy(dels), "capPerHour": cap}],
                        "result": "",
                        "approve_result": f"Agent mode is ON:\n{scope_block}\nCap: {cap} delegate approvals an hour.",
                        "phoneOK": True,
                        "delegable": False,
                    },
                )
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {
                "ok": True,
                "queued": True,
                "pending": aid,
                "approval_id": aid,
                "message": "Agent mode approval queued.",
                "vault": copy.deepcopy(v),
            }

    def onetap_pending(self) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            now = self.now_epoch()
            reqs: list[dict[str, Any]] = []
            primary_ot_active = bool(isinstance(self._onetap, dict) and self._onetap.get("active"))
            if primary_ot_active:
                ot = self._onetap
                frame_img = (
                    "/apps/demo/onetap-frame-verified.svg"
                    if ot.get("verified")
                    else (
                        "/apps/demo/onetap-frame-moved.svg"
                        if (ot.get("moved") or ot.get("refused"))
                        else ("/apps/demo/onetap-frame-tapped.svg" if ot.get("tapped") else "/apps/demo/onetap-frame-idle.svg")
                    )
                )
                reqs.append(
                    {
                        "id": str(ot.get("id") or "tap-film-01"),
                        "who": str(ot.get("session") or "browser"),
                        "why": str(ot.get("why") or ot.get("title") or "A page needs your tap"),
                        "expires": float(ot.get("expires_at") or (now + 180.0)),
                        "taps": 1 if ot.get("tapped") else 0,
                        "unlocked": bool(ot.get("unlocked", True)),
                        "image_url": frame_img,
                    }
                )
            seen_ids = {r["id"] for r in reqs}
            for ex in self._extra_tap_requests:
                ex_id = str(ex.get("id") or "")
                if not ex_id or ex_id in seen_ids or ex_id in self._done_extra_tap_ids:
                    continue
                if not primary_ot_active and not ex.get("always_active"):
                    continue
                seen_ids.add(ex_id)
                ttl_ex = float(ex.get("ttl_sec", 180.0))
                reqs.append(
                    {
                        "id": ex_id,
                        "who": str(ex.get("who") or ex.get("session") or "browser"),
                        "why": str(ex.get("why") or ex.get("title") or "A page needs your tap"),
                        "expires": float(ex.get("expires") or (now + ttl_ex)),
                        "taps": int(ex.get("taps") or 0),
                        "unlocked": bool(ex.get("unlocked", False)),
                        "image_url": str(ex.get("image_url") or "/apps/demo/onetap-frame-idle.svg"),
                    }
                )
            return {
                "available": True,
                "count": len(reqs),
                "next": reqs[0] if reqs else None,
                "requests": reqs,
            }

    def onetap_action(self, action: str, data: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        act = (action or "").strip().lower()
        if act == "pending":
            pend = self.onetap_pending()
            return 200, {"ok": True, **pend}
        with self._lock:
            self._sync_live_clock_locked()
            now = self.now_epoch()
            primary_id = str(self._onetap.get("id") or "tap-film-01") if isinstance(self._onetap, dict) and self._onetap.get("active") else ""
            req_id = str(data.get("id") or primary_id or "tap-film-01")
            if primary_id and req_id == primary_id:
                ot = self._onetap
                assert ot is not None
            else:
                ex_match = next(
                    (
                        ex
                        for ex in self._extra_tap_requests
                        if str(ex.get("id") or "") == req_id and req_id not in self._done_extra_tap_ids
                    ),
                    None,
                )
                if ex_match is None:
                    return 410, {"error": "No active One Tap request"}
                if act in ("open", "frame"):
                    ttl_ex = float(ex_match.get("ttl_sec", 180.0))
                    demo_exp = float(ex_match.get("expires") or (now + ttl_ex))
                    rem_sec = max(5.0, min(180.0, demo_exp - now))
                    live_exp = round(time.time() + rem_sec, 3)
                    ex_match["unlocked"] = True
                    frame_prefix = "frame-" if (self._film_mode and not self._allow_po_refs) else "demo-frame-"
                    return 200, {
                        "ok": True,
                        "unlocked": True,
                        "id": req_id,
                        "who": str(ex_match.get("who") or ex_match.get("session") or "browser"),
                        "why": str(ex_match.get("why") or ex_match.get("title") or "A page needs your tap"),
                        "expires": live_exp,
                        "demo_expires": demo_exp,
                        "remaining_sec": round(rem_sec, 1),
                        "taps": int(ex_match.get("taps") or 0),
                        "frame": f"{frame_prefix}{self._seq}",
                        "image_url": str(ex_match.get("image_url") or "/apps/demo/onetap-frame-idle.svg"),
                    }
                if act == "input":
                    ex_match["taps"] = int(ex_match.get("taps") or 0) + 1
                    ex_match["image_url"] = "/apps/demo/onetap-frame-verified.svg"
                    self._seq += 1
                    return 200, {
                        "ok": True,
                        "id": req_id,
                        "taps": ex_match["taps"],
                        "verified": True,
                        "image_url": "/apps/demo/onetap-frame-verified.svg",
                    }
                if act == "done":
                    self._done_extra_tap_ids.add(req_id)
                    self._seq += 1
                    return 200, {"ok": True, "id": req_id, "done": True}
                return 404, {"error": f"Unknown One Tap action: {act}"}
            if act in ("open", "frame"):
                if ot.get("verified"):
                    frame_img = "/apps/demo/onetap-frame-verified.svg"
                elif ot.get("moved") or ot.get("refused"):
                    frame_img = "/apps/demo/onetap-frame-moved.svg"
                elif ot.get("tapped"):
                    frame_img = "/apps/demo/onetap-frame-tapped.svg"
                else:
                    frame_img = "/apps/demo/onetap-frame-idle.svg"
                demo_exp = float(ot.get("expires_at") or (now + 180.0))
                rem_sec = max(5.0, min(180.0, demo_exp - now))
                # Return a real-time expiry so server.py's unlock cookie (`min(resp.expires, time.time() + 180)`)
                # stays valid for interactive clicks while `demo_expires` preserves deterministic fixture time.
                live_exp = round(time.time() + rem_sec, 3)
                frame_prefix = "frame-" if (self._film_mode and not self._allow_po_refs) else "demo-frame-"
                return 200, {
                    "ok": True,
                    "unlocked": True,
                    "id": req_id,
                    "who": str(ot.get("session") or "browser"),
                    "why": str(ot.get("why") or ot.get("title") or "A page needs your tap"),
                    "expires": live_exp,
                    "demo_expires": demo_exp,
                    "remaining_sec": round(rem_sec, 1),
                    "taps": 1 if ot.get("tapped") else 0,
                    "frame": f"{frame_prefix}{self._seq}",
                    "image_url": frame_img,
                }
            if act == "input":
                x = float(data.get("x", 0.36))
                y = float(data.get("y", 0.54))
                ot["tap_point"] = {"x": x, "y": y}
                ot["tapped"] = True
                ot["tapped_at"] = now
                ot["verified"] = True
                ot["verified_at"] = now
                self._refresh_derived_locked(self.current_t())
                self._seq += 1
                return 200, {
                    "ok": True,
                    "id": req_id,
                    "taps": 1,
                    "verified": True,
                    "image_url": "/apps/demo/onetap-frame-verified.svg",
                }
            if act == "done":
                ot["active"] = False
                ot["done"] = True
                ot["done_at"] = now
                self._tap_cards = []
                self._refresh_derived_locked(self.current_t())
                self._seq += 1
                return 200, {"ok": True, "id": req_id, "done": True}
            return 404, {"error": f"Unknown One Tap action: {act}"}

    def onetap_tap(self, x: float, y: float) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            if not isinstance(self._onetap, dict) or not self._onetap.get("active"):
                return {"ok": False, "error": "No active One Tap session"}
            now = self.now_epoch()
            self._onetap["tap_point"] = {"x": float(x), "y": float(y)}
            self._onetap["tapped"] = True
            self._onetap["tapped_at"] = now
            self._onetap["verified"] = True
            self._onetap["verified_at"] = now
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {"ok": True, "onetap": copy.deepcopy(self._onetap)}

    def onetap_done(self) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            if isinstance(self._onetap, dict):
                self._onetap["active"] = False
                self._onetap["done"] = True
                self._onetap["done_at"] = self.now_epoch()
            self._tap_cards = []
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {"ok": True, "onetap": copy.deepcopy(self._onetap)}

    def device_deny(self, stable_id: str) -> dict[str, Any]:
        with self._lock:
            td = self._state["security"]["trusted_devices"]
            before = len(td.get("pending") or [])
            td["pending"] = [d for d in (td.get("pending") or []) if d.get("stable_id") != stable_id]
            if self._blocked_device_card and self._blocked_device_card.get("device_id") == stable_id:
                self._blocked_device_card = None
            self._face_id_sheet = None
            self._seq += 1
            return {"ok": True, "denied": len(td["pending"]) < before, "stable_id": stable_id}

    # --- Accounts, Browser, Settings, Security (All In-Memory) ----------------
    def toggle_account(self, aid: str, enabled: bool) -> dict[str, Any]:
        with self._lock:
            acc = next((a for a in self._state["accounts"] if a.get("id") == aid), None)
            if not acc:
                raise LookupError(f"Unknown account: {aid}")
            acc["enabled"] = bool(enabled)
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return copy.deepcopy(acc)

    def set_browser_account(self, account_id: str | None) -> dict[str, Any]:
        with self._lock:
            target = (str(account_id).strip() if account_id else "") or None
            if target:
                acc = next((a for a in self._state["accounts"] if a.get("id") == target), None)
                if not acc:
                    raise ValueError(f"Unknown account: {target}")
                if acc.get("cli") != "claude":
                    raise ValueError("Browser account must be a Claude account")
            prev = self._state.get("browser_account")
            self._state["browser_account"] = target
            self._state["browser_account_changed_at"] = self.now_epoch()
            self._refresh_derived_locked(self.current_t())
            self._seq += 1
            return {"ok": True, "prev_browser_account": prev, "browser_account": target, "restarted": [], "deferred": []}

    def agent_browser_action(self, cmd: str) -> dict[str, Any]:
        with self._lock:
            ab = self._state.get("agent_browser")
            if not isinstance(ab, dict):
                ab = {"running": False, "mode": "hidden", "port": 9222, "tabs": [], "tab_count": 0, "recent_log": [], "log_count": 0}
                self._state["agent_browser"] = ab
            if cmd in ("start", "restart"):
                ab["running"] = True
                ab["mode"] = "hidden"
            elif cmd == "show":
                ab["running"] = True
                ab["mode"] = "visible"
            elif cmd == "hide":
                ab["mode"] = "hidden"
            self._seq += 1
            return {"ok": True, **copy.deepcopy(ab)}

    def set_auto_relaunch(self, enabled: bool) -> dict[str, Any]:
        with self._lock:
            self._state["auto_relaunch_on_boot"] = bool(enabled)
            self._seq += 1
            return {"ok": True, "auto_relaunch_on_boot": self._state["auto_relaunch_on_boot"]}

    def relaunch_unstarted(self) -> dict[str, Any]:
        with self._lock:
            n = int(self._state.get("unstarted_manifest_count") or 0)
            self._state["unstarted_manifest_count"] = 0
            self._seq += 1
            return {"ok": True, "launched": [f"demo-relaunch-{i+1}" for i in range(n)], "failed": []}

    def poll_bugs(self) -> dict[str, Any]:
        with self._lock:
            bugs = self._state["bug_reports"]
            bugs["updated_at"] = self.now_epoch()
            self._seq += 1
            return copy.deepcopy(bugs)

    def triage_bug(self, app_id: str, rid: str, *, status: str, note: str = "") -> dict[str, Any]:
        with self._lock:
            bugs = self._state["bug_reports"]
            for r in bugs.get("reports") or []:
                if r.get("app") == app_id and str(r.get("id")) == str(rid):
                    r["state"] = status
                    if note:
                        r["triage_note"] = note
                    bugs["open_count"] = sum(
                        1 for x in (bugs.get("reports") or []) if x.get("state") in ("new", "dispatched", "bug_fixing")
                    )
                    self._seq += 1
                    return {"ok": True, "report": copy.deepcopy(r), "cos_notified": False}
            raise LookupError(f"Bug report not found: {app_id}:{rid}")

    # --- Simulated WebAuthn & Devices (for step-up testing) -------------------
    def has_passkeys(self) -> bool:
        with self._lock:
            return bool(self._state["security"].get("passkeys"))

    def webauthn_assert_options(self, action: str = "high_impact") -> dict[str, Any]:
        with self._lock:
            chal = base64.urlsafe_b64encode(secrets.token_bytes(24)).rstrip(b"=").decode("ascii")
            return {
                "challenge": chal,
                "rpId": "localhost",
                "timeout": 120000,
                "userVerification": "required",
                "allowCredentials": [{"type": "public-key", "id": p["id"]} for p in (self._state["security"].get("passkeys") or [])],
                "action": action,
                "simulated": True,
            }

    def webauthn_assert_verify(self) -> dict[str, Any]:
        with self._lock:
            prefix = "proof-" if (self._film_mode and not self._allow_po_refs) else "demo-proof-"
            proof = f"{prefix}{secrets.token_urlsafe(16)}"
            self._step_up_proofs[proof] = time.monotonic() + 120.0
            return {"ok": True, "proof": proof}

    def consume_step_up_proof(self, proof: str | None) -> bool:
        if not proof:
            return False
        with self._lock:
            exp = self._step_up_proofs.pop(proof, None)
            return exp is not None and exp >= time.monotonic()

    def webauthn_register_verify(self, label: str = "") -> dict[str, Any]:
        with self._lock:
            now = self.now_epoch()
            pk = {
                "id": (f"passkey-{uuid.uuid4().hex[:8]}" if self._film_mode else f"demo-pk-{uuid.uuid4().hex[:8]}"),
                "label": label or "iPhone Face ID",
                "created_at": now,
                "last_used_at": now,
                "sign_count": 1,
            }
            self._state["security"]["passkeys"].append(pk)
            self._state["security"]["passkey_enforced"] = True
            self._seq += 1
            return {"ok": True, "passkey": copy.deepcopy(pk)}

    def webauthn_revoke(self, cid: str) -> bool:
        with self._lock:
            pks = self._state["security"]["passkeys"]
            next_pks = [p for p in pks if p.get("id") != cid]
            changed = len(next_pks) != len(pks)
            self._state["security"]["passkeys"] = next_pks
            self._state["security"]["passkey_enforced"] = bool(next_pks)
            if changed:
                self._seq += 1
            return changed

    def device_enroll(self, stable_id: str, *, label: str = "", os_name: str = "iOS") -> dict[str, Any]:
        with self._lock:
            td = self._state["security"]["trusted_devices"]
            pend = next((d for d in td.get("pending") or [] if d.get("stable_id") == stable_id), None)
            td["pending"] = [d for d in td.get("pending") or [] if d.get("stable_id") != stable_id]
            rec = {
                "stable_id": stable_id or f"demo-dev-{uuid.uuid4().hex[:6]}",
                "node_key": f"demo-nk-{uuid.uuid4().hex[:8]}",
                "label": label or (pend or {}).get("label") or "Enrolled Demo Device",
                "os": os_name or (pend or {}).get("os") or "iOS",
                "ip": "loopback",
                "enrolled_at": self.now_epoch(),
                "enrolled_by": "passkey",
            }
            td["enrolled"].append(rec)
            self._seq += 1
            return copy.deepcopy(rec)

    def device_revoke(self, stable_id: str) -> dict[str, Any]:
        with self._lock:
            td = self._state["security"]["trusted_devices"]
            before = len(td.get("enrolled") or [])
            td["enrolled"] = [d for d in td.get("enrolled") or [] if d.get("stable_id") != stable_id]
            self._seq += 1
            return {"ok": True, "revoked": len(td["enrolled"]) < before, "stable_id": stable_id}

    # --- In-memory File Uploads (100% isolated from disk & live Fleet) --------
    @staticmethod
    def _sanitize_upload_filename(name: str) -> str:
        raw = str(name or "").replace("\\", "/").split("/")[-1].strip()
        raw = re.sub(r"[\x00-\x1f\x7f]", "", raw).lstrip(".")
        if not raw or raw in (".", ".."):
            raw = "capture.bin"
        if len(raw) > 180:
            dot = raw.rfind(".")
            if 0 < dot < len(raw) - 1:
                raw = raw[:160] + raw[dot : dot + 20]
            else:
                raw = raw[:180]
        return raw

    @staticmethod
    def _sanitize_upload_segment(seg: str, *, max_len: int = 48) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(seg or "").strip()).strip(".-_")
        return cleaned[:max_len]

    @staticmethod
    def _fmt_upload_bytes(n: int) -> str:
        if n >= 1024 ** 3:
            return f"{n / (1024 ** 3):.2f} GB"
        if n >= 1024 ** 2:
            return f"{n / (1024 ** 2):.1f} MB"
        if n >= 1024:
            return f"{n / 1024:.1f} KB"
        return f"{n} B"

    def _demo_today_str_locked(self, date_str: str | None = None) -> str:
        if date_str and re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(date_str).strip()):
            return str(date_str).strip()
        now = self.now_epoch()
        tz = dt.timezone(dt.timedelta(minutes=self._utc_offset_minutes))
        return dt.datetime.fromtimestamp(now, tz=tz).strftime("%Y-%m-%d")

    def _demo_upload_destinations_locked(self) -> list[dict[str, str]]:
        custom = self._raw.get("upload_destinations")
        if isinstance(custom, list) and custom:
            out: list[dict[str, str]] = []
            seen: set[str] = set()
            for item in custom:
                if not isinstance(item, dict):
                    continue
                did = self._sanitize_upload_segment(str(item.get("id") or ""))
                rel = self._sanitize_upload_segment(str(item.get("rel_root") or did))
                if not did or not rel or did in seen:
                    continue
                out.append(
                    {
                        "id": did,
                        "label": str(item.get("label") or did).strip() or did,
                        "rel_root": rel,
                        "hint": str(item.get("hint") or f"uploads/{rel}/<date>/"),
                    }
                )
                seen.add(did)
            if out:
                return out

        specs: list[dict[str, str]] = [
            {
                "id": "inbox",
                "label": "Inbox",
                "rel_root": "inbox",
                "hint": "uploads/inbox/<date>/",
            }
        ]
        if not self._allow_po_refs:
            seen_ids = {"inbox"}
            for proj in self._projects[:4]:
                slug = self._sanitize_upload_segment(str(proj.get("slug") or ""))
                title = str(proj.get("title") or slug).strip()
                if not slug or slug in seen_ids:
                    continue
                specs.append(
                    {
                        "id": slug,
                        "label": title or slug,
                        "rel_root": slug,
                        "hint": f"uploads/{slug}/<date>/",
                    }
                )
                seen_ids.add(slug)
        return specs

    def _demo_upload_disk_locked(self, dest_id: str | None = None) -> dict[str, Any]:
        sys_info = self._state.get("system") if isinstance(self._state.get("system"), dict) else {}
        base_free_gb = float(sys_info.get("disk_free_gb") or 512.0)
        total_gb = max(base_free_gb, float(sys_info.get("disk_total_gb") or 2000.0))
        used_in_mem = sum(
            int(st.get("received_bytes") or 0) if st.get("status") == "uploading" else int(st.get("size") or 0)
            for st in self._uploads.values()
        )
        free_bytes = max(0, int(base_free_gb * (1024 ** 3)) - used_in_mem)
        total_bytes = int(total_gb * (1024 ** 3))
        reserve_bytes = int(DEMO_UPLOAD_RESERVE_GB * (1024 ** 3))
        avail_bytes = max(0, free_bytes - reserve_bytes)
        eff_dest = (dest_id or "").strip() or self.upload_default_destination()
        return {
            "destination": eff_dest,
            "free_bytes": free_bytes,
            "total_bytes": total_bytes,
            "free_gb": round(free_bytes / (1024 ** 3), 2),
            "total_gb": round(total_bytes / (1024 ** 3), 2),
            "reserve_bytes": reserve_bytes,
            "reserve_gb": round(reserve_bytes / (1024 ** 3), 2),
            "available_upload_bytes": avail_bytes,
            "available_upload_gb": round(avail_bytes / (1024 ** 3), 2),
        }

    def upload_default_destination(self) -> str:
        with self._lock:
            dests = self._demo_upload_destinations_locked()
            return dests[0]["id"] if dests else "inbox"

    def upload_list_state(self) -> dict[str, Any]:
        with self._lock:
            self._sync_live_clock_locked()
            today = self._demo_today_str_locked()
            disk = self._demo_upload_disk_locked()
            active: list[dict[str, Any]] = []
            recent: list[dict[str, Any]] = []
            ordered = sorted(
                self._uploads.values(),
                key=lambda r: float(r.get("updated_at") or r.get("created_at") or 0.0),
                reverse=True,
            )
            for st in ordered:
                status = str(st.get("status") or "uploading")
                if status == "uploading":
                    active.append(
                        {
                            "upload_id": st["upload_id"],
                            "filename": st.get("filename"),
                            "destination": st.get("destination"),
                            "display_dir": st.get("display_dir"),
                            "size": int(st.get("size") or 0),
                            "received_bytes": int(st.get("received_bytes") or 0),
                            "updated_at": st.get("updated_at"),
                        }
                    )
                elif status == "done" and len(recent) < 20:
                    recent.append(
                        {
                            "upload_id": st["upload_id"],
                            "filename": st.get("final_filename") or st.get("filename"),
                            "destination": st.get("destination"),
                            "display_path": st.get("display_path"),
                            "size": int(st.get("size") or 0),
                            "sha256": st.get("sha256") or "",
                            "completed_at": st.get("completed_at"),
                        }
                    )
            dests = [
                {
                    **d,
                    "today_path": f"uploads/{d['rel_root']}/{today}/",
                }
                for d in self._demo_upload_destinations_locked()
            ]
            return {
                "ok": True,
                "today": today,
                "chunk_size": DEMO_UPLOAD_CHUNK_SIZE,
                "max_chunk_bytes": DEMO_UPLOAD_MAX_CHUNK_BYTES,
                "default_destination": dests[0]["id"] if dests else "inbox",
                "destinations": dests,
                "disk": disk,
                "active": active,
                "recent": recent,
            }

    def upload_get_status(self, upload_id: str) -> dict[str, Any]:
        if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", str(upload_id or "")):
            raise ValueError("Invalid upload ID")
        with self._lock:
            st = self._uploads.get(upload_id)
            if not isinstance(st, dict):
                raise FileNotFoundError(f"Upload not found: {upload_id}")
            return {"ok": True, "upload": copy.deepcopy(st)}

    def upload_init(
        self,
        *,
        destination: str | None = None,
        filename: str,
        size: int,
        last_modified_ms: int | float | None = None,
        subfolder: str = "",
        date_str: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(size, int) or size < 0:
            raise ValueError("size must be a non-negative integer")
        with self._lock:
            self._sync_live_clock_locked()
            dests = {d["id"]: d for d in self._demo_upload_destinations_locked()}
            eff_dest = (destination or "").strip() or self.upload_default_destination()
            spec = dests.get(eff_dest)
            if not spec:
                raise ValueError(f"Unknown destination: {eff_dest!r}")
            safe_name = self._sanitize_upload_filename(filename)
            day = self._demo_today_str_locked(date_str)
            sub = self._sanitize_upload_segment(subfolder)
            rel_dir = f"uploads/{spec['rel_root']}/{day}" + (f"/{sub}" if sub else "")
            display_dir = f"{rel_dir}/"
            lm_norm = int(last_modified_ms) if last_modified_ms is not None else 0
            fp_raw = f"{spec['id']}|{day}|{sub}|{safe_name}|{size}|{lm_norm}".encode("utf-8")
            fingerprint = hashlib.sha256(fp_raw).hexdigest()[:20]

            # Resume existing in-memory upload if matching fingerprint
            for st in self._uploads.values():
                if st.get("status") == "uploading" and st.get("fingerprint") == fingerprint:
                    rec = int(st.get("received_bytes") or 0)
                    if rec <= size:
                        remaining = max(0, size - rec)
                        disk = self._demo_upload_disk_locked(spec["id"])
                        if disk["free_bytes"] < remaining + disk["reserve_bytes"]:
                            raise DemoInsufficientDiskError("Not enough free disk space")
                        st["updated_at"] = self.now_epoch()
                        return {
                            "ok": True,
                            "upload_id": st["upload_id"],
                            "offset": rec,
                            "received_bytes": rec,
                            "size": size,
                            "chunk_size": DEMO_UPLOAD_CHUNK_SIZE,
                            "resumed": True,
                            "filename": safe_name,
                            "destination": spec["id"],
                            "dest_dir": rel_dir,
                            "display_dir": display_dir,
                            "disk": disk,
                        }

            disk = self._demo_upload_disk_locked(spec["id"])
            if disk["free_bytes"] < size + disk["reserve_bytes"]:
                raise DemoInsufficientDiskError(
                    f"Not enough free disk space: {disk['free_gb']:.1f} GB free, need {size / (1024 ** 3):.2f} GB"
                )

            upload_id = f"up-{uuid.uuid4().hex[:14]}"
            now = self.now_epoch()
            rec_obj = {
                "upload_id": upload_id,
                "fingerprint": fingerprint,
                "status": "uploading",
                "destination": spec["id"],
                "dest_dir": rel_dir,
                "display_dir": display_dir,
                "filename": safe_name,
                "size": size,
                "last_modified_ms": lm_norm,
                "received_bytes": 0,
                "created_at": now,
                "updated_at": now,
            }
            self._uploads[upload_id] = rec_obj
            self._upload_buffers[upload_id] = bytearray()
            self._seq += 1
            return {
                "ok": True,
                "upload_id": upload_id,
                "offset": 0,
                "received_bytes": 0,
                "size": size,
                "chunk_size": DEMO_UPLOAD_CHUNK_SIZE,
                "resumed": False,
                "filename": safe_name,
                "destination": spec["id"],
                "dest_dir": rel_dir,
                "display_dir": display_dir,
                "disk": disk,
            }

    def upload_write_chunk(self, upload_id: str, offset: int, chunk: bytes) -> dict[str, Any]:
        if offset < 0:
            raise ValueError("offset must be >= 0")
        if len(chunk) > DEMO_UPLOAD_MAX_CHUNK_BYTES:
            raise ValueError(f"Chunk exceeds {DEMO_UPLOAD_MAX_CHUNK_BYTES} bytes")
        if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", str(upload_id or "")):
            raise ValueError("Invalid upload ID")
        with self._lock:
            st = self._uploads.get(upload_id)
            if not isinstance(st, dict):
                raise FileNotFoundError(f"Upload not found: {upload_id}")
            if st.get("status") != "uploading":
                raise ValueError(f"Upload {upload_id} is not active (status={st.get('status')})")
            buf = self._upload_buffers.get(upload_id)
            if buf is None:
                raise FileNotFoundError("Upload buffer missing; please restart upload")
            actual_size = len(buf)
            expected_total = int(st.get("size") or 0)
            if offset != actual_size:
                return {
                    "ok": False,
                    "conflict": True,
                    "expected_offset": actual_size,
                    "error": f"Offset mismatch: server has {actual_size}, client sent {offset}",
                }
            if offset + len(chunk) > expected_total:
                raise ValueError(f"Chunk overflows declared file size ({offset + len(chunk)} > {expected_total})")
            disk = self._demo_upload_disk_locked(str(st.get("destination") or ""))
            if disk["free_bytes"] < len(chunk) + disk["reserve_bytes"]:
                raise DemoInsufficientDiskError("Not enough free disk space")
            buf.extend(chunk)
            new_offset = len(buf)
            st["received_bytes"] = new_offset
            st["updated_at"] = self.now_epoch()
            self._seq += 1
            return {
                "ok": True,
                "upload_id": upload_id,
                "offset": new_offset,
                "received_bytes": new_offset,
                "size": expected_total,
            }

    def upload_complete(self, upload_id: str, *, client_sha256: str | None = None) -> dict[str, Any]:
        if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", str(upload_id or "")):
            raise ValueError("Invalid upload ID")
        with self._lock:
            st = self._uploads.get(upload_id)
            if not isinstance(st, dict):
                raise FileNotFoundError(f"Upload not found: {upload_id}")
            if st.get("status") == "done":
                return {
                    "ok": True,
                    "upload_id": upload_id,
                    "filename": st.get("final_filename") or st.get("filename"),
                    "path": st.get("final_path"),
                    "dest_dir": st.get("dest_dir"),
                    "display_dir": st.get("display_dir"),
                    "display_path": st.get("display_path"),
                    "size": int(st.get("size") or 0),
                    "sha256": st.get("sha256") or "",
                }
            buf = self._upload_buffers.get(upload_id)
            if buf is None:
                raise FileNotFoundError("Upload buffer missing")
            expected_total = int(st.get("size") or 0)
            if len(buf) != expected_total:
                raise ValueError(f"Upload incomplete: received {len(buf)} of {expected_total} bytes")
            sha256_hex = hashlib.sha256(buf).hexdigest()
            if client_sha256 and str(client_sha256).strip().lower() != sha256_hex:
                raise ValueError(
                    f"SHA-256 mismatch: client={str(client_sha256).strip().lower()[:16]}… server={sha256_hex[:16]}…"
                )
            final_name = str(st["filename"])
            dest_dir = str(st.get("dest_dir") or "uploads/inbox")
            display_dir = str(st.get("display_dir") or f"{dest_dir}/")
            display_path = f"{display_dir}{final_name}"
            final_path = f"{dest_dir}/{final_name}"
            now = self.now_epoch()
            st["status"] = "done"
            st["final_filename"] = final_name
            st["final_path"] = final_path
            st["display_path"] = display_path
            st["sha256"] = sha256_hex
            st["completed_at"] = now
            st["updated_at"] = now
            self._upload_buffers.pop(upload_id, None)
            self._seq += 1
            return {
                "ok": True,
                "upload_id": upload_id,
                "filename": final_name,
                "path": final_path,
                "dest_dir": dest_dir,
                "display_dir": display_dir,
                "display_path": display_path,
                "size": expected_total,
                "sha256": sha256_hex,
            }

    def upload_cancel(self, upload_id: str) -> dict[str, Any]:
        if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", str(upload_id or "")):
            raise ValueError("Invalid upload ID")
        with self._lock:
            self._uploads.pop(upload_id, None)
            self._upload_buffers.pop(upload_id, None)
            self._seq += 1
            return {"ok": True, "upload_id": upload_id, "cancelled": True}

    def upload_notify_batch(self, dest_dir: str, files: list[dict[str, Any]]) -> dict[str, Any]:
        """In-memory no-op: never messages live chief-of-staff or any real session."""
        clean_files = [f for f in (files or []) if isinstance(f, dict) and f.get("filename")]
        if not clean_files:
            return {"ok": True, "notified": False}
        count = len(clean_files)
        total_bytes = sum(max(0, int(f.get("size") or 0)) for f in clean_files)
        names_preview = ", ".join(str(f["filename"]) for f in clean_files[:4])
        if count > 4:
            names_preview += f" (+{count - 4} more)"
        line = (
            f"Upload landed: {count} {'file' if count == 1 else 'files'}, "
            f"{self._fmt_upload_bytes(total_bytes)} landed in {dest_dir} "
            f"({names_preview} · sha256 verified)"
        )
        return {"ok": True, "notified": False, "message": line, "error": None}

    # --- Full Privacy Scan ----------------------------------------------------
    def scan_all(self, *, port: int = DEFAULT_DEMO_PORT, forbidden_literals: set[str] | None = None) -> list[dict[str, str]]:
        with self._lock:
            violations: list[dict[str, str]] = []
            state = self.build_state_payload(port=port)
            violations.extend(
                scan_for_leaks(
                    state,
                    path="/api/state",
                    forbidden_literals=forbidden_literals,
                    check_film_rules=self._film_mode,
                    allow_po_refs=self._allow_po_refs,
                )
            )
            sp = self.build_sessions_provider_payload(port=port)
            violations.extend(
                scan_for_leaks(
                    sp,
                    path="/api/sessions-provider",
                    forbidden_literals=forbidden_literals,
                    check_film_rules=self._film_mode,
                    allow_po_refs=self._allow_po_refs,
                )
            )
            up = self.upload_list_state()
            violations.extend(
                scan_for_leaks(
                    up,
                    path="/api/uploads",
                    forbidden_literals=forbidden_literals,
                    check_film_rules=self._film_mode,
                    allow_po_refs=self._allow_po_refs,
                )
            )
            for s in state.get("sessions") or []:
                sname = str(s["name"])
                det = self.get_session_detail(sname)
                if det:
                    violations.extend(
                        scan_for_leaks(
                            det,
                            path=f"/api/sessions/{sname}/detail",
                            forbidden_literals=forbidden_literals,
                            check_film_rules=self._film_mode,
                            allow_po_refs=self._allow_po_refs,
                        )
                    )
            return violations
