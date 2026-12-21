"""Session briefs queue ("Briefs") and project pause state for Fleet Deck."""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from .config import DEFAULT_PORT, ensure_dirs, get_or_create_auth_token, get_state_dir, load_settings, read_json, state_lock, write_json_atomic
from .messaging import _project_label, find_session
from .owner import is_owner_sender, local_owner_username

_SCHEME_REF_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,15}://([a-zA-Z0-9][a-zA-Z0-9._-]{0,63})(?:/|$)")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_NUMBERED_FOLDER_RE = re.compile(r"^\d{2}-[a-z0-9][a-z0-9-]*$")
_GENERIC_SLUGS = frozenset(
    {
        "",
        "default",
        "root",
        "general",
        "workspace",
        "workspaces",
        "github",
        "home",
        "users",
        "tmp",
        "private",
        "team",
        "claude",
        "gemini",
        "codex",
        "agy",
        "owner",
        "human",
    }
)

MAX_BRIEF_CHOICES = 8
MAX_BRIEF_REFS = 16
BRIEF_KINDS = ("question", "blocker", "info")
_STARTUP_BLOCKED_RE = re.compile(r"^\s*startup\s+blocked\b", re.IGNORECASE)
STALE_SESSION_GRACE_SEC = 120.0


def _briefs_path():
    return get_state_dir() / "awaiting_briefs.json"


def _project_pauses_path():
    return get_state_dir() / "project_pause_state.json"


def is_startup_blocked_title(title: Any) -> bool:
    """Return True if a brief title represents a startup blocker (e.g. 'Startup blocked: …')."""
    return bool(_STARTUP_BLOCKED_RE.match(str(title or "")))


def normalize_brief_kind(raw: Any, *, strict: bool = False, title: Any = None) -> str:
    """Validate and normalize brief `kind` ('question' | 'blocker' | 'info'; default 'question').

    Briefs titled 'Startup blocked: …' always normalize to 'blocker'.
    """
    if raw is None or not str(raw).strip():
        kind = "question"
    else:
        s = str(raw).strip().lower()
        if s in BRIEF_KINDS:
            kind = s
        elif strict:
            raise ValueError(f"Invalid brief kind '{raw}' (expected one of {', '.join(BRIEF_KINDS)})")
        else:
            kind = "question"
    if is_startup_blocked_title(title):
        return "blocker"
    return kind


def load_project_pauses() -> dict[str, dict[str, Any]]:
    """Return project-level pause records keyed by canonical project slug."""
    ensure_dirs()
    raw = read_json(_project_pauses_path(), {})
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for slug, val in raw.items():
        clean_slug = str(slug or "").strip().lower()
        if not clean_slug or not isinstance(val, dict):
            continue
        is_p = bool(val.get("paused", False))
        p_at = val.get("paused_at")
        try:
            p_at_f = float(p_at) if (is_p and p_at is not None) else None
        except (TypeError, ValueError):
            p_at_f = None
        out[clean_slug] = {
            "paused": is_p,
            "paused_at": p_at_f,
            "paused_reason": str(val.get("paused_reason") or val.get("reason") or "").strip() if is_p else "",
            "paused_by": str(val.get("paused_by") or val.get("by") or "").strip() if is_p else "",
        }
    return out


def get_project_pause(slug: str) -> dict[str, Any]:
    """Return pause record for a single project slug."""
    clean = str(slug or "").strip().lower()
    rec = load_project_pauses().get(clean)
    if rec:
        return rec
    return {"paused": False, "paused_at": None, "paused_reason": "", "paused_by": ""}


def is_project_paused(slug: str) -> bool:
    """Return True if the given project slug is currently marked paused at the project level."""
    return bool(get_project_pause(slug).get("paused"))


def set_project_pause(
    slug: str,
    paused: bool,
    *,
    reason: str = "",
    by: str = "",
) -> dict[str, Any]:
    """Set or clear project-level pause state for a project slug."""
    ensure_dirs()
    raw_slug = str(slug or "").strip()
    if not raw_slug:
        raise ValueError("Project slug is required")
    canon = classify_project_slug(project=raw_slug)
    if canon == "general" and raw_slug.lower() != "general":
        cand = raw_slug.lower().replace("_", "-")
        if _SLUG_RE.fullmatch(cand):
            canon = cand
        else:
            raise ValueError(f"Unrecognized project slug: {raw_slug}")

    now = time.time()
    clean_reason = (reason or "").strip()
    clean_by = (by or "").strip()
    with state_lock("project_pause"):
        data = load_project_pauses()
        prev = data.get(canon) or {}
        if paused:
            prev_at = prev.get("paused_at") if prev.get("paused") else None
            entry = {
                "paused": True,
                "paused_at": float(prev_at) if prev_at is not None else now,
                "paused_reason": clean_reason or str(prev.get("paused_reason") or ""),
                "paused_by": clean_by or str(prev.get("paused_by") or ""),
            }
            data[canon] = entry
        else:
            data.pop(canon, None)
            entry = {"paused": False, "paused_at": None, "paused_reason": "", "paused_by": ""}
        write_json_atomic(_project_pauses_path(), data, mode=0o600)
    return {"slug": canon, **entry}


def set_project_pause_via_daemon_or_local(
    slug: str,
    paused: bool,
    *,
    reason: str = "",
    by: str = "",
) -> dict[str, Any]:
    """Toggle project-level pause via local `fleetd` HTTP API so SSE pushes immediately."""
    if os.environ.get("FLEET_NO_DAEMON"):
        return set_project_pause(slug, paused, reason=reason, by=by)
    token = get_or_create_auth_token()
    port = int(os.environ.get("FLEET_PORT") or DEFAULT_PORT)
    enc_slug = urllib.parse.quote(str(slug).strip(), safe="")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/projects/{enc_slug}/pause",
        data=json.dumps({"paused": bool(paused), "reason": reason, "by": by}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError, TimeoutError):
        return set_project_pause(slug, paused, reason=reason, by=by)


def sanitize_choice_image_url(raw: Any) -> str:
    """Allow safe relative paths (`/api/media/...`) or `http(s)://...` URLs (reject javascript:/data:/protocol-relative)."""
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if not s or any(ord(ch) < 32 for ch in s):
        return ""
    lower = s.lower()
    if lower.startswith("https://") or lower.startswith("http://"):
        return s
    if s.startswith("/") and not s.startswith("//"):
        return s
    return ""


def normalize_choices(
    choices: list[Any] | None = None,
    options: list[Any] | None = None,
) -> tuple[list[dict[str, str]], list[str]]:
    """Normalize structured `choices` ([{label, image_url?}]) and flat `options` ([str]) in sync."""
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
                img = sanitize_choice_image_url(item.get("image_url"))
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
    norm_options = [c["label"] for c in norm_choices]
    return norm_choices, norm_options


def normalize_refs(refs: list[Any] | None = None) -> list[str]:
    """Normalize up to 16 opaque ref strings (e.g. `app://demo-project/items/123`), kept verbatim."""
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
        if not s or any(ord(ch) < 32 for ch in s):
            continue
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out


def _load_configured_projects() -> list[dict[str, Any]]:
    """Load optional user project definitions from `<state_dir>/projects.json` (empty list by default)."""
    raw = read_json(get_state_dir() / "projects.json", [])
    if isinstance(raw, dict):
        raw = raw.get("projects")
    if not isinstance(raw, list):
        return []
    return [p for p in raw if isinstance(p, dict) and str(p.get("slug") or "").strip()]


def _normalize_slug(raw: str) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", str(raw or "").strip().lower().replace("_", "-")).strip("-")
    if len(s) > 64:
        s = s[:64].rstrip("-")
    return s


def _cwd_generic_slugs() -> frozenset[str]:
    """Generic directory names that must never be inferred as a project slug from `cwd`."""
    extra = set(_GENERIC_SLUGS)
    local_u = local_owner_username()
    if local_u:
        extra.add(_normalize_slug(local_u))
    try:
        ch = str(load_settings().get("channel_dir") or "").strip()
        if ch:
            bn = _normalize_slug(Path(ch).expanduser().name)
            if bn:
                extra.add(bn)
    except Exception:
        pass
    return frozenset(extra)


def _match_configured_project(
    entry: dict[str, Any],
    *,
    clean_name_low: str,
    clean_proj_low: str,
    clean_cwd_low: str,
    hay: str,
) -> bool:
    """Return True if a session matches a configured `projects.json` entry."""
    slug = _normalize_slug(str(entry.get("slug") or ""))
    if not slug:
        return False
    for pat in entry.get("match_regexes") or []:
        if not isinstance(pat, str) or not pat.strip():
            continue
        try:
            if re.search(pat, hay):
                return True
        except re.error:
            continue
    for ex_name in entry.get("exact_names") or []:
        en = str(ex_name or "").strip().lower()
        if en and clean_name_low == en:
            return True
    for sub in entry.get("substrings") or []:
        sb = str(sub or "").strip().lower()
        if sb and sb in hay:
            return True
    folder = str(entry.get("folder") or "").strip().lower()
    map_folder = bool(entry.get("map_folder", True))
    if clean_proj_low == slug or (
        map_folder and folder and (clean_proj_low == folder or f"/{folder}/" in f"{clean_cwd_low}/")
    ):
        return True
    for pref in entry.get("prefixes") or []:
        ps = str(pref or "").strip().lower()
        if ps and clean_name_low.startswith(ps):
            return True
    for alias in entry.get("aliases") or []:
        al = str(alias or "").strip().lower()
        if al and (al == clean_proj_low or al == clean_name_low or al in hay):
            return True
    return False


def classify_project_slug(
    *,
    name: str = "",
    project: str = "",
    cwd: str = "",
    refs: list[str] | None = None,
) -> str:
    """Resolve a canonical project slug from optional user `projects.json`, explicit `project`, `cwd`, or `refs`."""
    clean_name = str(name or "").strip()
    clean_proj = str(project or "").strip()
    clean_cwd = str(cwd or "").strip()
    clean_name_low = clean_name.lower()
    clean_proj_low = clean_proj.lower()
    clean_cwd_low = clean_cwd.lower()
    hay = f"{clean_name} {clean_proj} {clean_cwd}".lower()

    # 1. Optional user-configured project rules from `<state_dir>/projects.json`
    #    Entries carrying an integer `match_priority` evaluate in ascending priority order first.
    configured = _load_configured_projects()
    ordered = sorted(
        enumerate(configured),
        key=lambda pair: (
            int(pair[1]["match_priority"]) if isinstance(pair[1].get("match_priority"), int) else 10_000,
            pair[0],
        ),
    )
    for _, entry in ordered:
        slug = _normalize_slug(str(entry.get("slug") or ""))
        if slug and _match_configured_project(
            entry,
            clean_name_low=clean_name_low,
            clean_proj_low=clean_proj_low,
            clean_cwd_low=clean_cwd_low,
            hay=hay,
        ):
            return slug

    # 2. Explicit clean slug passed in `project` (keeps numbered folders like `41-foo` verbatim; does not smash `/`)
    if clean_proj:
        proj_slug = clean_proj_low.replace("_", "-")
        owner_slug = _normalize_slug(local_owner_username())
        if (
            proj_slug
            and proj_slug not in _GENERIC_SLUGS
            and proj_slug != owner_slug
            and _SLUG_RE.fullmatch(proj_slug)
        ):
            return proj_slug

    # 3. Infer from workspace folder name in `cwd` (numbered project folders kept verbatim; generic/username dirs ignored)
    if clean_cwd:
        cwd_generics = _cwd_generic_slugs()
        parts = [p for p in Path(clean_cwd).parts if p and p not in ("/", "~")]
        for seg in reversed(parts):
            seg_low = seg.lower()
            if _NUMBERED_FOLDER_RE.fullmatch(seg_low) and _SLUG_RE.fullmatch(seg_low):
                return seg_low
        if parts:
            leaf = _normalize_slug(parts[-1])
            if leaf and leaf not in cwd_generics and _SLUG_RE.fullmatch(leaf):
                return leaf

    # 4. Fallback: extract slug from first `<scheme>://<slug>/...` ref
    for ref in refs or []:
        m = _SCHEME_REF_RE.match(str(ref).strip())
        if m and m.group(1):
            cand = _normalize_slug(m.group(1))
            if cand and cand not in _GENERIC_SLUGS:
                return cand

    return "general"


def format_brief_answer_message(brief: dict[str, Any], reply_text: str) -> str:
    """Format the message delivered to a brief's asking session upon resolution."""
    body = (reply_text or "").strip()
    if not body:
        return ""
    bid = str(brief.get("id") or "").strip()
    title = str(brief.get("title") or "").strip()
    refs = normalize_refs(brief.get("refs"))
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


def is_high_impact_brief(brief: dict[str, Any]) -> bool:
    """Return True if a brief represents a high-impact action requiring Face ID / passkey step-up."""
    if bool(brief.get("passkey_required")) or bool(brief.get("high_impact")):
        return True
    if str(brief.get("impact") or "").strip().lower() in ("high", "critical"):
        return True
    if str(brief.get("vault_approval_id") or "").strip():
        return True
    return False


def _normalize_brief(b: dict[str, Any]) -> dict[str, Any]:
    out = dict(b)
    out["kind"] = normalize_brief_kind(out.get("kind"), strict=False, title=out.get("title"))
    out["passkey_required"] = is_high_impact_brief(out)
    norm_choices, norm_options = normalize_choices(out.get("choices"), out.get("options"))
    out["choices"] = norm_choices
    out["options"] = norm_options
    out["refs"] = normalize_refs(out.get("refs"))
    if not str(out.get("project_slug") or "").strip():
        out["project_slug"] = classify_project_slug(
            name=str(out.get("session") or ""),
            project=str(out.get("project") or ""),
            refs=out["refs"],
        )
    out.setdefault("resolution_note", "")
    out.setdefault("answer", "")
    out.setdefault("chosen_option", "")
    out.setdefault("resolved_by", "")
    out.setdefault("superseded_at", None)
    out.setdefault("superseded_reason", "")
    out["force_open"] = bool(out.get("force_open", False))
    out.setdefault("reopened_at", None)
    return out


def _load_briefs_unlocked() -> list[dict[str, Any]]:
    data = read_json(_briefs_path(), [])
    return [_normalize_brief(b) for b in data if isinstance(b, dict)] if isinstance(data, list) else []


def list_briefs(
    status: str | None = None,
    *,
    project: str | None = None,
    session: str | None = None,
    kind: str | None = None,
) -> list[dict[str, Any]]:
    """Return session-posted briefs, newest updated first."""
    ensure_dirs()
    items = _load_briefs_unlocked()
    if status and status.lower() != "all":
        want_st = status.strip().lower()
        items = [b for b in items if str(b.get("status") or "").lower() == want_st]
    if project:
        want_proj = project.strip().lower()
        items = [
            b
            for b in items
            if str(b.get("project") or "").lower() == want_proj
            or str(b.get("project_slug") or "").lower() == want_proj
        ]
    if session:
        want_sess = session.strip().lower()
        items = [b for b in items if str(b.get("session") or "").lower() == want_sess]
    if kind:
        want_kind = kind.strip().lower()
        items = [b for b in items if str(b.get("kind") or "question").lower() == want_kind]
    items.sort(key=lambda b: float(b.get("updated_at") or b.get("created_at") or 0), reverse=True)
    return items


def get_brief(brief_id: str) -> dict[str, Any] | None:
    """Return a single brief by ID or None."""
    for b in _load_briefs_unlocked():
        if b.get("id") == brief_id:
            return b
    return None


def post_brief(
    *,
    session: str,
    title: str,
    summary: str,
    po_link: str | None = None,
    project: str | None = None,
    options: list[str] | None = None,
    choices: list[dict[str, Any] | str] | None = None,
    refs: list[str] | None = None,
    kind: str | None = None,
    passkey_required: bool = False,
    replace_previous: bool = True,
) -> dict[str, Any]:
    """Post an awaiting-owner brief card from a session."""
    ensure_dirs()
    clean_session = (session or "").strip() or "unknown"
    clean_title = (title or "").strip()
    clean_summary = (summary or "").strip()
    if not clean_title:
        raise ValueError("Brief title is required")
    if not clean_summary:
        raise ValueError("Brief summary is required")
    clean_kind = normalize_brief_kind(kind, strict=True, title=clean_title)

    sess_cwd = ""
    resolved_project = (project or "").strip()
    if clean_session != "unknown":
        sess = find_session(clean_session)
        if sess and sess.get("cwd"):
            sess_cwd = str(sess["cwd"])
            if not resolved_project:
                resolved_project = _project_label(sess_cwd)

    clean_refs = normalize_refs(refs)
    _ = po_link  # Deprecated & stripped from Fleet Deck; ignored for backward caller compatibility.
    norm_choices, norm_options = normalize_choices(choices, options)
    project_slug = classify_project_slug(
        name=clean_session,
        project=resolved_project,
        cwd=sess_cwd,
        refs=clean_refs,
    )
    if not resolved_project and project_slug != "general":
        resolved_project = project_slug

    now = time.time()
    entry = {
        "id": f"brief-{uuid.uuid4().hex[:8]}",
        "session": clean_session,
        "project": resolved_project,
        "project_slug": project_slug,
        "kind": clean_kind,
        "passkey_required": bool(passkey_required),
        "title": clean_title,
        "summary": clean_summary,
        "refs": clean_refs,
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
        "superseded_at": None,
        "superseded_reason": "",
    }

    with state_lock("awaiting_briefs"):
        items = _load_briefs_unlocked()
        if replace_previous and clean_session != "unknown":
            for b in items:
                if b.get("session") == clean_session and b.get("status") == "open":
                    b["status"] = "superseded"
                    b["updated_at"] = now
        items.append(entry)
        write_json_atomic(_briefs_path(), items[-150:], mode=0o600)
    return entry


def resolve_brief(
    brief_id: str,
    resolution_note: str = "",
    *,
    answer: str = "",
    chosen_option: str = "",
    resolved_by: str = "",
) -> dict[str, Any]:
    """Mark an awaiting-owner brief as resolved, preserving structured answer & chosen option."""
    ensure_dirs()
    now = time.time()
    clean_answer = (answer or "").strip()
    clean_option = (chosen_option or "").strip()
    clean_note = (resolution_note or "").strip()
    clean_by = (resolved_by or "").strip()
    if not clean_note:
        if clean_option and clean_answer and clean_answer.lower() != clean_option.lower():
            clean_note = f"{clean_option} — {clean_answer}"
        else:
            clean_note = clean_answer or clean_option

    updated: dict[str, Any] | None = None
    with state_lock("awaiting_briefs"):
        items = _load_briefs_unlocked()
        for b in items:
            if b.get("id") == brief_id:
                b["status"] = "resolved"
                b["force_open"] = False
                b["resolved_at"] = now
                b["updated_at"] = now
                if clean_answer:
                    b["answer"] = clean_answer
                if clean_option:
                    b["chosen_option"] = clean_option
                if clean_note:
                    b["resolution_note"] = clean_note
                if clean_by:
                    b["resolved_by"] = clean_by
                updated = _normalize_brief(b)
                break
        if updated is None:
            raise ValueError(f"Brief not found: {brief_id}")
        write_json_atomic(_briefs_path(), items[-150:], mode=0o600)
    return updated


def reopen_brief(brief_id: str) -> dict[str, Any]:
    """Reopen a set-aside, superseded, or resolved brief back to active open status (owner action)."""
    ensure_dirs()
    now = time.time()
    updated: dict[str, Any] | None = None
    with state_lock("awaiting_briefs"):
        items = _load_briefs_unlocked()
        for b in items:
            if b.get("id") == brief_id:
                b["status"] = "open"
                b["force_open"] = True
                b["reopened_at"] = now
                b["updated_at"] = now
                b["superseded_at"] = None
                b["superseded_reason"] = ""
                b["resolved_at"] = None
                b["resolution_note"] = ""
                b["answer"] = ""
                b["chosen_option"] = ""
                b["resolved_by"] = ""
                updated = _normalize_brief(b)
                break
        if updated is None:
            raise ValueError(f"Brief not found: {brief_id}")
        write_json_atomic(_briefs_path(), items[-150:], mode=0o600)
    return updated


def supersede_session_briefs(
    session: str,
    *,
    reason: str = "",
    only_startup_blocked: bool = False,
) -> list[dict[str, Any]]:
    """Mark open briefs posted by `session` as superseded while keeping them stored and findable."""
    ensure_dirs()
    target = (session or "").strip().lower()
    if not target or target == "unknown":
        return []
    now = time.time()
    clean_reason = (reason or "").strip()
    superseded: list[dict[str, Any]] = []
    with state_lock("awaiting_briefs"):
        items = _load_briefs_unlocked()
        changed = False
        for b in items:
            if str(b.get("status") or "").lower() != "open":
                continue
            if str(b.get("session") or "").strip().lower() != target:
                continue
            if only_startup_blocked and not is_startup_blocked_title(b.get("title")):
                continue
            b["status"] = "superseded"
            b["updated_at"] = now
            b["superseded_at"] = now
            if clean_reason:
                b["superseded_reason"] = clean_reason
            superseded.append(_normalize_brief(b))
            changed = True
        if changed:
            write_json_atomic(_briefs_path(), items[-150:], mode=0o600)
    return superseded


def reconcile_stale_briefs(
    *,
    live_sessions: list[dict[str, Any]],
    parked_sessions: list[dict[str, Any]],
    peer_session_names: set[str] | None = None,
    self_node_id: str | None = None,
    now: float | None = None,
    persist: bool = True,
    grace_sec: float = STALE_SESSION_GRACE_SEC,
) -> list[dict[str, Any]]:
    """Auto-supersede open briefs from parked local sessions or dead/recovered local startup blockers.

    Kept on disk under status='superseded' with `superseded_at` and `superseded_reason` so every
    historical brief remains findable via `status=superseded` or `status=all`.
    Peer/remote-node briefs are never superseded by local reconciliation.
    """
    ensure_dirs()
    ts_now = float(time.time() if now is None else now)
    live_by_name = {
        str(s.get("name") or "").strip().lower(): s
        for s in (live_sessions or [])
        if isinstance(s, dict) and s.get("name")
    }
    parked_names = {
        str(p.get("name") or "").strip().lower()
        for p in (parked_sessions or [])
        if isinstance(p, dict) and p.get("name")
    }
    peer_names_low = {str(n).strip().lower() for n in (peer_session_names or set()) if str(n).strip()}
    self_node_low = str(self_node_id or "").strip().lower()

    def _stale_supersede_reason(b: dict[str, Any]) -> str:
        if str(b.get("status") or "").lower() != "open":
            return ""
        if bool(b.get("force_open")):
            return ""
        b_node = str(b.get("node") or "").strip().lower()
        if b_node and self_node_low and b_node != self_node_low:
            return ""
        sname = str(b.get("session") or "").strip().lower()
        if not sname or sname == "unknown":
            return ""
        if sname in peer_names_low:
            return ""
        live = live_by_name.get(sname)
        if live is not None:
            if is_startup_blocked_title(b.get("title")):
                lst = str(live.get("state") or "").lower()
                if (
                    lst not in ("blocked:dialog", "blocked:auth", "starting")
                    and not live.get("blocked_dialog")
                    and not live.get("blocked_auth")
                ):
                    return "startup_recovered"
            return ""
        if sname in parked_names:
            return "session_parked"
        if is_startup_blocked_title(b.get("title")):
            created = float(b.get("updated_at") or b.get("created_at") or 0.0)
            if created <= 0.0 or (ts_now - created) >= grace_sec:
                return "session_gone"
        return ""

    if not persist:
        out: list[dict[str, Any]] = []
        for b in _load_briefs_unlocked():
            reason = _stale_supersede_reason(b)
            if reason:
                nb = dict(b)
                nb["status"] = "superseded"
                nb["updated_at"] = ts_now
                nb["superseded_at"] = ts_now
                nb["superseded_reason"] = reason
                out.append(_normalize_brief(nb))
        return out

    # Fast read-only pre-check avoids taking the state lock when nothing needs superseding.
    pre_items = _load_briefs_unlocked()
    if not any(_stale_supersede_reason(b) for b in pre_items):
        return []

    superseded: list[dict[str, Any]] = []
    with state_lock("awaiting_briefs"):
        items = _load_briefs_unlocked()
        changed = False
        for b in items:
            reason = _stale_supersede_reason(b)
            if not reason:
                continue
            b["status"] = "superseded"
            b["updated_at"] = ts_now
            b["superseded_at"] = ts_now
            b["superseded_reason"] = reason
            superseded.append(_normalize_brief(b))
            changed = True
        if changed:
            write_json_atomic(_briefs_path(), items[-150:], mode=0o600)
    return superseded


def classify_brief_state(
    brief: dict[str, Any],
    *,
    live_sessions: list[dict[str, Any]] | None = None,
    parked_sessions: list[dict[str, Any]] | None = None,
    project_pauses: dict[str, dict[str, Any]] | None = None,
    now: float | None = None,
    grace_sec: float = STALE_SESSION_GRACE_SEC,
) -> dict[str, Any]:
    """Classify a brief's `session_state` (`live|parked|paused|gone`), `project_paused`, and staleness."""
    ts_now = float(time.time() if now is None else now)
    live_list = list(live_sessions or [])
    live_by_name = {
        str(s.get("name") or "").strip().lower(): s
        for s in live_list
        if isinstance(s, dict) and s.get("name")
    }
    parked_by_name = {
        str(p.get("name") or "").strip().lower(): p
        for p in (parked_sessions or [])
        if isinstance(p, dict) and p.get("name")
    }
    pauses = project_pauses if project_pauses is not None else load_project_pauses()

    sname = str(brief.get("session") or "").strip().lower()
    pslug = str(brief.get("project_slug") or "").strip().lower()
    if not pslug or pslug == "channel":
        sess_obj = live_by_name.get(sname) or parked_by_name.get(sname) or {}
        pslug = classify_project_slug(
            name=str(brief.get("session") or ""),
            project=str(brief.get("project") or sess_obj.get("project") or ""),
            cwd=str(sess_obj.get("cwd") or ""),
            refs=brief.get("refs") if isinstance(brief.get("refs"), list) else None,
        )
    proj_paused = bool((pauses.get(pslug) or {}).get("paused", False))

    live = live_by_name.get(sname) if sname else None
    parked = parked_by_name.get(sname) if sname else None
    if live is not None:
        if bool(live.get("paused")) or proj_paused:
            session_state = "paused"
        else:
            session_state = "live"
    elif parked is not None:
        session_state = "parked"
    else:
        session_state = "gone"

    status = str(brief.get("status") or "open").lower()
    stale = False
    stale_reason = ""
    if status == "open":
        if bool(brief.get("force_open")):
            stale = False
            stale_reason = ""
        elif session_state == "parked":
            stale = True
            stale_reason = "session_parked"
        elif proj_paused:
            stale = True
            stale_reason = "project_paused"
        elif session_state == "paused":
            stale = True
            stale_reason = "session_paused"
        elif session_state == "gone" and sname and sname != "unknown":
            created = float(brief.get("updated_at") or brief.get("created_at") or 0.0)
            age_ok = created <= 0.0 or (ts_now - created) >= grace_sec
            if is_startup_blocked_title(brief.get("title")) and age_ok:
                stale = True
                stale_reason = "session_gone"
            elif live_list and age_ok:
                stale = True
                stale_reason = "session_gone"
    elif status == "superseded":
        stale = True
        stale_reason = str(brief.get("superseded_reason") or "superseded")

    return {
        "session_state": session_state,
        "project_paused": proj_paused,
        "stale": stale,
        "stale_reason": stale_reason,
    }


def annotate_briefs(
    briefs_list: list[dict[str, Any]],
    *,
    live_sessions: list[dict[str, Any]] | None = None,
    parked_sessions: list[dict[str, Any]] | None = None,
    project_pauses: dict[str, dict[str, Any]] | None = None,
    now: float | None = None,
    grace_sec: float = STALE_SESSION_GRACE_SEC,
) -> list[dict[str, Any]]:
    """Return normalized copies of briefs annotated with `session_state`, `project_paused`, `stale`, `stale_reason`."""
    pauses = project_pauses if project_pauses is not None else load_project_pauses()
    out: list[dict[str, Any]] = []
    for raw in briefs_list or []:
        if not isinstance(raw, dict):
            continue
        b = _normalize_brief(raw)
        meta = classify_brief_state(
            b,
            live_sessions=live_sessions,
            parked_sessions=parked_sessions,
            project_pauses=pauses,
            now=now,
            grace_sec=grace_sec,
        )
        b.update(meta)
        out.append(b)
    return out


def resolve_brief_via_daemon_or_local(
    brief_id: str,
    resolution_note: str = "",
    *,
    answer: str = "",
    chosen_option: str = "",
    resolved_by: str = "",
    deliver: bool = False,
    agent_origin: bool = False,
) -> dict[str, Any]:
    """Resolve a brief via local `fleetd` HTTP API when available so SSE pushes immediately to all clients."""
    clean_by = str(resolved_by or "").strip()
    if agent_origin and (not clean_by or is_owner_sender(clean_by)):
        raise PermissionError("Refused: agent-originated brief resolve cannot use an owner alias")
    if os.environ.get("FLEET_NO_DAEMON"):
        return resolve_brief(
            brief_id,
            resolution_note=resolution_note,
            answer=answer,
            chosen_option=chosen_option,
            resolved_by=clean_by,
        )
    token = get_or_create_auth_token()
    port = int(os.environ.get("FLEET_PORT") or DEFAULT_PORT)
    enc_id = urllib.parse.quote(str(brief_id).strip(), safe="")
    body = {
        "resolution_note": resolution_note,
        "answer": answer,
        "chosen_option": chosen_option,
        "resolved_by": clean_by,
        "deliver": bool(deliver),
    }
    req_headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }
    if agent_origin:
        req_headers["X-Fleet-Caller-Kind"] = "agent"
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/briefs/{enc_id}/resolve",
        data=json.dumps(body).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("brief") or data
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError, TimeoutError):
        return resolve_brief(
            brief_id,
            resolution_note=resolution_note,
            answer=answer,
            chosen_option=chosen_option,
            resolved_by=clean_by,
        )


def post_brief_via_daemon_or_local(**kwargs: Any) -> dict[str, Any]:
    """Post brief through local `fleetd` HTTP API when available so SSE pushes immediately."""
    if os.environ.get("FLEET_NO_DAEMON"):
        return post_brief(**kwargs)
    token = get_or_create_auth_token()
    port = int(os.environ.get("FLEET_PORT") or DEFAULT_PORT)
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/briefs",
        data=json.dumps(kwargs).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("brief") or data
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError, TimeoutError):
        return post_brief(**kwargs)
