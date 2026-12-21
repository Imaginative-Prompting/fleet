"""Workspace-based project resolution and session enrichment for Fleet Deck (pure Python 3 stdlib).

Resolves each session to `(project_id, project_label)` cleanly without any external app dependency:
  1. Optional user-configured project mappings in `<state_dir>/projects.json` (empty by default)
  2. Direct workspace folder (or numbered subfolder `NN-slug`) in `session.cwd` / `session.project`
  3. Unique `SESSIONS.md` owner across workspace subfolders
  4. Fallback to `classify_project_slug` / non-generic repo name / `("general", "General")`

Also computes honest `idle_seconds` / `is_quiet` (respecting working, waiting-on-owner briefs,
stalled state, and active/queued GPU tickets) and honest `recovery_hint` / `handoff_from` / `handoff_to`.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

from .briefs import classify_project_slug
from .config import (
    LOGIN_EXPIRY_BLOCK_SPAWN_SEC,
    account_cli,
    claude_login_block_reason,
    get_state_dir,
    load_settings,
    read_json,
)

_FOLDER_RE = re.compile(r"^\d{2}-[a-z0-9][a-z0-9-]*$")
_SESSION_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_-]{2,48}$")
_GENERIC_PROJECTS = frozenset({"", "default", "root", "general", "workspace", "workspaces", "github"})

QUIET_IDLE_THRESHOLD_SEC = 1500  # 25 minutes

_INDEX_CACHE: dict[str, Any] = {"key": None, "at": 0.0, "data": None}
_INDEX_TTL_SEC = 15.0


def invalidate_project_index_cache() -> None:
    _INDEX_CACHE["key"] = None
    _INDEX_CACHE["at"] = 0.0
    _INDEX_CACHE["data"] = None


def load_user_projects_config() -> list[dict[str, Any]]:
    """Load optional user project definitions from `<state_dir>/projects.json` (empty list by default)."""
    raw = read_json(get_state_dir() / "projects.json", [])
    if isinstance(raw, dict):
        raw = raw.get("projects")
    if not isinstance(raw, list):
        return []
    return [p for p in raw if isinstance(p, dict) and str(p.get("slug") or "").strip()]


def default_channel_dir() -> Path:
    """Return workspace root scanned for project folders (env override, settings.json['channel_dir'], or ~/Documents/GitHub)."""
    for env_key in ("FLEET_WORKSPACES_DIR", "FLEET_CHANNEL_DIR"):
        env_dir = str(os.environ.get(env_key) or "").strip()
        if env_dir:
            return Path(env_dir).expanduser()
    cfg_dir = str(load_settings().get("channel_dir") or "").strip()
    if cfg_dir:
        return Path(cfg_dir).expanduser()
    return Path.home() / "Documents" / "GitHub"


def normalize_channel_folder(value: Any) -> str | None:
    """Extract a channel folder root (`NN-slug`) from a direct folder or subpath."""
    if not isinstance(value, str) or not value.strip():
        return None
    trimmed = value.strip().strip("/")
    if _FOLDER_RE.match(trimmed):
        return trimmed
    first = trimmed.split("/", 1)[0]
    return first if _FOLDER_RE.match(first) else None


def _title_from_readme(readme_text: str, folder: str) -> str:
    """Mirror PO Home's `titleOf(readme, folder)` (`feed2-lines.mjs`)."""
    m = re.search(r"^#\s+(.+)$", readme_text or "", re.MULTILINE)
    if m:
        heading = re.sub(r"[`*_]", "", m.group(1)).strip()
        heading = re.sub(r"^\d{1,2}\s*(?:[·:.\-–]\s*|\s+)", "", heading)
        heading = re.sub(r"\s*\(working (?:title|name)\)\s*:.*$", "", heading, flags=re.IGNORECASE)
        heading = re.sub(
            r"\s*\((?:working (?:title|name)|project \d+|opened [^)]+)\)\s*$",
            "",
            heading,
            flags=re.IGNORECASE,
        ).strip()
        if heading:
            return heading
    words = re.sub(r"^\d+-", "", str(folder or "")).replace("-", " ").strip()
    return (words[:1].upper() + words[1:]) if words else str(folder or "Channel")


def _parse_session_names_from_md(text: str) -> set[str]:
    """Mirror PO Home's `parseSessionNames(text)` (`feed2-fleet.mjs`)."""
    found: set[str] = set()
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("|"):
            cells = [c.strip() for c in line.split("|") if c.strip()]
            if cells:
                first = re.sub(r"[`*]", "", cells[0]).strip()
                if _SESSION_TOKEN_RE.match(first) and ("-" in first or "_" in first):
                    found.add(first)
        mb = re.match(r"^[-*]\s+[`*]*([a-z][a-z0-9_-]{2,48})[`*]*(?:\s|[:(—–-]|$)", line)
        if mb and ("-" in mb.group(1) or "_" in mb.group(1)):
            found.add(mb.group(1))
        for mi in re.finditer(r"`([a-z][a-z0-9_-]{2,48})`|\*\*([a-z][a-z0-9_-]{2,48})\*\*", line):
            tok = mi.group(1) or mi.group(2)
            if tok and ("-" in tok or "_" in tok):
                found.add(tok)
    return found


def build_project_index(channel_dir: Path | None = None) -> dict[str, Any]:
    """Build cached workspace project index from `<state_dir>/projects.json` + workspace folders (zero subprocesses, 15s TTL)."""
    ch = channel_dir if channel_dir is not None else default_channel_dir()
    cache_key = f"{get_state_dir()}|{ch}"
    now = time.monotonic()
    if (
        _INDEX_CACHE["key"] == cache_key
        and _INDEX_CACHE["data"] is not None
        and (now - float(_INDEX_CACHE["at"])) < _INDEX_TTL_SEC
    ):
        return _INDEX_CACHE["data"]

    folders: list[str] = []
    if ch.is_dir():
        try:
            folders = sorted(
                entry.name
                for entry in ch.iterdir()
                if entry.is_dir() and not entry.name.startswith(".")
            )
        except OSError:
            folders = []

    folder_by_suffix: dict[str, str] = {}
    for f in folders:
        suf = re.sub(r"^\d{2}-", "", f)
        if suf:
            folder_by_suffix.setdefault(suf, f)
    home_of_folder: dict[str, str] = {}
    titles: dict[str, str] = {}
    slug_to_folder: dict[str, str] = {}

    # 1. Optional user-configured project mappings from `<state_dir>/projects.json` (empty by default)
    user_projects = load_user_projects_config()
    for entry in user_projects:
        slug = str(entry.get("slug") or "").strip().lower()
        title = str(entry.get("title") or "").strip()
        folder = str(entry.get("folder") or "").strip().strip("/")
        if not slug:
            continue
        map_folder = bool(entry.get("map_folder", True))
        if folder:
            root_folder = folder.split("/", 1)[0]
            if map_folder:
                home_of_folder.setdefault(root_folder, slug)
            slug_to_folder[slug] = root_folder
        if title:
            if map_folder:
                titles[slug] = title
            else:
                titles.setdefault(slug, title)

    # 2. Workspace folders + README titles
    for f in folders:
        home_id = home_of_folder.setdefault(f, f)
        if home_id not in titles:
            readme_txt = ""
            for fname in ("README.md", "brief.md"):
                rp = ch / f / fname
                if rp.is_file():
                    try:
                        readme_txt = rp.read_text(encoding="utf-8", errors="replace")[:4096]
                        break
                    except OSError:
                        pass
            titles[home_id] = _title_from_readme(readme_txt, f)

    # 3. SESSIONS.md unique owner map (multi-project infra seats cancel out automatically)
    owners: dict[str, set[str]] = {}
    for f in folders:
        fdir = ch / f
        cands = [fdir / "SESSIONS.md", fdir / "docs" / "SESSIONS.md"]
        jdir = fdir / "jobs"
        if jdir.is_dir():
            try:
                for entry in jdir.iterdir():
                    if entry.is_dir() and not entry.name.startswith(".") and "-bench" not in entry.name:
                        cands.append(entry / "docs" / "SESSIONS.md")
            except OSError:
                pass
        for fp in cands:
            if not fp.is_file():
                continue
            try:
                txt = fp.read_text(encoding="utf-8", errors="replace")[:128_000]
            except OSError:
                continue
            for sname in _parse_session_names_from_md(txt):
                owners.setdefault(sname, set()).add(f)

    unique_session_owner = {name: next(iter(fset)) for name, fset in owners.items() if len(fset) == 1}

    idx = {
        "channel_dir": ch,
        "channel_real": str(ch.resolve()) if ch.exists() else "",
        "home_of_folder": home_of_folder,
        "home_ids": set(home_of_folder.values()),
        "folder_by_suffix": folder_by_suffix,
        "slug_to_folder": slug_to_folder,
        "titles": titles,
        "unique_session_owner": unique_session_owner,
    }
    _INDEX_CACHE["key"] = cache_key
    _INDEX_CACHE["at"] = now
    _INDEX_CACHE["data"] = idx
    return idx


def resolve_session_project_info(
    session: dict[str, Any],
    *,
    channel_dir: Path | None = None,
    index: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Resolve `(project_id, project_label)` using the shared PO Home / Fleet rule."""
    # Respect explicit demo fixture catalog ids if already set on a demo session
    if session.get("project_id") and session.get("project_label"):
        return str(session["project_id"]), str(session["project_label"])

    idx = index if index is not None else build_project_index(channel_dir)
    home_of_folder: dict[str, str] = idx["home_of_folder"]
    home_ids: set[str] = idx["home_ids"]
    folder_by_suffix: dict[str, str] = idx["folder_by_suffix"]
    slug_to_folder: dict[str, str] = idx["slug_to_folder"]
    titles: dict[str, str] = idx["titles"]
    unique_owner: dict[str, str] = idx["unique_session_owner"]
    ch_real: str = idx["channel_real"]

    def _home_of_slug(slug: str) -> str | None:
        s = slug.strip().lower()
        if not s or s in _GENERIC_PROJECTS:
            return None
        if s in home_ids:
            return s
        nf = normalize_channel_folder(s)
        if nf and nf in home_of_folder:
            return home_of_folder[nf]
        ff = slug_to_folder.get(s)
        if ff and ff in home_of_folder:
            return home_of_folder[ff]
        if s in folder_by_suffix:
            f = folder_by_suffix[s]
            return home_of_folder.get(f, f)
        return None

    cwd = str(session.get("cwd") or "").strip()
    proj = str(session.get("project") or "").strip()
    name = str(session.get("name") or "").strip()

    # 1. CWD directly inside a workspace folder (`<workspace_dir>/<folder>(/...)`)
    if cwd and ch_real:
        try:
            cwd_real = os.path.realpath(cwd)
            if cwd_real.startswith(ch_real + os.sep):
                rel = cwd_real[len(ch_real) + 1 :]
                top_folder = rel.split(os.sep, 1)[0]
                if top_folder and top_folder in home_of_folder:
                    pid = home_of_folder[top_folder]
                    return pid, titles.get(pid, _title_from_readme("", top_folder))
        except OSError:
            pass

    # 2. Explicit `session.project` (direct Home ID, channel folder, known slug, or folder suffix)
    if proj:
        hit = _home_of_slug(proj)
        if hit:
            return hit, titles.get(hit, _title_from_readme("", hit))

    # 3. Unique `SESSIONS.md` owner (resolves channel-root workers like `wm-thumb`, `amv-flo`, `po-inbox`)
    if name and name in unique_owner:
        folder = unique_owner[name]
        pid = home_of_folder.get(folder, folder)
        return pid, titles.get(pid, _title_from_readme("", folder))

    # 4. Fallback `classify_project_slug` (mapped into Home IDs when possible)
    cslug = classify_project_slug(
        name=name,
        project=proj,
        cwd=cwd,
        refs=session.get("refs") if isinstance(session.get("refs"), list) else None,
    )
    cslug_low = str(cslug or "").strip().lower()
    if cslug_low and cslug_low not in _GENERIC_PROJECTS:
        hit = _home_of_slug(cslug_low)
        if hit:
            return hit, titles.get(hit, _title_from_readme("", hit))
        if cslug_low.startswith("fleet-deck"):
            return "fleet-deck", "Fleet Deck"
        return cslug_low, titles.get(cslug_low, cslug_low.replace("-", " ").replace("_", " ").title())

    # 5. Non-generic standalone workspace repo name
    proj_low = proj.lower()
    if proj_low and proj_low not in _GENERIC_PROJECTS:
        if proj_low.startswith("fleet-deck"):
            return "fleet-deck", "Fleet Deck"
        return proj_low, titles.get(proj_low, proj.replace("-", " ").replace("_", " ").title())

    return "general", "General"


def extract_gpu_ticket_holders(gpu_info: Any) -> set[str]:
    """Return lowercase session names currently holding or queued for a GPU ticket."""
    holders: set[str] = set()
    if not isinstance(gpu_info, dict):
        return holders

    def _add(obj: Any) -> None:
        if isinstance(obj, dict):
            who = str(obj.get("who") or "").strip().lower()
            if who:
                holders.add(who)
        elif isinstance(obj, str):
            raw = obj.strip()
            if ":" in raw:
                who = raw.split(":", 1)[0].strip().lower()
                if who and " " not in who:
                    holders.add(who)
        elif isinstance(obj, list):
            for entry in obj:
                _add(entry)

    _add(gpu_info.get("holder"))
    _add(gpu_info.get("hold"))
    _add(gpu_info.get("running"))
    _add(gpu_info.get("queue"))
    for bucket_key in ("parallel", "modal"):
        bucket = gpu_info.get(bucket_key)
        if isinstance(bucket, dict):
            _add(bucket.get("running"))
            _add(bucket.get("waiting"))
        elif isinstance(bucket, list):
            _add(bucket)
    return holders


def sanitize_handoff_meta(raw: Any) -> dict[str, Any] | None:
    """Return privacy-safe handoff link metadata (never exposes host paths)."""
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    for k in ("name", "account", "account_label", "parked_name", "at", "mode"):
        val = raw.get(k)
        if val is not None and val != "":
            out[k] = val
    hp = str(raw.get("handoff_path") or "").strip()
    hn = str(raw.get("handoff_name") or "").strip()
    if hn:
        out["handoff_name"] = Path(hn).name
    elif hp:
        out["handoff_name"] = Path(hp).name
    return out or None


def _account_usage_score(acc: dict[str, Any]) -> float:
    vals = [
        float(acc[k])
        for k in ("five_hour_pct", "seven_day_pct")
        if acc.get(k) is not None and isinstance(acc.get(k), (int, float))
    ]
    return max(vals) if vals else 0.0


def _account_is_at_limit(acc: dict[str, Any]) -> bool:
    if acc.get("rate_limited"):
        return True
    for k in ("five_hour_pct", "seven_day_pct"):
        v = acc.get(k)
        if isinstance(v, (int, float)) and float(v) >= 95.0:
            return True
    return False


def pick_recovery_account(
    session: dict[str, Any],
    accounts: list[dict[str, Any]],
    *,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Pick the best enabled, logged-in, same-CLI alternative account with headroom (distinct pool)."""
    sess_acc = str(session.get("account") or "").strip()
    sess_cli = str(session.get("cli") or "").strip().lower()
    if not sess_cli and sess_acc:
        sess_cli = str(account_cli(sess_acc) or "").lower()
    if not sess_cli:
        return None

    acct_list = list(accounts or [])
    if acct_list and not any(isinstance(a, dict) and "pool_id" in a for a in acct_list):
        try:
            from .usage import apply_account_identity_checks

            acct_list, _, _ = apply_account_identity_checks(acct_list)
        except Exception:
            pass

    sess_pool_id: str | None = None
    for a in acct_list:
        if isinstance(a, dict) and str(a.get("id") or "").strip() == sess_acc:
            sess_pool_id = str(a.get("pool_id") or sess_acc)
            break

    # Deduplicate candidate pools: treat duplicate-account slots as ONE pool and never pick the same pool as sess_acc.
    pool_reps: dict[str, dict[str, Any]] = {}
    for a in acct_list:
        if not isinstance(a, dict):
            continue
        aid = str(a.get("id") or "").strip()
        if not aid or aid == sess_acc:
            continue
        pid = str(a.get("pool_id") or aid)
        if sess_pool_id and pid == sess_pool_id:
            continue
        if sess_acc and sess_acc in (a.get("shared_pool_with") or []):
            continue
        acli = str(a.get("cli") or account_cli(aid) or "").strip().lower()
        if acli != sess_cli:
            continue
        if a.get("enabled") is False or not a.get("logged_in", True):
            continue
        if acli == "claude":
            login_blocked, _ = claude_login_block_reason(a, now=now, threshold_sec=LOGIN_EXPIRY_BLOCK_SPAWN_SEC)
            if login_blocked:
                continue
        if _account_is_at_limit(a):
            continue
        if pid not in pool_reps or a.get("pool_canonical"):
            pool_reps[pid] = a

    if not pool_reps:
        return None
    candidates = [(_account_usage_score(a), a) for a in pool_reps.values()]
    candidates.sort(key=lambda pair: (pair[0], str(pair[1].get("id") or "")))
    return candidates[0][1]


def compute_recovery_hint(
    session: dict[str, Any],
    accounts: list[dict[str, Any]],
) -> str | None:
    """Return honest plain-English move/handoff guidance when a session is stalled or near its account limit."""
    sess_acc = str(session.get("account") or "").strip()
    sess_cli = str(session.get("cli") or "").strip().lower()
    if not sess_cli and sess_acc:
        sess_cli = str(account_cli(sess_acc) or "").lower()
    name = str(session.get("name") or "this session").strip()

    if session.get("orphaned") or str(session.get("state") or "").strip().lower() == "orphaned":
        return f"{name} is orphaned (not under Fleet's launcher) — relaunch in place to restore ~/Documents access."

    acc_by_id = {str(a.get("id") or ""): a for a in (accounts or []) if isinstance(a, dict)}
    cur_acc = acc_by_id.get(sess_acc) or {}
    cur_label = str(cur_acc.get("label") or sess_acc or sess_cli or "current account").split(" (")[0].strip()

    api_err = session.get("api_error_status") if isinstance(session.get("api_error_status"), dict) else {}
    api_err_state = str(api_err.get("state") or "").lower()
    needs_recovery = bool(
        session.get("stalled")
        or session.get("limit")
        or session.get("blocked_dialog")
        or api_err_state in ("limit", "rate_limit", "auth", "error")
        or (cur_acc and (_account_is_at_limit(cur_acc) or _account_usage_score(cur_acc) >= 90.0))
    )
    if not needs_recovery:
        return None

    target = pick_recovery_account(session, accounts)
    if target is not None:
        tgt_label = str(target.get("label") or target.get("id") or "").split(" (")[0].strip()
        if sess_cli == "claude":
            return f"Start a fresh {name} on {tgt_label} from a handoff (the old {cur_label} seat gets parked)."
        return f"Move {name} to {tgt_label} (same CLI, keeps its session)."

    cli_name = {"claude": "Claude", "codex": "Codex", "agy": "Antigravity"}.get(sess_cli, sess_cli or "account")
    return f"All {cli_name} accounts are near their limit — wait for {cur_label} to reset or park {name}."


def enrich_sessions_for_deck(
    sessions: list[dict[str, Any]],
    parked: list[dict[str, Any]],
    *,
    briefs: list[dict[str, Any]] | None = None,
    accounts: list[dict[str, Any]] | None = None,
    gpu_info: Any = None,
    now: float | None = None,
    channel_dir: Path | None = None,
) -> None:
    """In-place enrich live & parked sessions with Item 5 redesign data contracts."""
    ts_now = time.time() if now is None else float(now)
    idx = build_project_index(channel_dir)
    gpu_holders = extract_gpu_ticket_holders(gpu_info)

    active_brief_sessions: set[str] = set()
    for b in briefs or []:
        if isinstance(b, dict) and b.get("status") == "open" and not b.get("stale"):
            bs = str(b.get("session") or "").strip().lower()
            if bs:
                active_brief_sessions.add(bs)

    # First pass: resolve project_id & project_label for all live and parked sessions
    for s in sessions:
        if not isinstance(s, dict):
            continue
        pid, plabel = resolve_session_project_info(s, index=idx)
        s["project_id"] = pid
        s["project_label"] = plabel

    for p in parked:
        if not isinstance(p, dict):
            continue
        pid, plabel = resolve_session_project_info(p, index=idx)
        p["project_id"] = pid
        p["project_label"] = plabel
        if "handoff_to" in p:
            p["handoff_to"] = sanitize_handoff_meta(p.get("handoff_to"))
        if "handoff_from" in p:
            p["handoff_from"] = sanitize_handoff_meta(p.get("handoff_from"))

    # Compute optional per-project headline from director's latest plain-English activity_summary
    project_headlines: dict[str, tuple[int, float, str]] = {}
    for s in sessions:
        if not isinstance(s, dict):
            continue
        pid = str(s.get("project_id") or "")
        summary = str(s.get("activity_summary") or s.get("last_snippet") or "").strip()
        if not pid or not summary:
            continue
        is_dir = str(s.get("role") or "").lower() == "director"
        is_work = str(s.get("state") or "").lower() in ("working", "busy")
        rank = (4 if is_dir else 0) + (2 if is_work else 0)
        last_at = float(s.get("last_active_at") or s.get("last_output_at") or s.get("started_at") or 0.0)
        prev = project_headlines.get(pid)
        if prev is None or (rank, last_at) > (prev[0], prev[1]):
            project_headlines[pid] = (rank, last_at, summary)

    # Second pass: idle_seconds, is_quiet, project_headline, handoff links, recovery_hint
    accts = list(accounts or [])
    for s in sessions:
        if not isinstance(s, dict):
            continue
        pid = str(s.get("project_id") or "")
        if pid in project_headlines:
            s["project_headline"] = project_headlines[pid][2]
        else:
            s.setdefault("project_headline", "")

        sname_low = str(s.get("name") or "").strip().lower()
        st_low = str(s.get("state") or "").strip().lower()
        last_at_raw = s.get("last_active_at") or s.get("last_output_at") or s.get("started_at")
        idle_sec: int | None = None
        try:
            if last_at_raw is not None and float(last_at_raw) > 0:
                idle_sec = max(0, int(round(ts_now - float(last_at_raw))))
        except (TypeError, ValueError):
            idle_sec = None
        s["idle_seconds"] = idle_sec

        never_quiet = (
            st_low in ("working", "busy", "starting", "attention", "orphaned")
            or sname_low in active_brief_sessions
            or bool(s.get("orphaned"))
            or bool(s.get("stalled"))
            or bool(s.get("limit"))
            or bool(s.get("blocked_dialog"))
            or sname_low in gpu_holders
        )
        s["is_quiet"] = bool((not never_quiet) and (idle_sec is not None) and (idle_sec > QUIET_IDLE_THRESHOLD_SEC))

        if "handoff_from" in s:
            s["handoff_from"] = sanitize_handoff_meta(s.get("handoff_from"))
        if "handoff_to" in s:
            s["handoff_to"] = sanitize_handoff_meta(s.get("handoff_to"))

        if not s.get("recovery_hint"):
            s["recovery_hint"] = compute_recovery_hint(s, accts)
