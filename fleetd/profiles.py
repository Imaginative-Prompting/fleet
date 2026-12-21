"""Multi-account Claude profile management and cross-CLI MCP registration."""
from __future__ import annotations

import copy
import json
import os
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .config import (
    AGY_BIN,
    AGY_FORCE_FILE_ENV,
    CLAUDE_BIN,
    CLAUDE_PRIMARY_DIR,
    CODEX_BIN,
    GITHUB_ROOT,
    IM_PROMPTING_ROOT,
    REPO_ROOT,
    agy_dir_for_account,
    agy_file_token_login_status,
    agy_home_for_account,
    agy_settings_path,
    agy_subprocess_env,
    agy_uses_file_tokens,
    codex_config_toml_path,
    codex_home_for_account,
    codex_homes,
    codex_subprocess_env,
    ensure_dirs,
    get_account,
    is_default_codex_home,
    get_browser_account,
    get_state_dir,
    list_workspaces,
    load_accounts,
    invalidate_claude_keychain_meta_cache,
    read_claude_keychain_login_meta,
    read_json,
    real_home,
    save_accounts,
    seed_fresh_install_settings,
    write_json_atomic,
)

SHARED_CLAUDE_ENTRIES = ("CLAUDE.md", "skills", "commands", "agents", "rules")
MCP_ALLOW_PERMISSIONS = [
    "mcp__ip-fleet__fleet_list",
    "mcp__ip-fleet__fleet_send",
    "mcp__ip-fleet__fleet_interrupt",
    "mcp__ip-fleet__fleet_peek",
    "mcp__ip-fleet__fleet_spawn",
    "mcp__ip-fleet__fleet_propose_spawn",
    "mcp__ip-fleet__fleet_post_brief",
    "mcp__ip-fleet__fleet_list_briefs",
    "mcp__ip-fleet__fleet_resolve_brief",
    "mcp__ip-fleet__fleet_usage",
    "mcp__agent-browser",
]


def _preferred_python_bin() -> str:
    hb = "/opt/homebrew/bin/python3"
    if os.path.isfile(hb) and os.access(hb, os.X_OK):
        return hb
    return "python3"


def _backup_file(path: Path) -> None:
    if not path.exists() or path.is_symlink():
        return
    ensure_dirs()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    safe = str(path).lstrip("/").replace("/", "__")
    dst = get_state_dir() / "backups" / f"{safe}.{stamp}.bak"
    if not dst.exists():
        try:
            shutil.copy2(path, dst)
        except OSError:
            pass


def mcp_server_spec_stdio() -> dict[str, Any]:
    """Return canonical stdio MCP server definition for `ip-fleet`."""
    return {
        "type": "stdio",
        "command": _preferred_python_bin(),
        "args": ["-m", "fleetd.mcp_server"],
        "env": {"PYTHONPATH": str(REPO_ROOT)},
    }


def mcp_agent_browser_spec_stdio() -> dict[str, Any]:
    """Return audited stdio MCP server definition for Fleet's persistent Agent Browser (pinned chrome-devtools-mcp)."""
    return {
        "type": "stdio",
        "command": _preferred_python_bin(),
        "args": ["-m", "fleetd.agent_browser_mcp"],
        "env": {"PYTHONPATH": str(REPO_ROOT)},
    }


def _statusline_command(profile_id: str) -> str:
    return f"{_preferred_python_bin()} {REPO_ROOT / 'fleetd' / 'statusline_hook.py'} {profile_id}"


def _claude_json_path(account: dict[str, Any]) -> Path:
    cfg = Path(account["config_dir"])
    if account.get("is_default") or cfg == Path.home() / ".claude":
        return Path.home() / ".claude.json"
    return cfg / ".claude.json"


def _merge_claude_settings(settings_path: Path, profile_id: str, force_bypass: bool) -> None:
    if settings_path.exists():
        _backup_file(settings_path)
        current = read_json(settings_path, {})
        if not isinstance(current, dict):
            current = {}
    else:
        base = read_json(Path.home() / ".claude" / "settings.json", {})
        current = copy.deepcopy(base) if isinstance(base, dict) else {}

    perms = current.setdefault("permissions", {})
    allow = perms.setdefault("allow", [])
    for item in MCP_ALLOW_PERMISSIONS:
        if item not in allow:
            allow.append(item)
    if force_bypass:
        perms["defaultMode"] = "bypassPermissions"
        current["skipDangerousModePermissionPrompt"] = True

    current["crossSessionInbound"] = "accept"
    current["statusLine"] = {
        "type": "command",
        "command": _statusline_command(profile_id),
        "padding": 0,
    }
    write_json_atomic(settings_path, current, mode=0o600)


def _primary_claude_json_path() -> Path:
    if CLAUDE_PRIMARY_DIR == Path.home() / ".claude":
        return Path.home() / ".claude.json"
    return CLAUDE_PRIMARY_DIR.parent / ".claude.json"


def _trusted_dirs_seed(extra_dirs: list[str] | None = None) -> list[str]:
    dirs: list[str] = []
    seen: set[str] = set()

    def _add(p: str | None) -> None:
        if not p:
            return
        for cand in (p, os.path.abspath(os.path.expanduser(p))):
            if cand not in seen:
                seen.add(cand)
                dirs.append(cand)
            try:
                rp = os.path.realpath(cand)
                if rp not in seen:
                    seen.add(rp)
                    dirs.append(rp)
            except OSError:
                pass

    primary_cj = read_json(_primary_claude_json_path(), {})
    if isinstance(primary_cj, dict):
        for proj_path, meta in (primary_cj.get("projects") or {}).items():
            if isinstance(meta, dict) and meta.get("hasTrustDialogAccepted"):
                _add(str(proj_path))

    for ws in list_workspaces():
        _add(ws)
    for tmp in ("/tmp", "/private/tmp"):
        _add(tmp)
    for d in extra_dirs or []:
        _add(d)
    return dirs


_CLAUDE_MD_IMPORT_RE = re.compile(
    r"(?:^|[\s(])@((?:\.\.?/|/|~/)[^\s)\"'`,;>]+|[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\.(?:md|txt|json|ya?ml))"
)


def is_owned_repo_dir(cwd: str) -> bool:
    """Return True if `cwd` lives inside the owner's GitHub/workspace roots."""
    try:
        real = Path(os.path.realpath(os.path.abspath(os.path.expanduser(cwd))))
        for root in (IM_PROMPTING_ROOT, GITHUB_ROOT):
            try:
                real.relative_to(Path(os.path.realpath(str(root))))
                return True
            except ValueError:
                continue
    except OSError:
        return False
    return False


def detect_external_claude_md_imports(cwd: str) -> list[str]:
    """Return resolved paths of `@...` imports in cwd + ancestor CLAUDE.md / .claude/rules that lie outside `cwd`."""
    abs_cwd = os.path.realpath(os.path.abspath(os.path.expanduser(cwd)))
    root_path = Path(abs_cwd)
    if not root_path.is_dir():
        return []

    home_real = Path(os.path.realpath(str(Path.home())))
    search_dirs: list[Path] = []
    cur = root_path
    while True:
        search_dirs.append(cur)
        if cur == home_real or cur == cur.parent:
            break
        cur = cur.parent

    md_files: list[Path] = []
    for d in search_dirs:
        for rel in ("CLAUDE.md", ".claude/CLAUDE.md"):
            cand = d / rel
            if cand.is_file():
                md_files.append(cand)
        rules_dir = d / ".claude" / "rules"
        if rules_dir.is_dir():
            md_files.extend(sorted(p for p in rules_dir.rglob("*.md") if p.is_file()))

    external: list[str] = []
    seen: set[str] = set()
    for mf in md_files:
        try:
            text = mf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        in_fence = False
        for line in text.splitlines():
            if line.strip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for m in _CLAUDE_MD_IMPORT_RE.finditer(line):
                raw_ref = m.group(1).rstrip(".:;")
                if raw_ref.startswith("~/"):
                    target = Path(os.path.expanduser(raw_ref))
                elif raw_ref.startswith("/"):
                    target = Path(raw_ref)
                else:
                    target = mf.parent / raw_ref
                try:
                    resolved = Path(os.path.realpath(str(target)))
                    if not resolved.exists():
                        continue
                    resolved.relative_to(root_path)
                except ValueError:
                    rstr = str(resolved)
                    if rstr not in seen:
                        seen.add(rstr)
                        external.append(rstr)
                except OSError:
                    continue
    return external


def nearest_ancestor_covering(cwd: str, external_paths: list[str]) -> str | None:
    """Find the nearest ancestor of `cwd` that encloses every path in `external_paths` (without crossing $HOME)."""
    if not external_paths:
        return None
    try:
        all_paths = [os.path.realpath(os.path.abspath(cwd))] + [os.path.realpath(p) for p in external_paths]
        common = Path(os.path.commonpath(all_paths))
        home = Path(os.path.realpath(str(Path.home())))
        if common == Path("/") or common == home or not common.is_dir():
            return None
        return str(common)
    except ValueError:
        return None


def ensure_claude_workspace_trust(
    json_path: Path,
    extra_dirs: list[str] | None = None,
    approve_external_includes_for: list[str] | None = None,
) -> bool:
    """Ensure workspace folders are pre-trusted and first-run/external-import modals are suppressed in `.claude.json`."""
    dirs = _trusted_dirs_seed(extra_dirs)
    ext_approve_set: set[str] = set()
    for d in approve_external_includes_for or []:
        if not d:
            continue
        ap = os.path.abspath(os.path.expanduser(d))
        rp = os.path.realpath(ap)
        ext_approve_set.add(ap)
        ext_approve_set.add(rp)
        if ap not in dirs:
            dirs.append(ap)
        if rp not in dirs:
            dirs.append(rp)

    data = read_json(json_path, {})
    if not isinstance(data, dict):
        data = {}
    changed = False
    is_non_primary = json_path.resolve() != _primary_claude_json_path().resolve()
    if is_non_primary:
        quiet_defaults = {
            "hasCompletedOnboarding": True,
            "shiftEnterKeyBindingInstalled": True,
            "theme": "dark-daltonized",
            "hasSeenAutoDefaultNudge": True,
            "hasResetAutoModeOptInForDefaultOffer": True,
            "hasSeenAutoModeEntryWarning": True,
            "effortCalloutDismissed": True,
            "effortCalloutV2Dismissed": True,
            "remoteDialogSeen": True,
            "hasSeenTasksHint": True,
            "hasSeenStashHint": True,
            "bypassPermissionsModeAccepted": True,
        }
        for k, v in quiet_defaults.items():
            if data.get(k) is not v:
                data[k] = v
                changed = True
    projects = data.setdefault("projects", {})
    for d in dirs:
        entry = projects.get(d)
        if not isinstance(entry, dict):
            entry = {"hasTrustDialogAccepted": True, "allowedTools": []}
            projects[d] = entry
            changed = True
        elif not entry.get("hasTrustDialogAccepted"):
            entry["hasTrustDialogAccepted"] = True
            changed = True
        if d in ext_approve_set:
            for flag in (
                "hasTrustDialogHooksAccepted",
                "hasClaudeMdExternalIncludesApproved",
                "hasClaudeMdExternalIncludesWarningShown",
            ):
                if entry.get(flag) is not True:
                    entry[flag] = True
                    changed = True
    if changed:
        write_json_atomic(json_path, data, mode=0o600)
    return changed


def _merge_claude_json_mcp(json_path: Path) -> None:
    if json_path.exists():
        _backup_file(json_path)
        data = read_json(json_path, {})
        if not isinstance(data, dict):
            data = {}
    else:
        data = {
            "hasCompletedOnboarding": True,
            "shiftEnterKeyBindingInstalled": True,
            "theme": "dark-daltonized",
        }
    servers = data.setdefault("mcpServers", {})
    servers["ip-fleet"] = mcp_server_spec_stdio()
    servers["agent-browser"] = mcp_agent_browser_spec_stdio()
    write_json_atomic(json_path, data, mode=0o600)
    ensure_claude_workspace_trust(json_path)


def _symlink_shared_claude_entries(profile_dir: Path) -> None:
    primary = Path.home() / ".claude"
    for name in SHARED_CLAUDE_ENTRIES:
        src = primary / name
        dst = profile_dir / name
        if not src.exists():
            continue
        if dst.is_symlink():
            if os.readlink(dst) == str(src):
                continue
            dst.unlink()
        elif dst.exists():
            continue
        os.symlink(src, dst)


def ensure_codex_workspace_trust(
    cwd: str,
    *,
    config_path: Path | None = None,
    require_owned: bool = True,
) -> bool:
    """Pre-trust an owned project folder in `~/.codex/config.toml` so Codex never stalls on 'Trust this folder?'.

    Never writes blanket `$HOME` or `~/Documents/GitHub` entries; validates TOML with stdlib `tomllib`
    before atomic write so existing config/comments are preserved verbatim.
    """
    import tomllib

    if not cwd:
        return False
    abs_cwd = os.path.abspath(os.path.expanduser(cwd))
    real_cwd = os.path.realpath(abs_cwd)
    if require_owned and not is_owned_repo_dir(abs_cwd):
        return False

    forbidden = {
        os.path.realpath(str(Path.home())),
        os.path.abspath(str(Path.home())),
        os.path.realpath(str(GITHUB_ROOT)),
        os.path.abspath(str(GITHUB_ROOT)),
        "/",
    }
    candidates: list[str] = []
    for p in (abs_cwd, real_cwd):
        if p and p not in forbidden and p not in candidates:
            candidates.append(p)
    if not candidates:
        return False

    # Resolve symlinks so the atomic replace below rewrites the shared file, never the link itself
    # (`~/.codex-2/config.toml` is a symlink to `~/.codex/config.toml`).
    cfg = Path(os.path.realpath(str(config_path or (Path.home() / ".codex" / "config.toml"))))
    if not cfg.parent.exists():
        return False

    raw = cfg.read_text(encoding="utf-8") if cfg.exists() else ""
    try:
        parsed = tomllib.loads(raw) if raw.strip() else {}
    except Exception:
        return False

    projects = parsed.get("projects") if isinstance(parsed.get("projects"), dict) else {}
    to_add: list[str] = []
    for p in candidates:
        entry = projects.get(p)
        if isinstance(entry, dict) and entry.get("trust_level") == "trusted":
            continue
        to_add.append(p)
    if not to_add:
        return False

    blocks: list[str] = []
    for p in to_add:
        escaped = p.replace("\\", "\\\\").replace('"', '\\"')
        blocks.append(f'[projects."{escaped}"]\ntrust_level = "trusted"\n')

    sep = "" if (not raw or raw.endswith("\n\n")) else ("\n" if raw.endswith("\n") else "\n\n")
    updated = raw + sep + "\n".join(blocks)
    # Verify resulting TOML parses cleanly before touching disk
    tomllib.loads(updated)

    tmp = cfg.with_name(f".{cfg.name}.tmp.{os.getpid()}")
    tmp.write_text(updated, encoding="utf-8")
    try:
        if cfg.exists():
            os.chmod(tmp, cfg.stat().st_mode & 0o777)
    except OSError:
        pass
    os.replace(tmp, cfg)
    return True


def _toml_scalar(val: Any) -> str | None:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, str):
        return json.dumps(val)
    return None


def ensure_codex_hook_trust(home: Path | str, *, default_home: Path | None = None) -> int:
    """Carry the default Codex home's hook trust to `home` when its hooks.json IS the same file.

    Codex keys hook trust by the hooks.json path as given (`<CODEX_HOME>/hooks.json:<event>:<i>:<j>`), so a
    home that symlinks the shared hooks.json (`~/.codex-2/hooks.json -> ~/.codex/hooks.json`) re-asks
    "Hooks need review" and a headless seat sits on that dialog. Trust is mirrored only for the identical
    file (same real path); a home with its own hooks.json still needs the owner's review. Returns entries added.
    """
    import tomllib

    src_home = Path(os.path.expanduser(str(default_home or (Path.home() / ".codex"))))
    dst_home = Path(os.path.expanduser(str(home)))
    src_hooks, dst_hooks = str(src_home / "hooks.json"), str(dst_home / "hooks.json")
    if os.path.abspath(src_hooks) == os.path.abspath(dst_hooks):
        return 0
    try:
        if not os.path.exists(dst_hooks) or os.path.realpath(dst_hooks) != os.path.realpath(src_hooks):
            return 0
        src_cfg = codex_config_toml_path(src_home)
        dst_cfg = codex_config_toml_path(dst_home)
        src_state = (tomllib.loads(src_cfg.read_text(encoding="utf-8")).get("hooks") or {}).get("state") or {}
        raw = dst_cfg.read_text(encoding="utf-8") if dst_cfg.exists() else ""
        dst_state = ((tomllib.loads(raw) if raw.strip() else {}).get("hooks") or {}).get("state") or {}
    except (OSError, ValueError):
        return 0
    if not isinstance(src_state, dict) or not isinstance(dst_state, dict):
        return 0

    blocks: list[str] = []
    for key, entry in src_state.items():
        if not (isinstance(key, str) and key.startswith(src_hooks + ":") and isinstance(entry, dict)):
            continue
        dst_key = dst_hooks + key[len(src_hooks):]
        if dst_key in dst_state:
            continue  # already trusted, or reviewed differently on purpose: never override
        lines = [f"[hooks.state.{json.dumps(dst_key)}]"]
        for k, v in entry.items():
            sv = _toml_scalar(v)
            if sv is not None and re.fullmatch(r"[A-Za-z0-9_-]+", str(k)):
                lines.append(f"{k} = {sv}")
        if len(lines) > 1:
            blocks.append("\n".join(lines) + "\n")
    if not blocks:
        return 0

    sep = "" if (not raw or raw.endswith("\n\n")) else ("\n" if raw.endswith("\n") else "\n\n")
    updated = raw + sep + "\n".join(blocks)
    tomllib.loads(updated)  # never write a config Codex can't parse
    if dst_cfg.exists():
        _backup_file(dst_cfg)
    tmp = dst_cfg.with_name(f".{dst_cfg.name}.tmp.{os.getpid()}")
    tmp.write_text(updated, encoding="utf-8")
    try:
        if dst_cfg.exists():
            os.chmod(tmp, dst_cfg.stat().st_mode & 0o777)
    except OSError:
        pass
    os.replace(tmp, dst_cfg)
    return len(blocks)


def _register_codex_mcp() -> bool:
    """Register Fleet's MCP servers in every Codex home's `config.toml` (shared symlinked configs once)."""
    results: list[bool] = []
    seen: set[str] = set()
    for home in codex_homes():
        cfg = codex_config_toml_path(home)
        if str(cfg) in seen:
            continue
        seen.add(str(cfg))
        results.append(_register_codex_mcp_at(cfg))
    return bool(results) and all(results)


def _register_codex_mcp_at(codex_cfg: Path) -> bool:
    if not codex_cfg.parent.exists():
        return False
    _backup_file(codex_cfg)
    text = codex_cfg.read_text(encoding="utf-8") if codex_cfg.exists() else ""
    py_bin = _preferred_python_bin()

    for key, mod in (("ip_fleet", "fleetd.mcp_server"), ("agent_browser", "fleetd.agent_browser_mcp")):
        block = (
            f"\n[mcp_servers.{key}]\n"
            f'command = "{py_bin}"\n'
            f'args = ["-m", "{mod}"]\n'
            "startup_timeout_sec = 20\n"
            "enabled = true\n"
            f"\n[mcp_servers.{key}.env]\n"
            f'PYTHONPATH = "{REPO_ROOT}"\n'
        )
        pattern = re.compile(
            rf"\n?\[mcp_servers\.{re.escape(key)}\][\s\S]*?(?=\n\[(?!mcp_servers\.{re.escape(key)}\.)|\Z)"
        )
        if f"[mcp_servers.{key}]" in text:
            text = pattern.sub(block.rstrip("\n"), text, count=1).rstrip() + "\n"
        else:
            text = text.rstrip() + "\n" + block
    codex_cfg.write_text(text, encoding="utf-8")
    return True


# Config an extra agy account shares with the default one (everything else in its state dir, above all the
# OAuth token, onboarding state, quota cache and conversation store, stays its own).
AGY_SHARED_STATE_ENTRIES = ("settings.json", "mcp", "builtin", "bin")


def _link_missing_entries(src: Path, dst: Path, *, skip: set[str]) -> int:
    """Symlink every entry of `src` into `dst` that `dst` doesn't have yet; drop our links whose target vanished."""
    added = 0
    try:
        names = sorted(os.listdir(src))
    except OSError:
        return 0
    for name in names:
        if name in skip:
            continue
        target = src / name
        link = dst / name
        if link.is_symlink() or link.exists():
            continue
        try:
            link.symlink_to(target)
            added += 1
        except OSError:
            pass
    try:
        for name in os.listdir(dst):
            link = dst / name
            if link.is_symlink() and os.readlink(link) == str(src / name) and not os.path.lexists(src / name):
                link.unlink()
    except OSError:
        pass
    return added


def ensure_agy_account_home(acc: dict[str, Any] | None) -> Path | None:
    """Build or refresh an extra agy account's private HOME; None for the default account.

    agy only finds its state under `$HOME/.gemini/antigravity-cli`, so `agy-N` runs with HOME=<account home>:
    a directory of symlinks to every entry of the real home (so tools, skills, git and ssh config resolve
    as usual) except `.gemini`, whose entries are linked too except `antigravity-cli`. That one is the
    account's own state dir (token, onboarding, quota cache, conversations), sharing only
    AGY_SHARED_STATE_ENTRIES with the default account. Idempotent; new real-home entries are picked up on
    every spawn, and nothing that isn't one of our symlinks is ever replaced.
    """
    if not agy_uses_file_tokens(acc):
        return None
    real = real_home()
    home = agy_home_for_account(acc)
    state = agy_dir_for_account(acc)
    default_state = real / ".gemini" / "antigravity-cli"
    for d in (home, home / ".gemini", state):
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    # Never link an agy account home into itself or another account's home.
    skip_top = {".gemini"}
    for other in load_accounts():
        if other.get("cli") != "agy" or not agy_uses_file_tokens(other):
            continue
        try:
            oh = agy_home_for_account(other)
        except ValueError:
            continue
        if oh.parent == real:
            skip_top.add(oh.name)
    _link_missing_entries(real, home, skip=skip_top)
    _link_missing_entries(real / ".gemini", home / ".gemini", skip={"antigravity-cli"})
    for name in AGY_SHARED_STATE_ENTRIES:
        src, link = default_state / name, state / name
        if os.path.lexists(src) and not os.path.lexists(link):
            try:
                link.symlink_to(src)
            except OSError:
                pass
    return home


def _register_agy_mcp() -> bool:
    if not os.path.exists(AGY_BIN):
        return False
    py_bin = _preferred_python_bin()
    ok_all = True
    for name, mod in (("ip-fleet", "fleetd.mcp_server"), ("agent-browser", "fleetd.agent_browser_mcp")):
        try:
            r = subprocess.run(
                [
                    AGY_BIN,
                    "mcp",
                    "add",
                    "--env",
                    f"PYTHONPATH={REPO_ROOT}",
                    name,
                    "--",
                    py_bin,
                    "-m",
                    mod,
                ],
                capture_output=True,
                text=True,
                timeout=15,
                env=agy_subprocess_env(None),
            )
            if r.returncode != 0:
                ok_all = False
        except Exception:
            ok_all = False
    return ok_all


def register_agent_browser_mcp_all() -> dict[str, Any]:
    """Register the audited `agent-browser` MCP server across claude-1..4, Codex, and Antigravity."""
    out: dict[str, Any] = {"claude": [], "codex": False, "agy": False}
    for acc in load_accounts():
        if acc.get("cli") != "claude":
            continue
        pid = str(acc["id"])
        cfg_dir = Path(acc["config_dir"])
        if not cfg_dir.exists():
            continue
        _merge_claude_json_mcp(_claude_json_path(acc))
        is_primary = bool(acc.get("is_default")) or cfg_dir == Path.home() / ".claude"
        _merge_claude_settings(cfg_dir / "settings.json", pid, force_bypass=not is_primary)
        out["claude"].append(pid)
    out["codex"] = _register_codex_mcp()
    out["agy"] = _register_agy_mcp()
    return out


def ensure_agy_workspace_trust(cwd: str, settings_path: Path | None = None) -> bool:
    """Add `cwd` to Antigravity CLI `trustedWorkspaces` so first launch never blocks on a trust prompt."""
    sp = settings_path or agy_settings_path(None)
    abs_cwd = os.path.abspath(os.path.expanduser(cwd))
    real_cwd = os.path.realpath(abs_cwd)
    targets = [abs_cwd] + ([real_cwd] if real_cwd != abs_cwd else [])

    data = read_json(sp, {})
    if not isinstance(data, dict):
        data = {}
    trusted = data.get("trustedWorkspaces")
    if not isinstance(trusted, list):
        trusted = []
    changed = False
    for t in targets:
        if t not in trusted:
            trusted.append(t)
            changed = True
    if not changed:
        return False
    data["trustedWorkspaces"] = trusted
    try:
        write_json_atomic(sp, data, mode=0o600)
        return True
    except OSError:
        return False


def ensure_claude_memory_symlink(cfg_dir: Path, cwd: str, primary_dir: Path | None = None) -> bool:
    """Ensure secondary Claude profile `projects/<slug>/memory` symlinks to `~/.claude`'s shared memory."""
    primary_claude_dir = primary_dir or CLAUDE_PRIMARY_DIR
    try:
        if os.path.abspath(str(cfg_dir)) == os.path.abspath(str(primary_claude_dir)):
            return False
    except OSError:
        return False
    abs_cwd = os.path.abspath(os.path.expanduser(cwd))
    real_cwd = os.path.realpath(abs_cwd)
    slugs = [abs_cwd.replace("/", "-")]
    if real_cwd != abs_cwd:
        slugs.append(real_cwd.replace("/", "-"))
    linked = False
    for slug in slugs:
        shared_mem = primary_claude_dir / "projects" / slug / "memory"
        if not shared_mem.is_dir():
            continue
        target_mem = cfg_dir / "projects" / slug / "memory"
        try:
            if target_mem.is_dir() and not target_mem.is_symlink() and not any(target_mem.iterdir()):
                target_mem.rmdir()
            if not target_mem.exists() and not target_mem.is_symlink():
                target_mem.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(shared_mem, target_mem)
                linked = True
        except OSError:
            pass
    return linked


def _codex_account_shell_helpers() -> list[str]:
    """`cx2`, `cx3`, ... for each extra Codex account `codex-N`, pinned to its CODEX_HOME like c2..c4."""
    out: list[str] = []
    for acc in load_accounts():
        if acc.get("cli") != "codex":
            continue
        home = codex_home_for_account(acc)
        m = re.fullmatch(r"codex-([A-Za-z0-9_]+)", str(acc.get("id") or ""))
        if not m or is_default_codex_home(home):
            continue
        out.append(
            f"cx{m.group(1)}() {{ CODEX_HOME={shlex.quote(str(home))} FLEET_ACCOUNT={shlex.quote(str(acc['id']))} "
            'command codex --dangerously-bypass-approvals-and-sandbox "$@"; }'
        )
    return out


def _agy_account_shell_helpers() -> list[str]:
    """`ag2`, `ag3`, ... for each extra agy account `agy-N`: its own HOME and file-only token storage."""
    out: list[str] = []
    for acc in load_accounts():
        if acc.get("cli") != "agy" or not agy_uses_file_tokens(acc):
            continue
        m = re.fullmatch(r"agy-([A-Za-z0-9_]+)", str(acc.get("id") or ""))
        if not m:
            continue
        try:
            home = agy_home_for_account(acc)
        except ValueError:
            continue
        out.append(
            f"ag{m.group(1)}() {{ HOME={shlex.quote(str(home))} {AGY_FORCE_FILE_ENV}=1 FLEET_ACCOUNT={shlex.quote(str(acc['id']))} "
            'command agy --dangerously-skip-permissions --mode auto "$@"; }'
        )
    return out


def _install_shell_helpers() -> None:
    zshrc = Path.home() / ".zshrc"
    _backup_file(zshrc)
    existing = zshrc.read_text(encoding="utf-8") if zshrc.exists() else ""
    start_mark = "# >>> fleet-deck >>>"
    end_mark = "# <<< fleet-deck <<<"
    block = "\n".join(
        [
            start_mark,
            'export PATH="$HOME/.local/bin:$PATH"',
            'c1() { ( unset CLAUDE_CONFIG_DIR; FLEET_ACCOUNT="claude-1" command claude --dangerously-skip-permissions --permission-mode bypassPermissions "$@" ); }',
            'c2() { CLAUDE_CONFIG_DIR="$HOME/.claude-profiles/claude-2" FLEET_ACCOUNT="claude-2" command claude --dangerously-skip-permissions --permission-mode bypassPermissions "$@"; }',
            'c3() { CLAUDE_CONFIG_DIR="$HOME/.claude-profiles/claude-3" FLEET_ACCOUNT="claude-3" command claude --dangerously-skip-permissions --permission-mode bypassPermissions "$@"; }',
            'c4() { CLAUDE_CONFIG_DIR="$HOME/.claude-profiles/claude-4" FLEET_ACCOUNT="claude-4" command claude --dangerously-skip-permissions --permission-mode bypassPermissions "$@"; }',
            'cx() { command codex --dangerously-bypass-approvals-and-sandbox "$@"; }',
            *_codex_account_shell_helpers(),
            'ag() { command agy --dangerously-skip-permissions --mode auto "$@"; }',
            *_agy_account_shell_helpers(),
            end_mark,
        ]
    )
    if start_mark in existing and end_mark in existing:
        new_text = re.sub(
            re.escape(start_mark) + r"[\s\S]*?" + re.escape(end_mark),
            block,
            existing,
        )
    else:
        new_text = existing.rstrip() + "\n\n" + block + "\n"
    zshrc.write_text(new_text, encoding="utf-8")


def _install_bin_symlink() -> None:
    local_bin = Path.home() / ".local" / "bin"
    local_bin.mkdir(parents=True, exist_ok=True)
    target = REPO_ROOT / "bin" / "fleet"
    link = local_bin / "fleet"
    if link.is_symlink() or link.exists():
        if link.is_symlink() and os.readlink(link) == str(target):
            return
        link.unlink()
    os.symlink(target, link)


def init_profiles(install_shell: bool = True, install_mcp: bool = True) -> dict[str, Any]:
    """Initialize Claude 1..4 profiles, register `ip-fleet` MCP across all 3 CLIs, and install `fleet` CLI."""
    ensure_dirs()
    seed_fresh_install_settings()
    accounts = load_accounts()
    results: dict[str, Any] = {"profiles": [], "mcp": {}, "cli_linked": False}

    for acc in accounts:
        if acc.get("cli") != "claude":
            continue
        pid = str(acc["id"])
        cfg_dir = Path(acc["config_dir"])
        cfg_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(cfg_dir, 0o700)
        except OSError:
            pass
        is_primary = bool(acc.get("is_default")) or cfg_dir == Path.home() / ".claude"
        if not is_primary:
            _symlink_shared_claude_entries(cfg_dir)
        _merge_claude_settings(cfg_dir / "settings.json", pid, force_bypass=not is_primary)
        if not is_primary:
            ensure_claude_workspace_trust(_claude_json_path(acc))
        if install_mcp:
            _merge_claude_json_mcp(_claude_json_path(acc))
        results["profiles"].append({"id": pid, "config_dir": str(cfg_dir), "primary": is_primary})

    if install_mcp:
        results["mcp"]["codex"] = _register_codex_mcp()
        results["mcp"]["agy"] = _register_agy_mcp()
        results["mcp"]["claude"] = True

    _install_bin_symlink()
    results["cli_linked"] = True
    if install_shell:
        _install_shell_helpers()
        results["shell_helpers"] = True
    return results


def mask_email(email: str | None) -> str:
    """Mask an email address for terminal output (`a…@example.com` style). Never returns a full address."""
    raw = str(email or "").strip()
    if not raw:
        return ""
    if "@" not in raw:
        return "[redacted]"
    local, domain = raw.rsplit("@", 1)
    domain_clean = domain.strip().lower()
    if not domain_clean:
        return "[redacted]"
    first = local.strip()[:1].lower()
    return f"{first}\u2026@{domain_clean}" if first else f"\u2026@{domain_clean}"


def _fmt_login_expiry_text(login_expires_in_sec: float | None, login_ended: str | None) -> str | None:
    if login_ended:
        return f"expired ({login_ended})"
    if login_expires_in_sec is None:
        return None
    if login_expires_in_sec <= 0.0:
        return "expired"
    sec = max(0, int(login_expires_in_sec))
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d > 0:
        return f"{d}d {h}h"
    if h > 0:
        return f"{h}h {m:02d}m"
    return f"{m}m"


def _probe_claude_auth(acc: dict[str, Any]) -> dict[str, Any]:
    cfg_dir = Path(acc["config_dir"])
    env = dict(os.environ)
    if cfg_dir != Path.home() / ".claude":
        env["CLAUDE_CONFIG_DIR"] = str(cfg_dir)
    else:
        env.pop("CLAUDE_CONFIG_DIR", None)
    cj = read_json(_claude_json_path(acc), {})
    oa = (cj or {}).get("oauthAccount") or {}
    kc = read_claude_keychain_login_meta(acc)
    kc_fields: dict[str, Any] = {
        "keychain_checked": bool(kc.get("keychain_checked")),
        "login_expires_at": kc.get("login_expires_at"),
        "login_expires_in_sec": kc.get("login_expires_in_sec"),
        "login_expires_text": _fmt_login_expiry_text(kc.get("login_expires_in_sec"), kc.get("login_ended")),
        "login_ended": kc.get("login_ended"),
    }
    try:
        r = subprocess.run(
            [CLAUDE_BIN, "auth", "status"],
            capture_output=True,
            text=True,
            env=env,
            timeout=6,
        )
        out = r.stdout.strip()
        start = out.find("{")
        end = out.rfind("}")
        if start != -1 and end > start:
            d = json.loads(out[start : end + 1])
            logged_in = bool(d.get("loggedIn"))
            if kc.get("keychain_checked") and (kc.get("login_ended") or kc.get("has_tokens") is False):
                logged_in = False
            email = d.get("email")
            acct_uuid = (
                d.get("accountUuid")
                or d.get("account_uuid")
                or d.get("userId")
                or d.get("user_id")
            )
            if not acct_uuid and logged_in and oa.get("accountUuid"):
                oa_em = str(oa.get("emailAddress") or "").strip().lower()
                st_em = str(email or "").strip().lower()
                if not st_em or not oa_em or oa_em == st_em:
                    acct_uuid = oa.get("accountUuid")
            return {
                "logged_in": logged_in,
                "email": email if logged_in else None,
                "account_uuid": str(acct_uuid).strip() if acct_uuid else None,
                "plan": d.get("planTier") or d.get("subscriptionType"),
                "expires_at": d.get("loginExpiresAt"),
                **kc_fields,
            }
    except Exception:
        pass
    # Never claim logged_in=True from a copied .claude.json when `claude auth status` didn't confirm Keychain auth.
    detail = (
        f"Login ended ({kc['login_ended']}) — run `fleet accounts login {acc.get('id')}`"
        if kc.get("login_ended")
        else "Not logged in on this Mac (Keychain auth check failed)"
    )
    return {
        "logged_in": False,
        "email": None,
        "account_uuid": None,
        "email_hint": oa.get("emailAddress"),
        "plan": None,
        "expires_at": None,
        "detail": detail,
        **kc_fields,
    }


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _probe_codex_auth(acc: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run `codex login status` under this account's `CODEX_HOME` (never reads or prints auth.json)."""
    home = codex_home_for_account(acc)
    if not home.is_dir():
        return {"logged_in": False, "codex_home": str(home), "detail": f"CODEX_HOME {home} does not exist"}
    try:
        r = subprocess.run(
            [CODEX_BIN, "login", "status"],
            capture_output=True,
            text=True,
            timeout=5,
            env=codex_subprocess_env(acc),
        )
        lines = [
            ln.strip()
            for ln in (r.stdout + "\n" + r.stderr).splitlines()
            if ln.strip() and not ln.strip().startswith("WARNING:")
        ]
        joined = " ".join(lines)
        em_m = _EMAIL_RE.search(joined)
        email = em_m.group(0).strip().lower() if em_m else None
        txt = _EMAIL_RE.sub("<redacted>", joined)
        logged_in = r.returncode == 0 and ("logged in" in txt.lower())
        return {
            "logged_in": logged_in,
            "email": email if logged_in else None,
            "codex_home": str(home),
            "detail": txt,
        }
    except Exception as e:
        return {"logged_in": False, "codex_home": str(home), "detail": str(e)}


def _probe_agy_auth(acc: dict[str, Any] | None = None) -> dict[str, Any]:
    if acc is not None and agy_uses_file_tokens(acc):
        st = agy_file_token_login_status(acc)
        st["logged_in"] = bool(st.get("logged_in"))
        st["plan"] = "20x" if st["logged_in"] else None
        return st
    agy_dir = agy_dir_for_account(acc)
    log_path = agy_dir / "cli.log"
    email = None

    def _scan_auth_email_stream(p: Path) -> str | None:
        found: str | None = None
        with p.open("rb") as fh:
            for raw_ln in fh:
                if b"applyAuthResult:" not in raw_ln:
                    continue
                m = re.findall(r"applyAuthResult:\s*email=([^,\s]+)", raw_ln.decode("utf-8", errors="replace"))
                if m:
                    found = m[-1]
        return found

    try:
        if log_path.is_file():
            email = _scan_auth_email_stream(log_path)
    except OSError:
        pass
    if not email:
        cli_logs = sorted((agy_dir / "log").glob("cli-*.log"))
        for p in reversed(cli_logs[-3:]):
            try:
                found = _scan_auth_email_stream(p)
                if found:
                    email = found
                    break
            except OSError:
                continue
    return {"logged_in": bool(email), "email": email, "plan": "20x" if email else None}


def account_statuses() -> list[dict[str, Any]]:
    """Return auth & metadata status across all configured accounts."""
    browser_acc = get_browser_account()
    out: list[dict[str, Any]] = []
    for acc in load_accounts():
        item = dict(acc)
        item["is_browser_account"] = bool(browser_acc and acc.get("id") == browser_acc)
        cli = acc.get("cli")
        if cli == "claude":
            item.update(_probe_claude_auth(acc))
        elif cli == "codex":
            item.update(_probe_codex_auth(acc))
        elif cli == "agy":
            item.update(_probe_agy_auth(acc))
        out.append(item)
    return out


def set_account_enabled(
    account_id: str,
    enabled: bool,
    *,
    actor: str | None = None,
    reason: str = "",
) -> dict[str, Any]:
    """Enable or disable an account without deleting its credentials, appending an audit record."""
    accounts = load_accounts()
    found = None
    prev_enabled: bool | None = None
    for acc in accounts:
        if acc.get("id") == account_id:
            prev_enabled = bool(acc.get("enabled", True))
            acc["enabled"] = bool(enabled)
            found = acc
            break
    if not found:
        raise ValueError(f"Unknown account: {account_id}")
    save_accounts(accounts)

    resolved_actor = (actor or "").strip() or os.environ.get("FLEET_SESSION_NAME") or f"cli:ppid={os.getppid()}"
    audit_entry = {
        "ts": time.time(),
        "iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "account": account_id,
        "prev_enabled": prev_enabled,
        "enabled": bool(enabled),
        "actor": resolved_actor,
        "reason": (reason or "").strip(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
    }
    try:
        log_dir = get_state_dir() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        audit_path = log_dir / "accounts-audit.jsonl"
        with open(audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(audit_entry, ensure_ascii=False) + "\n")
        os.chmod(audit_path, 0o600)
    except OSError:
        pass
    return found


_STRICT_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")


def set_account_expected_email(
    account_id: str,
    email: str | None,
    *,
    actor: str | None = None,
    reason: str = "",
) -> dict[str, Any]:
    """Set or clear `expected_email` for an account slot in `<state_dir>/accounts.json` only."""
    accounts = load_accounts()
    found = None
    prev_email: str | None = None
    for acc in accounts:
        if acc.get("id") == account_id:
            prev_email = str(acc.get("expected_email") or "").strip().lower() or None
            found = acc
            break
    if not found:
        raise ValueError(f"Unknown account: {account_id}")

    raw = str(email or "").strip()
    if not raw or raw.lower() in ("none", "clear", "off", "-"):
        new_email: str | None = None
        found.pop("expected_email", None)
    else:
        if not _STRICT_EMAIL_RE.match(raw):
            raise ValueError(f"Invalid email address for {account_id}")
        new_email = raw.lower()
        found["expected_email"] = new_email

    save_accounts(accounts)

    resolved_actor = (actor or "").strip() or os.environ.get("FLEET_SESSION_NAME") or f"cli:ppid={os.getppid()}"
    audit_entry = {
        "ts": time.time(),
        "iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "action": "set_expected_email",
        "account": account_id,
        "prev_expected_masked": mask_email(prev_email) if prev_email else None,
        "expected_masked": mask_email(new_email) if new_email else None,
        "actor": resolved_actor,
        "reason": (reason or "").strip(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
    }
    try:
        log_dir = get_state_dir() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        audit_path = log_dir / "accounts-audit.jsonl"
        with open(audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(audit_entry, ensure_ascii=False) + "\n")
        os.chmod(audit_path, 0o600)
    except OSError:
        pass
    return {
        "id": account_id,
        "cli": found.get("cli"),
        "expected_email_set": bool(new_email),
        "expected_email_masked": mask_email(new_email) if new_email else None,
    }


def login_account(account_id: str) -> int:
    """Run interactive CLI login for the chosen account profile."""
    acc = get_account(account_id)
    if not acc:
        raise ValueError(f"Unknown account: {account_id}")
    cli = acc.get("cli")
    if cli == "claude":
        init_profiles(install_shell=False, install_mcp=True)
        env = dict(os.environ)
        cfg = Path(acc["config_dir"])
        if cfg != Path.home() / ".claude":
            env["CLAUDE_CONFIG_DIR"] = str(cfg)
        else:
            env.pop("CLAUDE_CONFIG_DIR", None)
        print(f"Starting interactive login for {account_id} (config: {cfg})...")
        rc = subprocess.call([CLAUDE_BIN, "auth", "login"], env=env)
        if rc == 0:
            invalidate_claude_keychain_meta_cache(acc)
            usage_dir = get_state_dir() / "usage"
            for cache_name in (f"auth-{account_id}.json", f"{account_id}-summary-cache.json"):
                try:
                    (usage_dir / cache_name).unlink(missing_ok=True)
                except OSError:
                    pass
        return rc
    if cli == "codex":
        home = codex_home_for_account(acc)
        home.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(home, 0o700)
        except OSError:
            pass
        print(f"Starting interactive Codex login for {account_id} (CODEX_HOME: {home})...")
        return subprocess.call([CODEX_BIN, "login"], env=codex_subprocess_env(acc))
    if cli == "agy":
        if not agy_uses_file_tokens(acc):
            return subprocess.call([AGY_BIN, "acp", "--login"], env=agy_subprocess_env(acc))
        home = ensure_agy_account_home(acc)
        env = agy_subprocess_env(acc)
        # Hard guard: without file-only token storage `agy login` would overwrite the default account's
        # single Keychain login (service "gemini"), switching every default agy seat to this account.
        if env.get(AGY_FORCE_FILE_ENV) != "1" or not home or env.get("HOME") != str(home):
            raise RuntimeError(f"Refusing agy login for {account_id}: account env is not isolated ({home})")
        print(
            f"Starting Antigravity login for {account_id} (HOME: {home}; file token storage, "
            "the default account's Keychain login is not touched)..."
        )
        return subprocess.call([AGY_BIN, "login"], env=env, cwd=str(home))
    raise ValueError(f"Unsupported CLI: {cli}")
