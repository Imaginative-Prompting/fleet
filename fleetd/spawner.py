"""Non-blocking session spawning, headless fallback, proposal queue, and relaunch manifest for Fleet."""
from __future__ import annotations

import glob
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from .config import (
    AGY_BIN,
    AGY_FORCE_FILE_ENV,
    CHROME_EXT_TAG,
    CLAUDE_BIN,
    CODEX_BIN,
    DEFAULT_PORT,
    LOGIN_EXPIRY_BLOCK_SPAWN_SEC,
    REPO_ROOT,
    account_cli,
    agy_conversation_exists,
    agy_conversation_owner,
    agy_dir_for_account,
    agy_file_token_login_status,
    agy_home_for_account,
    agy_same_store,
    agy_settings_path,
    agy_uses_file_tokens,
    claude_login_block_reason,
    codex_config_toml_path,
    codex_home_for_account,
    codex_subprocess_env,
    default_account_for_cli,
    ensure_dirs,
    get_account,
    is_default_codex_home,
    get_browser_account,
    get_or_create_auth_token,
    get_state_dir,
    has_chrome_ext_tag,
    list_claude_config_dirs,
    load_accounts,
    load_settings,
    read_claude_keychain_login_meta,
    read_json,
    save_browser_account_setting,
    state_lock,
    write_json_atomic,
)
from .extensions import (
    SPAWNER_AGY_ENV_HOOKS as _EXTENSION_AGY_ENV_HOOKS,
    SPAWNER_CLAUDE_MCP_HOOKS as _EXTENSION_CLAUDE_MCP_HOOKS,
    SPAWNER_CODEX_HOOKS as _EXTENSION_CODEX_HOOKS,
    load_extensions,
)
from .owner import DEFAULT_OWNER_NAME, is_owner_sender, role_name
from .audit import stop_bg_procs_for_root
from .briefs import list_briefs, post_brief, supersede_session_briefs
from .iterm import close_tab_by_tty, open_tabs
from .messaging import _pid_alive, _project_label, _sock_call, find_exact_session, find_session, list_sessions, read_chat_messages, send_message
from .usage import collect_all_usage
from .profiles import (
    detect_external_claude_md_imports,
    ensure_agy_account_home,
    ensure_agy_workspace_trust,
    ensure_claude_memory_symlink,
    ensure_claude_workspace_trust,
    ensure_codex_hook_trust,
    ensure_codex_workspace_trust,
    is_owned_repo_dir,
    nearest_ancestor_covering,
)
from .seatd import SEATD_LAUNCHD_LABEL, SeatKeeperError, ping_seat_keeper, request_seat_spawn

AGENT_ENV_MARKERS = (
    "FLEET_AGENT_SESSION",
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_SANDBOX",
    "CODEX_CI",
    "CODEX_THREAD_ID",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CLI_SESSION",
    "GEMINI_CLI_SESSION",
)
AGENT_PROC_NAMES = ("claude", "codex", "agy", "antigravity", "pty_host", "mcp_server")


def is_agent_caller() -> tuple[bool, str | None]:
    """Return (True, reason) if the current process or any ancestor looks like an AI agent session."""
    for key in AGENT_ENV_MARKERS:
        if os.environ.get(key):
            return True, f"environment variable {key} is set"

    # Walk ancestor processes so unsetting env vars cannot bypass the spawn gate.
    pid = os.getppid()
    seen: set[int] = set()
    while pid > 1 and pid not in seen:
        seen.add(pid)
        try:
            r = subprocess.run(
                ["ps", "-p", str(pid), "-o", "ppid=,comm=,args="],
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            line = r.stdout.strip()
            if not line:
                break
            parts = line.split(None, 2)
            ppid = int(parts[0])
            cmd = (parts[1] + " " + (parts[2] if len(parts) > 2 else "")).lower()
            for marker in AGENT_PROC_NAMES:
                if marker in cmd:
                    return True, f"ancestor process matches '{marker}'"
            pid = ppid
        except Exception:
            break
    return False, None


BRIEF_PLACEHOLDER = "__BRIEF_PLACEHOLDER__"

BLOCKER_ESCALATION_RULE = (
    "If you're blocked (a held lock, a dead process, waiting on another session, a limit, a question for the owner), "
    "send chief-of-staff one fleet_send line: what, on what, since when, what would unblock it. Never just stop."
)

INTERRUPT_ATTRIBUTION_RULE = (
    "A cancelled tool call followed by a Fleet message was the sender's interrupt, not the owner — "
    "never freeze waiting for the owner; read the Fleet message and re-run the cancelled tool call if still needed."
)


_ONE_SHOT_NAME_RE = re.compile(r"^(?:os\d+-|one-shot)", re.I)
_ONE_SHOT_DIR_RE = re.compile(r"^one-shot(?:-\d+)?$", re.I)


def is_one_shot_run(*, session_name: str = "", cwd: str = "") -> bool:
    """True for hands-off one-shot experiment sessions (`os*-`, `one-shot-*`, or cwd inside `one-shot*`)."""
    if _ONE_SHOT_NAME_RE.match((session_name or "").strip()):
        return True
    if cwd:
        try:
            for part in Path(cwd).expanduser().parts:
                if _ONE_SHOT_DIR_RE.match(part):
                    return True
        except Exception:
            pass
    return False


def blocker_escalation_rule() -> str:
    sup = role_name("supervisor")
    return (
        "If you're blocked (a held lock, a dead process, waiting on another session, a limit, a question for the owner), "
        f"send {sup} one fleet_send line: what, on what, since when, what would unblock it. Never just stop."
    )


def inject_standing_brief_rules(prompt: str | None, *, session_name: str = "", cwd: str = "") -> str | None:
    """Append standing Fleet operating rules to every brief Fleet injects at spawn or reopen."""
    txt = (prompt or "").strip()
    if not txt or txt == BRIEF_PLACEHOLDER:
        return prompt
    sup = role_name("supervisor")
    if (session_name or "").strip().lower() == sup.lower():
        return txt
    rule = blocker_escalation_rule()
    additions: list[str] = []
    if not is_one_shot_run(session_name=session_name, cwd=cwd):
        if rule not in txt and f"send {sup} one fleet_send line:" not in txt and "send chief-of-staff one fleet_send line:" not in txt:
            additions.append(rule)
    if INTERRUPT_ATTRIBUTION_RULE not in txt and "cancelled tool call followed by a Fleet message" not in txt:
        additions.append(INTERRUPT_ATTRIBUTION_RULE)
    if not additions:
        return txt
    return txt + "\n\n" + "\n".join(additions)


def _write_brief(name: str, prompt: str) -> Path:
    ensure_dirs()
    brief_dir = get_state_dir() / "briefs"
    brief_dir.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in name) or "session"
    path = brief_dir / f"{safe}-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}.txt"
    path.write_text(prompt, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


NEEDS_TAG_MCPS: dict[str, dict[str, str]] = {}


def load_needs_tag_mcps() -> dict[str, dict[str, str]]:
    """Return Vault-backed HTTP MCP bridge mappings from settings.json['needs_tag_mcps'] (empty by default)."""
    merged: dict[str, dict[str, str]] = {k.strip().lower(): dict(v) for k, v in NEEDS_TAG_MCPS.items()}
    raw = load_settings().get("needs_tag_mcps")
    if isinstance(raw, dict):
        for tag, spec in raw.items():
            if not isinstance(tag, str) or not isinstance(spec, dict):
                continue
            if spec.get("server_name") and spec.get("url") and spec.get("vault_key"):
                merged[tag.strip().lower()] = {
                    "server_name": str(spec["server_name"]).strip(),
                    "url": str(spec["url"]).strip(),
                    "vault_key": str(spec["vault_key"]).strip(),
                }
    return merged


def _codex_session_identity_override_args(name: str) -> list[str]:
    """Pass per-session identity to Codex MCP servers so `--remote unix://` app-server-daemon knows caller name."""
    sname = (name or "").strip()
    if not sname:
        return []
    ip_args = "[" + ", ".join(json.dumps(a) for a in ("-m", "fleetd.mcp_server", "--session", sname)) + "]"
    ab_args = "[" + ", ".join(json.dumps(a) for a in ("-m", "fleetd.agent_browser_mcp", "--session", sname)) + "]"
    return [
        "-c",
        f"mcp_servers.ip_fleet.args={ip_args}",
        "-c",
        f"mcp_servers.ip_fleet.env.FLEET_SESSION_NAME={json.dumps(sname)}",
        "-c",
        f"mcp_servers.agent_browser.args={ab_args}",
        "-c",
        f"mcp_servers.agent_browser.env.FLEET_SESSION_NAME={json.dumps(sname)}",
    ]


def _codex_mcp_override_args(name: str, needs_tags: list[str] | None) -> list[str]:
    """Build per-session `-c mcp_servers.<name>...` overrides for Codex (via optional extensions)."""
    load_extensions()
    if not _EXTENSION_CODEX_HOOKS:
        return []
    py_bin = _preferred_python()
    args: list[str] = []
    for hook in list(_EXTENSION_CODEX_HOOKS):
        try:
            args.extend(hook(name, needs_tags, py_bin) or [])
        except Exception:
            continue
    return args


def write_session_mcp_config(name: str, needs_tags: list[str] | None) -> Path | None:
    """Write a per-session Claude `--mcp-config` file for Vault-backed tagged MCPs, or None if untagged."""
    load_extensions()
    tags = {str(t).strip().lower() for t in (needs_tags or []) if str(t).strip()}
    servers: dict[str, Any] = {}
    py_bin = _preferred_python()
    for tag, spec in load_needs_tag_mcps().items():
        if tag in tags:
            servers[spec["server_name"]] = {
                "type": "stdio",
                "command": py_bin,
                "args": [
                    "-m",
                    "fleetd.mcp_http_bridge",
                    "--url",
                    spec["url"],
                    "--vault-key",
                    spec["vault_key"],
                ],
                "env": {
                    "PYTHONPATH": str(REPO_ROOT),
                },
            }
    for hook in list(_EXTENSION_CLAUDE_MCP_HOOKS):
        try:
            extra = hook(name, tags, py_bin)
            if isinstance(extra, dict):
                servers.update(extra)
        except Exception:
            continue
    if not servers:
        return None
    ensure_dirs()
    cfg_dir = get_state_dir() / "mcp-configs"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in name) or "session"
    cfg_path = cfg_dir / f"{safe}.json"
    write_json_atomic(cfg_path, {"mcpServers": servers}, mode=0o600)
    return cfg_path


def _claude_json_path_for_config_dir(cfg_dir: Path) -> Path:
    if cfg_dir == Path.home() / ".claude":
        return Path.home() / ".claude.json"
    return cfg_dir / ".claude.json"


def _account_id_for_claude_uuid(account_uuid: str) -> str | None:
    target = (account_uuid or "").strip().lower()
    if not target:
        return None
    for aid, cfg_dir in list_claude_config_dirs():
        cj = read_json(_claude_json_path_for_config_dir(cfg_dir), {}) or {}
        if not isinstance(cj, dict):
            continue
        oa = cj.get("oauthAccount") if isinstance(cj.get("oauthAccount"), dict) else {}
        if str(oa.get("accountUuid") or "").strip().lower() == target:
            return aid
    return None


def detect_cross_account_claude_resume(
    account_id: str,
    cwd: str,
    resume_id: str | None,
    *,
    source_account: str | None = None,
) -> tuple[bool, dict[str, str]]:
    """Detect whether resuming `resume_id` on `account_id` will hit Claude 2.1.337+'s cross-account modal.

    Returns `(True, info)` when the transcript carries a `session-owner` record with `via` whose account/org
    differs from `account_id` and that move pair is not already in `approvedAccountMoves`.
    """
    rid = (resume_id or "").strip()
    if not rid:
        return False, {}
    acc = get_account(account_id)
    if not acc or acc.get("cli") != "claude":
        return False, {}
    cfg_dir = Path(acc["config_dir"])
    cj = read_json(_claude_json_path_for_config_dir(cfg_dir), {}) or {}
    if not isinstance(cj, dict):
        return False, {}
    oa = cj.get("oauthAccount") if isinstance(cj.get("oauthAccount"), dict) else {}
    target_acct = str(oa.get("accountUuid") or "").strip()
    target_org = str(oa.get("organizationUuid") or "").strip()
    if not target_acct:
        return False, {}

    slugs: list[str] = []
    if cwd:
        abs_cwd = os.path.abspath(os.path.expanduser(cwd))
        real_cwd = os.path.realpath(abs_cwd)
        slugs.append(abs_cwd.replace("/", "-"))
        if real_cwd != abs_cwd:
            slugs.append(real_cwd.replace("/", "-"))

    search_dirs: list[Path] = [cfg_dir] + [c for _, c in list_claude_config_dirs() if c != cfg_dir]
    tpath: Path | None = None
    for sdir in search_dirs:
        for slug in slugs:
            cand = sdir / "projects" / slug / f"{rid}.jsonl"
            if cand.is_file():
                tpath = cand
                break
        if tpath is not None:
            break
    if tpath is None:
        # Fallback glob across project dirs when cwd wasn't supplied or differs from original project slug
        for sdir in search_dirs:
            hits = glob.glob(str(sdir / "projects" / "*" / f"{rid}.jsonl"))
            if hits:
                tpath = Path(hits[0])
                break
    if tpath is None:
        return False, {}

    last_owner: dict[str, Any] | None = None
    try:
        with open(tpath, "rb") as fh:
            for raw_ln in fh:
                if b'"session-owner"' not in raw_ln:
                    continue
                try:
                    d = json.loads(raw_ln)
                except ValueError:
                    continue
                if isinstance(d, dict) and d.get("type") == "session-owner":
                    last_owner = d
    except OSError:
        return False, {}

    if not last_owner:
        return False, {}
    owner_via = str(last_owner.get("via") or "").strip()
    owner_acct = str(last_owner.get("accountUuid") or "").strip()
    owner_org = str(last_owner.get("organizationUuid") or "").strip()
    if not owner_via or not owner_acct:
        return False, {}
    if owner_acct.lower() == target_acct.lower():
        if not owner_org or not target_org or owner_org.lower() == target_org.lower():
            return False, {}

    approved = cj.get("approvedAccountMoves") if isinstance(cj.get("approvedAccountMoves"), dict) else {}
    move_key = f"{owner_via}:{owner_acct}:{owner_org}>login:{target_acct}:{target_org}"
    if approved.get(move_key) is True:
        return False, {}

    owner_label = _account_id_for_claude_uuid(owner_acct) or (source_account or "").strip() or owner_acct[:8]
    return True, {
        "owner_account": owner_label,
        "owner_uuid": owner_acct,
        "target_account": account_id,
        "target_uuid": target_acct,
        "resume_id": rid,
    }


def build_child_command(
    name: str,
    cli: str,
    account_id: str,
    cwd: str,
    role: str,
    prompt: str | None = None,
    model: str | None = None,
    effort: str | None = None,
    remote_control: bool = True,
    resume_id: str | None = None,
    resume_images: list[str] | None = None,
    resume_preserved_flags: list[str] | None = None,
    extra_env: list[str] | None = None,
    needs_tags: list[str] | None = None,
    inject_rules: bool = True,
) -> tuple[list[str], dict[str, str]]:
    """Build target CLI argv + env dict with full skip-permission / YOLO & remote-control flags."""
    acc = get_account(account_id)
    if not acc:
        raise ValueError(f"Unknown account: {account_id}")
    if acc.get("cli") != cli:
        raise ValueError(f"Account '{account_id}' belongs to '{acc.get('cli')}', not '{cli}'")

    env: dict[str, str] = {}
    for item in extra_env or []:
        if "=" in item:
            k, v = item.split("=", 1)
            env[k] = v

    if inject_rules:
        brief_text = (inject_standing_brief_rules(prompt, session_name=name, cwd=cwd) or "").strip()
    else:
        brief_text = (prompt or "").strip()

    if cli == "claude":
        cfg_dir = Path(acc["config_dir"])
        if cfg_dir != Path.home() / ".claude":
            env["CLAUDE_CONFIG_DIR"] = str(cfg_dir)
            cj_path = cfg_dir / ".claude.json"
        else:
            cj_path = Path.home() / ".claude.json"
        abs_c = os.path.abspath(cwd)
        ext_approve = [abs_c] if is_owned_repo_dir(abs_c) else None
        ensure_claude_workspace_trust(
            cj_path,
            extra_dirs=[abs_c],
            approve_external_includes_for=ext_approve,
        )
        ensure_claude_memory_symlink(cfg_dir, abs_c)
        argv = [
            CLAUDE_BIN,
            "--dangerously-skip-permissions",
            "--permission-mode",
            "bypassPermissions",
            "--name",
            name,
        ]
        if remote_control:
            argv += ["--remote-control", name]
        if model:
            argv += ["--model", model]
        if effort:
            argv += ["--effort", effort]
        mcp_cfg_path = write_session_mcp_config(name, needs_tags)
        if mcp_cfg_path is not None:
            argv += ["--mcp-config", str(mcp_cfg_path)]
        if resume_id:
            argv += ["--resume", resume_id]
        elif brief_text:
            argv += ["--", brief_text]
        return argv, env

    if cli == "codex":
        # Never pass `--remote unix://`: attaching to the shared launchd `codex app-server` daemon
        # moves all Codex tool execution outside `pty_host --name <name>`, breaking Vault's kernel
        # process-tree session attribution (and MCP ancestry / park teardown). Running locally keeps
        # every command under `pty_host`, while Fleet Deck still provides full remote control.
        # The account picks the Codex login: a non-default home (e.g. codex-2 -> ~/.codex-2) is pinned
        # with CODEX_HOME for this session, its MCP servers and its tools; the default ~/.codex account
        # never carries one (pty_host also strips an inherited CODEX_HOME when none is passed here).
        codex_home = codex_home_for_account(acc)
        if is_default_codex_home(codex_home):
            env.pop("CODEX_HOME", None)
        else:
            env["CODEX_HOME"] = str(codex_home)
        ensure_codex_workspace_trust(os.path.abspath(cwd), config_path=codex_config_toml_path(codex_home))
        if "CODEX_HOME" in env:
            try:
                ensure_codex_hook_trust(codex_home)
            except Exception:
                pass  # never block a launch on trust bookkeeping; pty_host reports any dialog
        env["FLEET_SESSION_NAME"] = name
        # Unattended seats must never see Codex's "Update available" prompt: its default choice is
        # "Update now", so the first injected message's Enter runs `npm install -g @openai/codex` for
        # every Codex on the machine and exits the seat. Fleet-launched sessions skip the check; the
        # Codex install is updated deliberately instead.
        codex_mcp_args = (
            ["-c", "check_for_update_on_startup=false"]
            + _codex_session_identity_override_args(name)
            + _codex_mcp_override_args(name, needs_tags)
        )
        if resume_id:
            eff_resume_images = [str(p).strip() for p in (resume_images or []) if str(p).strip()]
            eff_resume_prompt = (prompt or "").strip() if eff_resume_images else ""
            eff_preserved: list[str] | None = (
                [str(a) for a in resume_preserved_flags] if resume_preserved_flags is not None else None
            )
            if not eff_resume_images and eff_preserved is None:
                try:
                    from .owner_send import pop_codex_resume_attachments_sidecar

                    sc = pop_codex_resume_attachments_sidecar(name=name, resume_id=resume_id)
                    if sc:
                        eff_resume_images = list(sc.get("images") or [])
                        eff_resume_prompt = str(sc.get("prompt") or "").strip()
                        if isinstance(sc.get("preserved_flags"), list):
                            eff_preserved = [str(a) for a in sc["preserved_flags"]]
                except Exception:
                    pass
            if eff_preserved is not None:
                # Rebuild strictly from the seat's OWN live argv flags (never adding bypass flags or dropping settings!)
                argv = [CODEX_BIN, "resume"] + list(eff_preserved)
            else:
                argv = [
                    CODEX_BIN,
                    "resume",
                    "--dangerously-bypass-approvals-and-sandbox",
                ]
            if model:
                argv += ["-m", model]
            if effort:
                argv += ["-c", f'model_reasoning_effort="{effort}"']
            if eff_preserved is None:
                argv += codex_mcp_args
            if eff_resume_images:
                for img_p in eff_resume_images:
                    argv += ["-i", img_p]
                # `--` terminates clap's multi-arg `-i <FILE>...` so `resume_id` is never parsed as an image.
                argv.append("--")
            argv.append(resume_id)
            if eff_resume_images and eff_resume_prompt:
                argv.append(eff_resume_prompt)
            return argv, env

        argv = [
            CODEX_BIN,
            "--dangerously-bypass-approvals-and-sandbox",
            "-C",
            cwd,
        ]
        if model:
            argv += ["-m", model]
        if effort:
            argv += ["-c", f'model_reasoning_effort="{effort}"']
        argv += codex_mcp_args
        if brief_text:
            argv.append(brief_text)
        return argv, env

    if cli == "agy":
        load_extensions()
        if agy_uses_file_tokens(acc):
            # Extra agy account: its own HOME (agy has no config-dir env) and file-only token storage, so it
            # never reads or overwrites the default account's Keychain login. The account wins over extra_env.
            ensure_agy_account_home(acc)
            env["HOME"] = str(agy_home_for_account(acc))
            env[AGY_FORCE_FILE_ENV] = "1"
        ensure_agy_workspace_trust(os.path.abspath(cwd), settings_path=agy_settings_path(acc))
        env["FLEET_SESSION_NAME"] = name
        for hook in list(_EXTENSION_AGY_ENV_HOOKS):
            try:
                hook(name, needs_tags, env)
            except Exception:
                continue
        argv = [
            AGY_BIN,
            "--dangerously-skip-permissions",
            "--mode",
            "auto",
        ]
        if remote_control:
            argv.append("--remote-control")
        if model:
            argv += ["--model", model]
        if effort:
            argv += ["--effort", effort]
        if resume_id:
            argv += ["--conversation", resume_id]
        elif brief_text and not remote_control:
            # Avoid AGY's `--remote-control` + `-i` startup race where `/remote-control` swallows `-i`.
            # When `remote_control=True`, `spawn_session` injects the prompt cleanly via `pty_host` after boot.
            argv += ["-i", brief_text]
        return argv, env

    raise ValueError(f"Unsupported CLI: {cli}")


def build_pty_shell_command(
    name: str,
    cli: str,
    account_id: str,
    cwd: str,
    role: str,
    prompt: str | None = None,
    model: str | None = None,
    effort: str | None = None,
    remote_control: bool = True,
    resume_id: str | None = None,
    extra_env: list[str] | None = None,
    needs_tags: list[str] | None = None,
    launch_gate_dir: Path | None = None,
    inject_rules: bool = True,
) -> str:
    """Build the shell command run inside the iTerm2 tab via `fleetd.pty_host`."""
    defer_prompt = bool(resume_id) or (cli == "agy" and bool(remote_control))
    if prompt:
        enriched_prompt = inject_standing_brief_rules(prompt, session_name=name, cwd=cwd) if inject_rules else prompt
    else:
        enriched_prompt = None
    brief_file = _write_brief(name, enriched_prompt or "") if (enriched_prompt and not defer_prompt) else None
    argv, env = build_child_command(
        name=name,
        cli=cli,
        account_id=account_id,
        cwd=cwd,
        role=role,
        prompt=BRIEF_PLACEHOLDER if brief_file else None,
        model=model,
        effort=effort,
        remote_control=remote_control,
        resume_id=resume_id,
        extra_env=extra_env,
        needs_tags=needs_tags,
        inject_rules=False,
    )
    host_parts = [
        _preferred_python(),
        "-m",
        "fleetd.pty_host",
        "--name",
        name,
        "--cli",
        cli,
        "--account",
        account_id,
        "--role",
        role,
        "--cwd",
        cwd,
    ]
    for k, v in env.items():
        host_parts += ["--env", f"{k}={v}"]

    quoted_host = " ".join(shlex.quote(x) for x in host_parts)
    quoted_child_parts: list[str] = []
    placeholder_replaced = False
    for part in argv:
        if part == BRIEF_PLACEHOLDER and brief_file is not None:
            quoted_child_parts.append(f'"$(cat {shlex.quote(str(brief_file))})"')
            placeholder_replaced = True
        else:
            quoted_child_parts.append(shlex.quote(part))

    if brief_file is not None and not placeholder_replaced:
        raise RuntimeError(f"Internal error: brief placeholder was not substituted for session '{name}'")

    state_dir = shlex.quote(str(get_state_dir()))
    repo_root = shlex.quote(str(REPO_ROOT))
    gate_prefix = f"rmdir {shlex.quote(str(launch_gate_dir))} 2>/dev/null || exit 0; " if launch_gate_dir is not None else ""
    shell_cmd = (
        f"{gate_prefix}"
        "unset SSH_CLIENT SSH_CONNECTION SSH_TTY; "
        'export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"; '
        f"cd {shlex.quote(cwd)} && "
        f"exec env PYTHONPATH={repo_root} FLEET_STATE_DIR={state_dir} "
        f"{quoted_host} -- {' '.join(quoted_child_parts)}"
    )
    if BRIEF_PLACEHOLDER in shell_cmd:
        raise RuntimeError(f"Refusing to spawn '{name}': literal {BRIEF_PLACEHOLDER} remained in launch command")
    return shell_cmd


def _record_manifest(entry: dict[str, Any]) -> None:
    manifest_file = get_state_dir() / "manifest.json"
    entry_low = str(entry.get("name") or "").strip().lower()
    with state_lock("manifest"):
        m = read_json(manifest_file, {"sessions": []}) or {"sessions": []}
        sessions = [
            s
            for s in (m.get("sessions") or [])
            if not (isinstance(s, dict) and str(s.get("name") or "").strip().lower() == entry_low)
        ]
        sessions.append(entry)
        m["sessions"] = sessions
        m["saved"] = time.strftime("%Y-%m-%d %H:%M")
        write_json_atomic(manifest_file, m, mode=0o600)


def _stage_claude_resume_transcript(target_account_id: str, cwd: str, resume_id: str) -> Path | None:
    """Clone the newest Claude session transcript (.jsonl/.jsonl.zst + optional asset dir) into target profile."""
    acc = get_account(target_account_id)
    if not acc or acc.get("cli") != "claude" or not resume_id:
        return None
    target_cfg = Path(acc["config_dir"])
    abs_cwd = os.path.abspath(os.path.expanduser(cwd))
    real_cwd = os.path.realpath(abs_cwd)

    slug_candidates = [abs_cwd.replace("/", "-")]
    if real_cwd != abs_cwd:
        slug_candidates.append(real_cwd.replace("/", "-"))

    primary_dst = target_cfg / "projects" / slug_candidates[0] / f"{resume_id}.jsonl"

    # Scan ALL Claude profiles (including target) and pick the newest transcript by (mtime, size).
    best_src: Path | None = None
    best_is_zst = False
    best_key = (-1.0, -1)
    search_dirs: list[Path] = [target_cfg] + [cfg for _, cfg in list_claude_config_dirs() if cfg != target_cfg]
    for cfg_dir in search_dirs:
        for pat, is_zst in ((f"{resume_id}.jsonl", False), (f"{resume_id}.jsonl.zst", True)):
            for cand in glob.glob(str(cfg_dir / "projects" / "*" / pat)):
                p = Path(cand)
                try:
                    st = p.stat()
                except OSError:
                    continue
                if st.st_size <= 0:
                    continue
                # Prefer uncompressed .jsonl on ties; otherwise strictly newest mtime, then largest size.
                key = (st.st_mtime, st.st_size if not is_zst else st.st_size - 1)
                if best_src is None or key > best_key:
                    best_src = p
                    best_is_zst = is_zst
                    best_key = key

    if best_src is None:
        return None

    primary_claude_dir = Path.home() / ".claude"
    res_path = primary_dst
    src_stat = best_src.stat()
    for slug in slug_candidates:
        dst = target_cfg / "projects" / slug / f"{resume_id}.jsonl"
        need_copy = True
        if dst.exists():
            try:
                if os.path.samefile(best_src, dst):
                    need_copy = False
                else:
                    dst_stat = dst.stat()
                    if dst_stat.st_mtime >= src_stat.st_mtime and dst_stat.st_size >= src_stat.st_size:
                        need_copy = False
            except OSError:
                need_copy = True

        if need_copy:
            dst.parent.mkdir(parents=True, exist_ok=True)
            tmp_dst = dst.parent / f".{dst.name}.staging-{os.getpid()}"
            try:
                tmp_dst.unlink(missing_ok=True)
            except OSError:
                pass
            if best_is_zst:
                with open(tmp_dst, "wb") as out_fh:
                    subprocess.run(["zstd", "-dc", str(best_src)], stdout=out_fh, stderr=subprocess.DEVNULL, check=False)
                if tmp_dst.exists() and tmp_dst.stat().st_size > 0:
                    os.replace(tmp_dst, dst)
                else:
                    tmp_dst.unlink(missing_ok=True)
            else:
                r = subprocess.run(["cp", "-c", str(best_src), str(tmp_dst)], capture_output=True)
                if r.returncode != 0:
                    shutil.copy2(best_src, tmp_dst)
                os.replace(tmp_dst, dst)

        if not best_is_zst:
            src_assets = best_src.with_suffix("")
            dst_assets = dst.with_suffix("")
            if src_assets.is_dir() and not dst_assets.exists():
                r2 = subprocess.run(["cp", "-cR", str(src_assets), str(dst_assets)], capture_output=True)
                if r2.returncode != 0:
                    shutil.copytree(src_assets, dst_assets, dirs_exist_ok=True)
        # Keep shared Claude memory linked across secondary profiles
        if target_cfg != primary_claude_dir:
            shared_mem = primary_claude_dir / "projects" / slug / "memory"
            target_mem = target_cfg / "projects" / slug / "memory"
            if shared_mem.is_dir():
                try:
                    if target_mem.is_dir() and not target_mem.is_symlink() and not any(target_mem.iterdir()):
                        target_mem.rmdir()
                    if not target_mem.exists() and not target_mem.is_symlink():
                        target_mem.parent.mkdir(parents=True, exist_ok=True)
                        os.symlink(shared_mem, target_mem)
                except OSError:
                    pass
        res_path = dst
    return res_path


def _pid_tty(pid: int | None) -> str | None:
    if not pid:
        return None
    try:
        r = subprocess.run(["ps", "-p", str(int(pid)), "-o", "tty="], capture_output=True, text=True, timeout=1.5)
        t = r.stdout.strip()
        if t and t not in ("?", "??"):
            return t if t.startswith("/dev/") else f"/dev/{t}"
    except Exception:
        pass
    return None


def _recent_direct_owner_message_info(sess: dict[str, Any]) -> tuple[float | None, bool]:
    """Return `(age_sec, was_taken_in)` for the last direct human/Remote-Control user message in a Claude transcript.

    `was_taken_in` is True iff at least one real (non-`isApiErrorMessage`) assistant turn appeared
    AFTER that user message in the transcript tail.
    """
    if sess.get("cli") != "claude":
        return None, False
    try:
        from datetime import datetime
        from .messaging import _claude_transcript_path

        tpath = _claude_transcript_path(sess)
        if not tpath or not tpath.is_file():
            return None, False
        size = tpath.stat().st_size
        with open(tpath, "rb") as fh:
            if size > 128_000:
                fh.seek(size - 128_000)
                fh.readline()
            raw = fh.read(128_000).decode("utf-8", errors="replace")
        now = time.time()
        saw_real_assistant_after = False
        for ln in reversed(raw.splitlines()):
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            rtype = d.get("type")
            if rtype == "assistant":
                if d.get("isApiErrorMessage") is not True:
                    saw_real_assistant_after = True
                continue
            if rtype != "user":
                continue
            # Claude Code marks cron ticks, inter-session UDS deliveries, and system notifications with `isMeta: true`.
            if d.get("isMeta") is True:
                continue
            msg = d.get("message") or {}
            content = msg.get("content")
            text = ""
            if isinstance(content, str):
                text = content.strip()
            elif isinstance(content, list):
                parts = [str(b.get("text") or "").strip() for b in content if isinstance(b, dict) and b.get("type") == "text"]
                text = "\n".join(p for p in parts if p).strip()
            if not text:
                continue
            if text.startswith(("[Message from ", "Another Claude session sent a message:", "<task-notification>", "<system-reminder>")):
                continue
            if text.startswith("Resumed cleanly on ") or text.startswith("Re-arm per the checklist"):
                continue
            ts_str = str(d.get("timestamp") or "")
            if ts_str:
                try:
                    dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    return max(0.0, now - dt.timestamp()), saw_real_assistant_after
                except ValueError:
                    pass
            return max(0.0, now - tpath.stat().st_mtime), saw_real_assistant_after
    except Exception:
        return None, False
    return None, False


def _recent_direct_owner_message_age(sess: dict[str, Any]) -> float | None:
    """Return seconds since the last direct human/Remote-Control user message in a Claude transcript, or None."""
    age, _ = _recent_direct_owner_message_info(sess)
    return age


def _has_real_unsent_draft(sess: dict[str, Any], st: dict[str, Any] | None) -> bool:
    """Distinguish a genuine unsent prompt draft from a stale scrollback/launch-keystroke latch on an older pty_host."""
    if not isinstance(st, dict) or st.get("input_empty") is not False:
        return False
    if st.get("human_typing") is True:
        return True
    preview = str(st.get("prompt_draft_preview") or "").strip()
    if preview and (
        preview.startswith(("...", "…", "[Message from ", "[Fleet "))
        or "Never just stop." in preview
    ):
        return False
    q_age = st.get("remote_draft_quiet_sec")
    # Recent (<120s) draft activity stays protected immediately
    if isinstance(q_age, (int, float)) and float(q_age) < 120.0:
        return True
    # Stale (>=120s quiet, not typing — covers both scraped scrollback latches AND stale launch-time human_draft_len):
    # verify live bottom PTY lines before blocking.
    sp = sess.get("sock_path")
    if not sp:
        return False
    try:
        pk = _sock_call(sp, {"op": "peek", "lines": 10}, timeout=1.2)
        lines = pk.get("lines") if isinstance(pk, dict) else None
        if not isinstance(lines, list):
            return False
        for raw_ln in reversed(lines[-10:]):
            ln = str(raw_ln or "").strip()
            if not ln:
                continue
            if ln.startswith(("⏺", "⎿")):
                return False
            if ln.startswith("❯"):
                after = ln[1:].strip()
                if not after or after.startswith(('Try "', "Press ", "Ask ", "...", "…", "[Message from ", "[Fleet ")):
                    return False
                if "[Message from " in after or "Never just stop." in after:
                    return False
                return True
        return False
    except Exception:
        return False


def _check_remote_owner_guard(
    sess: dict[str, Any],
    st: dict[str, Any] | None = None,
    *,
    allow_stranded_chief_self_heal: bool = False,
) -> tuple[bool, str]:
    """Return (requires_explicit_owner_go, reason) for chief-of-staff or any active Remote Control conversation.

    When `allow_stranded_chief_self_heal=True` (strictly internal-only for `fleetd`'s own stranded-chief
    self-heal path, never exposed to external callers):
      - Bypasses the static supervisor-name refusal.
      - Bypasses the 900s direct-owner-message hold ONLY when that message was NOT taken in
        (no real non-error assistant turn started after it in the transcript).
      - STILL enforces unsent drafts, typing/draft activity < 60s, and in-flight turns.
    """
    name = str(sess.get("name") or "").strip().lower()
    sup = role_name("supervisor")
    is_sup = name == sup.lower()
    if is_sup and not allow_stranded_chief_self_heal:
        return True, f"{sup} is the owner's primary Remote Control session"
    if isinstance(st, dict):
        if _has_real_unsent_draft(sess, st):
            return True, "an unsent draft is currently in the prompt input box"
        q_age = st.get("remote_draft_quiet_sec")
        if isinstance(q_age, (int, float)) and float(q_age) < 60.0:
            return True, f"recent prompt/remote draft activity ({q_age:.0f}s ago)"
    if sess.get("bridge_session_id") or (is_sup and allow_stranded_chief_self_heal):
        age, was_taken_in = _recent_direct_owner_message_info(sess)
        if age is not None and age < 900.0:
            if not allow_stranded_chief_self_heal:
                return True, f"the owner directly messaged this Remote Control session {int(age // 60)}m ago"
            if was_taken_in:
                return True, f"chief took in the owner's direct message {int(age // 60)}m ago (keeping 900s hold)"
    return False, ""


class RemoteRestartConfirmationRequiredError(RuntimeError):
    """Raised when restarting a supervisor / active Remote Control seat requires explicit owner 'go'."""

    def __init__(self, message: str, *, guard_reason: str = "remote_restart") -> None:
        super().__init__(message)
        self.guard_reason = guard_reason


def _stop_migrated_session(
    migrate_target: str | int,
    wait_idle_sec: float = 12.0,
    grace_sec: float | None = None,
    confirm_remote_restart: bool = False,
    _internal_stranded_chief_self_heal: bool = False,
) -> dict[str, Any]:
    """Gracefully stop an idle old session, guarding active Remote Control drafts/turns before resuming."""
    sess = find_exact_session(str(migrate_target)) or find_session(str(migrate_target))
    if not sess:
        return {"stopped": False, "already_exited": True}

    def _live_pty_status(s: dict[str, Any]) -> dict[str, Any]:
        sp = s.get("sock_path")
        if not sp:
            return {}
        try:
            r = _sock_call(sp, {"op": "status"}, timeout=1.5)
            return r if isinstance(r, dict) and r.get("ok") else {}
        except Exception:
            return {}

    def _has_inflight_turn(s: dict[str, Any]) -> bool:
        if s.get("cli") != "claude":
            return False
        try:
            from .messaging import _claude_transcript_path, analyze_claude_transcript

            tpath = _claude_transcript_path(s)
            return bool(analyze_claude_transcript(tpath).get("turn_active"))
        except Exception:
            return False

    st0 = _live_pty_status(sess)
    needs_go, guard_reason = _check_remote_owner_guard(
        sess, st0, allow_stranded_chief_self_heal=bool(_internal_stranded_chief_self_heal)
    )
    if needs_go and not confirm_remote_restart:
        raise RemoteRestartConfirmationRequiredError(
            f"Refusing to restart/migrate '{sess['name']}' ({guard_reason}): "
            "requires the owner's own explicit 'go' in this exact moment "
            "(pass confirm_remote_restart=True ONLY after the owner directly says 'go'; a relayed agent OK is not enough).",
            guard_reason=str(guard_reason or "remote_restart"),
        )

    # Rule (2): Before any restart, check for an active draft, typing, or in-flight message and wait it out.
    def _is_blocked_for_restart(s: dict[str, Any], st: dict[str, Any]) -> str | None:
        if s.get("state") in ("busy", "working") or st.get("state") in ("busy", "working"):
            return "working / in-flight turn"
        if _has_inflight_turn(s):
            return "in-flight message in transcript"
        if st.get("human_typing") is True:
            # Older pre-UDS pty_host instances lacked `remote_draft_quiet_sec` and could latch
            # `human_typing=True` indefinitely from escape sequences; ignore stale latches when
            # the terminal has been completely silent for >= 10s.
            if "remote_draft_quiet_sec" in st:
                return "active local typing"
            last_out = float(st.get("last_output_at") or 0.0)
            if last_out > 0.0 and (time.time() - last_out) < 10.0:
                return "active local typing"
        if _has_real_unsent_draft(s, st):
            return "active unsent draft in prompt input"
        q_age = st.get("remote_draft_quiet_sec")
        if isinstance(q_age, (int, float)) and float(q_age) < 10.0:
            return f"recent draft activity ({q_age:.1f}s ago, waiting for 10s quiet)"
        return None

    block_why = _is_blocked_for_restart(sess, st0)
    if block_why:
        deadline = time.time() + wait_idle_sec
        while time.time() < deadline:
            time.sleep(0.5)
            cur = find_exact_session(sess.get("session_id") or sess["name"]) or find_session(sess["name"])
            if not cur:
                return {"stopped": False, "already_exited": True}
            cur_st = _live_pty_status(cur)
            block_why = _is_blocked_for_restart(cur, cur_st)
            if not block_why:
                sess = cur
                break
        else:
            raise RuntimeError(
                f"Refusing to migrate '{sess['name']}' right now ({block_why}) — wait until idle with an empty input box"
            )

    target_pid = sess.get("host_pid") or sess.get("child_pid")
    child_pid = sess.get("child_pid")
    old_tty = sess.get("tty") or _pid_tty(target_pid)
    for p in (child_pid, target_pid):
        if p and _pid_alive(p):
            try:
                os.kill(int(p), signal.SIGTERM)
            except OSError:
                pass

    old_exited = False
    deadline = time.time() + 8.0
    while time.time() < deadline:
        c_alive = bool(child_pid and _pid_alive(child_pid))
        h_alive = bool(target_pid and _pid_alive(target_pid))
        if not c_alive and not h_alive:
            old_exited = True
            break
        time.sleep(0.15)
    # Close any lingering old-style shell tab (new exec tabs close themselves automatically)
    if old_tty:
        try:
            close_tab_by_tty(str(old_tty))
        except Exception:
            pass
    # Give Claude's exit flush (bridge-session / cost-state) & Remote Control bridge time to release cleanly
    if grace_sec is not None:
        eff_grace = max(0.0, float(grace_sec))
    elif os.environ.get("FLEET_MIGRATE_GRACE_SEC") is not None:
        try:
            eff_grace = max(0.0, float(os.environ["FLEET_MIGRATE_GRACE_SEC"]))
        except ValueError:
            eff_grace = 3.0 if sess.get("cli") == "claude" else 0.5
    else:
        eff_grace = 3.0 if sess.get("cli") == "claude" else 0.5
    if eff_grace > 0:
        time.sleep(eff_grace)
    return {
        "stopped": True,
        "old_exited": old_exited,
        "grace_sec": eff_grace,
        "name": sess["name"],
        "session_id": sess.get("session_id"),
    }


_DETACHED_PROCS: list[subprocess.Popen[Any]] = []


def reap_headless_procs() -> None:
    """Reap finished detached `pty_host` children so no zombies or Popen ResourceWarnings accumulate."""
    global _DETACHED_PROCS
    _DETACHED_PROCS = [p for p in _DETACHED_PROCS if callable(getattr(p, "poll", None)) and p.poll() is None]


def _preferred_python() -> str:
    hb = "/opt/homebrew/bin/python3"
    if os.path.isfile(hb) and os.access(hb, os.X_OK):
        return hb
    return sys.executable or "python3"


def spawn_headless_pty(
    *,
    name: str,
    cli: str,
    account_id: str,
    cwd: str,
    role: str,
    prompt: str | None = None,
    model: str | None = None,
    effort: str | None = None,
    remote_control: bool = True,
    resume_id: str | None = None,
    extra_env: list[str] | None = None,
    needs_tags: list[str] | None = None,
    inject_rules: bool = True,
) -> dict[str, Any]:
    """Launch `fleetd.pty_host` exclusively via the permanent seat keeper (`fleetd.seatd`).

    Never silently falls back to spawning a child under `fleetd.server`: if the seat keeper is down
    or refuses the peer, raises `SeatKeeperError` with one plain line. The keeper itself delegates
    command/env/trust/MCP construction per spawn to a fresh `python3 -m fleetd.seat_command` child
    calling `build_child_command` directly, so there is only one builder in the codebase.
    """
    if extra_env:
        raise ValueError("Headless seats launched via seat keeper do not accept arbitrary extra_env overrides")

    acc = get_account(account_id)
    if not acc:
        raise ValueError(f"Unknown account: {account_id}")
    if acc.get("cli") != cli:
        raise ValueError(f"Account '{account_id}' belongs to '{acc.get('cli')}', not '{cli}'")

    ensure_dirs()
    abs_cwd = os.path.abspath(os.path.expanduser(cwd))
    prompt_file: Path | None = None
    if prompt and not resume_id and prompt.strip():
        prompt_file = _write_brief(name, prompt.strip())

    return request_seat_spawn(
        name=name,
        cli=cli,
        account=account_id,
        cwd=abs_cwd,
        role=role,
        resume_id=resume_id,
        model=model,
        effort=effort,
        remote_control=remote_control,
        prompt_file=str(prompt_file) if prompt_file is not None else None,
        needs_tags=list(needs_tags or []),
        inject_rules=inject_rules,
    )


def _starting_marker_path(name: str) -> Path:
    ensure_dirs()
    d = get_state_dir() / "starting"
    d.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in name.lower()) or "session"
    return d / f"{safe}.json"


def _write_starting_marker(
    name: str,
    *,
    cli: str,
    account: str,
    cwd: str,
    role: str,
    model: str | None = None,
    effort: str | None = None,
    resume_id: str | None = None,
    migrated_from: str | None = None,
    capability_tier: str | None = None,
    needs_tags: list[str] | None = None,
    handoff_path: str | None = None,
    remote_control: bool = True,
) -> Path:
    p = _starting_marker_path(name)
    write_json_atomic(
        p,
        {
            "name": name,
            "cli": cli,
            "account": account,
            "cwd": cwd,
            "role": role,
            "model": model or "",
            "effort": effort or "",
            "resume_id": resume_id,
            "migrated_from": migrated_from,
            "capability_tier": (capability_tier or "").strip(),
            "needs_tags": list(needs_tags or []),
            "handoff_path": (handoff_path or "").strip(),
            "remote_control": bool(remote_control),
            "state": "starting",
            "started_at": time.time(),
            "pid": os.getpid(),
        },
        mode=0o600,
    )
    return p


def _clear_starting_marker(name: str) -> None:
    try:
        _starting_marker_path(name).unlink(missing_ok=True)
    except OSError:
        pass


def _preflight_seat_keeper(name: str) -> None:
    """Fail closed with one plain line before stopping a live seat if the seat keeper is unreachable."""
    try:
        resp = ping_seat_keeper(timeout=2.0)
    except SeatKeeperError:
        raise
    except Exception as exc:
        raise SeatKeeperError(
            f"Seat keeper ({SEATD_LAUNCHD_LABEL}) is not running; refusing to stop or start headless seat '{name}'."
        ) from exc
    if not resp.get("ok"):
        err = str(resp.get("error") or "unknown error").strip()
        raise SeatKeeperError(f"Seat keeper refused headless seat '{name}': {err}")


def _claude_account_login_info(account: str, acc_cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Combine cached usage/auth metadata + local Keychain login expiry for a Claude account (never polls API)."""
    cfg = acc_cfg if isinstance(acc_cfg, dict) else (get_account(account) or {"id": account, "cli": "claude"})
    usage_dir = get_state_dir() / "usage"
    summary = read_json(usage_dir / f"{account}-summary-cache.json", {}) or {}
    auth_rec = read_json(usage_dir / f"auth-{account}.json", {}) or {}
    merged: dict[str, Any] = {}
    if isinstance(summary, dict):
        merged.update(summary)
    if isinstance(auth_rec, dict):
        for k in ("logged_in", "auth_checked", "keychain_checked", "login_expires_at", "login_ended", "has_tokens"):
            if k in auth_rec and auth_rec[k] is not None:
                merged[k] = auth_rec[k]
    kc = read_claude_keychain_login_meta(cfg)
    if kc.get("keychain_checked"):
        merged["keychain_checked"] = True
        merged["login_expires_at"] = kc.get("login_expires_at")
        merged["login_ended"] = kc.get("login_ended")
        merged["has_tokens"] = kc.get("has_tokens")
        if kc.get("login_ended") or kc.get("has_tokens") is False:
            merged["logged_in"] = False
    merged.setdefault("id", account)
    merged.setdefault("cli", "claude")
    return merged


def _healthy_claude_alternatives(exclude_account: str) -> list[str]:
    """Return enabled, signed-in Claude account ids with >2h login remaining (from local caches/Keychain)."""
    excl_info = _claude_account_login_info(exclude_account)
    excl_uuid = str(excl_info.get("account_uuid") or "").strip()
    alts: list[str] = []
    for a in load_accounts():
        aid = str(a.get("id") or "").strip()
        if not aid or aid == exclude_account or str(a.get("cli") or "").lower() != "claude":
            continue
        if a.get("enabled") is False:
            continue
        info = _claude_account_login_info(aid, a)
        if excl_uuid and str(info.get("account_uuid") or "").strip() == excl_uuid:
            continue
        if info.get("logged_in") is False:
            continue
        blocked, _ = claude_login_block_reason(info, threshold_sec=LOGIN_EXPIRY_BLOCK_SPAWN_SEC)
        if blocked:
            continue
        five = info.get("five_hour_pct")
        seven = info.get("seven_day_pct")
        if (isinstance(five, (int, float)) and float(five) >= 95.0) or (
            isinstance(seven, (int, float)) and float(seven) >= 95.0
        ):
            continue
        alts.append(aid)
    return alts


def _preflight_target_account(
    account: str,
    cli: str,
    *,
    check_login: bool,
    dry_run: bool = False,
    allow_expiring_same_account: bool = False,
) -> None:
    """Raise ValueError when `account` can't run `cli` (unknown, wrong CLI, missing/logged-out/expiring home)."""
    acc = get_account(account)
    if not acc:
        raise ValueError(f"Unknown account: {account}")
    if str(acc.get("cli") or "") != cli:
        raise ValueError(f"Account '{account}' belongs to '{acc.get('cli')}', not '{cli}'")
    if cli == "claude":
        if dry_run:
            return
        info = _claude_account_login_info(account, acc)
        threshold = 0.0 if allow_expiring_same_account else LOGIN_EXPIRY_BLOCK_SPAWN_SEC
        blocked, reason = claude_login_block_reason(info, threshold_sec=threshold)
        if blocked:
            alts = _healthy_claude_alternatives(account)
            alt_note = f" Healthy alternatives: {', '.join(alts)}." if alts else ""
            raise ValueError(
                f"Claude account '{account}' cannot accept new sessions ({reason}); "
                f"run `fleet accounts login {account}`.{alt_note}"
            )
        return
    if cli == "agy":
        agy_home_for_account(acc)  # raises on a config_dir agy can't be pointed at
        if not agy_uses_file_tokens(acc) or dry_run:
            return
        # A signed-out agy seat sits on its login screen (and `agy -p` opens a browser OAuth tab), so an
        # extra agy account must be signed in before ANY launch, not only before a migration.
        if not agy_dir_for_account(acc).is_dir():
            raise ValueError(f"Antigravity account '{account}' has no home yet (run `fleet accounts login {account}`)")
        st = agy_file_token_login_status(acc, timeout_sec=10.0)
        if st.get("logged_in") is False:
            raise ValueError(
                f"Antigravity account '{account}' is not signed in (HOME={st.get('agy_home')}); "
                f"run `fleet accounts login {account}` first."
            )
        return
    if cli != "codex":
        return
    home = codex_home_for_account(acc)
    if not home.is_dir():
        raise ValueError(f"Codex account '{account}' home {home} does not exist (run `fleet accounts login {account}`)")
    if not check_login or not os.path.exists(CODEX_BIN):
        return
    try:
        r = subprocess.run(
            [CODEX_BIN, "login", "status"],
            capture_output=True,
            text=True,
            timeout=8,
            env=codex_subprocess_env(acc),
        )
    except (OSError, subprocess.SubprocessError):
        return  # Probe unavailable: don't block on an unknown, only on a definite "not logged in".
    if r.returncode != 0:
        raise ValueError(
            f"Codex account '{account}' is not logged in (CODEX_HOME={home}); refusing to stop the "
            f"migrated session. Run `fleet accounts login {account}` first."
        )


def spawn_session(
    *,
    name: str,
    cli: str = "claude",
    account: str | None = None,
    cwd: str,
    role: str = "worker",
    prompt: str | None = None,
    model: str | None = None,
    effort: str | None = None,
    remote_control: bool = True,
    new_window: bool = False,
    dry_run: bool = False,
    resume_id: str | None = None,
    migrate_from: str | None = None,
    confirm_remote_restart: bool = False,
    extra_env: list[str] | None = None,
    capability_tier: str | None = None,
    needs_tags: list[str] | None = None,
    handoff_path: str | None = None,
    handoff_from: dict[str, Any] | None = None,
    owner_token: str | None = None,
    skip_iterm: bool = False,
    headless: bool = False,
    raw_prompt: bool = False,
    no_auto_relaunch: bool | None = None,
    _internal_stranded_chief_self_heal: bool = False,
) -> dict[str, Any]:
    """Spawn a session wrapped by `pty_host`, falling back cleanly to headless PTY if iTerm2 isn't reachable."""
    expected = get_or_create_auth_token()
    if owner_token != expected:
        raise PermissionError("Invalid or missing owner token for spawn_session")

    clean_name = (name or "").strip()
    if not clean_name:
        raise ValueError("Session name cannot be empty")
    if len(clean_name) > 60:
        raise ValueError("Session name must be <= 60 characters")

    old_migrating: dict[str, Any] | None = None
    if migrate_from:
        old_migrating = find_exact_session(migrate_from) or find_session(migrate_from)

    # Inherit capability metadata across migrations when caller doesn't override them
    if needs_tags is None and old_migrating:
        effective_needs_tags = [str(t).strip() for t in (old_migrating.get("needs_tags") or []) if str(t).strip()]
    else:
        effective_needs_tags = [str(t).strip() for t in (needs_tags or []) if str(t).strip()]
    if capability_tier is None and old_migrating and old_migrating.get("capability_tier"):
        capability_tier = str(old_migrating.get("capability_tier"))
    if handoff_path is None and old_migrating and old_migrating.get("handoff_path"):
        handoff_path = str(old_migrating.get("handoff_path"))

    # Preserve per-seat `no_auto_relaunch` across migrations/reopens, defaulting ON for chief-of-staff / supervisor.
    from .pins import is_default_no_auto_relaunch as _is_default_no_auto_relaunch

    effective_no_auto_relaunch: bool | None = no_auto_relaunch if isinstance(no_auto_relaunch, bool) else None
    if effective_no_auto_relaunch is None:
        m_prev = read_json(get_state_dir() / "manifest.json", {"sessions": []}) or {"sessions": []}
        lookup_keys = {clean_name.lower()}
        if migrate_from:
            lookup_keys.add(migrate_from.strip().lower())
        for prev_e in m_prev.get("sessions") or []:
            if isinstance(prev_e, dict) and str(prev_e.get("name") or "").strip().lower() in lookup_keys:
                if isinstance(prev_e.get("no_auto_relaunch"), bool):
                    effective_no_auto_relaunch = bool(prev_e["no_auto_relaunch"])
                    break
    if effective_no_auto_relaunch is None and old_migrating and isinstance(old_migrating.get("no_auto_relaunch"), bool):
        effective_no_auto_relaunch = bool(old_migrating["no_auto_relaunch"])
    if effective_no_auto_relaunch is None and _is_default_no_auto_relaunch(clean_name, role):
        effective_no_auto_relaunch = True

    # Hard placement/migration guard for `needs:chrome-ext` BEFORE stopping any live migrated session
    if has_chrome_ext_tag(effective_needs_tags):
        browser_acc = get_browser_account()
        if cli != "claude":
            raise ValueError(
                f"Session tagged '{CHROME_EXT_TAG}' requires Claude Code on the configured browser account "
                f"('{browser_acc or 'none'}'), cannot place or migrate onto '{cli}'"
            )
        if not browser_acc:
            raise ValueError(
                f"Cannot place session tagged '{CHROME_EXT_TAG}': no browser account is configured in Fleet"
            )
        if not account:
            account = browser_acc
        elif account != browser_acc:
            raise ValueError(
                f"Session tagged '{CHROME_EXT_TAG}' can only be placed or migrated onto the configured "
                f"browser account '{browser_acc}', not '{account}'"
            )

    # Exact case-insensitive collision check BEFORE stopping migrate_from
    existing = find_exact_session(clean_name)
    if existing:
        if existing.get("state") == "starting":
            raise ValueError(f"Session '{clean_name}' is already starting (wait for it in fleet_list)")
        same_target = bool(
            old_migrating
            and existing.get("name", "").lower() == old_migrating.get("name", "").lower()
        )
        if not same_target:
            raise ValueError(f"A live session named '{clean_name}' already exists")

    if not account:
        # A same-CLI migrate with no explicit account stays on the source session's account
        # (as reopen does); only a fresh spawn falls back to the CLI's default account.
        inherited = str((old_migrating or {}).get("account") or "").strip()
        if inherited and str((old_migrating or {}).get("cli") or "") == cli and account_cli(inherited) == cli:
            account = inherited
        else:
            account = default_account_for_cli(cli)
            if cli == "claude" and not dry_run:
                def_info = _claude_account_login_info(account)
                def_blocked, _ = claude_login_block_reason(def_info, threshold_sec=LOGIN_EXPIRY_BLOCK_SPAWN_SEC)
                if def_blocked:
                    alts = _healthy_claude_alternatives(account)
                    if alts:
                        account = alts[0]

    # Validate the target account BEFORE stopping any migrated session, so a typo or a logged-out
    # account can never leave a live seat stopped with nothing resumed in its place.
    same_acct_migrate = bool(migrate_from and str((old_migrating or {}).get("account") or "").strip() == account)
    _preflight_target_account(
        account,
        cli,
        check_login=bool(migrate_from) and not dry_run,
        dry_run=dry_run,
        allow_expiring_same_account=same_acct_migrate,
    )

    # For headless migrations, verify the seat keeper is reachable BEFORE stopping the live seat.
    if migrate_from and headless and not dry_run and not skip_iterm:
        _preflight_seat_keeper(clean_name)

    resolved_cwd = cwd or (str((old_migrating or {}).get("cwd") or ""))
    resolved_resume = resume_id or (
        old_migrating.get("session_id") if (old_migrating and old_migrating.get("cli") == cli) else None
    )

    # Hard guard BEFORE stopping any migrated session: agy conversations live in each account's own store
    # (`<home>/.gemini/antigravity-cli/conversations`), so one known to belong to another account can't be
    # resumed here. `fleet reopen <name> --account <id>` moves such a seat with a handoff instead.
    if cli == "agy" and resolved_resume:
        target_acc = get_account(account)
        owner = agy_conversation_owner(str(resolved_resume))
        if owner and not agy_conversation_exists(target_acc, str(resolved_resume)) and not agy_same_store(get_account(owner), target_acc):
            raise ValueError(
                f"Antigravity conversation {resolved_resume} lives in account '{owner}''s store, not '{account}''s; "
                f"agy conversations don't move between accounts. Park the seat and run "
                f"`fleet reopen {clean_name} --account {account}` (fresh conversation with a handoff to the old transcript)."
            )

    # Hard guard BEFORE stopping any migrated session: Claude Code 2.1.337+ opens a human
    # "Session belongs to another account" consent modal on cross-account `--resume` (even with
    # `--fork-session`), which blocks headless launches and unattended migrations.
    if cli == "claude" and resolved_resume and (headless or migrate_from):
        is_cross, cross_info = detect_cross_account_claude_resume(
            account,
            resolved_cwd,
            resolved_resume,
            source_account=str((old_migrating or {}).get("account") or "") or None,
        )
        if is_cross:
            src_acc = cross_info.get("owner_account") or "another account"
            raise ValueError(
                f"Refusing cross-account Claude resume/migrate ({src_acc} → {account}) for '{clean_name}' "
                f"({resolved_resume}): Claude Code 2.1.337+ opens a human 'Session belongs to another account' "
                f"modal that blocks unattended/headless moves. Open a fresh seat on '{account}' with a handoff "
                f"instead (same-account resume stays headless), or launch without --headless/--migrate-from in a "
                f"visible iTerm2 tab for the owner to click once."
            )

    # Codex lanes never attach to the shared `--remote unix://` app-server daemon (breaks Vault kernel ancestry).
    effective_remote_control = False if cli == "codex" else bool(remote_control)

    relaunch_lock_seat: str | None = None
    if migrate_from and not dry_run:
        from .pins import (
            acquire_seat_relaunch_lock,
            is_nested_relaunch_lock_held,
            release_seat_relaunch_lock,
        )

        lock_target = str((old_migrating or {}).get("name") or migrate_from).strip()
        if lock_target and not is_nested_relaunch_lock_held(lock_target):
            acquire_seat_relaunch_lock(lock_target, source="spawn_migrate", is_auto=False)
            relaunch_lock_seat = lock_target

    if not dry_run:
        _write_starting_marker(
            clean_name,
            cli=cli,
            account=account,
            cwd=resolved_cwd,
            role=role,
            model=model,
            effort=effort,
            resume_id=resolved_resume,
            migrated_from=migrate_from,
            capability_tier=capability_tier,
            needs_tags=effective_needs_tags,
            handoff_path=handoff_path,
            remote_control=effective_remote_control,
        )

    spawn_succeeded = False
    try:
        res_out = _spawn_session_body(
            clean_name=clean_name,
            cli=cli,
            account=account,
            cwd=cwd,
            role=role,
            prompt=prompt,
            model=model,
            effort=effort,
            remote_control=effective_remote_control,
            new_window=new_window,
            dry_run=dry_run,
            resume_id=resume_id,
            migrate_from=migrate_from,
            confirm_remote_restart=confirm_remote_restart,
            extra_env=extra_env,
            capability_tier=capability_tier,
            effective_needs_tags=effective_needs_tags,
            handoff_path=handoff_path,
            handoff_from=handoff_from,
            skip_iterm=skip_iterm,
            headless=headless,
            raw_prompt=raw_prompt,
            old_migrating=old_migrating,
            no_auto_relaunch=effective_no_auto_relaunch,
            _internal_stranded_chief_self_heal=bool(_internal_stranded_chief_self_heal),
        )
        spawn_succeeded = bool(isinstance(res_out, dict) and res_out.get("ok", True))
        if spawn_succeeded and migrate_from and not dry_run:
            try:
                from .orphans import clear_seat_from_orphans_status

                clear_seat_from_orphans_status(str((old_migrating or {}).get("name") or clean_name))
            except Exception:
                pass
        return res_out
    finally:
        if relaunch_lock_seat:
            release_seat_relaunch_lock(
                relaunch_lock_seat,
                succeeded=spawn_succeeded,
                is_auto=False,
                source="spawn_migrate",
            )
        if not dry_run:
            _clear_starting_marker(clean_name)


def _spawn_session_body(
    *,
    clean_name: str,
    cli: str,
    account: str,
    cwd: str,
    role: str,
    prompt: str | None,
    model: str | None,
    effort: str | None,
    remote_control: bool,
    new_window: bool,
    dry_run: bool,
    resume_id: str | None,
    migrate_from: str | None,
    confirm_remote_restart: bool,
    extra_env: list[str] | None,
    capability_tier: str | None,
    effective_needs_tags: list[str],
    handoff_path: str | None,
    handoff_from: dict[str, Any] | None = None,
    skip_iterm: bool,
    headless: bool,
    raw_prompt: bool = False,
    old_migrating: dict[str, Any] | None,
    no_auto_relaunch: bool | None = None,
    _internal_stranded_chief_self_heal: bool = False,
) -> dict[str, Any]:
    if migrate_from:
        if old_migrating:
            if not resume_id and old_migrating.get("cli") == cli:
                resume_id = old_migrating.get("session_id")
            if not cwd:
                cwd = str(old_migrating.get("cwd") or "")
        if not dry_run:
            _stop_migrated_session(
                migrate_from,
                confirm_remote_restart=confirm_remote_restart,
                _internal_stranded_chief_self_heal=_internal_stranded_chief_self_heal,
            )
            if migrate_from.strip().lower() != clean_name.lower():
                try:
                    supersede_session_briefs(migrate_from, reason="session_replaced")
                except Exception:
                    pass

    if not dry_run:
        post_stop = find_exact_session(clean_name)
        if post_stop and post_stop.get("state") != "starting":
            raise ValueError(f"A live session named '{clean_name}' already exists")

    # Remove any unheld stale socket / session metadata left by a crashed/killed prior instance
    if not dry_run:
        sd = get_state_dir()
        for stale_path in (sd / "socks" / f"{clean_name}.sock", sd / "sessions" / f"{clean_name}.json"):
            if stale_path.exists() or stale_path.is_symlink():
                try:
                    stale_path.unlink()
                except OSError:
                    pass

    if not account:
        account = default_account_for_cli(cli)

    abs_cwd = os.path.abspath(os.path.expanduser(cwd))
    if not os.path.isdir(abs_cwd):
        raise ValueError(f"Working directory does not exist: {abs_cwd}")

    external_includes: list[str] = []
    external_includes_action: str | None = None
    if cli == "claude":
        external_includes = detect_external_claude_md_imports(abs_cwd)
        if external_includes:
            if is_owned_repo_dir(abs_cwd):
                external_includes_action = "pre-approved"
            else:
                anc = nearest_ancestor_covering(abs_cwd, external_includes)
                if anc:
                    abs_cwd = anc
                    external_includes_action = f"spawned_at_ancestor:{anc}"
                else:
                    external_includes_action = "warning_external_imports_outside_owned_repos"

    if cli == "claude" and resume_id and not dry_run:
        _stage_claude_resume_transcript(account, abs_cwd, resume_id)

    inject_rules = not bool(raw_prompt)
    if prompt and prompt.strip() and inject_rules:
        prompt = inject_standing_brief_rules(prompt, session_name=clean_name, cwd=abs_cwd)

    cmd = build_pty_shell_command(
        name=clean_name,
        cli=cli,
        account_id=account,
        cwd=abs_cwd,
        role=role,
        prompt=prompt,
        model=model,
        effort=effort,
        remote_control=remote_control,
        resume_id=resume_id,
        extra_env=extra_env,
        needs_tags=effective_needs_tags,
        inject_rules=inject_rules,
    )
    if dry_run:
        return {"ok": True, "dry_run": True, "name": clean_name, "command": cmd, "raw_prompt": bool(raw_prompt)}

    def _cleanup_stale_files() -> None:
        sd = get_state_dir()
        for stale_path in (sd / "socks" / f"{clean_name}.sock", sd / "sessions" / f"{clean_name}.json"):
            if stale_path.exists() or stale_path.is_symlink():
                try:
                    stale_path.unlink()
                except OSError:
                    pass

    def _launch_child_once() -> tuple[str, str | None]:
        if headless:
            spawn_headless_pty(
                name=clean_name,
                cli=cli,
                account_id=account,
                cwd=abs_cwd,
                role=role,
                prompt=prompt,
                model=model,
                effort=effort,
                remote_control=remote_control,
                resume_id=resume_id,
                extra_env=extra_env,
                needs_tags=effective_needs_tags,
                inject_rules=inject_rules,
            )
            return "headless", None
        # Atomic launch-gate directory: if osascript times out, either we cancel the late iTerm tab
        # atomically via rmdir (so it exits immediately before touching pty_host) OR the late tab
        # already claimed the gate and owns the session (so we do NOT launch a duplicate headless copy).
        gates_root = get_state_dir() / "launch-gates"
        gates_root.mkdir(parents=True, exist_ok=True)
        safe_gate = "".join(c if c.isalnum() or c in "-_" else "_" for c in clean_name) or "session"
        gate_dir = gates_root / f"{safe_gate}-{uuid.uuid4().hex[:10]}"
        gate_dir.mkdir(parents=True, exist_ok=True)
        tab_cmd = build_pty_shell_command(
            name=clean_name,
            cli=cli,
            account_id=account,
            cwd=abs_cwd,
            role=role,
            prompt=prompt,
            model=model,
            effort=effort,
            remote_control=remote_control,
            resume_id=resume_id,
            extra_env=extra_env,
            needs_tags=effective_needs_tags,
            launch_gate_dir=gate_dir,
            inject_rules=inject_rules,
        )
        ok, err = open_tabs([(clean_name, tab_cmd)], new_window=new_window)
        if ok:
            return "iterm", None
        # If osascript timed out, give a tab that already spawned a short beat to claim the gate.
        if err and "timed out" in err.lower():
            time.sleep(0.35)
        try:
            os.rmdir(gate_dir)
            cancelled_late_tab = True
        except FileNotFoundError:
            cancelled_late_tab = False
        except OSError:
            cancelled_late_tab = False
        if not cancelled_late_tab:
            # The iTerm2 tab already claimed the launch gate; own it rather than spawning a duplicate.
            return "iterm-late", err
        spawn_headless_pty(
            name=clean_name,
            cli=cli,
            account_id=account,
            cwd=abs_cwd,
            role=role,
            prompt=prompt,
            model=model,
            effort=effort,
            remote_control=remote_control,
            resume_id=resume_id,
            extra_env=extra_env,
            needs_tags=effective_needs_tags,
            inject_rules=inject_rules,
        )
        return "headless-fallback", err

    def _poll_status_for(sock_path: Path) -> dict[str, Any]:
        try:
            r = _sock_call(sock_path, {"op": "status"}, timeout=0.6)
            return r if isinstance(r, dict) and r.get("ok") else {}
        except Exception:
            return {}

    def _verify_liveness(sock_path: Path, verify_sec: float) -> tuple[bool, str, str | None]:
        """Confirm child stays alive and registered across verify_sec (catching delayed launch deaths)."""
        poll_step = 0.15 if verify_sec < 2.0 else 0.75
        deadline = time.time() + max(0.0, verify_sec)
        saw_alive = False
        miss_streak = 0
        last_st: str | None = None
        while True:
            st_res = _poll_status_for(sock_path) if sock_path.exists() else {}
            if st_res:
                c_pid = st_res.get("child_pid")
                c_ok = (not c_pid) or _pid_alive(c_pid)
                if c_ok:
                    saw_alive = True
                    miss_streak = 0
                    last_st = str(st_res.get("state") or "") or last_st
                else:
                    return False, "child process exited during startup verification", last_st
            else:
                if saw_alive:
                    miss_streak += 1
                    if miss_streak >= 2 or not sock_path.exists():
                        return False, "session disappeared during startup verification", last_st
            if time.time() >= deadline:
                break
            time.sleep(min(poll_step, max(0.05, deadline - time.time())))

        final_st = _poll_status_for(sock_path) if sock_path.exists() else {}
        if not final_st:
            return False, "session socket not responding after launch", last_st
        final_cpid = final_st.get("child_pid")
        if final_cpid and not _pid_alive(final_cpid):
            return False, "child process died after launch", last_st
        reg = find_exact_session(clean_name)
        if not reg:
            return False, "session not registered in Fleet after launch", last_st
        return True, "", str(final_st.get("state") or reg.get("state") or "") or last_st

    if os.environ.get("FLEET_SPAWN_VERIFY_SEC") is not None:
        try:
            verify_sec = max(0.0, float(os.environ["FLEET_SPAWN_VERIFY_SEC"]))
        except ValueError:
            verify_sec = 20.0 if (resume_id or migrate_from) else 4.0
    else:
        verify_sec = 20.0 if (resume_id or migrate_from) else 4.0

    if os.environ.get("FLEET_SPAWN_RETRY_DELAY_SEC") is not None:
        try:
            retry_delay_sec = max(0.0, float(os.environ["FLEET_SPAWN_RETRY_DELAY_SEC"]))
        except ValueError:
            retry_delay_sec = 30.0
    else:
        retry_delay_sec = 30.0

    launch_mode = "skipped"
    iterm_note: str | None = None
    blocked_dialog: str | None = None
    blocked_reason: str | None = None
    post_state: str | None = None
    has_prompt = bool(prompt and prompt.strip())
    defer_prompt = bool(resume_id) or (cli == "agy" and bool(remote_control))
    sock = get_state_dir() / "socks" / f"{clean_name}.sock"
    verified_alive = True
    verify_err = ""
    attempts = 0
    max_attempts = 1 if skip_iterm else 2

    for attempt in range(1, max_attempts + 1):
        attempts = attempt
        blocked_dialog = None
        blocked_reason = None
        post_state = None
        if attempt > 1:
            if retry_delay_sec > 0:
                time.sleep(retry_delay_sec)
            if cli == "claude" and resume_id:
                _stage_claude_resume_transcript(account, abs_cwd, resume_id)
            _cleanup_stale_files()

        if not skip_iterm:
            launch_mode, iterm_note = _launch_child_once()

        entry = {
            "name": clean_name,
            "cli": cli,
            "account": account,
            "role": role,
            "cwd": abs_cwd,
            "project": _project_label(abs_cwd),
            "model": model or "",
            "effort": effort or "",
            "remote_control": bool(remote_control),
            "session_id": resume_id,
            "capability_tier": (capability_tier or "").strip(),
            "needs_tags": effective_needs_tags,
            "handoff_path": (handoff_path or "").strip(),
            "handoff_from": dict(handoff_from) if isinstance(handoff_from, dict) else None,
            "prompt": (prompt or "").strip()[:4000] if prompt else "",
            "status": "active",
            "parked_at": None,
            "launch_mode": launch_mode,
            "created_at": time.time(),
        }
        if isinstance(no_auto_relaunch, bool):
            entry["no_auto_relaunch"] = bool(no_auto_relaunch)
        _record_manifest(entry)

        if skip_iterm:
            break

        # Wait briefly for pty_host socket registration, deliver deferred prompts, & verify startup health
        for _ in range(25):
            if sock.exists():
                break
            time.sleep(0.2)

        if sock.exists():
            # If prompt is deferred (resumed session or AGY --remote-control), wait for TUI boot then inject
            if has_prompt and defer_prompt:
                boot_deadline = time.time() + (4.5 if cli == "agy" else 2.5)
                while time.time() < boot_deadline:
                    st_res = _poll_status_for(sock)
                    if st_res.get("state") == "blocked:dialog" or st_res.get("blocked_dialog"):
                        dlg = str(st_res.get("blocked_dialog") or "Startup confirmation dialog")
                        # AGY briefly flashes its login screen for ~20ms before macOS Keychain auth completes.
                        if cli == "agy" and dlg == "Antigravity login required" and time.time() + 1.0 < boot_deadline:
                            time.sleep(0.3)
                            continue
                        blocked_dialog = dlg
                        post_state = "blocked:dialog"
                        break
                    if cli == "agy":
                        try:
                            pk = _sock_call(sock, {"op": "peek", "lines": 25}, timeout=0.6)
                            joined = "\n".join(pk.get("lines") or [])
                            if "Remote control on" in joined or ("Auto mode:" in joined and st_res.get("state") == "idle"):
                                break
                        except Exception:
                            pass
                    elif st_res.get("state") == "idle":
                        break
                    time.sleep(0.3)
                if not blocked_dialog:
                    try:
                        send_message(clean_name, prompt.strip(), sender=DEFAULT_OWNER_NAME, interrupt=False, prefer_pty=True)
                    except Exception:
                        pass

            # Watch for blocking startup dialogs AND confirm prompt actually started a turn
            if not blocked_dialog:
                saw_turn_activity = False
                watch_deadline = time.time() + 2.4
                while time.time() < watch_deadline:
                    st_res = _poll_status_for(sock)
                    post_state = str(st_res.get("state") or "") or post_state
                    if post_state == "blocked:dialog" or st_res.get("blocked_dialog"):
                        dlg = str(st_res.get("blocked_dialog") or "Startup confirmation dialog")
                        if cli == "agy" and dlg == "Antigravity login required" and time.time() + 0.6 < watch_deadline:
                            time.sleep(0.3)
                            continue
                        blocked_dialog = dlg
                        post_state = "blocked:dialog"
                        break
                    if post_state in ("busy", "working") or int(st_res.get("queue_len") or 0) > 0:
                        saw_turn_activity = True
                    time.sleep(0.3)

                # If we had a startup prompt and the session stayed idle at an empty prompt, retry once via PTY
                if not blocked_dialog and has_prompt and not saw_turn_activity and post_state == "idle":
                    try:
                        send_message(clean_name, prompt.strip(), sender=DEFAULT_OWNER_NAME, interrupt=False, prefer_pty=True)
                        retry_deadline = time.time() + 1.5
                        while time.time() < retry_deadline:
                            st_res = _poll_status_for(sock)
                            post_state = str(st_res.get("state") or "") or post_state
                            if post_state == "blocked:dialog" or st_res.get("blocked_dialog"):
                                blocked_dialog = str(st_res.get("blocked_dialog") or "Startup confirmation dialog")
                                post_state = "blocked:dialog"
                                break
                            if post_state in ("busy", "working") or int(st_res.get("queue_len") or 0) > 0:
                                saw_turn_activity = True
                                break
                            time.sleep(0.3)
                    except Exception:
                        pass
                    if not blocked_dialog and not saw_turn_activity:
                        post_state = "blocked:prompt-lost"
                        blocked_reason = "Startup prompt was not accepted by CLI (session remained idle at prompt)"

            # Guard against unsubstituted prompt placeholder leaking into the first turn or CLI argv
            if not blocked_dialog and not blocked_reason and has_prompt:
                try:
                    st_chk = _poll_status_for(sock)
                    cpid = st_chk.get("child_pid")
                    leaked = False
                    if cpid:
                        pr = subprocess.run(
                            ["ps", "-p", str(int(cpid)), "-o", "args="],
                            capture_output=True,
                            text=True,
                            timeout=1.0,
                        )
                        if BRIEF_PLACEHOLDER in (pr.stdout or ""):
                            leaked = True
                    if not leaked:
                        pk_chk = _sock_call(sock, {"op": "peek", "lines": 40}, timeout=0.6)
                        if BRIEF_PLACEHOLDER in "\n".join(pk_chk.get("lines") or []):
                            leaked = True
                    if leaked:
                        post_state = "blocked:prompt-lost"
                        blocked_reason = f"Startup prompt placeholder ({BRIEF_PLACEHOLDER}) leaked unsubstituted into CLI"
                except Exception:
                    pass

        # Confirm the child stays alive and registered across the verification window (catches delayed launch death)
        verified_alive, verify_err, live_st = _verify_liveness(sock, verify_sec)
        if live_st and not blocked_dialog and not blocked_reason:
            post_state = live_st
        if verified_alive:
            break
        try:
            sys.stderr.write(
                f"[fleetd.spawner] {time.strftime('%Y-%m-%d %H:%M:%S')} attempt {attempt}/{max_attempts} failed "
                f"for '{clean_name}' ({cli}/{account}, resume={resume_id or '-'}, mode={launch_mode}): {verify_err}\n"
            )
            sys.stderr.flush()
        except Exception:
            pass

    if not skip_iterm and not verified_alive:
        return {
            "ok": False,
            "error": f"Session '{clean_name}' died at launch after {attempts} attempt(s): {verify_err}",
            "name": clean_name,
            "cli": cli,
            "account": account,
            "cwd": abs_cwd,
            "role": role,
            "launch_mode": launch_mode,
            "resumed": bool(resume_id),
            "migrated_from": migrate_from or None,
            "attempts": attempts,
            "verified_alive": False,
        }

    if not skip_iterm and (blocked_dialog or blocked_reason):
        why = blocked_dialog or blocked_reason or "Startup blocked"
        try:
            post_brief(
                session=clean_name,
                title=f"Startup blocked: {why}",
                summary=(
                    f"`{clean_name}` ({cli}/{account}, cwd `{abs_cwd}`) opened its tab but did not run its "
                    f"startup prompt (**{why}**)."
                ),
                project=_project_label(abs_cwd),
                options=["Inspect in iTerm2 tab", "Park/discard this session"],
                kind="blocker",
                replace_previous=True,
            )
        except Exception:
            pass
    elif not skip_iterm and verified_alive:
        try:
            if not resume_id and not handoff_from:
                supersede_session_briefs(clean_name, reason="session_replaced")
            else:
                supersede_session_briefs(clean_name, reason="startup_recovered", only_startup_blocked=True)
        except Exception:
            pass

    out: dict[str, Any] = {
        "ok": True,
        "name": clean_name,
        "cli": cli,
        "account": account,
        "cwd": abs_cwd,
        "role": role,
        "launch_mode": launch_mode,
        "resumed": bool(resume_id),
        "migrated_from": migrate_from or None,
        "attempts": attempts,
        "verified_alive": verified_alive,
    }
    if post_state:
        out["state"] = post_state
    if blocked_dialog or blocked_reason:
        out["blocked"] = True
        if blocked_dialog:
            out["blocked_dialog"] = blocked_dialog
        if blocked_reason:
            out["blocked_reason"] = blocked_reason
    if external_includes_action:
        out["external_includes_action"] = external_includes_action
        out["external_includes"] = external_includes
    if iterm_note:
        out["iterm_note"] = iterm_note
    if migrate_from and (remote_control or cli == "claude"):
        out["caveat"] = "Anything sent through Remote Control mid-restart may have been lost and may need to be re-sent."
    return out


def _is_daemon_timeout(exc: BaseException) -> bool:
    """Return True if an HTTP call to local fleetd timed out after connecting/waiting."""
    return isinstance(exc, TimeoutError) or (
        isinstance(exc, urllib.error.URLError) and isinstance(getattr(exc, "reason", None), TimeoutError)
    )


def spawn_via_daemon_or_local(**kwargs: Any) -> dict[str, Any]:
    """Delegate spawn to running `fleetd` HTTP daemon (so iTerm TCC & SSE work), else run locally."""
    dry_run = bool(kwargs.get("dry_run", False))
    owner_token = kwargs.get("owner_token") or get_or_create_auth_token()
    if dry_run or os.environ.get("FLEET_NO_DAEMON"):
        local_kw = {k: v for k, v in kwargs.items() if k != "node"}
        local_kw["owner_token"] = owner_token
        return spawn_session(**local_kw)

    payload = {
        "name": kwargs.get("name") or "",
        "cli": kwargs.get("cli") or "claude",
        "account": kwargs.get("account"),
        "cwd": kwargs.get("cwd") or "",
        "role": kwargs.get("role") or "worker",
        "prompt": kwargs.get("prompt") or "",
        "model": kwargs.get("model"),
        "effort": kwargs.get("effort"),
        "remote_control": bool(kwargs.get("remote_control", True)),
        "new_window": bool(kwargs.get("new_window", False)),
        "resume_id": kwargs.get("resume_id"),
        "migrate_from": kwargs.get("migrate_from"),
        "confirm_remote_restart": bool(kwargs.get("confirm_remote_restart", False)),
        "env": kwargs.get("extra_env") or [],
        "capability_tier": kwargs.get("capability_tier"),
        "needs_tags": kwargs.get("needs_tags") or [],
        "handoff_path": kwargs.get("handoff_path"),
        "headless": bool(kwargs.get("headless", False)),
        "raw_prompt": bool(kwargs.get("raw_prompt", False)),
        "node": kwargs.get("node") or None,
        "no_auto_relaunch": (
            bool(kwargs["no_auto_relaunch"]) if isinstance(kwargs.get("no_auto_relaunch"), bool) else None
        ),
    }
    port = int(os.environ.get("FLEET_PORT") or DEFAULT_PORT)
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/sessions/spawn",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {owner_token}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError) as exc:
        if _is_daemon_timeout(exc):
            return {
                "ok": True,
                "pending": True,
                "status": "starting",
                "state": "starting",
                "name": payload["name"],
                "message": (
                    f"Launch of '{payload['name']}' is still in progress on fleetd "
                    "(visible as 'starting' in fleet_list). Do NOT re-spawn; poll fleet_list."
                ),
            }
        local_kw = {k: v for k, v in kwargs.items() if k != "node"}
        local_kw["owner_token"] = owner_token
        return spawn_session(**local_kw)


# ---------------------------------------------------------------------------
# Proposals Queue (what agents use instead of spawning directly)
# ---------------------------------------------------------------------------

def _load_proposals_unlocked() -> list[dict[str, Any]]:
    data = read_json(get_state_dir() / "proposals.json", [])
    return data if isinstance(data, list) else []


def list_proposals(status: str | None = None) -> list[dict[str, Any]]:
    """Return spawn proposals (optionally filtered by status: pending|approved|rejected)."""
    ensure_dirs()
    items = _load_proposals_unlocked()
    if status:
        items = [p for p in items if p.get("status") == status]
    items.sort(key=lambda p: p.get("created_at", 0), reverse=True)
    return items


def propose_spawn(
    *,
    requested_by: str,
    reason: str,
    items: list[dict[str, Any]],
) -> dict[str, Any]:
    """Queue a spawn proposal for the owner's explicit approval in Fleet Deck or `fleet approve`."""
    if not items:
        raise ValueError("Proposal must include at least one session item")
    ensure_dirs()
    normalized_items: list[dict[str, Any]] = []
    for i, raw in enumerate(items):
        cli = str(raw.get("cli") or "claude").lower()
        if cli not in ("claude", "codex", "agy"):
            raise ValueError(f"Item {i}: unsupported cli '{cli}' (expected claude|codex|agy)")
        name = str(raw.get("name") or "").strip()
        if not name:
            raise ValueError(f"Item {i}: 'name' is required")
        migrate_from = str(raw.get("migrate_from") or "").strip()
        resume_id = str(raw.get("resume_id") or "").strip()
        cwd_raw = str(raw.get("cwd") or "").strip()
        if migrate_from:
            old = find_session(migrate_from)
            if old:
                if not resume_id and old.get("session_id"):
                    resume_id = str(old["session_id"])
                if not cwd_raw and old.get("cwd"):
                    cwd_raw = str(old["cwd"])
        cwd = os.path.abspath(os.path.expanduser(cwd_raw or os.getcwd()))
        role = str(raw.get("role") or "worker").lower()
        if role not in ("director", "worker"):
            role = "worker"
        suggested_acc = raw.get("account") or default_account_for_cli(cli)
        raw_env = raw.get("env") or []
        env_list = [str(x) for x in raw_env if isinstance(x, str) and "=" in x]
        normalized_items.append(
            {
                "index": i,
                "name": name,
                "cli": cli,
                "account": suggested_acc,
                "role": role,
                "cwd": cwd,
                "model": str(raw.get("model") or ""),
                "effort": str(raw.get("effort") or ""),
                "prompt": str(raw.get("prompt") or raw.get("brief") or ""),
                "remote_control": bool(raw.get("remote_control", True)),
                "resume_id": resume_id,
                "migrate_from": migrate_from,
                "env": env_list,
                "capability_tier": str(raw.get("capability_tier") or "").strip(),
                "needs_tags": [str(t).strip() for t in (raw.get("needs_tags") or []) if str(t).strip()],
                "handoff_path": str(raw.get("handoff_path") or "").strip(),
            }
        )

    prop = {
        "id": f"prop-{uuid.uuid4().hex[:8]}",
        "status": "pending",
        "requested_by": requested_by or "unknown",
        "reason": (reason or "").strip(),
        "items": normalized_items,
        "created_at": time.time(),
        "decided_at": None,
        "spawned": [],
    }
    with state_lock("proposals"):
        all_props = _load_proposals_unlocked()
        all_props.append(prop)
        # Keep bounded history of last 100 proposals
        write_json_atomic(get_state_dir() / "proposals.json", all_props[-100:], mode=0o600)
    return prop


def approve_proposal(
    proposal_id: str,
    *,
    owner_token: str | None,
    overrides: dict[str, dict[str, Any]] | None = None,
    skip_iterm: bool = False,
) -> dict[str, Any]:
    """Approve a pending proposal (with the owner's account/model choices) and spawn each session."""
    if owner_token != get_or_create_auth_token():
        raise PermissionError("Invalid owner token")

    with state_lock("proposals"):
        all_props = _load_proposals_unlocked()
        prop = next((p for p in all_props if p.get("id") == proposal_id), None)
        if not prop:
            raise ValueError(f"Proposal not found: {proposal_id}")
        if prop.get("status") != "pending":
            raise ValueError(f"Proposal '{proposal_id}' is already {prop.get('status')}")

    ov_map = overrides or {}
    spawned: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for item in prop["items"]:
        idx_key = str(item["index"])
        ov = ov_map.get(idx_key) or ov_map.get(item["name"]) or {}
        if ov.get("skip"):
            continue
        cli = str(ov.get("cli") or item["cli"]).lower()
        account = str(ov.get("account") or default_account_for_cli(cli))
        if ov.get("cli") and not ov.get("account"):
            account = default_account_for_cli(cli)
        model = str(ov.get("model") if "model" in ov else item.get("model", ""))
        effort = str(ov.get("effort") if "effort" in ov else item.get("effort", ""))
        cwd = str(ov.get("cwd") or item["cwd"])
        prompt = str(ov.get("prompt") if "prompt" in ov else item.get("prompt", ""))
        role = str(ov.get("role") or item.get("role", "worker"))
        resume_id = str(ov.get("resume_id") if "resume_id" in ov else item.get("resume_id", "")) or None
        migrate_from = str(ov.get("migrate_from") if "migrate_from" in ov else item.get("migrate_from", "")) or None
        extra_env = item.get("env") or None
        try:
            res = spawn_session(
                name=item["name"],
                cli=cli,
                account=account,
                cwd=cwd,
                role=role,
                prompt=prompt,
                model=model or None,
                effort=effort or None,
                remote_control=bool(item.get("remote_control", True)),
                resume_id=resume_id,
                migrate_from=migrate_from,
                extra_env=extra_env,
                capability_tier=item.get("capability_tier") or None,
                needs_tags=item.get("needs_tags") or None,
                handoff_path=item.get("handoff_path") or None,
                owner_token=owner_token,
                skip_iterm=skip_iterm,
            )
            spawned.append(res)
        except Exception as e:
            errors.append({"name": item["name"], "error": str(e)})

    with state_lock("proposals"):
        all_props = _load_proposals_unlocked()
        for p in all_props:
            if p.get("id") == proposal_id:
                p["status"] = "approved" if spawned else "failed"
                p["decided_at"] = time.time()
                p["spawned"] = spawned
                p["errors"] = errors
                break
        write_json_atomic(get_state_dir() / "proposals.json", all_props[-100:], mode=0o600)

    # Notify requesting session automatically so it knows its helpers are live
    req_by = prop.get("requested_by")
    if req_by and spawned and not is_owner_sender(req_by):
        names_desc = ", ".join(f"{s['name']} ({s['cli']}/{s['account']})" for s in spawned)
        try:
            send_message(
                req_by,
                f"The owner approved your spawn proposal ({proposal_id}). Live sessions now running: {names_desc}.",
                sender=DEFAULT_OWNER_NAME,
                interrupt=False,
            )
        except Exception:
            pass

    return {"ok": len(errors) == 0, "proposal_id": proposal_id, "spawned": spawned, "errors": errors}


def reject_proposal(proposal_id: str, reason: str = "", owner_token: str | None = None) -> dict[str, Any]:
    """Dismiss a pending spawn proposal."""
    if owner_token != get_or_create_auth_token():
        raise PermissionError("Invalid owner token")
    req_by = None
    with state_lock("proposals"):
        all_props = _load_proposals_unlocked()
        prop = next((p for p in all_props if p.get("id") == proposal_id), None)
        if not prop:
            raise ValueError(f"Proposal not found: {proposal_id}")
        prop["status"] = "rejected"
        prop["decided_at"] = time.time()
        prop["reject_reason"] = reason
        req_by = prop.get("requested_by")
        write_json_atomic(get_state_dir() / "proposals.json", all_props[-100:], mode=0o600)

    if req_by and not is_owner_sender(req_by):
        try:
            msg = f"The owner rejected spawn proposal {proposal_id}."
            if reason:
                msg += f" Note: {reason}"
            send_message(req_by, msg, sender=DEFAULT_OWNER_NAME, interrupt=False)
        except Exception:
            pass
    return {"ok": True, "proposal_id": proposal_id, "status": "rejected"}


_RELAUNCH_WAVE0_ORDER = (
    "chief-of-staff",
    "vault",
    "fleet-usage",
    "fleet-director",
)


def _relaunch_priority_key(entry: dict[str, Any]) -> tuple[int, int, str]:
    wave0 = (
        role_name("supervisor").lower(),
        "vault",
        role_name("usage").lower(),
        role_name("director").lower(),
    )
    name = str(entry.get("name") or "")
    low = name.lower()
    if low in wave0:
        return (0, wave0.index(low), low)
    if str(entry.get("role") or "").lower() == "director":
        return (1, 0, low)
    return (2, 0, low)


def list_unstarted_manifest_sessions(
    live_sessions: list[dict[str, Any]] | None = None,
    *,
    include_paused: bool = False,
) -> list[dict[str, Any]]:
    """Return active (non-parked, non-paused unless requested) manifest sessions not currently running, in wave order."""
    m = read_json(get_state_dir() / "manifest.json", {"sessions": []}) or {"sessions": []}
    live_names = {
        str(s.get("name") or "").lower()
        for s in (live_sessions if live_sessions is not None else list_sessions())
        if isinstance(s, dict)
    }
    pending: list[dict[str, Any]] = []
    for e in m.get("sessions") or []:
        if not isinstance(e, dict) or not e.get("name"):
            continue
        if str(e.get("status") or "active").lower() == "parked":
            continue
        if not include_paused and bool(e.get("paused")):
            continue
        if str(e["name"]).lower() in live_names:
            continue
        pending.append(dict(e))
    pending.sort(key=_relaunch_priority_key)
    return pending


def relaunch_manifest(
    only: set[str] | None = None,
    dry_run: bool = False,
    owner_token: str | None = None,
    *,
    batch_size: int = 4,
    batch_delay: float = 3.0,
    include_paused: bool = False,
    headless_fallback: bool = True,
    prefer_headless: bool = False,
) -> dict[str, Any]:
    """Reopen recorded active manifest sessions in paced batches (skipping live, parked, and paused entries)."""
    if owner_token != get_or_create_auth_token():
        raise PermissionError("Invalid owner token")

    m = read_json(get_state_dir() / "manifest.json", {"sessions": []}) or {"sessions": []}
    live_names = {str(s.get("name") or "").lower() for s in list_sessions()}
    only_low = {n.strip().lower() for n in only if n.strip()} if only else None

    eligible: list[dict[str, Any]] = []
    skipped_live: list[str] = []
    skipped_paused: list[str] = []
    skipped_parked: list[str] = []

    for e in m.get("sessions") or []:
        if not isinstance(e, dict):
            continue
        name = str(e.get("name") or "").strip()
        if not name:
            continue
        if only_low is not None and name.lower() not in only_low:
            continue
        if name.lower() in live_names:
            skipped_live.append(name)
            continue
        if str(e.get("status") or "active").lower() == "parked":
            skipped_parked.append(name)
            continue
        if not include_paused and bool(e.get("paused")):
            skipped_paused.append(name)
            continue
        eligible.append(dict(e))

    eligible.sort(key=_relaunch_priority_key)

    if not eligible:
        return {
            "ok": True,
            "launched": [],
            "opened": [],
            "launched_iterm": [],
            "launched_headless": [],
            "skipped": skipped_live,
            "skipped_live": skipped_live,
            "skipped_paused": skipped_paused,
            "skipped_parked": skipped_parked,
            "failed": [],
        }

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "would_open": [str(e["name"]) for e in eligible],
            "skipped": skipped_live,
            "skipped_live": skipped_live,
            "skipped_paused": skipped_paused,
            "skipped_parked": skipped_parked,
        }

    step = max(1, int(batch_size or 4))
    delay = max(0.0, float(batch_delay or 0.0))
    launched_iterm: list[str] = []
    launched_headless: list[str] = []
    failed: list[dict[str, str]] = []

    def _launch_batch_headless(batch: list[dict[str, Any]]) -> None:
        for e in batch:
            name = str(e["name"])
            try:
                spawn_headless_pty(
                    name=name,
                    cli=e.get("cli", "claude"),
                    account_id=str(e.get("account") or default_account_for_cli(str(e.get("cli") or "claude"))),
                    cwd=e.get("cwd", os.getcwd()),
                    role=e.get("role", "worker"),
                    model=e.get("model") or None,
                    effort=e.get("effort") or None,
                    remote_control=bool(e.get("remote_control", True)),
                    resume_id=e.get("session_id") or None,
                    needs_tags=list(e.get("needs_tags") or []) or None,
                )
                launched_headless.append(name)
            except Exception as ex:
                failed.append({"name": name, "error": str(ex)})

    for idx in range(0, len(eligible), step):
        batch = eligible[idx : idx + step]
        if idx > 0 and delay > 0:
            time.sleep(delay)

        if prefer_headless:
            _launch_batch_headless(batch)
            continue

        batch_tabs: list[tuple[str, str]] = []
        valid_entries: list[dict[str, Any]] = []
        for e in batch:
            name = str(e["name"])
            try:
                cmd = build_pty_shell_command(
                    name=name,
                    cli=e.get("cli", "claude"),
                    account_id=str(e.get("account") or default_account_for_cli(str(e.get("cli") or "claude"))),
                    cwd=e.get("cwd", os.getcwd()),
                    role=e.get("role", "worker"),
                    model=e.get("model") or None,
                    effort=e.get("effort") or None,
                    remote_control=bool(e.get("remote_control", True)),
                    resume_id=e.get("session_id") or None,
                    needs_tags=list(e.get("needs_tags") or []) or None,
                )
                batch_tabs.append((name, cmd))
                valid_entries.append(e)
            except Exception as ex:
                failed.append({"name": name, "error": str(ex)})

        if not batch_tabs:
            continue
        ok, err = open_tabs(batch_tabs, new_window=(idx == 0))
        if ok:
            launched_iterm.extend(t[0] for t in batch_tabs)
        elif headless_fallback:
            _launch_batch_headless(valid_entries)
        else:
            for e in valid_entries:
                failed.append({"name": str(e["name"]), "error": f"osascript failed: {err}"})

    launched = launched_iterm + launched_headless
    return {
        "ok": len(failed) == 0 or len(launched) > 0,
        "launched": launched,
        "opened": launched,
        "launched_iterm": launched_iterm,
        "launched_headless": launched_headless,
        "skipped": skipped_live,
        "skipped_live": skipped_live,
        "skipped_paused": skipped_paused,
        "skipped_parked": skipped_parked,
        "failed": failed,
    }


# ---------------------------------------------------------------------------
# Park & Reopen (Parked / Resumable Sessions Drawer)
# ---------------------------------------------------------------------------

def list_parked_sessions(live_sessions: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Return manifest entries explicitly parked (and not currently running), newest parked first."""
    m = read_json(get_state_dir() / "manifest.json", {"sessions": []}) or {"sessions": []}
    live_names = {str(s.get("name") or "").lower() for s in (live_sessions if live_sessions is not None else list_sessions())}
    parked: list[dict[str, Any]] = []
    for e in m.get("sessions") or []:
        if not isinstance(e, dict) or not e.get("name"):
            continue
        if e.get("status") != "parked":
            continue
        if str(e["name"]).lower() in live_names:
            continue
        cwd = str(e.get("cwd") or "")
        parked.append(
            {
                "name": str(e["name"]),
                "cli": str(e.get("cli") or "claude"),
                "account": str(e.get("account") or ""),
                "role": str(e.get("role") or "worker"),
                "cwd": cwd,
                "project": str(e.get("project") or _project_label(cwd)),
                "model": str(e.get("model") or ""),
                "effort": str(e.get("effort") or ""),
                "session_id": e.get("session_id") or None,
                "handoff_path": str(e.get("handoff_path") or ""),
                "handoff_from": e.get("handoff_from") if isinstance(e.get("handoff_from"), dict) else None,
                "handoff_to": e.get("handoff_to") if isinstance(e.get("handoff_to"), dict) else None,
                "capability_tier": str(e.get("capability_tier") or ""),
                "needs_tags": list(e.get("needs_tags") or []),
                "state": "parked",
                "parked_at": e.get("parked_at") or e.get("created_at"),
            }
        )
    parked.sort(key=lambda x: float(x.get("parked_at") or 0), reverse=True)
    return parked


def _remove_manifest_entry(name: str) -> bool:
    manifest_file = get_state_dir() / "manifest.json"
    q_low = (name or "").strip().lower()
    with state_lock("manifest"):
        m = read_json(manifest_file, {"sessions": []}) or {"sessions": []}
        sessions = m.get("sessions") or []
        kept = [s for s in sessions if not (isinstance(s, dict) and str(s.get("name") or "").lower() == q_low)]
        if len(kept) == len(sessions):
            return False
        m["sessions"] = kept
        m["saved"] = time.strftime("%Y-%m-%d %H:%M")
        write_json_atomic(manifest_file, m, mode=0o600)
        return True


def _terminate_and_cleanup_session(
    sess: dict[str, Any],
    sname: str,
    *,
    term_grace_sec: float = 6.0,
    kill_wait_sec: float = 2.0,
) -> None:
    target_pid = sess.get("host_pid") or sess.get("child_pid")
    child_pid = sess.get("child_pid")
    old_tty = sess.get("tty") or _pid_tty(target_pid)
    for p in (child_pid, target_pid):
        if p and _pid_alive(p):
            try:
                os.kill(int(p), signal.SIGTERM)
            except OSError:
                pass
    deadline = time.time() + max(0.2, float(term_grace_sec))
    while time.time() < deadline:
        c_alive = bool(child_pid and _pid_alive(child_pid))
        h_alive = bool(target_pid and _pid_alive(target_pid))
        if not c_alive and not h_alive:
            break
        time.sleep(0.15)
    # Escalate to SIGKILL if the process ignored SIGTERM so park never returns while still alive
    still = [int(p) for p in (child_pid, target_pid) if p and _pid_alive(p)]
    if still:
        for p in still:
            try:
                os.kill(p, signal.SIGKILL)
            except OSError:
                pass
        kill_deadline = time.time() + max(0.1, float(kill_wait_sec))
        while time.time() < kill_deadline:
            if not any(_pid_alive(p) for p in still):
                break
            time.sleep(0.1)
    if old_tty:
        try:
            close_tab_by_tty(str(old_tty))
        except Exception:
            pass
    sd = get_state_dir()
    for stale_path in (
        sd / "socks" / f"{sname}.sock",
        sd / "sessions" / f"{sname}.json",
        _starting_marker_path(sname),
    ):
        if stale_path.exists() or stale_path.is_symlink():
            try:
                stale_path.unlink()
            except OSError:
                pass


def park_session(
    name: str,
    *,
    owner_token: str | None = None,
    handoff_path: str | None = None,
    force: bool = False,
    stop_bg: bool = False,
    wait_idle_sec: float = 4.0,
) -> dict[str, Any]:
    """Cleanly park an idle session: verify resume_id/handoff, save manifest status='parked', stop & close tab.

    If the session never started a conversation (no `session_id`, e.g. blocked on a startup dialog),
    closes its tab cleanly without requiring `--force` and drops the unresumable entry from `manifest.json`.
    """
    if owner_token != get_or_create_auth_token():
        raise PermissionError("Invalid owner token")

    sess = find_exact_session(name) or find_session(name)
    if not sess:
        raise ValueError(f"Live session not found: {name}")

    if sess.get("state") in ("working", "busy") and not force:
        deadline = time.time() + wait_idle_sec
        while time.time() < deadline:
            time.sleep(0.35)
            cur = find_exact_session(sess["name"])
            if not cur:
                break
            if cur.get("state") not in ("working", "busy"):
                sess = cur
                break
        else:
            raise RuntimeError(
                f"Refusing to park '{sess['name']}' while working — wait for turn to finish or pass force=True"
            )

    sname = str(sess["name"])
    man_file = get_state_dir() / "manifest.json"
    m = read_json(man_file, {"sessions": []}) or {"sessions": []}
    existing_man = next(
        (e for e in (m.get("sessions") or []) if isinstance(e, dict) and str(e.get("name") or "").lower() == sname.lower()),
        {},
    )
    resolved_sid = sess.get("session_id") or existing_man.get("session_id")
    resolved_handoff = (handoff_path or "").strip() or str(existing_man.get("handoff_path") or "").strip()

    # Handle sessions that never started a conversation (e.g. stuck on startup dialog, zero session_id)
    never_started = (not resolved_sid) and (not resolved_handoff) and (
        sess.get("state") == "blocked:dialog"
        or sess.get("cli") == "claude"
        or bool(sess.get("blocked_dialog"))
    )
    if never_started:
        _terminate_and_cleanup_session(sess, sname)
        _remove_manifest_entry(sname)
        sup_disc = supersede_session_briefs(sname, reason="session_discarded")
        return {
            "ok": True,
            "name": sname,
            "status": "discarded_unstarted",
            "session_id": None,
            "superseded_briefs": [b["id"] for b in sup_disc],
            "reason": "Session never started a conversation (no session_id); closed tab and removed from manifest.",
        }

    if not resolved_sid and not resolved_handoff and not force:
        raise ValueError(
            f"Refusing to park '{sname}': no native session_id or handoff_path recorded (pass --handoff or --force)"
        )

    bg_procs = list(sess.get("bg_procs") or [])
    warnings: list[str] = []
    stopped_bg: list[int] = []
    if bg_procs:
        if stop_bg:
            root_pid = sess.get("child_pid") or sess.get("host_pid")
            res_bg = stop_bg_procs_for_root(root_pid)
            stopped_bg = list(res_bg.get("stopped") or [])
        else:
            ports = sorted({p for b in bg_procs for p in (b.get("ports") or [])})
            warnings.append(
                f"{len(bg_procs)} background process(es) attached" + (f" (ports: {ports})" if ports else "")
            )
    if sess.get("cron_suspect"):
        warnings.append(f"Suspected active cron: {sess.get('cron_reason') or 'detected in transcript'}")

    now = time.time()
    parked_entry = {
        "name": sname,
        "cli": str(sess.get("cli") or existing_man.get("cli") or "claude"),
        "account": str(sess.get("account") or existing_man.get("account") or ""),
        "role": str(sess.get("role") or existing_man.get("role") or "worker"),
        "cwd": str(sess.get("cwd") or existing_man.get("cwd") or ""),
        "project": str(sess.get("project") or existing_man.get("project") or _project_label(str(sess.get("cwd") or ""))),
        "model": str(sess.get("model") or existing_man.get("model") or ""),
        "effort": str(sess.get("effort") or existing_man.get("effort") or ""),
        "remote_control": bool(existing_man.get("remote_control", True)),
        "session_id": resolved_sid,
        "capability_tier": str(existing_man.get("capability_tier") or ""),
        "needs_tags": list(existing_man.get("needs_tags") or []),
        "handoff_path": resolved_handoff,
        "status": "parked",
        "parked_at": now,
        "created_at": existing_man.get("created_at") or sess.get("started_at") or now,
    }
    if existing_man.get("prompt"):
        parked_entry["prompt"] = existing_man["prompt"]
    if isinstance(existing_man.get("handoff_from"), dict):
        parked_entry["handoff_from"] = dict(existing_man["handoff_from"])
    if isinstance(existing_man.get("handoff_to"), dict):
        parked_entry["handoff_to"] = dict(existing_man["handoff_to"])
    if isinstance(existing_man.get("no_auto_relaunch"), bool):
        parked_entry["no_auto_relaunch"] = bool(existing_man["no_auto_relaunch"])
    _record_manifest(parked_entry)
    codex_interrupted: list[dict[str, str]] = []
    if parked_entry["cli"] == "codex":
        try:
            from .codex_rpc import interrupt_codex_threads

            t_cwd = parked_entry["cwd"]
            other_live_same_cwd = False
            if stop_bg and t_cwd:
                norm_t = os.path.realpath(t_cwd)
                for other in list_sessions():
                    if (
                        other.get("cli") == "codex"
                        and str(other.get("name") or "").strip().lower() != sname.lower()
                        and other.get("cwd")
                        and os.path.realpath(str(other["cwd"])) == norm_t
                    ):
                        other_live_same_cwd = True
                        break
            ir = interrupt_codex_threads(
                thread_ids=[resolved_sid] if resolved_sid else [],
                cwd=t_cwd or None,
                include_subagents_in_cwd=bool(stop_bg and not other_live_same_cwd),
            )
            codex_interrupted = list(ir.get("interrupted") or [])
        except Exception:
            pass
    _terminate_and_cleanup_session(sess, sname)
    sup_park = supersede_session_briefs(sname, reason="session_parked")

    return {
        "ok": True,
        "name": sname,
        "status": "parked",
        "session_id": resolved_sid,
        "handoff_path": resolved_handoff,
        "stopped_bg": stopped_bg,
        "codex_interrupted": codex_interrupted,
        "superseded_briefs": [b["id"] for b in sup_park],
        "warnings": warnings,
    }


def reopen_session(
    name: str,
    *,
    owner_token: str | None = None,
    cli: str | None = None,
    account: str | None = None,
    model: str | None = None,
    effort: str | None = None,
    prompt: str | None = None,
    skip_iterm: bool = False,
    headless: bool = False,
) -> dict[str, Any]:
    """Reopen a parked manifest session via native resume (same CLI) or cross-CLI handoff."""
    if owner_token != get_or_create_auth_token():
        raise PermissionError("Invalid owner token")

    q_low = (name or "").strip().lower()
    if not q_low:
        raise ValueError("Session name is required")
    m = read_json(get_state_dir() / "manifest.json", {"sessions": []}) or {"sessions": []}
    entry = next(
        (e for e in (m.get("sessions") or []) if isinstance(e, dict) and str(e.get("name") or "").lower() == q_low),
        None,
    )
    if not entry:
        raise ValueError(f"Parked session not found in manifest: {name}")

    orig_cli = str(entry.get("cli") or "claude").lower()
    # An explicit account implies its CLI (e.g. `--account codex-2` reopens on Codex).
    target_cli = (cli or account_cli(account) or orig_cli).lower()
    entry_tags = list(entry.get("needs_tags") or [])
    if account:
        target_account = account
    elif target_cli == "claude" and has_chrome_ext_tag(entry_tags) and get_browser_account():
        target_account = str(get_browser_account())
    elif target_cli == orig_cli and entry.get("account"):
        target_account = str(entry["account"])
    else:
        target_account = default_account_for_cli(target_cli)

    target_model = model if model is not None else (entry.get("model") if target_cli == orig_cli else None)
    target_effort = effort if effort is not None else (entry.get("effort") if target_cli == orig_cli else None)
    saved_sid = entry.get("session_id") or None
    handoff = str(entry.get("handoff_path") or "").strip()

    use_resume_id = saved_sid if (saved_sid and target_cli == orig_cli) else None
    # agy conversations live in each account's own store: moving a seat to an agy account whose store
    # doesn't hold the conversation starts a fresh one there, handed the old transcript to read.
    agy_moved_transcript: str | None = None
    if use_resume_id and target_cli == "agy":
        target_acc = get_account(target_account)
        owner = agy_conversation_owner(str(use_resume_id))
        if owner and not agy_conversation_exists(target_acc, str(use_resume_id)) and not agy_same_store(get_account(owner), target_acc):
            from .messaging import _resolve_agy_log_file

            tp = _resolve_agy_log_file(agy_dir_for_account(get_account(owner)), str(use_resume_id))
            agy_moved_transcript = (
                f"You are continuing Antigravity conversation `{use_resume_id}` from account `{owner}`, which this "
                f"account can't resume. "
                + (f"Read the end of its transcript `{tp}` to pick up exactly where it left off." if tp else "Its transcript wasn't found; ask the director for context.")
            )
            use_resume_id = None
    final_prompt = (prompt or "").strip()
    if not use_resume_id:
        parts = [f"Reopened parked session `{entry['name']}` on {target_cli}/{target_account}."]
        if agy_moved_transcript:
            parts.append(agy_moved_transcript)
        if handoff:
            parts.append(f"Read `{handoff}`, `docs/RULES.md`, and `docs/STATE.md` first before acting.")
        else:
            parts.append("Read `docs/RULES.md` and `docs/STATE.md` first before acting.")
        if final_prompt:
            parts.append(final_prompt)
        final_prompt = " ".join(parts)

    # Clear any stale starting marker whose spawner PID exited or exceeded 90s before reopening
    st_path = _starting_marker_path(str(entry["name"]))
    if st_path.exists():
        st_obj = read_json(st_path)
        if isinstance(st_obj, dict):
            sp_pid = st_obj.get("pid")
            st_age = time.time() - float(st_obj.get("started_at") or 0.0)
            if (sp_pid and not _pid_alive(sp_pid)) or st_age > 90.0:
                _clear_starting_marker(str(entry["name"]))

    return spawn_session(
        name=str(entry["name"]),
        cli=target_cli,
        account=target_account,
        cwd=str(entry.get("cwd") or os.getcwd()),
        role=str(entry.get("role") or "worker"),
        prompt=final_prompt or None,
        model=target_model or None,
        effort=target_effort or None,
        remote_control=(False if target_cli == "codex" else bool(entry.get("remote_control", True))),
        resume_id=use_resume_id,
        capability_tier=str(entry.get("capability_tier") or "") or None,
        needs_tags=list(entry.get("needs_tags") or []) or None,
        handoff_path=handoff or None,
        owner_token=owner_token,
        skip_iterm=skip_iterm,
        headless=headless,
        no_auto_relaunch=(entry.get("no_auto_relaunch") if isinstance(entry.get("no_auto_relaunch"), bool) else None),
    )


_HANDOFF_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_HANDOFF_HOME_RE = re.compile(r"/Users/[A-Za-z0-9._-]+")
_HANDOFF_TS_URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+\.ts\.net(?::\d+)?", re.I)
_HANDOFF_TS_HOST_RE = re.compile(r"\b[A-Za-z0-9.-]+\.ts\.net\b", re.I)
_HANDOFF_TS_IP_RE = re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")
_HANDOFF_SECRET_RE = re.compile(
    r"(?:(?:sk|pk|rk|ak|whsec|ghp|gho|ghu|ghs|glpat|xox[baprs]|AIza|AKIA)[-_A-Za-z0-9]{10,}"
    r"|Bearer\s+[A-Za-z0-9._~+/=-]{10,}"
    r"|nodekey:[A-Za-z0-9]+)",
    re.IGNORECASE,
)


def _scrub_handoff_markdown(text: Any) -> str:
    """Scrub emails, host home paths, tailnet addresses, and secret-like tokens from handoff markdown."""
    s = str(text or "")
    if not s:
        return ""
    s = _HANDOFF_SECRET_RE.sub("[redacted-secret]", s)
    s = _HANDOFF_EMAIL_RE.sub("[redacted-email]", s)
    s = _HANDOFF_HOME_RE.sub("~", s)
    s = _HANDOFF_TS_URL_RE.sub("https://[tailnet]", s)
    s = _HANDOFF_TS_HOST_RE.sub("[tailnet]", s)
    s = _HANDOFF_TS_IP_RE.sub("[tailnet-ip]", s)
    return s


def _read_latest_project_handoff(cwd_path: Path) -> tuple[str, str] | None:
    """Return `(relative_label, contents)` for the newest markdown file under `handoffs/` or `docs/handoffs/`."""
    cands: list[Path] = []
    for sub in ("handoffs", "docs/handoffs"):
        hdir = cwd_path / sub
        if hdir.is_dir():
            try:
                for p in hdir.iterdir():
                    if p.is_file() and p.suffix.lower() in (".md", ".txt"):
                        cands.append(p)
            except OSError:
                pass
    if not cands:
        return None
    cands.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0.0, reverse=True)
    newest = cands[0]
    try:
        rel = str(newest.relative_to(cwd_path))
    except ValueError:
        rel = newest.name
    try:
        body = newest.read_text(encoding="utf-8", errors="replace")[:4000].strip()
    except OSError:
        return None
    return (rel, body) if body else None


def build_session_handoff_markdown(
    sess: dict[str, Any],
    *,
    manifest_entry: dict[str, Any] | None = None,
    open_briefs: list[dict[str, Any]] | None = None,
    chat_turns: list[dict[str, Any]] | None = None,
    target_account: str,
    target_label: str,
    source_label: str,
) -> str:
    """Assemble a plain-markdown, privacy-scrubbed handoff document for a fresh cross-account Claude seat."""
    man = manifest_entry or {}
    sname = str(sess.get("name") or man.get("name") or "session")
    role = str(sess.get("role") or man.get("role") or "worker")
    cwd = str(sess.get("cwd") or man.get("cwd") or "")
    model = str(sess.get("model") or man.get("model") or "")
    effort = str(sess.get("effort") or man.get("effort") or "")
    ts_utc = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())

    lines: list[str] = [
        f"# Handoff: {sname}",
        "",
        f"- **From:** {source_label} (`{sess.get('account') or man.get('account') or 'unknown'}`)",
        f"- **To:** {target_label} (`{target_account}`)",
        f"- **Role:** `{role}`",
        f"- **Working directory:** `{_scrub_handoff_markdown(cwd)}`",
    ]
    if model:
        lines.append(f"- **Model:** `{model}`" + (f" (effort: `{effort}`)" if effort else ""))
    lines.append(f"- **Generated:** {ts_utc}")
    lines.append("")

    # 1. Startup brief
    startup_brief = str(man.get("prompt") or "").strip()
    if not startup_brief and chat_turns:
        first_user = next((m for m in chat_turns if isinstance(m, dict) and m.get("role") == "user" and str(m.get("text") or "").strip()), None)
        if first_user:
            startup_brief = str(first_user.get("text") or "").strip()
    if startup_brief:
        lines.extend(["## Startup Brief", "", startup_brief[:2500], ""])

    # 2. Project docs/STATE.md (or STATE.md) & latest handoffs/ file if present
    cwd_path = Path(cwd) if cwd else None
    if cwd_path and cwd_path.is_dir():
        for st_rel in ("docs/STATE.md", "STATE.md"):
            st_file = cwd_path / st_rel
            if st_file.is_file():
                try:
                    st_txt = st_file.read_text(encoding="utf-8", errors="replace")[:4000].strip()
                    if st_txt:
                        lines.extend([f"## Project State (`{st_rel}`)", "", st_txt, ""])
                        break
                except OSError:
                    pass
        latest_hf = _read_latest_project_handoff(cwd_path)
        if latest_hf:
            hf_rel, hf_txt = latest_hf
            lines.extend([f"## Latest Project Handoff (`{hf_rel}`)", "", hf_txt, ""])

    # 3. Open briefs and asks
    if open_briefs:
        lines.append("## Open Briefs & Asks")
        lines.append("")
        for b in open_briefs:
            if not isinstance(b, dict):
                continue
            bkind = str(b.get("kind") or "question")
            btitle = str(b.get("title") or "").strip()
            bsum = str(b.get("summary") or "").strip()
            lines.append(f"- **[{bkind}] {btitle}**" + (f" — {bsum[:400]}" if bsum else ""))
        lines.append("")

    # 4. Recent transcript turns
    if chat_turns:
        lines.append("## Recent Transcript Turns")
        lines.append("")
        for turn in chat_turns[-10:]:
            if not isinstance(turn, dict):
                continue
            who = "User" if turn.get("role") == "user" else "Assistant"
            txt = str(turn.get("text") or "").strip()
            if not txt:
                continue
            ts_tag = f" ({turn['ts']})" if turn.get("ts") else ""
            lines.append(f"### {who}{ts_tag}")
            lines.append(txt[:1200])
            lines.append("")

    return _scrub_handoff_markdown("\n".join(lines).strip() + "\n")


def handoff_session(
    name: str,
    *,
    target_account: str,
    owner_token: str | None = None,
    headless: bool = False,
    stop_bg: bool = False,
    force: bool = True,
    reason: str | None = None,
) -> dict[str, Any]:
    """Hand off a live session to another enabled account of the same CLI (owner-only).

    - Cross-account Claude: writes a scrubbed plain-markdown handoff file, parks the old seat with its
      resume session_id preserved in the parked list, and opens a fresh seat with the SAME name on
      `target_account` keeping model/effort/role/cwd and pointing its prompt at the handoff file.
    - Same-CLI Codex/AGY: delegates to the existing `migrate_from` path in `spawn_session()`.
    """
    if owner_token != get_or_create_auth_token():
        raise PermissionError("Invalid or missing owner token for handoff_session")

    target_id = str(target_account or "").strip()
    if not target_id:
        raise ValueError("Missing target 'account' for handoff")

    sess = find_exact_session(name) or find_session(name)
    if not sess:
        raise ValueError(f"Live session not found: {name}")

    sname = str(sess["name"])
    cli = str(sess.get("cli") or "claude").strip().lower()
    old_account = str(sess.get("account") or "").strip()
    if target_id == old_account:
        raise ValueError(f"Session '{sname}' is already running on '{target_id}'")

    target_cfg = get_account(target_id)
    if not target_cfg:
        raise ValueError(f"Unknown target account: '{target_id}'")
    target_cli = str(target_cfg.get("cli") or account_cli(target_id) or "").strip().lower()
    if target_cli != cli:
        raise ValueError(
            f"Refusing cross-CLI handoff ({cli} -> {target_cli}) for '{sname}': choose another {cli} account."
        )
    if target_cfg.get("enabled") is False:
        raise ValueError(f"Target account '{target_id}' is disabled")

    # Refuse BEFORE stopping/parking if target account is at its usage limit or logged out (cached usage only; never polls Anthropic directly).
    usage_data = collect_all_usage(force_refresh=False) or {}
    usage_accounts = usage_data.get("accounts") if isinstance(usage_data, dict) else []
    acc_by_id = {str(a.get("id") or ""): a for a in (usage_accounts or []) if isinstance(a, dict)}
    tgt_usage = acc_by_id.get(target_id) or {}
    src_usage = acc_by_id.get(old_account) or {}
    if src_usage and tgt_usage:
        src_pool = str(src_usage.get("pool_id") or "")
        tgt_pool = str(tgt_usage.get("pool_id") or "")
        if (src_pool and tgt_pool and src_pool == tgt_pool) or (
            target_id in (src_usage.get("shared_pool_with") or [])
        ):
            raise ValueError(
                f"Refusing handoff to '{target_id}': {old_account} is signed into the same account as {target_id} (shared pool)."
            )
    if tgt_usage:
        if tgt_usage.get("enabled") is False:
            raise ValueError(f"Target account '{target_id}' is disabled")
        if tgt_usage.get("logged_in") is False:
            raise ValueError(f"Target account '{target_id}' is logged out")
        if cli == "claude":
            tgt_login_blocked, tgt_login_reason = claude_login_block_reason(
                tgt_usage, threshold_sec=LOGIN_EXPIRY_BLOCK_SPAWN_SEC
            )
            if tgt_login_blocked:
                raise ValueError(
                    f"Refusing handoff to '{target_id}': target account cannot accept new sessions "
                    f"({tgt_login_reason}). Run `fleet accounts login {target_id}` or pick another account."
                )
        five_pct = tgt_usage.get("five_hour_pct")
        seven_pct = tgt_usage.get("seven_day_pct")
        if (
            bool(tgt_usage.get("rate_limited"))
            or (isinstance(five_pct, (int, float)) and float(five_pct) >= 95.0)
            or (isinstance(seven_pct, (int, float)) and float(seven_pct) >= 95.0)
        ):
            raise ValueError(
                f"Refusing handoff to '{target_id}': target account is at its usage limit "
                f"(5h={five_pct}%, 7d={seven_pct}%). Pick an account with headroom."
            )
    elif cli == "claude":
        tgt_info = _claude_account_login_info(target_id, target_cfg)
        tgt_login_blocked, tgt_login_reason = claude_login_block_reason(
            tgt_info, threshold_sec=LOGIN_EXPIRY_BLOCK_SPAWN_SEC
        )
        if tgt_login_blocked:
            raise ValueError(
                f"Refusing handoff to '{target_id}': target account cannot accept new sessions "
                f"({tgt_login_reason}). Run `fleet accounts login {target_id}` or pick another account."
            )

    source_label = str(src_usage.get("label") or (get_account(old_account) or {}).get("label") or old_account or cli).split(" (")[0].strip()
    target_label = str(tgt_usage.get("label") or target_cfg.get("label") or target_id).split(" (")[0].strip()

    man_file = get_state_dir() / "manifest.json"
    man_data = read_json(man_file, {"sessions": []}) or {"sessions": []}
    existing_man = next(
        (e for e in (man_data.get("sessions") or []) if isinstance(e, dict) and str(e.get("name") or "").lower() == sname.lower()),
        {},
    )
    cwd = str(sess.get("cwd") or existing_man.get("cwd") or "")
    role = str(sess.get("role") or existing_man.get("role") or "worker")
    # Preserve exact live running model and effort (live child argv -> session -> manifest).
    try:
        from .pins import extract_seat_relaunch_params as _extract_relaunch

        _live_params = _extract_relaunch(sess)
    except Exception:
        _live_params = {}
    model = str(_live_params.get("model") or sess.get("model") or existing_man.get("model") or "").strip() or None
    effort = str(_live_params.get("effort") or sess.get("effort") or existing_man.get("effort") or "").strip() or None
    capability_tier = str(sess.get("capability_tier") or existing_man.get("capability_tier") or "") or None
    needs_tags = list(sess.get("needs_tags") or existing_man.get("needs_tags") or []) or None
    now = time.time()

    # Same-CLI Codex & AGY moves keep the existing migrate_from path behind this endpoint.
    if cli in ("codex", "agy"):
        handoff_from_meta = {
            "account": old_account,
            "account_label": source_label,
            "mode": "move",
            "at": now,
        }
        spawn_res = spawn_session(
            name=sname,
            cli=cli,
            account=target_id,
            cwd=cwd,
            role=role,
            model=model,
            effort=effort,
            remote_control=(False if cli == "codex" else bool(existing_man.get("remote_control", True))),
            migrate_from=sname,
            capability_tier=capability_tier,
            needs_tags=needs_tags,
            handoff_from=handoff_from_meta,
            owner_token=owner_token,
            headless=headless,
        )
        return {
            "ok": bool(spawn_res.get("ok", True)),
            "mode": "move",
            "name": sname,
            "cli": cli,
            "from_account": old_account,
            "to_account": target_id,
            "parked_name": None,
            "parked_session_id": None,
            "handoff_name": "",
            "handoff_from": handoff_from_meta,
            "handoff_to": None,
            "recovery_hint": f"Moved {sname} from {source_label} to {target_label} (same CLI, keeps its session).",
            "spawn": spawn_res,
        }

    # Cross-account Claude handoff:
    # (0) If spawning headless, verify the seat keeper is reachable BEFORE terminating the live seat.
    if headless:
        _preflight_seat_keeper(sname)

    # (1) Write scrubbed plain-markdown handoff file
    open_briefs = list_briefs(status="open", session=sname)
    chat_turns = read_chat_messages(sess, limit=10)
    md_text = build_session_handoff_markdown(
        sess,
        manifest_entry=existing_man,
        open_briefs=open_briefs,
        chat_turns=chat_turns,
        target_account=target_id,
        target_label=target_label,
        source_label=source_label,
    )
    ensure_dirs()
    handoffs_dir = get_state_dir() / "handoffs"
    handoffs_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(handoffs_dir, 0o700)
    except OSError:
        pass
    safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "-", sname).strip("-") or "session"
    ts_slug = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now))
    handoff_file = handoffs_dir / f"{safe_name}-{ts_slug}.md"
    handoff_file.write_text(md_text, encoding="utf-8")
    try:
        os.chmod(handoff_file, 0o600)
    except OSError:
        pass

    # (2) Park the old seat with its resume session_id preserved under an archived parked name
    resolved_sid = sess.get("session_id") or existing_man.get("session_id")
    if stop_bg and sess.get("bg_procs"):
        root_pid = sess.get("child_pid") or sess.get("host_pid")
        try:
            stop_bg_procs_for_root(root_pid)
        except Exception:
            pass

    existing_names_low = {str(e.get("name") or "").lower() for e in (man_data.get("sessions") or []) if isinstance(e, dict)}
    base_parked = f"{sname}--{old_account or 'prev'}"
    parked_name = base_parked if base_parked.lower() not in existing_names_low else f"{base_parked}-{ts_slug}"

    handoff_reason_text = str(reason or "").strip() or "hit its usage limit"
    handoff_to_meta = {
        "name": sname,
        "account": target_id,
        "account_label": target_label,
        "handoff_name": handoff_file.name,
        "reason": handoff_reason_text,
        "at": now,
    }
    handoff_from_meta = {
        "account": old_account,
        "account_label": source_label,
        "parked_name": parked_name,
        "handoff_name": handoff_file.name,
        "reason": handoff_reason_text,
        "mode": "handoff",
        "at": now,
    }

    parked_entry = {
        "name": parked_name,
        "original_name": sname,
        "cli": cli,
        "account": old_account,
        "role": role,
        "cwd": cwd,
        "project": str(sess.get("project") or existing_man.get("project") or _project_label(cwd)),
        "model": model or "",
        "effort": effort or "",
        "remote_control": bool(existing_man.get("remote_control", True)),
        "session_id": resolved_sid,
        "capability_tier": capability_tier or "",
        "needs_tags": list(needs_tags or []),
        "handoff_path": str(handoff_file),
        "handoff_to": handoff_to_meta,
        "status": "parked",
        "parked_at": now,
        "created_at": existing_man.get("created_at") or sess.get("started_at") or now,
    }
    if existing_man.get("prompt"):
        parked_entry["prompt"] = existing_man["prompt"]
    _terminate_and_cleanup_session(sess, sname)
    _remove_manifest_entry(sname)
    _record_manifest(parked_entry)

    # (3) Open a fresh Claude seat with the SAME name on target_account, prompt pointing at the handoff file
    fresh_prompt = (
        f"You are `{sname}`, picking up seamlessly on {target_label} after the previous {source_label} seat {handoff_reason_text} "
        f"(archived in Parked as `{parked_name}`). "
        f"Read your handoff file `{handoff_file}` first before taking any action, then continue the work cleanly."
    )
    spawn_res = spawn_session(
        name=sname,
        cli="claude",
        account=target_id,
        cwd=cwd,
        role=role,
        prompt=fresh_prompt,
        model=model,
        effort=effort,
        remote_control=bool(existing_man.get("remote_control", True)),
        resume_id=None,
        migrate_from=None,
        capability_tier=capability_tier,
        needs_tags=needs_tags,
        handoff_path=str(handoff_file),
        handoff_from=handoff_from_meta,
        owner_token=owner_token,
        headless=headless,
    )

    return {
        "ok": bool(spawn_res.get("ok", True)),
        "mode": "handoff",
        "name": sname,
        "cli": cli,
        "from_account": old_account,
        "to_account": target_id,
        "parked_name": parked_name,
        "parked_session_id": resolved_sid,
        "handoff_name": handoff_file.name,
        "handoff_from": handoff_from_meta,
        "handoff_to": handoff_to_meta,
        "recovery_hint": (
            f"Started a fresh {sname} on {target_label} from handoff ({handoff_file.name}); "
            f"previous {source_label} seat parked as {parked_name}."
        ),
        "spawn": spawn_res,
    }


def park_via_daemon_or_local(
    name: str,
    *,
    handoff_path: str | None = None,
    force: bool = False,
    stop_bg: bool = False,
) -> dict[str, Any]:
    owner_token = get_or_create_auth_token()
    if os.environ.get("FLEET_NO_DAEMON"):
        return park_session(name, owner_token=owner_token, handoff_path=handoff_path, force=force, stop_bg=stop_bg)
    port = int(os.environ.get("FLEET_PORT") or DEFAULT_PORT)
    encoded = urllib.request.quote(name, safe="")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/sessions/{encoded}/park",
        data=json.dumps({"handoff_path": handoff_path or "", "force": force, "stop_bg": stop_bg}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {owner_token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError) as exc:
        if _is_daemon_timeout(exc):
            return {
                "ok": True,
                "pending": True,
                "name": name,
                "message": f"Park of '{name}' is still in progress on fleetd; poll fleet_list.",
            }
        return park_session(name, owner_token=owner_token, handoff_path=handoff_path, force=force, stop_bg=stop_bg)


def reopen_via_daemon_or_local(
    name: str,
    *,
    cli: str | None = None,
    account: str | None = None,
    model: str | None = None,
    effort: str | None = None,
    prompt: str | None = None,
    headless: bool = False,
) -> dict[str, Any]:
    owner_token = get_or_create_auth_token()
    if os.environ.get("FLEET_NO_DAEMON"):
        return reopen_session(
            name,
            owner_token=owner_token,
            cli=cli,
            account=account,
            model=model,
            effort=effort,
            prompt=prompt,
            headless=headless,
        )
    port = int(os.environ.get("FLEET_PORT") or DEFAULT_PORT)
    encoded = urllib.request.quote(name, safe="")
    payload = {
        "cli": cli,
        "account": account,
        "model": model,
        "effort": effort,
        "prompt": prompt,
        "headless": headless,
    }
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/sessions/{encoded}/reopen",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {owner_token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError) as exc:
        if _is_daemon_timeout(exc):
            return {
                "ok": True,
                "pending": True,
                "status": "starting",
                "state": "starting",
                "name": name,
                "message": (
                    f"Reopen of '{name}' is still in progress on fleetd "
                    "(visible as 'starting' in fleet_list). Do NOT re-run reopen; poll fleet_list."
                ),
            }
        return reopen_session(
            name,
            owner_token=owner_token,
            cli=cli,
            account=account,
            model=model,
            effort=effort,
            prompt=prompt,
            headless=headless,
        )


_DEFERRED_BROWSER_RESTARTS: dict[str, str] = {}
_DEFERRED_LOCK = threading.Lock()


def _schedule_deferred_browser_restart(
    session_name: str,
    target_account: str,
    owner_token: str,
    *,
    skip_iterm: bool = False,
    headless: bool = False,
    max_wait_sec: float = 600.0,
) -> None:
    """Wait in a background daemon thread until `session_name` goes idle, then resume it on `target_account`."""
    key = session_name.lower()
    with _DEFERRED_LOCK:
        _DEFERRED_BROWSER_RESTARTS[key] = target_account

    def _worker() -> None:
        deadline = time.time() + max_wait_sec
        while time.time() < deadline:
            time.sleep(3.0)
            with _DEFERRED_LOCK:
                if _DEFERRED_BROWSER_RESTARTS.get(key) != target_account:
                    return
            if get_browser_account() != target_account:
                with _DEFERRED_LOCK:
                    if _DEFERRED_BROWSER_RESTARTS.get(key) == target_account:
                        _DEFERRED_BROWSER_RESTARTS.pop(key, None)
                return
            sess = find_exact_session(session_name)
            if not sess:
                break
            if not has_chrome_ext_tag(sess.get("needs_tags")):
                break
            if sess.get("state") in ("busy", "working"):
                continue
            if sess.get("cli") != "claude" or not sess.get("session_id"):
                break
            try:
                spawn_session(
                    name=str(sess["name"]),
                    cli="claude",
                    account=target_account,
                    cwd=str(sess.get("cwd") or os.getcwd()),
                    role=str(sess.get("role") or "worker"),
                    model=str(sess.get("model") or "") or None,
                    effort=str(sess.get("effort") or "") or None,
                    remote_control=bool(sess.get("remote_control", True)),
                    resume_id=str(sess["session_id"]),
                    migrate_from=str(sess["name"]),
                    capability_tier=str(sess.get("capability_tier") or "") or None,
                    needs_tags=list(sess.get("needs_tags") or []),
                    handoff_path=str(sess.get("handoff_path") or "") or None,
                    owner_token=owner_token,
                    skip_iterm=skip_iterm,
                    headless=headless,
                )
            except Exception:
                pass
            break
        with _DEFERRED_LOCK:
            if _DEFERRED_BROWSER_RESTARTS.get(key) == target_account:
                _DEFERRED_BROWSER_RESTARTS.pop(key, None)

    t = threading.Thread(target=_worker, name=f"chrome-restart-{session_name}", daemon=True)
    t.start()


def set_session_needs_tags(
    name: str,
    needs_tags: list[str],
    *,
    owner_token: str | None = None,
    migrate_if_needed: bool = False,
    skip_iterm: bool = False,
    headless: bool = False,
) -> dict[str, Any]:
    """Update a session's `needs_tags` in manifest.json; optionally migrate onto browser account if tagged `needs:chrome-ext`."""
    if owner_token != get_or_create_auth_token():
        raise PermissionError("Invalid owner token")

    clean_tags: list[str] = []
    seen: set[str] = set()
    for raw in needs_tags or []:
        t = str(raw).strip()
        if t and t.lower() not in seen:
            seen.add(t.lower())
            clean_tags.append(t)

    sess = find_exact_session(name) or find_session(name)
    manifest_file = get_state_dir() / "manifest.json"
    resolved_name = str(sess["name"]) if sess else (name or "").strip()
    if not resolved_name:
        raise ValueError("Session name is required")

    with state_lock("manifest"):
        m = read_json(manifest_file, {"sessions": []}) or {"sessions": []}
        entries = list(m.get("sessions") or [])
        target_entry = next(
            (e for e in entries if isinstance(e, dict) and str(e.get("name") or "").lower() == resolved_name.lower()),
            None,
        )
        if target_entry is None and sess is None:
            raise ValueError(f"Session not found (live or parked): {name}")
        if target_entry is None and sess is not None:
            target_entry = {
                "name": resolved_name,
                "cli": str(sess.get("cli") or "claude"),
                "account": str(sess.get("account") or ""),
                "role": str(sess.get("role") or "worker"),
                "cwd": str(sess.get("cwd") or ""),
                "project": str(sess.get("project") or _project_label(str(sess.get("cwd") or ""))),
                "model": str(sess.get("model") or ""),
                "effort": str(sess.get("effort") or ""),
                "remote_control": bool(sess.get("remote_control", True)),
                "session_id": sess.get("session_id"),
                "capability_tier": str(sess.get("capability_tier") or ""),
                "needs_tags": clean_tags,
                "handoff_path": str(sess.get("handoff_path") or ""),
                "status": "active",
                "parked_at": None,
                "created_at": sess.get("started_at") or time.time(),
            }
            entries.append(target_entry)
        else:
            assert target_entry is not None
            target_entry["needs_tags"] = clean_tags
        m["sessions"] = entries
        m["saved"] = time.strftime("%Y-%m-%d %H:%M")
        write_json_atomic(manifest_file, m, mode=0o600)

    out: dict[str, Any] = {
        "ok": True,
        "name": resolved_name,
        "needs_tags": clean_tags,
        "needs_chrome_ext": has_chrome_ext_tag(clean_tags),
        "migrated": False,
        "deferred": False,
    }

    if sess and has_chrome_ext_tag(clean_tags):
        browser_acc = get_browser_account()
        if sess.get("cli") == "claude" and browser_acc and sess.get("account") != browser_acc:
            out["needs_migration"] = True
            out["browser_account"] = browser_acc
            if migrate_if_needed:
                if sess.get("state") in ("busy", "working"):
                    _schedule_deferred_browser_restart(
                        resolved_name,
                        browser_acc,
                        owner_token,
                        skip_iterm=skip_iterm,
                        headless=headless,
                    )
                    out["deferred"] = True
                elif sess.get("session_id"):
                    spawn_session(
                        name=resolved_name,
                        cli="claude",
                        account=browser_acc,
                        cwd=str(sess.get("cwd") or os.getcwd()),
                        role=str(sess.get("role") or "worker"),
                        model=str(sess.get("model") or "") or None,
                        effort=str(sess.get("effort") or "") or None,
                        remote_control=bool(sess.get("remote_control", True)),
                        resume_id=str(sess["session_id"]),
                        migrate_from=resolved_name,
                        capability_tier=str(sess.get("capability_tier") or "") or None,
                        needs_tags=clean_tags,
                        handoff_path=str(sess.get("handoff_path") or "") or None,
                        owner_token=owner_token,
                        skip_iterm=skip_iterm,
                        headless=headless,
                    )
                    out["migrated"] = True
                    out["needs_migration"] = False
    return out


def set_browser_account(
    account_id: str | None,
    *,
    owner_token: str | None = None,
    actor: str | None = None,
    reason: str = "",
    restart_tagged: bool = True,
    force_restart: bool = False,
    skip_iterm: bool = False,
    headless: bool = False,
) -> dict[str, Any]:
    """Configure the Chrome extension browser account and restart (resume with context) `needs:chrome-ext` sessions."""
    if owner_token != get_or_create_auth_token():
        raise PermissionError("Invalid owner token")

    saved = save_browser_account_setting(
        account_id,
        actor=actor,
        reason=reason,
        stamp_change=bool(force_restart),
    )
    new_acc = saved["browser_account"]
    changed = bool(saved["changed"])

    restarted: list[str] = []
    deferred: list[str] = []
    skipped: list[dict[str, str]] = []
    errors: list[dict[str, str]] = []

    if restart_tagged and new_acc and (changed or force_restart):
        for s in list_sessions():
            if not has_chrome_ext_tag(s.get("needs_tags")):
                continue
            sname = str(s["name"])
            if s.get("cli") != "claude":
                skipped.append({"name": sname, "reason": f"cli is '{s.get('cli')}', not claude"})
                continue
            sid = s.get("session_id")
            if not sid:
                skipped.append({"name": sname, "reason": "no session_id to resume"})
                continue
            if s.get("state") in ("busy", "working"):
                _schedule_deferred_browser_restart(
                    sname,
                    new_acc,
                    owner_token,
                    skip_iterm=skip_iterm,
                    headless=headless,
                )
                deferred.append(sname)
                continue
            try:
                spawn_session(
                    name=sname,
                    cli="claude",
                    account=new_acc,
                    cwd=str(s.get("cwd") or os.getcwd()),
                    role=str(s.get("role") or "worker"),
                    model=str(s.get("model") or "") or None,
                    effort=str(s.get("effort") or "") or None,
                    remote_control=bool(s.get("remote_control", True)),
                    resume_id=str(sid),
                    migrate_from=sname,
                    capability_tier=str(s.get("capability_tier") or "") or None,
                    needs_tags=list(s.get("needs_tags") or []),
                    handoff_path=str(s.get("handoff_path") or "") or None,
                    owner_token=owner_token,
                    skip_iterm=skip_iterm,
                    headless=headless,
                )
                restarted.append(sname)
            except Exception as e:
                errors.append({"name": sname, "error": str(e)})

    return {
        "ok": True,
        "prev_browser_account": saved["prev_browser_account"],
        "browser_account": new_acc,
        "changed": changed,
        "changed_at": saved.get("changed_at"),
        "restarted": restarted,
        "deferred": deferred,
        "skipped": skipped,
        "errors": errors,
    }


def set_browser_account_via_daemon_or_local(
    account_id: str | None,
    *,
    actor: str | None = None,
    reason: str = "",
    restart_tagged: bool = True,
    force_restart: bool = False,
    headless: bool = False,
) -> dict[str, Any]:
    owner_token = get_or_create_auth_token()
    if os.environ.get("FLEET_NO_DAEMON"):
        return set_browser_account(
            account_id,
            owner_token=owner_token,
            actor=actor,
            reason=reason,
            restart_tagged=restart_tagged,
            force_restart=force_restart,
            headless=headless,
        )
    port = int(os.environ.get("FLEET_PORT") or DEFAULT_PORT)
    payload = {
        "account": account_id,
        "actor": actor or os.environ.get("FLEET_SESSION_NAME") or "cli",
        "reason": reason,
        "restart_tagged": restart_tagged,
        "force_restart": force_restart,
        "headless": headless,
    }
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/accounts/browser",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {owner_token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError) as exc:
        if _is_daemon_timeout(exc):
            raise RuntimeError(
                "Timed out waiting for fleetd to finish updating the browser account; "
                "check fleet_list before retrying."
            )
        return set_browser_account(
            account_id,
            owner_token=owner_token,
            actor=actor,
            reason=reason,
            restart_tagged=restart_tagged,
            force_restart=force_restart,
            headless=headless,
        )


def set_session_paused(name: str, paused: bool) -> dict[str, Any]:
    """Set or clear the `paused` flag on a session's manifest entry so watchdog skips stall heartbeats."""
    clean_name = (name or "").strip()
    if not clean_name:
        raise ValueError("Session name cannot be empty")
    sess = find_exact_session(clean_name) or find_session(clean_name)
    canon = str((sess or {}).get("name") or clean_name)
    manifest_file = get_state_dir() / "manifest.json"
    with state_lock("manifest"):
        m = read_json(manifest_file, {"sessions": []}) or {"sessions": []}
        entries = list(m.get("sessions") or [])
        matched = None
        for entry in entries:
            if isinstance(entry, dict) and str(entry.get("name") or "").lower() == canon.lower():
                matched = entry
                break
        if matched is None:
            matched = {
                "name": canon,
                "cli": (sess or {}).get("cli") or "claude",
                "account": (sess or {}).get("account") or "",
                "role": (sess or {}).get("role") or "worker",
                "cwd": (sess or {}).get("cwd") or "",
                "status": "active",
            }
            entries.append(matched)
        matched["paused"] = bool(paused)
        matched["paused_at"] = time.time() if paused else None
        m["sessions"] = entries
        m["saved"] = time.strftime("%Y-%m-%d %H:%M")
        write_json_atomic(manifest_file, m, mode=0o600)
    return {"ok": True, "name": canon, "paused": bool(paused)}


def set_session_tags_via_daemon_or_local(
    name: str,
    needs_tags: list[str],
    *,
    migrate_if_needed: bool = False,
    headless: bool = False,
) -> dict[str, Any]:
    owner_token = get_or_create_auth_token()
    if os.environ.get("FLEET_NO_DAEMON"):
        return set_session_needs_tags(
            name,
            needs_tags,
            owner_token=owner_token,
            migrate_if_needed=migrate_if_needed,
            headless=headless,
        )
    port = int(os.environ.get("FLEET_PORT") or DEFAULT_PORT)
    encoded = urllib.request.quote(name, safe="")
    payload = {"needs_tags": needs_tags, "migrate_if_needed": migrate_if_needed, "headless": headless}
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/sessions/{encoded}/tags",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {owner_token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError) as exc:
        if _is_daemon_timeout(exc):
            raise RuntimeError(
                f"Timed out waiting for fleetd to finish updating tags for '{name}'; "
                "check fleet_list before retrying."
            )
        return set_session_needs_tags(
            name,
            needs_tags,
            owner_token=owner_token,
            migrate_if_needed=migrate_if_needed,
            headless=headless,
        )
