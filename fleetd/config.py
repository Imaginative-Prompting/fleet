"""Configuration, paths, profile definitions, locking, and atomic JSON helpers for Fleet."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator

REPO_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = REPO_ROOT / "web"
_UNCONFIGURED_PATH = Path("/dev/null/fleet-unconfigured")


def get_state_dir() -> Path:
    """Return Fleet runtime state directory (honors FLEET_STATE_DIR for testing)."""
    return Path(os.environ.get("FLEET_STATE_DIR", str(Path.home() / ".ip-fleet")))


def _read_settings_readonly() -> dict[str, Any]:
    """Read settings.json without creating directories (safe during module import)."""
    try:
        with open(get_state_dir() / "settings.json", "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _resolve_binary(
    env_var: str,
    name: str,
    fallbacks: tuple[Path, ...],
    *,
    prefer_fallbacks: bool = False,
) -> str:
    """Resolve a CLI binary from env override, PATH, or standard per-user locations."""
    override = (os.environ.get(env_var) or "").strip()
    if override:
        return os.path.expanduser(override)
    if prefer_fallbacks:
        for cand in fallbacks:
            if cand.exists():
                return str(cand)
        found = shutil.which(name)
        if found:
            return found
    else:
        found = shutil.which(name)
        if found:
            return found
        for cand in fallbacks:
            if cand.exists():
                return str(cand)
    return str(fallbacks[0])


def get_workspaces_root() -> Path:
    """Return the user's primary workspaces root directory (env, settings.json, or ~/Documents/GitHub)."""
    raw = (os.environ.get("FLEET_WORKSPACES_ROOT") or os.environ.get("FLEET_GITHUB_ROOT") or "").strip()
    if raw:
        return Path(raw).expanduser()
    saved = _read_settings_readonly().get("workspaces_root")
    if isinstance(saved, str) and saved.strip():
        return Path(saved.strip()).expanduser()
    return Path.home() / "Documents" / "GitHub"


def get_primary_workspace() -> Path | None:
    """Return an optional umbrella/monorepo workspace root when configured via env or settings.json."""
    raw = (os.environ.get("FLEET_PRIMARY_WORKSPACE") or os.environ.get("FLEET_CHANNEL_DIR") or "").strip()
    if raw:
        return Path(raw).expanduser()
    cfg = _read_settings_readonly()
    saved = cfg.get("primary_workspace") or cfg.get("channel_dir")
    if isinstance(saved, str) and saved.strip():
        return Path(saved.strip()).expanduser()
    return None


def get_gpu_script() -> Path | None:
    """Return an optional GPU queue status script path when configured via env or settings.json."""
    raw = (os.environ.get("FLEET_GPU_SCRIPT") or os.environ.get("FLEET_GPU_PY") or "").strip()
    if raw:
        return Path(raw).expanduser()
    saved = _read_settings_readonly().get("gpu_script")
    if isinstance(saved, str) and saved.strip():
        return Path(saved.strip()).expanduser()
    return None


STATE_DIR = get_state_dir()
SOCK_DIR = STATE_DIR / "socks"
BRIEF_DIR = STATE_DIR / "briefs"
LOG_DIR = STATE_DIR / "logs"
USAGE_DIR = STATE_DIR / "usage"
BACKUP_DIR = STATE_DIR / "backups"

STATE_FILE = STATE_DIR / "state.json"
PROPOSALS_FILE = STATE_DIR / "proposals.json"
MANIFEST_FILE = STATE_DIR / "manifest.json"
ACCOUNTS_FILE = STATE_DIR / "accounts.json"
AUTH_FILE = STATE_DIR / "auth.json"
SETTINGS_FILE = STATE_DIR / "settings.json"
PROJECTS_FILE = STATE_DIR / "projects.json"

DEFAULT_PORT = int(os.environ.get("FLEET_PORT", "7399"))
DEFAULT_HOST = os.environ.get("FLEET_HOST", "127.0.0.1")

CLAUDE_PROFILES_ROOT = Path(os.environ.get("FLEET_CLAUDE_PROFILES_ROOT", str(Path.home() / ".claude-profiles")))
CLAUDE_PRIMARY_DIR = Path(os.environ.get("FLEET_CLAUDE_PRIMARY_DIR", str(Path.home() / ".claude")))

CLAUDE_BIN = _resolve_binary(
    "FLEET_CLAUDE_BIN",
    "claude",
    (
        Path.home() / ".local" / "bin" / "claude",
        Path("/opt/homebrew/bin/claude"),
        Path("/usr/local/bin/claude"),
    ),
)
CODEX_BIN = _resolve_binary(
    "FLEET_CODEX_BIN",
    "codex",
    (
        Path("/opt/homebrew/bin/codex"),
        Path("/usr/local/bin/codex"),
        Path.home() / ".local" / "bin" / "codex",
    ),
)
AGY_BIN = _resolve_binary(
    "FLEET_AGY_BIN",
    "agy",
    (
        Path.home() / ".local" / "bin" / "agy",
        Path("/opt/homebrew/bin/agy"),
        Path("/usr/local/bin/agy"),
    ),
)
TAILSCALE_BIN = _resolve_binary(
    "FLEET_TAILSCALE_BIN",
    "tailscale",
    (
        Path("/Applications/Tailscale.app/Contents/MacOS/Tailscale"),
        Path("/opt/homebrew/bin/tailscale"),
        Path("/usr/local/bin/tailscale"),
    ),
    prefer_fallbacks=True,
)

GITHUB_ROOT = get_workspaces_root()
PRIMARY_WORKSPACE = get_primary_workspace() or _UNCONFIGURED_PATH
# Backwards-compatible alias for internal callers until they migrate to get_primary_workspace().
IM_PROMPTING_ROOT = PRIMARY_WORKSPACE
GPU_PY = get_gpu_script() or _UNCONFIGURED_PATH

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
    {"id": "gemini-pro-orchestrator", "label": "Orchestrator (Carbon)"},
    {"id": "gemini-4-carbon-high", "label": "Gemini 4 Carbon (High)"},
    {"id": "gemini-3.8-flash-high", "label": "Gemini 3.8 Flash (High)"},
    {"id": "claude-opus-5-5-high", "label": "Claude Opus 5.5 (High via Antigravity)"},
]


def ensure_dirs() -> None:
    """Create Fleet runtime directories with restrictive permissions."""
    sd = get_state_dir()
    for d in (
        sd,
        sd / "socks",
        sd / "briefs",
        sd / "logs",
        sd / "usage",
        sd / "backups",
    ):
        d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(sd, 0o700)
        os.chmod(sd / "socks", 0o700)
    except OSError:
        pass


@contextlib.contextmanager
def state_lock(name: str = "fleet") -> Iterator[None]:
    """Advisory file lock for read-modify-write updates on Fleet state files."""
    ensure_dirs()
    lock_path = get_state_dir() / f".{name}.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def read_json(path: Path, default: Any = None) -> Any:
    """Read JSON safely, returning `default` if missing or unreadable."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json_atomic(path: Path, data: Any, mode: int | None = None) -> None:
    """Atomically write JSON to `path` via temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        if mode is not None:
            os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def get_or_create_auth_token() -> str:
    """Return the persistent owner token for Fleet Deck auth, creating it if absent."""
    ensure_dirs()
    auth_file = get_state_dir() / "auth.json"
    with state_lock("auth"):
        data = read_json(auth_file, {})
        if isinstance(data, dict) and isinstance(data.get("token"), str) and len(data["token"]) >= 32:
            return data["token"]
        token = secrets.token_urlsafe(32)
        write_json_atomic(
            auth_file,
            {"token": token, "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")},
            mode=0o600,
        )
        return token


def default_accounts(*, use_profile_root: bool = True) -> list[dict[str, Any]]:
    """Build default accounts dynamically, honoring profile-root env overrides (e.g. test bootstrap)."""
    from .test_fence import profile_root

    pr = profile_root() if use_profile_root else None
    claude_primary = (
        Path(os.environ["FLEET_CLAUDE_PRIMARY_DIR"]).expanduser()
        if os.environ.get("FLEET_CLAUDE_PRIMARY_DIR")
        else (pr / "claude-1" if pr is not None else CLAUDE_PRIMARY_DIR)
    )
    claude_profiles = (
        Path(os.environ["FLEET_CLAUDE_PROFILES_ROOT"]).expanduser()
        if os.environ.get("FLEET_CLAUDE_PROFILES_ROOT")
        else (pr / "claude-profiles" if pr is not None else CLAUDE_PROFILES_ROOT)
    )
    codex_primary = (
        Path(os.environ["FLEET_CODEX_HOME"]).expanduser()
        if os.environ.get("FLEET_CODEX_HOME")
        else (pr / "codex" if pr is not None else Path.home() / ".codex")
    )
    codex_2 = (
        Path(os.environ["FLEET_CODEX_2_HOME"]).expanduser()
        if os.environ.get("FLEET_CODEX_2_HOME")
        else (pr / "codex-2" if pr is not None else Path.home() / ".codex-2")
    )
    agy_primary = (
        Path(os.environ["FLEET_AGY_HOME"]).expanduser()
        if os.environ.get("FLEET_AGY_HOME")
        else (pr / "agy" / ".gemini" / "antigravity-cli" if pr is not None else Path.home() / ".gemini" / "antigravity-cli")
    )
    return [
        {
            "id": "claude-1",
            "label": "Claude",
            "cli": "claude",
            "config_dir": str(claude_primary),
            "is_default": True,
            "enabled": True,
        },
        {
            "id": "claude-2",
            "label": "Claude 2",
            "cli": "claude",
            "config_dir": str(claude_profiles / "claude-2"),
            "is_default": False,
            "enabled": False,
        },
        {
            "id": "claude-3",
            "label": "Claude 3",
            "cli": "claude",
            "config_dir": str(claude_profiles / "claude-3"),
            "is_default": False,
            "enabled": False,
        },
        {
            "id": "claude-4",
            "label": "Claude 4",
            "cli": "claude",
            "config_dir": str(claude_profiles / "claude-4"),
            "is_default": False,
            "enabled": False,
        },
        {
            "id": "codex",
            "label": "Codex",
            "cli": "codex",
            "config_dir": str(codex_primary),
            "is_default": True,
            "enabled": True,
        },
        {
            "id": "codex-2",
            "label": "Codex 2",
            "cli": "codex",
            "config_dir": str(codex_2),
            "is_default": False,
            "enabled": False,
        },
        {
            "id": "agy",
            "label": "Antigravity",
            "cli": "agy",
            "config_dir": str(agy_primary),
            "is_default": True,
            "enabled": True,
        },
    ]


DEFAULT_ACCOUNTS: list[dict[str, Any]] = default_accounts(use_profile_root=False)


def load_accounts() -> list[dict[str, Any]]:
    """Return configured accounts, seeding defaults on first run."""
    ensure_dirs()
    acc_file = get_state_dir() / "accounts.json"
    saved = read_json(acc_file)
    if isinstance(saved, list) and saved:
        return saved
    with state_lock("accounts"):
        saved = read_json(acc_file)
        if isinstance(saved, list) and saved:
            return saved
        seed_fresh_install_settings()
        seeded = default_accounts()
        write_json_atomic(acc_file, seeded, mode=0o600)
        return [dict(a) for a in seeded]


def save_accounts(accounts: list[dict[str, Any]]) -> None:
    """Persist configured accounts."""
    ensure_dirs()
    with state_lock("accounts"):
        write_json_atomic(get_state_dir() / "accounts.json", accounts, mode=0o600)


def get_account(account_id: str) -> dict[str, Any] | None:
    """Look up an account record by id."""
    for acc in load_accounts():
        if acc.get("id") == account_id:
            return acc
    return None


_LEGACY_DEFAULT_ACCOUNT_FOR_CLI = {"claude": "claude-1", "codex": "codex", "agy": "agy"}


def default_account_for_cli(cli: str) -> str:
    """Return the account id an unspecified spawn of `cli` lands on (the `is_default` account of that CLI)."""
    c = (cli or "").strip().lower()
    accts = [a for a in load_accounts() if str(a.get("cli") or "").lower() == c and a.get("id")]
    for acc in accts:
        if acc.get("is_default"):
            return str(acc["id"])
    legacy = _LEGACY_DEFAULT_ACCOUNT_FOR_CLI.get(c)
    if legacy and any(str(a["id"]) == legacy for a in accts):
        return legacy
    if accts:
        return str(accts[0]["id"])
    return legacy or c


def account_cli(account_id: str | None) -> str | None:
    """Return the CLI (`claude`|`codex`|`agy`) an account id belongs to, or None when unknown."""
    if not account_id:
        return None
    acc = get_account(str(account_id))
    cli = str((acc or {}).get("cli") or "").strip().lower()
    return cli or None


DEFAULT_CODEX_HOME = Path.home() / ".codex"


def codex_home_for_account(acc: dict[str, Any] | None) -> Path:
    """Return the `CODEX_HOME` directory a Codex account's sessions, auth and usage live under."""
    raw = str((acc or {}).get("config_dir") or "").strip()
    return Path(os.path.expanduser(raw)) if raw else DEFAULT_CODEX_HOME


def is_default_codex_home(home: Path | str) -> bool:
    """True when `home` is Codex's built-in default home (`~/.codex`), which needs no `CODEX_HOME`."""
    try:
        return os.path.realpath(os.path.expanduser(str(home))) == os.path.realpath(str(DEFAULT_CODEX_HOME))
    except OSError:
        return False


def codex_subprocess_env(acc: dict[str, Any] | None, base: dict[str, str] | None = None) -> dict[str, str]:
    """Return a full subprocess env that pins the `codex` CLI to this account's home.

    Non-default homes get `CODEX_HOME=<config_dir>`; the default `~/.codex` account has any
    inherited `CODEX_HOME` removed so a probe run from inside a codex-2 session never reads codex-2.
    """
    env = dict(os.environ if base is None else base)
    home = codex_home_for_account(acc)
    if is_default_codex_home(home):
        env.pop("CODEX_HOME", None)
    else:
        env["CODEX_HOME"] = str(home)
    return env


def codex_homes() -> list[Path]:
    """Return every configured Codex home (default `~/.codex` first), de-duplicated by real path."""
    out: list[Path] = []
    seen: set[str] = set()
    cands = [DEFAULT_CODEX_HOME] + [
        codex_home_for_account(a) for a in load_accounts() if str(a.get("cli") or "").lower() == "codex"
    ]
    for h in cands:
        key = os.path.realpath(str(h))
        if key in seen:
            continue
        seen.add(key)
        out.append(h)
    return out


def codex_config_toml_path(home: Path | str) -> Path:
    """Return the real `config.toml` behind a Codex home, following a symlinked shared config.

    Atomic writers must target the resolved file: `os.replace` onto the symlink path itself would
    replace the link with a private copy and silently stop sharing config across Codex homes.
    """
    return Path(os.path.realpath(str(Path(os.path.expanduser(str(home))) / "config.toml")))


# --- Antigravity (agy) accounts -------------------------------------------------------------------
# agy has no CLAUDE_CONFIG_DIR/CODEX_HOME equivalent: its state dir is always `$HOME/.gemini/antigravity-cli`,
# and by default its OAuth token lives in ONE macOS Keychain slot (service "gemini") shared by every
# HOME. So an extra account `agy-N` gets its own HOME (config_dir = `<home>/.gemini/antigravity-cli`) AND
# `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`, which makes agy keep that account's token only in its state dir
# and never read or write the Keychain. Without the flag, agy under any HOME reads (and `agy login`
# overwrites) the default account's Keychain login.
AGY_FORCE_FILE_ENV = "AGY_CLI_FORCE_FILE_TOKEN_STORAGE"


def real_home() -> Path:
    """The user's real home: uses passwd when running inside an agy-N seat (where HOME is overridden)."""
    override = (os.environ.get("FLEET_REAL_HOME") or "").strip()
    if override:
        return Path(override).expanduser()
    if os.environ.get(AGY_FORCE_FILE_ENV) == "1":
        try:
            import pwd

            return Path(pwd.getpwuid(os.getuid()).pw_dir)
        except (ImportError, KeyError, OSError):
            pass
    return Path.home()


def default_agy_dir() -> Path:
    from .test_fence import is_path_allowed_in_test, is_test_mode, profile_root

    rh = real_home()
    if is_test_mode():
        # If a test explicitly patched real_home() into a temp dir inside TEST_ROOT, honor it.
        if is_path_allowed_in_test(rh):
            return rh / ".gemini" / "antigravity-cli"
        env_agy = (os.environ.get("FLEET_AGY_HOME") or "").strip()
        if env_agy:
            return Path(os.path.expanduser(env_agy))
        pr = profile_root()
        if pr is not None:
            return pr / "agy" / ".gemini" / "antigravity-cli"
    return rh / ".gemini" / "antigravity-cli"


def agy_dir_for_account(acc: dict[str, Any] | None) -> Path:
    """An agy account's state dir (`<home>/.gemini/antigravity-cli`); the default account's when unset."""
    raw = str((acc or {}).get("config_dir") or "").strip()
    return Path(os.path.expanduser(raw)) if raw else default_agy_dir()


def is_default_agy_dir(path: Path | str) -> bool:
    try:
        return os.path.realpath(os.path.expanduser(str(path))) == os.path.realpath(str(default_agy_dir()))
    except OSError:
        return False


def agy_uses_file_tokens(acc: dict[str, Any] | None) -> bool:
    """True for every agy account except the one living in the real `~/.gemini/antigravity-cli`."""
    return not is_default_agy_dir(agy_dir_for_account(acc))


def agy_home_for_account(acc: dict[str, Any] | None) -> Path:
    """The HOME an agy account runs under: the real home for the default, `<home>` for `<home>/.gemini/antigravity-cli`."""
    d = agy_dir_for_account(acc)
    if is_default_agy_dir(d):
        return real_home()
    if d.name != "antigravity-cli" or d.parent.name != ".gemini":
        raise ValueError(
            f"Antigravity account '{(acc or {}).get('id')}' config_dir must be <home>/.gemini/antigravity-cli "
            f"(agy only finds its state under $HOME), got {d}"
        )
    home = d.parent.parent
    if os.path.realpath(str(home)) == os.path.realpath(str(real_home())):
        raise ValueError(f"Antigravity account '{(acc or {}).get('id')}' must not share the real home's agy state")
    return home


def agy_subprocess_env(acc: dict[str, Any] | None, base: dict[str, str] | None = None) -> dict[str, str]:
    """Env for running `agy` as `acc`: its HOME, plus file-only token storage for every non-default account."""
    env = dict(os.environ if base is None else base)
    env["HOME"] = str(agy_home_for_account(acc))
    if agy_uses_file_tokens(acc):
        env[AGY_FORCE_FILE_ENV] = "1"
    else:
        env.pop(AGY_FORCE_FILE_ENV, None)
    return env


def agy_settings_path(acc: dict[str, Any] | None) -> Path:
    """The real `settings.json` behind an agy account (extra accounts symlink the default's)."""
    return Path(os.path.realpath(str(agy_dir_for_account(acc) / "settings.json")))


def agy_conversation_exists(acc: dict[str, Any] | None, conversation_id: str) -> bool:
    sid = str(conversation_id or "").strip()
    if not sid or "/" in sid:
        return False
    conv = agy_dir_for_account(acc) / "conversations"
    return any((conv / f"{sid}{ext}").exists() for ext in (".db", ".pb"))


def agy_conversation_owner(conversation_id: str) -> str | None:
    """The configured agy account whose conversation store holds `conversation_id`, if any (default first)."""
    accs = [a for a in load_accounts() if a.get("cli") == "agy"]
    accs.sort(key=lambda a: 0 if not agy_uses_file_tokens(a) else 1)
    for acc in accs:
        if agy_conversation_exists(acc, conversation_id):
            return str(acc.get("id"))
    return None


def agy_same_store(acc_a: dict[str, Any] | None, acc_b: dict[str, Any] | None) -> bool:
    try:
        return os.path.realpath(str(agy_dir_for_account(acc_a))) == os.path.realpath(str(agy_dir_for_account(acc_b)))
    except OSError:
        return False


_AGY_SIGNED_IN_RE = re.compile(r"Signed in as ([^\s(]+@[^\s(]+?)\.?(?:\s|\(|$)")


def agy_file_token_login_status(acc: dict[str, Any], timeout_sec: float = 10.0) -> dict[str, Any]:
    """`agy login --status` for a file-token account (never touches the Keychain, so it's safe under launchd).

    Returns logged_in True/False, or None when the probe itself couldn't run. Never call this for the
    default account: under launchd its Keychain read can false-negative.
    """
    import subprocess

    d = agy_dir_for_account(acc)
    home = agy_home_for_account(acc)
    out: dict[str, Any] = {"logged_in": False, "email": None, "agy_home": str(home), "token_storage": "file"}
    if not d.is_dir():
        out["detail"] = f"no account home yet; run `fleet accounts login {acc.get('id')}`"
        return out
    if not os.path.exists(AGY_BIN):
        out["logged_in"] = None
        out["detail"] = f"agy not found at {AGY_BIN}"
        return out
    try:
        r = subprocess.run(
            [AGY_BIN, "login", "--status"],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            cwd=str(home),
            env=agy_subprocess_env(acc),
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as e:
        out["logged_in"] = None
        out["detail"] = str(e)
        return out
    txt = (r.stdout + "\n" + r.stderr).strip()
    m = _AGY_SIGNED_IN_RE.search(txt + " ")
    out["logged_in"] = r.returncode == 0
    out["email"] = m.group(1) if (m and r.returncode == 0) else None
    out["detail"] = "signed in (file token)" if r.returncode == 0 else "not signed in"
    return out


# Claude Code OAuth login lifetime policy (Anthropic enforces a fixed ~28–30 d `refreshTokenExpiresAt`).
LOGIN_EXPIRY_WARN_TIERS: tuple[tuple[str, float], ...] = (
    ("48h", 48 * 3600.0),
    ("12h", 12 * 3600.0),
    ("2h", 2 * 3600.0),
)
LOGIN_EXPIRY_BLOCK_SPAWN_SEC: float = 2 * 3600.0
LOGIN_EXPIRY_AUTO_RESEAT_SEC: float = 1 * 3600.0
_SAFE_LOGIN_ENDED_RE = re.compile(r"^[a-z0-9_.-]{1,40}$")


def claude_keychain_service_name(acc: dict[str, Any] | None) -> str:
    """Return the macOS Keychain generic-password service name Claude Code uses for `acc`.

    Matches `fleetd.spawner` / `fleetd.usage` / `fleetd.profiles`: when `config_dir` is `~/.claude`,
    Fleet leaves `CLAUDE_CONFIG_DIR` unset so Claude uses `"Claude Code-credentials"`; for any other
    profile dir, Fleet sets `CLAUDE_CONFIG_DIR` so Claude uses `"Claude Code-credentials-<sha256[:8]>"`.
    """
    if not isinstance(acc, dict):
        return "Claude Code-credentials"
    raw = str(acc.get("config_dir") or "").strip()
    if not raw:
        return "Claude Code-credentials"
    expanded = os.path.expanduser(raw)
    default_dir = str(Path.home() / ".claude")
    try:
        is_default_path = os.path.realpath(expanded) == os.path.realpath(default_dir)
    except OSError:
        is_default_path = expanded.rstrip("/") == default_dir.rstrip("/")
    if is_default_path:
        return "Claude Code-credentials"
    digest = hashlib.sha256(expanded.encode("utf-8")).hexdigest()[:8]
    return f"Claude Code-credentials-{digest}"


def _parse_epoch_seconds(raw_ts: Any) -> float | None:
    if isinstance(raw_ts, bool) or raw_ts is None:
        return None
    try:
        val = float(raw_ts)
    except (TypeError, ValueError):
        return None
    if val <= 0.0:
        return None
    if val > 1e12:
        val /= 1000.0
    return val


def _keychain_probes_disabled() -> bool:
    if sys.platform != "darwin":
        return True
    for k in (
        "FLEET_ISOLATED",
        "FLEET_DISABLE_KEYCHAIN_PROBE",
        "FLEET_DISABLE_USAGE_PROBES",
        "FLEET_NO_USAGE_PROBES",
        "FLEET_NO_LIVE_PROBES",
    ):
        if str(os.environ.get(k) or "").strip().lower() in ("1", "true", "yes"):
            return True
    # Unit tests run inside FLEET_TEST_ROOT and must NEVER read the host's live Keychain unless mocked.
    if str(os.environ.get("FLEET_TEST_ROOT") or "").strip():
        return True
    return False


KEYCHAIN_META_CACHE_TTL_SEC: float = 300.0
_KEYCHAIN_META_CACHE_LOCK = threading.Lock()
_KEYCHAIN_META_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_KEYCHAIN_META_CACHE_MAX_ENTRIES = 64


def invalidate_claude_keychain_meta_cache(acc: dict[str, Any] | None = None) -> None:
    """Clear cached non-secret Claude Keychain login metadata for one account or all accounts."""
    with _KEYCHAIN_META_CACHE_LOCK:
        if acc is None:
            _KEYCHAIN_META_CACHE.clear()
        else:
            _KEYCHAIN_META_CACHE.pop(claude_keychain_service_name(acc), None)


def _default_read_macos_keychain_secret(service: str, *, timeout_sec: float = 3.0) -> str | None:
    """Read a macOS Keychain generic-password secret silently without logging or leaking stdout/stderr.

    NEVER logs stdout/stderr and NEVER raises an exception containing stdout/stderr. Callers MUST
    extract only non-secret fields and drop the returned string immediately.
    """
    import subprocess

    r = None
    raw: str | None = None
    try:
        r = subprocess.run(
            ["/usr/bin/security", "find-generic-password", "-s", service, "-w"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired as exc:
        # Scrub any partial buffered output attached to TimeoutExpired before returning.
        try:
            exc.stdout = None
            exc.stderr = None
        except Exception:
            pass
        return None
    except Exception:
        return None
    try:
        if r.returncode != 0:
            return None
        raw = (r.stdout or "").strip()
    except Exception:
        return None
    finally:
        r = None
    if not raw:
        return None
    if not raw.startswith("{"):
        try:
            decoded = bytes.fromhex(raw).decode("utf-8")
        except Exception:
            raw = None
            return None
        raw = None
        return decoded
    return raw


def _extract_claude_keychain_meta_and_drop(raw_holder: list[str | None]) -> dict[str, Any] | None:
    """Parse ONLY non-secret OAuth expiry metadata from `raw_holder[0]` and immediately drop the secret."""
    raw: str | None = None
    payload: Any = None
    oa: Any = None
    try:
        raw = raw_holder[0]
        raw_holder[0] = None
        if not raw or not isinstance(raw, str):
            return None
        try:
            payload = json.loads(raw)
        except Exception:
            # Never propagate JSONDecodeError (its .doc attribute contains the raw secret JSON).
            return None
        finally:
            raw = None
        if not isinstance(payload, dict):
            return None
        oa = payload.get("claudeAiOauth")
        if not isinstance(oa, dict):
            return {
                "keychain_checked": True,
                "login_expires_at": None,
                "login_ended": None,
                "has_tokens": False,
            }
        login_expires_at = _parse_epoch_seconds(oa.get("refreshTokenExpiresAt"))
        raw_ended = str(oa.get("loginEnded") or "").strip().lower()
        login_ended = raw_ended if (raw_ended and _SAFE_LOGIN_ENDED_RE.match(raw_ended)) else None
        has_tokens = bool(str(oa.get("accessToken") or "").strip()) and bool(str(oa.get("refreshToken") or "").strip())
        return {
            "keychain_checked": True,
            "login_expires_at": round(login_expires_at, 3) if login_expires_at is not None else None,
            "login_ended": login_ended,
            "has_tokens": has_tokens,
        }
    finally:
        raw_holder[0] = None
        raw = None
        if isinstance(oa, dict):
            oa.clear()
        if isinstance(payload, dict):
            payload.clear()
        oa = None
        payload = None


def _materialize_keychain_meta(static_meta: dict[str, Any], ts_now: float) -> dict[str, Any]:
    exp = static_meta.get("login_expires_at")
    in_sec = round(float(exp) - ts_now, 1) if isinstance(exp, (int, float)) else None
    return {
        "keychain_checked": bool(static_meta.get("keychain_checked")),
        "login_expires_at": exp,
        "login_expires_in_sec": in_sec,
        "login_ended": static_meta.get("login_ended"),
        "has_tokens": static_meta.get("has_tokens"),
    }


def read_claude_keychain_login_meta(
    acc: dict[str, Any] | None,
    *,
    now: float | None = None,
    security_fn: Callable[[str], str | None] | None = None,
    force_refresh: bool = False,
    cache_ttl_sec: float = KEYCHAIN_META_CACHE_TTL_SEC,
    use_cache: bool | None = None,
) -> dict[str, Any]:
    """Read ONLY non-secret OAuth expiry metadata from a Claude profile's macOS Keychain item.

    Extracts `refreshTokenExpiresAt` (`login_expires_at`), `loginEnded` (`login_ended`), and token
    presence (`has_tokens`). Raw secret JSON is dropped immediately after parsing and NEVER returned,
    cached, logged, or embedded in exceptions. Cached in-process per account for >=5 min (300 s).
    """
    ts_now = float(now if now is not None else time.time())
    empty: dict[str, Any] = {
        "keychain_checked": False,
        "login_expires_at": None,
        "login_expires_in_sec": None,
        "login_ended": None,
        "has_tokens": None,
    }
    if not isinstance(acc, dict) or str(acc.get("cli") or "claude").strip().lower() != "claude":
        return empty
    if security_fn is None and _keychain_probes_disabled():
        return empty

    svc = claude_keychain_service_name(acc)
    ttl = max(0.0, float(cache_ttl_sec))
    cache_enabled = (security_fn is None) if use_cache is None else bool(use_cache)
    if cache_enabled and not force_refresh and ttl > 0.0:
        with _KEYCHAIN_META_CACHE_LOCK:
            hit = _KEYCHAIN_META_CACHE.get(svc)
        if hit is not None:
            cached_at, cached_static = hit
            if 0.0 <= (ts_now - cached_at) < ttl:
                return _materialize_keychain_meta(cached_static, ts_now)

    raw_holder: list[str | None] = [None]
    try:
        raw_holder[0] = security_fn(svc) if security_fn is not None else _default_read_macos_keychain_secret(svc)
    except Exception:
        raw_holder[0] = None
        return empty

    static_meta = _extract_claude_keychain_meta_and_drop(raw_holder)
    if static_meta is None:
        static_meta = {
            "keychain_checked": False,
            "login_expires_at": None,
            "login_ended": None,
            "has_tokens": None,
        }
    if cache_enabled and ttl > 0.0:
        with _KEYCHAIN_META_CACHE_LOCK:
            if len(_KEYCHAIN_META_CACHE) >= _KEYCHAIN_META_CACHE_MAX_ENTRIES and svc not in _KEYCHAIN_META_CACHE:
                _KEYCHAIN_META_CACHE.clear()
            _KEYCHAIN_META_CACHE[svc] = (ts_now, dict(static_meta))
    return _materialize_keychain_meta(static_meta, ts_now)


def claude_login_block_reason(
    account_info: dict[str, Any] | None,
    *,
    now: float | None = None,
    threshold_sec: float = LOGIN_EXPIRY_BLOCK_SPAWN_SEC,
) -> tuple[bool, str]:
    """Return `(blocked, reason)` if a Claude account is positively signed out or within `threshold_sec` of expiry."""
    if not isinstance(account_info, dict):
        return False, ""
    ts_now = float(now if now is not None else time.time())
    login_ended = str(account_info.get("login_ended") or "").strip()
    if login_ended:
        return True, f"signed out ({login_ended})"
    if account_info.get("logged_in") is False and (
        account_info.get("auth_checked") or account_info.get("keychain_checked")
    ):
        return True, "logged out"
    exp = _parse_epoch_seconds(account_info.get("login_expires_at"))
    if exp is not None:
        rem = exp - ts_now
        if rem <= 0.0:
            return True, "login time limit expired"
        if threshold_sec > 0.0 and rem <= threshold_sec:
            mins = max(1, int(rem // 60))
            hrs, rem_m = divmod(mins, 60)
            rem_txt = f"{hrs}h {rem_m:02d}m" if hrs > 0 else f"{rem_m}m"
            return True, f"login expires in {rem_txt}"
    return False, ""


def send_owner_webpush(
    payload: dict[str, Any],
    *,
    topic: str | None = None,
    urgency: str = "high",
) -> dict[str, Any]:
    """Shared Web Push delivery path for Fleet alerts (login-expiry warnings, auto-re-seat, One Tap).

    Delegates to `fleetd.webpush.send_webpush_notification` when installed & configured; returns a
    structured no-op dict otherwise so callers never fail when Web Push isn't configured yet.
    """
    try:
        from . import webpush as _webpush
    except ImportError:
        return {"ok": False, "reason": "webpush_not_installed", "sent": 0}
    fn = getattr(_webpush, "send_webpush_notification", None)
    if not callable(fn):
        return {"ok": False, "reason": "webpush_not_installed", "sent": 0}
    try:
        res = fn(payload, topic=topic, urgency=urgency)
        return res if isinstance(res, dict) else {"ok": False, "reason": "empty_result", "sent": 0}
    except Exception as exc:
        return {"ok": False, "reason": f"error:{type(exc).__name__}", "sent": 0}


def list_claude_config_dirs() -> list[tuple[str, Path]]:
    """Return (account_id, path) pairs for all configured Claude profiles (fenced to FLEET_TEST_ROOT in test mode)."""
    from .test_fence import is_path_allowed_in_test

    out: list[tuple[str, Path]] = []
    for acc in load_accounts():
        if acc.get("cli") == "claude" and acc.get("config_dir"):
            p = Path(acc["config_dir"])
            if not is_path_allowed_in_test(p):
                continue
            out.append((str(acc["id"]), p))
    return out


CHROME_EXT_TAG = "needs:chrome-ext"


def has_chrome_ext_tag(tags: list[str] | tuple[str, ...] | None) -> bool:
    """Return True if `tags` contains `needs:chrome-ext` (case-insensitive)."""
    for t in tags or ():
        if str(t).strip().lower() == CHROME_EXT_TAG:
            return True
    return False


def load_settings() -> dict[str, Any]:
    """Read Fleet runtime settings from `settings.json`."""
    ensure_dirs()
    data = read_json(get_state_dir() / "settings.json", {})
    return data if isinstance(data, dict) else {}


def save_settings(settings: dict[str, Any]) -> None:
    """Atomically persist Fleet runtime settings to `settings.json`."""
    ensure_dirs()
    with state_lock("settings"):
        write_json_atomic(get_state_dir() / "settings.json", settings, mode=0o600)


def get_auto_relaunch_on_boot() -> bool:
    """Return whether Fleet should automatically relaunch unstarted manifest sessions on a fresh reboot."""
    return bool(load_settings().get("auto_relaunch_on_boot", False))


def set_auto_relaunch_on_boot(enabled: bool) -> dict[str, Any]:
    """Enable or disable opt-in automatic relaunch of unstarted manifest sessions on fresh macOS boot."""
    ensure_dirs()
    with state_lock("settings"):
        sf = get_state_dir() / "settings.json"
        s = read_json(sf, {})
        if not isinstance(s, dict):
            s = {}
        s["auto_relaunch_on_boot"] = bool(enabled)
        s["auto_relaunch_updated_at"] = time.time()
        write_json_atomic(sf, s, mode=0o600)
    return {"ok": True, "auto_relaunch_on_boot": bool(enabled)}


def get_system_uptime_sec() -> float | None:
    """Return seconds since macOS boot via `sysctl -n kern.boottime`, or None if unavailable."""
    import re as _re
    import subprocess as _subprocess

    try:
        r = _subprocess.run(["sysctl", "-n", "kern.boottime"], capture_output=True, text=True, timeout=2.0)
        if r.returncode != 0:
            return None
        m = _re.search(r"sec\s*=\s*(\d+)", r.stdout)
        if not m:
            return None
        return max(0.0, time.time() - float(int(m.group(1))))
    except Exception:
        return None


def get_browser_account() -> str | None:
    """Return the Claude account ID signed into the Claude in Chrome extension (default: primary Claude account)."""
    settings = load_settings()
    if "browser_account" in settings:
        val = settings.get("browser_account")
        if val is None:
            return None
        s = str(val).strip()
        return s or None
    accts = load_accounts()
    for acc in accts:
        if acc.get("cli") == "claude" and acc.get("is_default"):
            return str(acc["id"])
    for acc in accts:
        if acc.get("cli") == "claude":
            return str(acc["id"])
    return None


def get_browser_account_changed_at() -> float | None:
    """Return epoch timestamp of the last browser-account switch/reconnect (used for 30 Oct restart detection)."""
    val = load_settings().get("browser_account_changed_at")
    try:
        f = float(val)
        return f if f > 0 else None
    except (TypeError, ValueError):
        return None


def get_tailscale_owner_login() -> str | None:
    """Return persisted Tailscale owner LoginName from settings.json if saved."""
    val = load_settings().get("tailscale_owner_login")
    if isinstance(val, str) and val.strip():
        return val.strip().lower()
    return None


def save_tailscale_owner_login(login: str) -> None:
    """Persist Tailscale owner LoginName into settings.json so launchd never loses it on cache wipe or reboot."""
    clean = (login or "").strip().lower()
    if not clean:
        return
    ensure_dirs()
    with state_lock("settings"):
        sf = get_state_dir() / "settings.json"
        s = read_json(sf, {})
        if not isinstance(s, dict):
            s = {}
        if s.get("tailscale_owner_login") != clean:
            s["tailscale_owner_login"] = clean
            write_json_atomic(sf, s, mode=0o600)


def get_bind_tailscale_peers() -> bool:
    """Return True only when multi-Mac direct Tailscale peer binding is explicitly opted in (default False)."""
    env_raw = (os.environ.get("FLEET_BIND_TAILSCALE") or "").strip().lower()
    if env_raw in ("1", "true", "yes", "on"):
        return True
    if env_raw in ("0", "false", "no", "off"):
        return False
    return bool(load_settings().get("bind_tailscale_peers", False))


def set_bind_tailscale_peers(enabled: bool) -> dict[str, Any]:
    """Persist opt-in multi-Mac Tailscale peer bind setting in settings.json."""
    ensure_dirs()
    with state_lock("settings"):
        sf = get_state_dir() / "settings.json"
        s = read_json(sf, {})
        if not isinstance(s, dict):
            s = {}
        s["bind_tailscale_peers"] = bool(enabled)
        write_json_atomic(sf, s, mode=0o600)
    return {"ok": True, "bind_tailscale_peers": bool(enabled)}


ORPHAN_AUTO_RELAUNCH_MODES: tuple[str, ...] = ("report-only", "on")


def _has_existing_install_state(sd: Path) -> bool:
    """True when `sd` already holds pre-existing Fleet install state (upgrade vs fresh install)."""
    for fname in ("settings.json", "accounts.json", "manifest.json"):
        if (sd / fname).exists():
            return True
    sdir = sd / "sessions"
    if sdir.is_dir():
        try:
            with os.scandir(str(sdir)) as it:
                for entry in it:
                    if entry.name.endswith(".json"):
                        return True
        except OSError:
            pass
    return False


def get_orphan_auto_relaunch(*, state_dir: Path | str | None = None) -> str:
    """Return `orphan_auto_relaunch` owner setting (`"report-only"` | `"on"`).

    - Upgrades (existing state dir where setting is absent) default to `"report-only"` so two
      relaunchers never race until the owner explicitly turns Fleet's relauncher on.
    - Fresh installs (no pre-existing settings/accounts/manifest/sessions) default to `"on"`.
    """
    sd = Path(state_dir).expanduser() if state_dir is not None else get_state_dir()
    sf = sd / "settings.json"
    raw = read_json(sf, None)
    if isinstance(raw, dict):
        val = str(raw.get("orphan_auto_relaunch") or "").strip().lower()
        if val in ORPHAN_AUTO_RELAUNCH_MODES:
            return val
        # settings.json exists without orphan_auto_relaunch -> upgrade default is report-only.
        return "report-only"
    if _has_existing_install_state(sd):
        return "report-only"
    return "on"


def set_orphan_auto_relaunch(mode: str, *, state_dir: Path | str | None = None) -> dict[str, Any]:
    """Persist owner `orphan_auto_relaunch` setting (`"report-only"` | `"on"`) in settings.json (0600)."""
    clean = str(mode or "").strip().lower() if isinstance(mode, str) else ""
    if clean not in ORPHAN_AUTO_RELAUNCH_MODES:
        raise ValueError(f"orphan_auto_relaunch must be one of {list(ORPHAN_AUTO_RELAUNCH_MODES)}, got {mode!r}")
    sd = Path(state_dir).expanduser() if state_dir is not None else get_state_dir()
    sd.mkdir(parents=True, exist_ok=True)
    with state_lock("settings"):
        sf = sd / "settings.json"
        s = read_json(sf, {})
        if not isinstance(s, dict):
            s = {}
        s["orphan_auto_relaunch"] = clean
        write_json_atomic(sf, s, mode=0o600)
    return {"ok": True, "orphan_auto_relaunch": clean}


CHIEF_SELF_HEAL_MODES: tuple[str, ...] = ("off", "on")
# Single constant controlling the default for stranded chief-of-staff self-heal.
# Enabled ("on") per owner's explicit yes (19 Dec 10:46).
CHIEF_SELF_HEAL_DEFAULT: str = "on"


def get_chief_self_heal(*, state_dir: Path | str | None = None) -> str:
    """Return `chief_self_heal` owner setting (`"off"` | `"on"`), defaulting to `CHIEF_SELF_HEAL_DEFAULT`."""
    sd = Path(state_dir).expanduser() if state_dir is not None else get_state_dir()
    sf = sd / "settings.json"
    raw = read_json(sf, None)
    if isinstance(raw, dict):
        val = str(raw.get("chief_self_heal") or "").strip().lower()
        if val in CHIEF_SELF_HEAL_MODES:
            return val
    return CHIEF_SELF_HEAL_DEFAULT


def set_chief_self_heal(mode: str, *, state_dir: Path | str | None = None) -> dict[str, Any]:
    """Persist owner `chief_self_heal` setting (`"off"` | `"on"`) in settings.json (0600)."""
    clean = str(mode or "").strip().lower() if isinstance(mode, str) else ""
    if clean not in CHIEF_SELF_HEAL_MODES:
        raise ValueError(f"chief_self_heal must be one of {list(CHIEF_SELF_HEAL_MODES)}, got {mode!r}")
    sd = Path(state_dir).expanduser() if state_dir is not None else get_state_dir()
    sd.mkdir(parents=True, exist_ok=True)
    with state_lock("settings"):
        sf = sd / "settings.json"
        s = read_json(sf, {})
        if not isinstance(s, dict):
            s = {}
        s["chief_self_heal"] = clean
        write_json_atomic(sf, s, mode=0o600)
    return {"ok": True, "chief_self_heal": clean}


def seed_fresh_install_settings(*, state_dir: Path | str | None = None) -> bool:
    """On a brand-new install only, persist `orphan_auto_relaunch="on"` before creating accounts.json."""
    sd = Path(state_dir).expanduser() if state_dir is not None else get_state_dir()
    sd.mkdir(parents=True, exist_ok=True)
    with state_lock("settings"):
        if _has_existing_install_state(sd):
            return False
        write_json_atomic(sd / "settings.json", {"orphan_auto_relaunch": "on"}, mode=0o600)
        return True


_PROXY_UPSTREAM_HOST_RE = re.compile(
    r"^(localhost|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+localhost|127\.0\.0\.1)$",
    re.IGNORECASE,
)


def get_local_proxies() -> list[dict[str, Any]]:
    """Return user-configured local app proxies from settings.json['local_proxies'] (empty / OFF by default).

    Each entry: {id, label, listen_port, upstream_port, upstream_host?, https_port?, allow_binary_uploads?, upload_paths?}.
    """
    raw = load_settings().get("local_proxies")
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    seen_ports: set[int] = set()
    for idx, item in enumerate(raw):
        if not isinstance(item, dict) or item.get("enabled") is False:
            continue
        try:
            listen_port = int(item.get("listen_port", -1))
            upstream_port = int(item.get("upstream_port", -1))
        except (TypeError, ValueError):
            continue
        if not (0 <= listen_port <= 65535 and 1 <= upstream_port <= 65535):
            continue
        if listen_port != 0 and (listen_port == upstream_port or listen_port in seen_ports):
            continue
        if listen_port != 0:
            seen_ports.add(listen_port)
        up_host = str(item.get("upstream_host") or "localhost").strip().lower()
        if not _PROXY_UPSTREAM_HOST_RE.fullmatch(up_host):
            up_host = "localhost"
        https_port: int | None = None
        if item.get("https_port") is not None:
            try:
                hp = int(item["https_port"])
                if 1 <= hp <= 65535:
                    https_port = hp
            except (TypeError, ValueError):
                pass
        pid = re.sub(r"[^a-z0-9_-]+", "-", str(item.get("id") or f"app-{idx + 1}").strip().lower()).strip("-") or f"app-{idx + 1}"
        label = str(item.get("label") or pid).strip()[:64] or pid
        upload_paths = [
            str(p).strip()
            for p in (item.get("upload_paths") or [])
            if isinstance(p, str) and (p.strip().startswith("/") or p.strip().startswith("re:"))
        ]
        out.append(
            {
                "id": pid,
                "label": label,
                "listen_port": listen_port,
                "upstream_port": upstream_port,
                "upstream_host": up_host,
                "https_port": https_port,
                "allow_binary_uploads": bool(item.get("allow_binary_uploads", False)),
                "upload_paths": upload_paths,
            }
        )
    return out


def save_browser_account_setting(
    account_id: str | None,
    *,
    actor: str | None = None,
    reason: str = "",
    stamp_change: bool = False,
) -> dict[str, Any]:
    """Persist the configured Chrome extension browser account and append an audit record."""
    target = (str(account_id).strip() if account_id is not None else "") or None
    if target is not None:
        acc = get_account(target)
        if not acc:
            raise ValueError(f"Unknown account: {target}")
        if acc.get("cli") != "claude":
            raise ValueError(f"Browser account must be a Claude account, not '{acc.get('cli')}' ({target})")

    prev = get_browser_account()
    changed = prev != target
    now = time.time()

    ensure_dirs()
    with state_lock("settings"):
        sf = get_state_dir() / "settings.json"
        settings = read_json(sf, {})
        if not isinstance(settings, dict):
            settings = {}
        settings["browser_account"] = target
        if changed or stamp_change:
            settings["browser_account_changed_at"] = now
        write_json_atomic(sf, settings, mode=0o600)
        changed_at = settings.get("browser_account_changed_at")

    if changed or stamp_change:
        resolved_actor = (actor or "").strip() or os.environ.get("FLEET_SESSION_NAME") or f"cli:ppid={os.getppid()}"
        audit_entry = {
            "ts": now,
            "iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "kind": "browser_account",
            "prev_browser_account": prev,
            "browser_account": target,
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
                fh.write(json.dumps(audit_entry) + "\n")
            os.chmod(audit_path, 0o600)
        except OSError:
            pass

    return {
        "prev_browser_account": prev,
        "browser_account": target,
        "changed": changed,
        "changed_at": changed_at,
    }


def load_projects_config() -> dict[str, Any]:
    """Read optional user-defined project catalog/rules from `projects.json` (empty by default)."""
    data = read_json(get_state_dir() / "projects.json", {})
    return data if isinstance(data, dict) else {}


def save_projects_config(projects: dict[str, Any]) -> None:
    """Atomically persist user-defined project catalog/rules to `projects.json`."""
    ensure_dirs()
    with state_lock("projects"):
        write_json_atomic(get_state_dir() / "projects.json", projects, mode=0o600)


def list_workspaces() -> list[str]:
    """Return common workspace folders under the configured workspaces root for Fleet Deck."""
    out: list[str] = []
    primary = get_primary_workspace()
    if primary is None and IM_PROMPTING_ROOT != _UNCONFIGURED_PATH:
        primary = IM_PROMPTING_ROOT
    if primary is not None and primary.is_dir():
        out.append(str(primary))
    ws_root = get_workspaces_root()
    if GITHUB_ROOT != Path.home() / "Documents" / "GitHub" and not os.environ.get("FLEET_WORKSPACES_ROOT") and not os.environ.get("FLEET_GITHUB_ROOT"):
        ws_root = GITHUB_ROOT
    if ws_root.is_dir():
        try:
            for p in sorted(ws_root.iterdir(), key=lambda x: x.name.lower()):
                if not p.is_dir() or p.name.startswith("."):
                    continue
                if str(p) not in out:
                    out.append(str(p))
        except OSError:
            pass
    return out
