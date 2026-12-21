#!/usr/bin/env bash
# install.sh: one-command, idempotent installer for Fleet (daemon, CLI, seat keeper, Fleet Deck app, One Tap, and bundled Vault) on macOS.
#
# Usage:
#   ./install.sh [--dry-run] [--no-vault] [--reinstall] [--help]
#
# Safe to re-run from any clone folder: checks prerequisites with plain one-line fixes,
# refuses fake $HOME or silent takeover of another checkout unless --reinstall is passed,
# never restarts a running seat keeper, skips steps that are already set up, and ends
# with one-line readiness checks.
set -euo pipefail

DRY_RUN=0
NO_VAULT=0
REINSTALL=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

One-command, idempotent setup for Fleet (daemon, CLI, seat keeper, Fleet Deck app, One Tap, and bundled Vault).

Options:
  --dry-run     Check prerequisites and print the plan without changing anything
  --no-vault    Skip building and installing the bundled Vault macOS app
  --reinstall   Take over an existing Fleet install from another checkout and rebuild Fleetd.app
  -h, --help    Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)   DRY_RUN=1; shift ;;
    --no-vault)  NO_VAULT=1; shift ;;
    --reinstall) REINSTALL=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)
      echo "Unknown option: $1" >&2
      echo >&2
      usage >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/launchd/launchctl-safe.sh
source "$REPO_ROOT/tools/launchd/launchctl-safe.sh"
STATE_DIR="${FLEET_STATE_DIR:-$HOME/.ip-fleet}"
SIGN_DIR="${FLEETD_SIGNING_DIR:-$STATE_DIR/signing}"
FLEET_PORT="${FLEET_PORT:-7399}"
TAP_PORT="${FLEET_TAP_PORT:-7401}"
UID_NUM="$(id -u)"

# Clean terminal styling when attached to a TTY (plain readable text when piped or NO_COLOR is set)
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_GREEN=$'\033[32m'
  C_AMBER=$'\033[33m'
  C_RED=$'\033[31m'
else
  C_RESET=""
  C_BOLD=""
  C_DIM=""
  C_GREEN=""
  C_AMBER=""
  C_RED=""
fi

ok()   { printf "  %s✓%s %s\n" "$C_GREEN" "$C_RESET" "$1"; }
skip() { printf "  %s·%s %s\n" "$C_DIM"   "$C_RESET" "$1"; }
warn() { printf "  %s!%s %s\n" "$C_AMBER" "$C_RESET" "$1"; }
fail() { printf "  %s✗%s %s\n" "$C_RED"   "$C_RESET" "$1"; }
fix()  { printf "      %sFix:%s %s\n" "$C_DIM" "$C_RESET" "$1"; }
hdr()  { printf "\n%s%s%s\n" "$C_BOLD" "$1" "$C_RESET"; }

LOG_TMP=""
ACTIVE_CHILD_PID=""
KEYCHAIN_MODIFIED=0
SAVED_KEYCHAINS=()

restore_signing_keychain() {
  if [[ "$KEYCHAIN_MODIFIED" -eq 1 && "${#SAVED_KEYCHAINS[@]}" -gt 0 ]]; then
    KEYCHAIN_MODIFIED=0
    security list-keychains -d user -s "${SAVED_KEYCHAINS[@]}" >/dev/null 2>&1 || true
  fi
}

cleanup_all() {
  if [[ -n "$ACTIVE_CHILD_PID" ]]; then
    kill "$ACTIVE_CHILD_PID" 2>/dev/null || true
    wait "$ACTIVE_CHILD_PID" 2>/dev/null || true
    ACTIVE_CHILD_PID=""
  fi
  restore_signing_keychain
  if [[ -n "$LOG_TMP" && -e "$LOG_TMP" ]]; then
    rm -f "$LOG_TMP"
    LOG_TMP=""
  fi
}

trap cleanup_all EXIT
trap 'cleanup_all; exit 130' INT
trap 'cleanup_all; exit 143' TERM

# Run a command quietly; on failure print its tail so output stays clean unless something breaks.
run_quiet() {
  local label="$1"
  shift
  LOG_TMP="$(mktemp "${TMPDIR:-/tmp}/fleet-install.XXXXXX")"
  local rc=0
  "$@" >"$LOG_TMP" 2>&1 || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    rm -f "$LOG_TMP"
    LOG_TMP=""
    return 0
  fi
  fail "$label failed (exit $rc):"
  tail -n 20 "$LOG_TMP" | sed 's/^/      /' >&2
  rm -f "$LOG_TMP"
  LOG_TMP=""
  return "$rc"
}

# Run a command with the Fleetd signing keychain temporarily in the user keychain search list
# (required on macOS 26+, where `codesign --keychain` ignores keychains absent from list-keychains),
# always restoring the exact original keychain search list on exit or INT/TERM.
# Never modifies the user search list unless `security list-keychains -d user` succeeds and
# returns at least one keychain.
run_with_signing_keychain() {
  local kc="$SIGN_DIR/fleetd-codesign.keychain-db"
  if [[ ! -f "$kc" ]] || ! command -v security >/dev/null 2>&1; then
    "$@"
    return $?
  fi

  local list_out=""
  local list_rc=0
  list_out="$(security list-keychains -d user 2>/dev/null)" || list_rc=$?

  local prev_list=()
  if [[ "$list_rc" -eq 0 && -n "$list_out" ]]; then
    local line
    while IFS= read -r line; do
      line="$(printf '%s' "$line" | sed -E 's/^[[:space:]]*"?//; s/"?[[:space:]]*$//')"
      [[ -n "$line" ]] && prev_list+=("$line")
    done <<< "$list_out"
  fi

  # Safety invariant: NEVER call `security list-keychains -s` unless reading the
  # existing user search list succeeded AND returned at least one keychain.
  if [[ "$list_rc" -ne 0 || "${#prev_list[@]}" -eq 0 ]]; then
    local rc=0
    "$@" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
      printf 'Fix: add %s to your user keychain search list and retry, or run %s --adhoc --install\n' \
        "$kc" "$REPO_ROOT/tools/launchd/build-fleetd-app.sh" >&2
    fi
    return "$rc"
  fi

  local already=0
  local item
  for item in "${prev_list[@]}"; do
    if [[ "$item" == "$kc" ]]; then
      already=1
      break
    fi
  done

  if [[ "$already" -eq 1 ]]; then
    "$@"
    return $?
  fi

  SAVED_KEYCHAINS=("${prev_list[@]}")
  if security list-keychains -d user -s "${prev_list[@]}" "$kc" >/dev/null 2>&1; then
    KEYCHAIN_MODIFIED=1
  fi

  local rc=0
  "$@" &
  ACTIVE_CHILD_PID=$!
  wait "$ACTIVE_CHILD_PID" || rc=$?
  ACTIVE_CHILD_PID=""
  restore_signing_keychain
  SAVED_KEYCHAINS=()
  return "$rc"
}

# Check python3 >= 3.11; prints "<major>.<minor>.<micro>" on stdout when OK.
python_version_if_ok() {
  local py="$1"
  [[ -n "$py" && -x "$py" ]] || return 1
  "$py" -c 'import sys; v=sys.version_info; print(f"{v.major}.{v.minor}.{v.micro}"); raise SystemExit(0 if v >= (3, 11) else 1)' 2>/dev/null
}

# Find the python3 binary that Fleetd.app's Mach-O launcher resolves (or fall back to PATH for diagnostics).
resolve_fleetd_python() {
  local cand
  if [[ -n "${FLEETD_PYTHON:-}" ]] && python_version_if_ok "$FLEETD_PYTHON" >/dev/null 2>&1; then
    printf '%s' "$FLEETD_PYTHON"
    return 0
  fi
  for cand in /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
    if python_version_if_ok "$cand" >/dev/null 2>&1; then
      printf '%s' "$cand"
      return 0
    fi
  done
  return 1
}

find_cli_bin() {
  local name="$1"
  local found=""
  found="$(command -v "$name" 2>/dev/null || true)"
  if [[ -n "$found" && -x "$found" ]]; then
    printf '%s' "$found"
    return 0
  fi
  local cand
  for cand in "$HOME/.local/bin/$name" "/opt/homebrew/bin/$name" "/usr/local/bin/$name"; do
    if [[ -x "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  return 1
}

# Real-HOME guard (mirrors vault/scripts/real-home.sh):
# macOS launchd (gui/$UID) is per user, not per $HOME. Running with a fake HOME would collide with
# this user's live LaunchAgents. Isolated tests may bypass this ONLY when FLEET_INSTALL_ALLOW_FAKE_HOME=1
# AND `launchctl` on PATH resolves to a non-system test shim (never /bin/launchctl).
resolve_real_home() {
  local py=""
  for py in "${FLEETD_PYTHON:-}" /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3 "$(command -v python3 2>/dev/null || true)"; do
    if [[ -n "$py" && -x "$py" ]]; then
      "$py" -c 'import os, pwd; print(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir))' 2>/dev/null && return 0
    fi
  done
  if command -v dscl >/dev/null 2>&1; then
    local raw
    raw="$(dscl . -read "/Users/$(id -un)" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
    if [[ -n "$raw" && -d "$raw" ]]; then
      (cd "$raw" && pwd -P)
      return 0
    fi
  fi
  return 1
}

canon_dir() {
  if [[ -d "$1" ]]; then
    (cd "$1" && pwd -P)
  else
    printf '%s' "$1"
  fi
}

enforce_real_home() {
  [[ "$(uname -s)" == "Darwin" ]] || return 0
  local real_home cur_home
  real_home="$(resolve_real_home || true)"
  [[ -n "$real_home" ]] || return 0
  cur_home="$(canon_dir "$HOME")"
  if [[ "$cur_home" == "$real_home" ]]; then
    return 0
  fi
  if [[ "${FLEET_INSTALL_ALLOW_FAKE_HOME:-}" == "1" ]]; then
    local lc_bin lc_real
    lc_bin="$(command -v launchctl 2>/dev/null || true)"
    if [[ -n "$lc_bin" && -x "$lc_bin" ]]; then
      lc_real="$(cd "$(dirname "$lc_bin")" && pwd -P)/$(basename "$lc_bin")"
      if [[ "$lc_real" != "/bin/launchctl" && "$lc_real" != "/usr/bin/launchctl" ]]; then
        return 0
      fi
    fi
  fi
  fail "Nothing was changed: HOME ($HOME) does not match $(id -un)'s user-database home ($real_home)."
  fix "macOS launchd (gui/$UID_NUM) is per user, not per \$HOME. Run with your real HOME, or test clean installs inside a macOS VM."
  exit 1
}

enforce_real_home

mode_flags=()
[[ "$DRY_RUN" -eq 1 ]] && mode_flags+=("dry-run")
[[ "$NO_VAULT" -eq 1 ]] && mode_flags+=("no-vault")
[[ "$REINSTALL" -eq 1 ]] && mode_flags+=("reinstall")
mode_note=""
if [[ "${#mode_flags[@]}" -gt 0 ]]; then
  mode_note=" ($(IFS=', '; echo "${mode_flags[*]}"))"
fi

printf "%sFleet Installer%s%s\n" "$C_BOLD" "$C_RESET" "$mode_note"
printf "%sCheckout: %s%s\n" "$C_DIM" "$REPO_ROOT" "$C_RESET"

# ---------------------------------------------------------------------------
# 1. Prerequisites
# ---------------------------------------------------------------------------
hdr "1. Prerequisites"
PREREQ_FAILED=0

# 1a. macOS 14+ & arch
OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [[ "$OS_NAME" != "Darwin" ]]; then
  fail "macOS 14+ required (found $OS_NAME $ARCH_NAME)"
  fix "Fleet & Vault require a Mac running macOS 14 (Sonoma) or newer."
  PREREQ_FAILED=1
else
  MACOS_VER="$(sw_vers -productVersion 2>/dev/null || echo "0.0")"
  MACOS_MAJOR="${MACOS_VER%%.*}"
  if [[ "$MACOS_MAJOR" =~ ^[0-9]+$ && "$MACOS_MAJOR" -ge 14 ]]; then
    ok "macOS $MACOS_VER ($ARCH_NAME)"
  else
    fail "macOS 14+ required (found macOS $MACOS_VER $ARCH_NAME)"
    fix "Upgrade macOS to version 14 (Sonoma) or newer."
    PREREQ_FAILED=1
  fi
fi

# 1b. Python 3.11+ (matching Fleetd.app's launcher resolution)
PY_BIN=""
PY_VER=""
if PY_BIN="$(resolve_fleetd_python)"; then
  PY_VER="$(python_version_if_ok "$PY_BIN")"
  ok "Python $PY_VER ($PY_BIN)"
else
  PATH_PY="$(command -v python3 2>/dev/null || true)"
  PATH_PY_VER="$(python_version_if_ok "$PATH_PY" || true)"
  if [[ -n "$PATH_PY" && -n "$PATH_PY_VER" ]]; then
    fail "Python $PATH_PY_VER is at $PATH_PY, outside Fleetd.app's standard paths (/opt/homebrew/bin, /usr/local/bin, /usr/bin)"
    fix "Install via Homebrew (brew install python) or set FLEETD_PYTHON=\"$PATH_PY\" before running ./install.sh."
    PREREQ_FAILED=1
  else
    FOUND_VER="not found"
    if [[ -n "$PATH_PY" ]]; then
      FOUND_VER="$("$PATH_PY" -V 2>&1 || echo "older python3")"
    fi
    fail "Python 3.11+ required ($FOUND_VER)"
    fix "brew install python   (or install from https://www.python.org/downloads/macos/)"
    PREREQ_FAILED=1
  fi
fi

# 1c. Xcode Command Line Tools (clang for Fleetd.app, Swift 6+ for bundled Vault)
HAVE_CLANG=0
if xcrun --find clang >/dev/null 2>&1 && xcrun --sdk macosx --show-sdk-path >/dev/null 2>&1; then
  HAVE_CLANG=1
  ok "Xcode Command Line Tools (clang)"
else
  fail "Xcode Command Line Tools required to build Fleetd.app"
  fix "xcode-select --install"
  PREREQ_FAILED=1
fi

HAVE_VAULT_SRC=0
[[ -d "$REPO_ROOT/vault" && -f "$REPO_ROOT/vault/Package.swift" ]] && HAVE_VAULT_SRC=1

CAN_INSTALL_VAULT=0
VAULT_SKIP_REASON=""
if [[ "$NO_VAULT" -eq 1 ]]; then
  VAULT_SKIP_REASON="--no-vault"
  skip "Swift — skipped (--no-vault)"
elif [[ "$HAVE_VAULT_SRC" -eq 0 ]]; then
  VAULT_SKIP_REASON="vault/ not present in this checkout"
  skip "Swift — not needed (vault/ not present in this checkout)"
else
  SWIFT_VER_LINE="$(swift --version 2>/dev/null | head -n 1 || true)"
  SWIFT_MAJOR=""
  if [[ "$SWIFT_VER_LINE" =~ Apple\ Swift\ version\ ([0-9]+)\. || "$SWIFT_VER_LINE" =~ Swift\ version\ ([0-9]+)\. ]]; then
    SWIFT_MAJOR="${BASH_REMATCH[1]}"
  fi
  if [[ -n "$SWIFT_MAJOR" && "$SWIFT_MAJOR" -ge 6 ]]; then
    CAN_INSTALL_VAULT=1
    SWIFT_SHORT="$(printf '%s' "$SWIFT_VER_LINE" | sed -E 's/.*version ([0-9]+\.[0-9]+(\.[0-9]+)?).*/\1/')"
    ok "Swift $SWIFT_SHORT (for bundled Vault)"
  else
    VAULT_SKIP_REASON="Swift 6+ not found"
    warn "Swift 6+ not found — Vault will be skipped (Fleet installs cleanly without it)"
    fix "xcode-select --install   (then re-run ./install.sh to add Vault)"
  fi
fi

# 1d. Agent CLIs (at least one of claude / codex / agy; others optional)
FOUND_CLIS=""
MISSING_CLIS=""
for cli_name in claude codex agy; do
  if find_cli_bin "$cli_name" >/dev/null 2>&1; then
    if [[ -n "$FOUND_CLIS" ]]; then FOUND_CLIS="$FOUND_CLIS, $cli_name"; else FOUND_CLIS="$cli_name"; fi
  else
    if [[ -n "$MISSING_CLIS" ]]; then MISSING_CLIS="$MISSING_CLIS, $cli_name"; else MISSING_CLIS="$cli_name"; fi
  fi
done

if [[ -n "$FOUND_CLIS" ]]; then
  if [[ -n "$MISSING_CLIS" ]]; then
    ok "Agent CLIs: $FOUND_CLIS (optional: $MISSING_CLIS)"
  else
    ok "Agent CLIs: $FOUND_CLIS"
  fi
else
  warn "No agent CLI installed yet (claude, codex, or agy)"
  fix "Install Claude Code (https://docs.anthropic.com/en/docs/claude-code), Codex (npm i -g @openai/codex), or agy — then re-run ./install.sh."
fi

# 1e. Tailscale (optional — needed only for iPhone access)
TAILSCALE_BIN=""
if [[ -x "/Applications/Tailscale.app/Contents/MacOS/Tailscale" ]]; then
  TAILSCALE_BIN="/Applications/Tailscale.app/Contents/MacOS/Tailscale"
elif command -v tailscale >/dev/null 2>&1; then
  TAILSCALE_BIN="$(command -v tailscale)"
fi

if [[ -n "$TAILSCALE_BIN" ]]; then
  ok "Tailscale installed (for iPhone access)"
else
  skip "Tailscale not installed (optional — needed only for iPhone access)"
  fix "brew install --cask tailscale   (or https://tailscale.com/download/mac)"
fi

if [[ "$PREREQ_FAILED" -ne 0 ]]; then
  echo
  fail "Install stopped: fix the required item(s) above and re-run ./install.sh."
  exit 1
fi

# ---------------------------------------------------------------------------
# Idempotency check helpers (read-only; used by both --dry-run and real run)
# ---------------------------------------------------------------------------
is_accounts_init_done() {
  "$PY_BIN" - "$REPO_ROOT" "$STATE_DIR" <<'PY'
import json, os, pathlib, sys
repo = pathlib.Path(sys.argv[1]).resolve()
state = pathlib.Path(sys.argv[2]).expanduser()
home = pathlib.Path.home()

link = home / ".local" / "bin" / "fleet"
expected_target = str(repo / "bin" / "fleet")
if not (link.is_symlink() and os.readlink(link) == expected_target):
    raise SystemExit(1)
if not (state / "accounts.json").is_file():
    raise SystemExit(1)

claude_json = home / ".claude.json"
if not claude_json.is_file():
    raise SystemExit(1)
try:
    cj = json.loads(claude_json.read_text(encoding="utf-8"))
    py_path = cj.get("mcpServers", {}).get("ip-fleet", {}).get("env", {}).get("PYTHONPATH", "")
    if pathlib.Path(py_path).resolve() != repo:
        raise SystemExit(1)
except Exception:
    raise SystemExit(1)

codex_dir = home / ".codex"
if codex_dir.is_dir():
    toml_path = codex_dir / "config.toml"
    if not toml_path.is_file():
        raise SystemExit(1)
    txt = toml_path.read_text(encoding="utf-8", errors="replace")
    if "[mcp_servers.ip_fleet]" not in txt or str(repo) not in txt:
        raise SystemExit(1)
PY
}

is_fleetd_app_done() {
  local app="$HOME/Applications/Fleetd.app"
  local sha1_file="$SIGN_DIR/fleetd-codesign.sha1"
  [[ -x "$app/Contents/MacOS/Fleetd" && -f "$app/Contents/Info.plist" ]] || return 1
  [[ -f "$SIGN_DIR/fleetd-codesign.keychain-db" && -f "$SIGN_DIR/keychain.pass" && -f "$sha1_file" ]] || return 1
  codesign --verify --deep --strict "$app" >/dev/null 2>&1 || return 1
  local want_commit cur_commit want_sha1 dr_line
  want_commit="$(git -C "$REPO_ROOT" rev-parse --short=7 HEAD 2>/dev/null || echo unknown)"
  cur_commit="$("$PY_BIN" - "$app/Contents/Info.plist" <<'PY' 2>/dev/null || true
import plistlib, sys
with open(sys.argv[1], "rb") as f:
    print(plistlib.load(f).get("FleetCommit", ""))
PY
)"
  [[ "$cur_commit" == "$want_commit" ]] || return 1
  want_sha1="$(tr -d '[:space:]' < "$sha1_file" | tr '[:upper:]' '[:lower:]')"
  dr_line="$(codesign -d -r - "$app" 2>&1 | grep '^designated =>' || true)"
  [[ "$dr_line" == *"certificate root = H\"${want_sha1}\""* ]] || return 1
  return 0
}

http_health_ok() {
  "$PY_BIN" - "$1" <<'PY' >/dev/null 2>&1
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=1.5) as r:
    raise SystemExit(0 if r.status == 200 else 1)
PY
}

tcp_port_open() {
  "$PY_BIN" - "$1" "$2" <<'PY' >/dev/null 2>&1
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.0):
    pass
PY
}

plist_matches_cmd() {
  local dst="$1"
  shift
  [[ -f "$dst" ]] || return 1
  local expected
  expected="$("$@" 2>/dev/null)" || return 1
  "$PY_BIN" - "$dst" "$expected" <<'PY' >/dev/null 2>&1
import plistlib, sys
with open(sys.argv[1], "rb") as f:
    cur = plistlib.load(f)
want = plistlib.loads(sys.argv[2].encode("utf-8"))
raise SystemExit(0 if cur == want else 1)
PY
}

seatd_ready_ok() {
  FLEET_STATE_DIR="$STATE_DIR" "$PY_BIN" - "$REPO_ROOT" <<'PY' >/dev/null 2>&1
import sys
sys.path.insert(0, sys.argv[1])
from fleetd.seatd import check_seat_keeper_status
st = check_seat_keeper_status()
raise SystemExit(0 if st.get("ok") else 1)
PY
}

is_seatd_running() {
  local label="com.imaginativeprompting.fleet-seats"
  local out
  out="$(fleet_launchctl_job print "$label" 2>/dev/null || true)"
  if printf '%s\n' "$out" | grep -Eq '^[[:space:]]*pid = [0-9]+'; then
    return 0
  fi
  return 1
}

is_seatd_agent_done() {
  local label="com.imaginativeprompting.fleet-seats"
  local plist="$HOME/Library/LaunchAgents/${label}.plist"
  plist_matches_cmd "$plist" "$PY_BIN" "$REPO_ROOT/tools/launchd/install-seatd.py" || return 1
  fleet_launchctl_job print "$label" >/dev/null 2>&1 || return 1
  seatd_ready_ok || return 1
  return 0
}

is_fleetd_agent_done() {
  local label="com.imaginativeprompting.fleetd"
  local plist="$HOME/Library/LaunchAgents/${label}.plist"
  plist_matches_cmd "$plist" "$PY_BIN" "$REPO_ROOT/tools/launchd/install-fleetd.py" --port "$FLEET_PORT" || return 1
  fleet_launchctl_job print "$label" >/dev/null 2>&1 || return 1
  http_health_ok "http://127.0.0.1:${FLEET_PORT}/health" || return 1
  return 0
}

is_onetap_agent_done() {
  local label="com.imaginativeprompting.fleet-one-tap"
  local plist="$HOME/Library/LaunchAgents/${label}.plist"
  plist_matches_cmd "$plist" "$PY_BIN" "$REPO_ROOT/tools/launchd/install-one-tap.py" || return 1
  fleet_launchctl_job print "$label" >/dev/null 2>&1 || return 1
  tcp_port_open "127.0.0.1" "$TAP_PORT" || return 1
  return 0
}

is_vault_done() {
  local label="com.imaginative-prompting.vault"
  local app="$HOME/Applications/Vault.app"
  local link="$HOME/.local/bin/vault"
  [[ -x "$app/Contents/Helpers/vault" ]] || return 1
  [[ -L "$link" && "$(readlink "$link")" == "$app/Contents/Helpers/vault" ]] || return 1
  fleet_launchctl_job print "$label" >/dev/null 2>&1 || return 1
  "$link" status >/dev/null 2>&1 || return 1
  return 0
}

# Read FLEETD_CHDIR / PYTHONPATH recorded in an existing LaunchAgent plist.
plist_checkout_dir() {
  local plist="$1"
  [[ -f "$plist" ]] || return 1
  "$PY_BIN" - "$plist" <<'PY' 2>/dev/null
import os, plistlib, sys
with open(sys.argv[1], "rb") as f:
    d = plistlib.load(f)
env = d.get("EnvironmentVariables") or {}
raw = env.get("FLEETD_CHDIR") or env.get("PYTHONPATH") or ""
if raw:
    print(os.path.realpath(raw))
PY
}

port_listener_info() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    local info
    info="$(lsof -nP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | awk 'NR==2 {print $1 " (pid " $2 ")"}')"
    if [[ -n "$info" ]]; then
      printf '%s' "$info"
      return 0
    fi
  fi
  printf 'another process'
}

# Preflight conflict check (NO SILENT TAKEOVER):
# Runs BEFORE any setup step modifies disk or launchd. If another checkout owns Fleet's CLI,
# Fleetd.app, or LaunchAgents, or a foreign process already answers :7399/:7401, print what was
# found and where, change NOTHING, and exit non-zero (unless --reinstall explicitly takes over
# another Fleet checkout).
check_existing_install_conflicts() {
  local conflicts=0
  local need_reinstall_hint=0
  local repo_real
  repo_real="$(canon_dir "$REPO_ROOT")"

  # 1. Existing ~/.local/bin/fleet pointing to another checkout or another program
  local fleet_link="$HOME/.local/bin/fleet"
  local want_bin="$repo_real/bin/fleet"
  if [[ -L "$fleet_link" ]]; then
    local cur_target cur_real
    cur_target="$(readlink "$fleet_link")"
    cur_real="$(canon_dir "$(dirname "$cur_target")")/$(basename "$cur_target")"
    if [[ "$cur_real" != "$want_bin" && "$REINSTALL" -ne 1 ]]; then
      fail "Existing CLI symlink at $fleet_link points to $cur_target (not $want_bin)"
      conflicts=1
      need_reinstall_hint=1
    fi
  elif [[ -e "$fleet_link" && "$REINSTALL" -ne 1 ]]; then
    fail "Existing non-symlink file at $fleet_link (expected symlink to $want_bin)"
    conflicts=1
    need_reinstall_hint=1
  fi

  # 2. Existing ~/Applications/Fleetd.app not matching this checkout/cert
  local app="$HOME/Applications/Fleetd.app"
  if [[ -e "$app" ]] && ! is_fleetd_app_done && [[ "$REINSTALL" -ne 1 ]]; then
    local cur_commit sig_info
    cur_commit="$("$PY_BIN" - "$app/Contents/Info.plist" <<'PY' 2>/dev/null || true
import plistlib, sys
try:
    with open(sys.argv[1], "rb") as f:
        print(plistlib.load(f).get("FleetCommit", "unknown"))
except Exception:
    print("unknown")
PY
)"
    sig_info="$(codesign -dvvv "$app" 2>&1 | grep -E '^(Authority|Signature)=' | head -n 1 || true)"
    fail "Existing $app (commit=${cur_commit:-unknown}${sig_info:+, $sig_info}) does not match this checkout"
    conflicts=1
    need_reinstall_hint=1
  fi

  # 3. Existing com.imaginativeprompting.fleet-seats LaunchAgent (permanent seat keeper)
  local seatd_label="com.imaginativeprompting.fleet-seats"
  local seatd_plist="$HOME/Library/LaunchAgents/${seatd_label}.plist"
  if [[ -f "$seatd_plist" ]]; then
    local seatd_dir
    seatd_dir="$(plist_checkout_dir "$seatd_plist" || true)"
    if [[ -n "$seatd_dir" && "$seatd_dir" != "$repo_real" ]]; then
      if is_seatd_running; then
        fail "Seat keeper $seatd_label is currently running for another checkout: $seatd_dir ($seatd_plist)"
        fix "install.sh never restarts a running seat keeper (would orphan headless seats). Park seats per docs/seat-keeper.md and stop $seatd_label first."
        conflicts=1
      elif [[ "$REINSTALL" -ne 1 ]]; then
        fail "Existing LaunchAgent $seatd_label points to another checkout: $seatd_dir ($seatd_plist)"
        conflicts=1
        need_reinstall_hint=1
      fi
    elif ! plist_matches_cmd "$seatd_plist" "$PY_BIN" "$REPO_ROOT/tools/launchd/install-seatd.py"; then
      if is_seatd_running; then
        fail "Seat keeper $seatd_label is currently running with a different configuration ($seatd_plist)"
        fix "install.sh never restarts a running seat keeper (would orphan headless seats). Park seats per docs/seat-keeper.md before updating $seatd_label."
        conflicts=1
      elif [[ "$REINSTALL" -ne 1 ]]; then
        fail "Existing LaunchAgent $seatd_label differs from this checkout's configuration ($seatd_plist)"
        conflicts=1
        need_reinstall_hint=1
      fi
    fi
  fi

  # 4. Existing com.imaginativeprompting.fleetd LaunchAgent pointing to another checkout
  local fd_label="com.imaginativeprompting.fleetd"
  local fd_plist="$HOME/Library/LaunchAgents/${fd_label}.plist"
  local fd_other_checkout=0
  if [[ -f "$fd_plist" ]]; then
    local fd_dir
    fd_dir="$(plist_checkout_dir "$fd_plist" || true)"
    if [[ -n "$fd_dir" && "$fd_dir" != "$repo_real" ]]; then
      fd_other_checkout=1
      if [[ "$REINSTALL" -ne 1 ]]; then
        fail "Existing LaunchAgent $fd_label points to another checkout: $fd_dir ($fd_plist)"
        conflicts=1
        need_reinstall_hint=1
      fi
    elif ! plist_matches_cmd "$fd_plist" "$PY_BIN" "$REPO_ROOT/tools/launchd/install-fleetd.py" --port "$FLEET_PORT"; then
      if [[ "$REINSTALL" -ne 1 ]]; then
        fail "Existing LaunchAgent $fd_label differs from this checkout's configuration ($fd_plist)"
        conflicts=1
        need_reinstall_hint=1
      fi
    fi
  fi

  # 4. Existing com.imaginativeprompting.fleet-one-tap LaunchAgent pointing to another checkout
  local tap_label="com.imaginativeprompting.fleet-one-tap"
  local tap_plist="$HOME/Library/LaunchAgents/${tap_label}.plist"
  local tap_other_checkout=0
  if [[ -f "$tap_plist" ]]; then
    local tap_dir
    tap_dir="$(plist_checkout_dir "$tap_plist" || true)"
    if [[ -n "$tap_dir" && "$tap_dir" != "$repo_real" ]]; then
      tap_other_checkout=1
      if [[ "$REINSTALL" -ne 1 ]]; then
        fail "Existing LaunchAgent $tap_label points to another checkout: $tap_dir ($tap_plist)"
        conflicts=1
        need_reinstall_hint=1
      fi
    elif ! plist_matches_cmd "$tap_plist" "$PY_BIN" "$REPO_ROOT/tools/launchd/install-one-tap.py"; then
      if [[ "$REINSTALL" -ne 1 ]]; then
        fail "Existing LaunchAgent $tap_label differs from this checkout's configuration ($tap_plist)"
        conflicts=1
        need_reinstall_hint=1
      fi
    fi
  fi

  # 5. Foreign listener already answering :7399
  if tcp_port_open "127.0.0.1" "$FLEET_PORT" && ! is_fleetd_agent_done; then
    local fd_loaded=0
    fleet_launchctl_job print "$fd_label" >/dev/null 2>&1 && fd_loaded=1
    if [[ "$fd_loaded" -eq 1 && "$REINSTALL" -eq 1 ]]; then
      : # --reinstall will cleanly bootout & replace com.imaginativeprompting.fleetd
    else
      local who
      who="$(port_listener_info "$FLEET_PORT")"
      if [[ "$fd_loaded" -eq 1 && "$fd_other_checkout" -eq 1 ]]; then
        fail "127.0.0.1:${FLEET_PORT} is already served by $fd_label ($who)"
        need_reinstall_hint=1
      else
        fail "127.0.0.1:${FLEET_PORT} is already in use by $who (not this checkout's $fd_label)"
        fix "Stop the process on port ${FLEET_PORT}, or choose another port with FLEET_PORT=<port> ./install.sh."
      fi
      conflicts=1
    fi
  fi

  # 6. Foreign listener already answering :7401
  if tcp_port_open "127.0.0.1" "$TAP_PORT" && ! is_onetap_agent_done; then
    local tap_loaded=0
    fleet_launchctl_job print "$tap_label" >/dev/null 2>&1 && tap_loaded=1
    if [[ "$tap_loaded" -eq 1 && "$REINSTALL" -eq 1 ]]; then
      : # --reinstall will cleanly bootout & replace com.imaginativeprompting.fleet-one-tap
    else
      local who_tap
      who_tap="$(port_listener_info "$TAP_PORT")"
      if [[ "$tap_loaded" -eq 1 && "$tap_other_checkout" -eq 1 ]]; then
        fail "127.0.0.1:${TAP_PORT} is already served by $tap_label ($who_tap)"
        need_reinstall_hint=1
      else
        fail "127.0.0.1:${TAP_PORT} is already in use by $who_tap (not this checkout's $tap_label)"
        fix "Stop the process on port ${TAP_PORT} before installing One Tap."
      fi
      conflicts=1
    fi
  fi

  if [[ "$conflicts" -ne 0 ]]; then
    if [[ "$need_reinstall_hint" -eq 1 ]]; then
      fix "Nothing was changed. Re-run with ./install.sh --reinstall to take over and point Fleet at $REPO_ROOT."
    fi
    exit 1
  fi
}

check_existing_install_conflicts

# ---------------------------------------------------------------------------
# 2. Setup
# ---------------------------------------------------------------------------
if [[ "$DRY_RUN" -eq 1 ]]; then
  hdr "2. Plan (dry-run — no changes will be made)"
else
  hdr "2. Setup"
fi

# Step 2.1: fleet accounts init
if is_accounts_init_done; then
  ok "Fleet CLI, state & MCP — already set up"
elif [[ "$DRY_RUN" -eq 1 ]]; then
  skip "Fleet CLI, state & MCP — would run: ./bin/fleet accounts init"
else
  run_quiet "Fleet accounts init" "$PY_BIN" "$REPO_ROOT/bin/fleet" accounts init
  ok "Fleet CLI, state & MCP — initialized ($STATE_DIR, ~/.local/bin/fleet)"
fi

# Step 2.2: Fleetd.app (signing identity + Mach-O supervisor bundle)
if is_fleetd_app_done; then
  ok "Fleetd.app — already set up (~/Applications/Fleetd.app)"
elif [[ "$DRY_RUN" -eq 1 ]]; then
  skip "Fleetd.app — would ensure signing identity, build, sign, and install ~/Applications/Fleetd.app"
else
  run_quiet "Fleetd signing identity" "$REPO_ROOT/tools/launchd/ensure-fleetd-signing-identity.sh"
  if [[ -e "$HOME/Applications/Fleetd.app" ]]; then
    run_quiet "Build & upgrade Fleetd.app" run_with_signing_keychain "$REPO_ROOT/tools/launchd/build-fleetd-app.sh" --install --force
  else
    run_quiet "Build & install Fleetd.app" run_with_signing_keychain "$REPO_ROOT/tools/launchd/build-fleetd-app.sh" --install
  fi
  ok "Fleetd.app — built, signed, and installed (~/Applications/Fleetd.app)"
fi

# Step 2.3: Seat keeper LaunchAgent (com.imaginativeprompting.fleet-seats — started BEFORE fleetd; never restarted if running)
if is_seatd_agent_done; then
  ok "Seat keeper (LaunchAgent) — already set up (com.imaginativeprompting.fleet-seats)"
elif [[ "$DRY_RUN" -eq 1 ]]; then
  skip "Seat keeper (LaunchAgent) — would install & start com.imaginativeprompting.fleet-seats"
elif is_seatd_running; then
  fail "Seat keeper (com.imaginativeprompting.fleet-seats) is already running and cannot be restarted automatically"
  fix "Restarting a running seat keeper orphans headless seats. Park seats per docs/seat-keeper.md and run: python3 tools/launchd/install-seatd.py --install --force-restart"
  exit 1
else
  run_quiet "Install Seat keeper LaunchAgent" "$PY_BIN" "$REPO_ROOT/tools/launchd/install-seatd.py" --install
  SEATD_UP=0
  for _ in $(seq 1 60); do
    if seatd_ready_ok; then
      SEATD_UP=1
      break
    fi
    sleep 0.25
  done
  if [[ "$SEATD_UP" -ne 1 ]]; then
    fail "Seat keeper (com.imaginativeprompting.fleet-seats) did not become ready within 15s"
    fix "Inspect $STATE_DIR/logs/fleet-seats.err.log"
    exit 1
  fi
  ok "Seat keeper (LaunchAgent) — running (com.imaginativeprompting.fleet-seats)"
fi

# Step 2.4: Fleetd LaunchAgent (com.imaginativeprompting.fleetd)
if is_fleetd_agent_done; then
  ok "Fleet daemon (LaunchAgent) — already set up (http://127.0.0.1:${FLEET_PORT})"
elif [[ "$DRY_RUN" -eq 1 ]]; then
  skip "Fleet daemon (LaunchAgent) — would install & start com.imaginativeprompting.fleetd on 127.0.0.1:${FLEET_PORT}"
else
  run_quiet "Install Fleet daemon LaunchAgent" "$PY_BIN" "$REPO_ROOT/tools/launchd/install-fleetd.py" --port "$FLEET_PORT" --install
  FLEETD_UP=0
  for _ in $(seq 1 60); do
    if http_health_ok "http://127.0.0.1:${FLEET_PORT}/health"; then
      FLEETD_UP=1
      break
    fi
    sleep 0.25
  done
  if [[ "$FLEETD_UP" -ne 1 ]]; then
    fail "Fleet daemon did not answer on http://127.0.0.1:${FLEET_PORT}/health within 15s"
    fix "Inspect $STATE_DIR/logs/fleetd.err.log"
    exit 1
  fi
  ok "Fleet daemon (LaunchAgent) — running on http://127.0.0.1:${FLEET_PORT}"
fi

# Step 2.4: One Tap LaunchAgent (com.imaginativeprompting.fleet-one-tap, loopback relay)
if is_onetap_agent_done; then
  ok "One Tap relay (LaunchAgent) — already set up (127.0.0.1:${TAP_PORT})"
elif [[ "$DRY_RUN" -eq 1 ]]; then
  skip "One Tap relay (LaunchAgent) — would install & start com.imaginativeprompting.fleet-one-tap on 127.0.0.1:${TAP_PORT}"
else
  TAP_LABEL="com.imaginativeprompting.fleet-one-tap"
  TAP_PLIST="$HOME/Library/LaunchAgents/${TAP_LABEL}.plist"
  mkdir -p "$HOME/Library/LaunchAgents" "$STATE_DIR/logs"
  "$PY_BIN" "$REPO_ROOT/tools/launchd/install-one-tap.py" > "${TAP_PLIST}.tmp.$$"
  if ! plutil -lint "${TAP_PLIST}.tmp.$$" >/dev/null 2>&1; then
    rm -f "${TAP_PLIST}.tmp.$$"
    fail "Generated One Tap LaunchAgent plist failed plutil -lint"
    exit 1
  fi
  chmod 644 "${TAP_PLIST}.tmp.$$"
  mv "${TAP_PLIST}.tmp.$$" "$TAP_PLIST"
  fleet_launchctl_job bootout "$TAP_LABEL" >/dev/null 2>&1 || true
  run_quiet "Start One Tap LaunchAgent" fleet_launchctl_job bootstrap "$TAP_LABEL" "$TAP_PLIST"
  TAP_UP=0
  for _ in $(seq 1 40); do
    if tcp_port_open "127.0.0.1" "$TAP_PORT"; then
      TAP_UP=1
      break
    fi
    sleep 0.25
  done
  if [[ "$TAP_UP" -ne 1 ]]; then
    fail "One Tap relay did not start on 127.0.0.1:${TAP_PORT} within 10s"
    fix "Inspect $STATE_DIR/logs/one-tap.err.log"
    exit 1
  fi
  ok "One Tap relay (LaunchAgent) — running on 127.0.0.1:${TAP_PORT}"
fi

# Step 2.5: Bundled Vault (optional; skipped if --no-vault, vault/ absent, or Swift 6 missing)
VAULT_INSTALLED=0
if [[ "$CAN_INSTALL_VAULT" -eq 0 ]]; then
  skip "Vault — skipped ($VAULT_SKIP_REASON)"
elif is_vault_done; then
  VAULT_INSTALLED=1
  ok "Vault — already set up (~/Applications/Vault.app, ~/.local/bin/vault)"
elif [[ "$DRY_RUN" -eq 1 ]]; then
  skip "Vault — would run vault/scripts/build.sh and vault/scripts/install.sh"
else
  run_quiet "Build Vault.app" "$REPO_ROOT/vault/scripts/build.sh"
  run_quiet "Install Vault.app & LaunchAgent" "$REPO_ROOT/vault/scripts/install.sh"
  VAULT_INSTALLED=1
  ok "Vault — built and installed (~/Applications/Vault.app, ~/.local/bin/vault)"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo
  ok "Dry run complete — nothing was modified."
  exit 0
fi

# ---------------------------------------------------------------------------
# 3. Readiness checks
# ---------------------------------------------------------------------------
hdr "3. Readiness"
READY_FAILED=0

if seatd_ready_ok; then
  ok "Seat keeper — responding (com.imaginativeprompting.fleet-seats)"
else
  fail "Seat keeper — not responding (com.imaginativeprompting.fleet-seats)"
  READY_FAILED=1
fi

if http_health_ok "http://127.0.0.1:${FLEET_PORT}/health"; then
  ok "Fleet daemon — http://127.0.0.1:${FLEET_PORT}/health (200 OK)"
else
  fail "Fleet daemon — not responding on 127.0.0.1:${FLEET_PORT}"
  READY_FAILED=1
fi

if tcp_port_open "127.0.0.1" "$TAP_PORT"; then
  ok "One Tap relay — 127.0.0.1:${TAP_PORT} listening"
else
  fail "One Tap relay — not listening on 127.0.0.1:${TAP_PORT}"
  READY_FAILED=1
fi

if [[ -x "$HOME/.local/bin/fleet" ]]; then
  case ":${PATH}:" in
    *":$HOME/.local/bin:"*)
      ok "Fleet CLI — ~/.local/bin/fleet (on PATH)"
      ;;
    *)
      ok "Fleet CLI — ~/.local/bin/fleet installed"
      warn "~/.local/bin is not on PATH yet"
      fix 'echo '\''export PATH="$HOME/.local/bin:$PATH"'\'' >> ~/.zshrc && source ~/.zshrc'
      ;;
  esac
else
  fail "Fleet CLI — ~/.local/bin/fleet missing"
  READY_FAILED=1
fi

if [[ "$VAULT_INSTALLED" -eq 1 ]]; then
  if "$HOME/.local/bin/vault" status >/dev/null 2>&1; then
    ok "Vault — responding (~/.local/bin/vault status)"
  else
    fail "Vault — installed but not responding to \`vault status\`"
    READY_FAILED=1
  fi
fi

# Run `fleet doctor --json` and report readiness neutrally unless all checks pass
NEED_ACCOUNT_LOGIN=0
PRIMARY_LOGIN_ACCT=""
DOC_JSON="$("$PY_BIN" "$REPO_ROOT/bin/fleet" doctor --port "$FLEET_PORT" --json 2>/dev/null || true)"
if [[ -n "$DOC_JSON" ]]; then
  DOC_SUMMARY="$("$PY_BIN" - "$DOC_JSON" "$FOUND_CLIS" <<'PY'
import json, sys
raw, found_clis = sys.argv[1], sys.argv[2]
try:
    data = json.loads(raw)
except Exception:
    sys.exit(0)
checks = data.get("checks") or []
if not checks:
    sys.exit(0)

ok_names = [c["name"] for c in checks if c.get("ok")]
acct_checks = [
    c for c in checks
    if str(c.get("name", "")).startswith("Account ") and str(c.get("name", "")) != "Account identity"
]
signed_in = [c for c in acct_checks if c.get("ok")]
need_login = bool(acct_checks) and len(signed_in) == 0

primary_acct = ""
if need_login:
    found_list = [x.strip() for x in found_clis.split(",") if x.strip()]
    cli_to_acct = {"claude": "claude-1", "codex": "codex", "agy": "agy"}
    acct_ids = [str(c["name"])[len("Account "):].strip() for c in acct_checks]
    for cli in found_list:
        cand = cli_to_acct.get(cli, "")
        if cand in acct_ids:
            primary_acct = cand
            break
        for aid in acct_ids:
            if aid == cli or aid.startswith(f"{cli}-"):
                primary_acct = aid
                break
        if primary_acct:
            break
    if not primary_acct and acct_ids:
        primary_acct = acct_ids[0]

required_name = f"Account {primary_acct}" if primary_acct else ""
# Items already covered on screen (Readiness / Next steps) never belong under "Optional, not set up".
covered_elsewhere = {
    "Tailscale IPv4",
    "fleetd HTTP (:7399)",
    "Seat keeper (fleet-seats)",
}
if required_name:
    covered_elsewhere.add(required_name)

disk_warn = ""
pins_warn = ""
acct_id_warn = ""
opt_warns = []
for c in checks:
    if c.get("ok"):
        continue
    name = str(c.get("name", ""))
    if name in covered_elsewhere:
        continue
    if name == "Disk free space":
        detail = str(c.get("detail") or "").strip()
        disk_warn = f"Disk: {detail}; Fleet wants 40 GB" if detail else "Disk: low free space; Fleet wants 40 GB"
        continue
    if name == "Program pins":
        detail = str(c.get("detail") or "").strip()
        pins_warn = f"Program pins: {detail}" if detail else "Program pins: not ready"
        continue
    if name == "Account identity":
        detail = str(c.get("detail") or "").strip()
        acct_id_warn = f"Account identity: {detail}" if detail else "Account identity: duplicate account detected"
        continue
    opt_warns.append(name)

print(f"OK={len(ok_names)}")
print(f"TOTAL={len(checks)}")
print(f"NEED_LOGIN={1 if need_login else 0}")
print(f"PRIMARY_ACCT={primary_acct}")
print(f"DISK_WARN={disk_warn}")
print(f"PINS_WARN={pins_warn}")
print(f"ACCT_ID_WARN={acct_id_warn}")
print(f"OPT_COUNT={len(opt_warns)}")
print(f"OPT_LIST={', '.join(opt_warns)}")
PY
)"
  DOC_OK=0
  DOC_TOTAL=0
  DOC_DISK_WARN=""
  DOC_PINS_WARN=""
  DOC_ACCT_ID_WARN=""
  DOC_OPT_COUNT=0
  DOC_OPT_LIST=""
  while IFS='=' read -r k v; do
    case "$k" in
      OK)           DOC_OK="$v" ;;
      TOTAL)        DOC_TOTAL="$v" ;;
      NEED_LOGIN)   NEED_ACCOUNT_LOGIN="$v" ;;
      PRIMARY_ACCT) PRIMARY_LOGIN_ACCT="$v" ;;
      DISK_WARN)    DOC_DISK_WARN="$v" ;;
      PINS_WARN)    DOC_PINS_WARN="$v" ;;
      ACCT_ID_WARN) DOC_ACCT_ID_WARN="$v" ;;
      OPT_COUNT)    DOC_OPT_COUNT="$v" ;;
      OPT_LIST)     DOC_OPT_LIST="$v" ;;
    esac
  done <<< "$DOC_SUMMARY"

  if [[ "$DOC_TOTAL" -gt 0 ]]; then
    if [[ "$DOC_OK" -eq "$DOC_TOTAL" ]]; then
      ok "fleet doctor: all ${DOC_TOTAL} ready"
    else
      if [[ -n "$DOC_DISK_WARN" ]]; then
        skip "$DOC_DISK_WARN"
      fi
      if [[ -n "$DOC_PINS_WARN" ]]; then
        skip "$DOC_PINS_WARN"
      fi
      if [[ -n "$DOC_ACCT_ID_WARN" ]]; then
        skip "$DOC_ACCT_ID_WARN"
      fi
      if [[ "$DOC_OPT_COUNT" -gt 0 ]]; then
        skip "Optional, not set up (${DOC_OPT_COUNT}): ${DOC_OPT_LIST}"
      fi
    fi
  fi
fi

if [[ "$READY_FAILED" -ne 0 ]]; then
  echo
  fail "Some readiness checks failed. Run \`fleet doctor\` for full details."
  exit 1
fi

# ---------------------------------------------------------------------------
# 4. Next steps
# ---------------------------------------------------------------------------
NEED_LOGIN_FLAG=0
if [[ "$NEED_ACCOUNT_LOGIN" -eq 1 && -n "$PRIMARY_LOGIN_ACCT" ]]; then
  NEED_LOGIN_FLAG=1
fi
LEFT_COUNT=$((1 + NEED_LOGIN_FLAG + VAULT_INSTALLED))

if [[ "$LEFT_COUNT" -eq 1 ]]; then
  hdr "One thing left: connect your iPhone"
  cat <<EOF
  Fleet Deck is live on this Mac at:
    http://127.0.0.1:${FLEET_PORT}

  To open it on your iPhone over private Tailscale HTTPS + Face ID:
    1. Sign in to Tailscale on this Mac and your iPhone (enable MagicDNS & HTTPS).
    2. Run:
         fleet devices trust-self
         fleet https setup
         fleet qr
    3. Scan the QR code in Safari, Add to Home Screen, and add a Face ID passkey
       in Settings → Face ID.

  macOS permissions:
    Add ~/Applications/Fleetd.app under System Settings → Privacy & Security → Full Disk Access
    (and allow Automation → iTerm if you use iTerm2 tabs).
EOF
else
  if [[ "$LEFT_COUNT" -eq 3 ]]; then
    hdr "Three things left"
  else
    hdr "Two things left"
  fi
  STEP_NUM=1
  if [[ "$NEED_LOGIN_FLAG" -eq 1 ]]; then
    printf '  %d. Sign in an agent account: fleet accounts login %s\n' "$STEP_NUM" "$PRIMARY_LOGIN_ACCT"
    STEP_NUM=$((STEP_NUM + 1))
  fi
  cat <<EOF
  ${STEP_NUM}. Connect your iPhone over private Tailscale HTTPS + Face ID:
     - Sign in to Tailscale on this Mac and your iPhone (enable MagicDNS & HTTPS).
     - Run:
         fleet devices trust-self
         fleet https setup
         fleet qr
     - Scan the QR code in Safari, Add to Home Screen, and add a Face ID passkey
       in Settings → Face ID.
EOF
  STEP_NUM=$((STEP_NUM + 1))
  if [[ "$VAULT_INSTALLED" -eq 1 ]]; then
    cat <<EOF
  ${STEP_NUM}. Approve Vault requests from your phone:
     - After adding your Face ID passkey, in Fleet Deck open Settings → Face ID → Trust for Vault.
     - Copy the line it shows, run it in Terminal on this Mac, and confirm with Touch ID
       or your Mac password. It looks like this:
         ~/.local/bin/vault passkey trust --from-fleet <ID> --rp-id <your Fleet Deck host name>
EOF
  fi
  cat <<EOF

  Fleet Deck is live on this Mac at:
    http://127.0.0.1:${FLEET_PORT}

  macOS permissions:
    Add ~/Applications/Fleetd.app under System Settings → Privacy & Security → Full Disk Access
    (and allow Automation → iTerm if you use iTerm2 tabs).
EOF
fi

if [[ "$VAULT_INSTALLED" -eq 1 ]]; then
  cat <<'EOF'

  Vault recovery:
    Open the Vault menu-bar icon → Recovery Kit… and save the recovery code off this Mac.
EOF
fi
