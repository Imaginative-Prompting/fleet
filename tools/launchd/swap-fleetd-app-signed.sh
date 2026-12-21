#!/bin/zsh
# swap-fleetd-app-signed.sh: atomic swap (and rollback) of staged signed Fleetd.app
# into ~/Applications/Fleetd.app for the macOS TCC sitting (docs/sitting-agent-mode.md).
#
# Modes:
#   (default)          Step 0 of the sitting: verify staged build/Fleetd.app, back up live
#                      ~/Applications/Fleetd.app, and swap on disk WITHOUT restarting fleetd.
#                      The already-running fleetd process keeps running undisturbed while
#                      you remove the old ad-hoc Full Disk Access entry (-) and re-add
#                      ~/Applications/Fleetd.app (+) to FDA, Screen Recording, and Accessibility.
#   --dry-run          Verify staged build/Fleetd.app and print planned actions without modifying
#                      ~/Applications/Fleetd.app or launchd.
#   --kickstart-only   Step 5 of the sitting: verify installed signed Fleetd.app, kickstart
#                      com.imaginativeprompting.fleetd, and wait for /api/state HTTP 200.
#   --rollback [path]  Restore the backed-up pre-signed Fleetd.app (latest in ~/.ip-fleet/backups
#                      unless path is given). Add --kickstart to also reload fleetd.
set -euo pipefail

here=${0:A:h}
. "$here/launchctl-safe.sh"
repo_root=${here:h:h}
staged_app="$repo_root/build/Fleetd.app"
install_app="$HOME/Applications/Fleetd.app"
backup_dir="$HOME/.ip-fleet/backups"
sign_dir="${FLEETD_SIGNING_DIR:-$HOME/.ip-fleet/signing}"
sha1_file="$sign_dir/fleetd-codesign.sha1"
label="com.imaginativeprompting.fleetd"
uid=$(id -u)

mode="swap"
do_kickstart=0
rollback_src=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)        mode="dry-run"; shift ;;
    --kickstart-only) mode="kickstart-only"; shift ;;
    --rollback)
      mode="rollback"
      shift
      if [[ $# -gt 0 && "$1" != --* ]]; then
        rollback_src="$1"
        shift
      fi
      ;;
    --kickstart)      do_kickstart=1; shift ;;
    --staged)         staged_app="$2"; shift 2 ;;
    *)
      echo "Usage: $0 [--dry-run | --kickstart-only | --rollback [backup.app] [--kickstart]] [--staged <Fleetd.app>]" >&2
      exit 2
      ;;
  esac
done

expected_sha1() {
  if [[ ! -f "$sha1_file" ]]; then
    echo "ERROR: missing $sha1_file — run ensure-fleetd-signing-identity.sh first." >&2
    exit 1
  fi
  local s
  s=$(tr -d '[:space:]' < "$sha1_file" | tr '[:upper:]' '[:lower:]')
  if [[ ! "$s" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: invalid SHA-1 in $sha1_file" >&2
    exit 1
  fi
  echo "$s"
}

verify_signed_bundle() {
  local app="$1"
  local cert_sha1="$2"
  if [[ ! -x "$app/Contents/MacOS/Fleetd" ]]; then
    echo "ERROR: missing executable $app/Contents/MacOS/Fleetd" >&2
    exit 1
  fi
  codesign --verify --deep --strict --verbose=1 "$app"
  local dr expected_dr
  dr=$(codesign -d -r - "$app" 2>&1 | grep '^designated =>' || true)
  expected_dr="designated => identifier \"com.imaginativeprompting.fleetd\" and certificate root = H\"${cert_sha1}\""
  if [[ "$dr" != "$expected_dr" ]]; then
    echo "ERROR: $app does not match expected cert-anchored designated requirement!" >&2
    echo "  got:      $dr" >&2
    echo "  expected: $expected_dr" >&2
    exit 1
  fi
  local smoke
  smoke=$("$app/Contents/MacOS/Fleetd" -c 'import sys; print("FLEETD_SMOKE_OK")')
  if [[ "$smoke" != "FLEETD_SMOKE_OK" ]]; then
    echo "ERROR: smoke test failed for $app (got: $smoke)" >&2
    exit 1
  fi
}

kickstart_and_wait() {
  echo "Kickstarting gui/$uid/$label ..."
  fleet_launchctl_job kickstart "$label"
  local ok=0 code="000"
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 0.5
    code=$(curl -sS -m 2 -o /dev/null -w "%{http_code}" http://127.0.0.1:7399/api/state || echo 000)
    if [[ "$code" == "200" ]]; then
      ok=1
      break
    fi
  done
  if [[ "$ok" -ne 1 ]]; then
    echo "ERROR: /api/state returned HTTP $code after kickstart!" >&2
    tail -n 20 "$HOME/.ip-fleet/logs/fleetd.err.log" >&2 || true
    exit 1
  fi
  echo "Kickstart OK: /api/state HTTP 200"
  ps -Ao pid,ppid,command | grep -E "Fleetd\.app|fleetd\.server" | grep -v grep || true
}

atomic_replace_app() {
  local src="$1"
  local dst="$2"
  mkdir -p "$(dirname "$dst")"
  local staging="$(dirname "$dst")/.Fleetd.app.staging.$$"
  local old_tmp="$(dirname "$dst")/.Fleetd.app.old.$$"
  rm -rf "$staging" "$old_tmp"
  ditto "$src" "$staging"
  if [[ -e "$dst" ]]; then
    mv "$dst" "$old_tmp"
    mv "$staging" "$dst"
    rm -rf "$old_tmp"
  else
    mv "$staging" "$dst"
  fi
}

if [[ "$mode" == "kickstart-only" ]]; then
  cert_sha1=$(expected_sha1)
  verify_signed_bundle "$install_app" "$cert_sha1"
  kickstart_and_wait
  exit 0
fi

if [[ "$mode" == "rollback" ]]; then
  if [[ -z "$rollback_src" ]]; then
    rollback_src=$(ls -1dt "$backup_dir"/Fleetd.app.pre-signed.* 2>/dev/null | head -n 1 || true)
  fi
  if [[ -z "$rollback_src" || ! -d "$rollback_src" ]]; then
    echo "ERROR: no pre-signed Fleetd.app backup found in $backup_dir" >&2
    exit 1
  fi
  codesign --verify --deep --strict "$rollback_src"
  atomic_replace_app "$rollback_src" "$install_app"
  codesign --verify --deep --strict "$install_app"
  echo "Rolled back $install_app from $rollback_src"
  codesign -d -r - "$install_app" 2>&1 | grep '^designated =>' || true
  if [[ "$do_kickstart" -eq 1 ]]; then
    kickstart_and_wait
  else
    echo "Note: fleetd was NOT kickstarted (pass --kickstart if you also want to reload it)."
  fi
  exit 0
fi

# Swap or dry-run
cert_sha1=$(expected_sha1)
verify_signed_bundle "$staged_app" "$cert_sha1"

if [[ "$mode" == "dry-run" ]]; then
  echo "DRY RUN OK:"
  echo "  staged:  $staged_app (verified, smoke-tested)"
  echo "  dr:      $(codesign -d -r - "$staged_app" 2>&1 | grep '^designated =>')"
  echo "  live:    $install_app (UNTOUCHED)"
  if [[ -d "$install_app" ]]; then
    echo "  live_dr: $(codesign -d -r - "$install_app" 2>&1 | grep -E '^(# )?designated =>' || true)"
  fi
  echo "  backup:  $backup_dir/Fleetd.app.pre-signed.<timestamp>"
  exit 0
fi

mkdir -p "$backup_dir"
if [[ -d "$install_app" ]]; then
  backup_path="$backup_dir/Fleetd.app.pre-signed.$(date +%Y%m%d-%H%M%S)"
  ditto "$install_app" "$backup_path"
  codesign --verify --deep --strict "$backup_path"
  echo "Backed up previous Fleetd.app -> $backup_path"
fi

atomic_replace_app "$staged_app" "$install_app"
verify_signed_bundle "$install_app" "$cert_sha1"

echo "Swapped signed Fleetd.app into $install_app (fleetd NOT restarted yet)."
echo "  $(codesign -d -r - "$install_app" 2>&1 | grep '^designated =>')"
echo "Next (steps 3-4): remove (-) old Fleetd from Full Disk Access, re-add (+)"
echo "  ~/Applications/Fleetd.app to FDA, Screen Recording, and Accessibility (click Later on Quit & Reopen)."
echo "Then (step 5): run $0 --kickstart-only"
