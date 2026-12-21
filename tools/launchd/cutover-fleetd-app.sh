#!/bin/zsh
# cutover-fleetd-app.sh: switch com.imaginativeprompting.fleetd to Fleetd.app (with Full Disk Access
# already granted to ~/Applications/Fleetd.app) and NumberOfFiles=8192.
#
# Run ONLY during an approved quiet window after adding ~/Applications/Fleetd.app
# to System Settings -> Privacy & Security -> Full Disk Access.
set -euo pipefail

here=${0:A:h}
. "$here/launchctl-safe.sh"
label=com.imaginativeprompting.fleetd
app="$HOME/Applications/Fleetd.app"
dst_plist="$HOME/Library/LaunchAgents/$label.plist"
backup_plist="$HOME/.ip-fleet/backups/$label.plist.pre-fleetd-app.$(date +%Y%m%d-%H%M%S)"
uid=$(id -u)

if [[ ! -x "$app/Contents/MacOS/Fleetd" ]]; then
  echo "Missing $app — run tools/launchd/build-fleetd-app.sh --install first." >&2
  exit 1
fi
codesign --verify --deep --strict "$app"

tmp_plist=$(mktemp)
trap 'rm -f "$tmp_plist"' EXIT
python3 "$here/install-fleetd.py" --out "$tmp_plist"
plutil -lint "$tmp_plist" >/dev/null

mkdir -p "$HOME/.ip-fleet/backups" "$HOME/.ip-fleet/logs" "$HOME/Library/LaunchAgents"
if [[ -f "$dst_plist" ]]; then
  cp -p "$dst_plist" "$backup_plist"
  echo "Backed up previous plist -> $backup_plist"
fi

cp -f "$tmp_plist" "$dst_plist"
chmod 644 "$dst_plist"

fleet_launchctl_job bootout "$label" 2>/dev/null || true
sleep 1
fleet_launchctl_job bootstrap "$label" "$dst_plist"
sleep 2

http_code=$(curl -sS -m 5 -o /dev/null -w "%{http_code}" http://127.0.0.1:7399/api/state || echo 000)
if [[ "$http_code" != "200" ]]; then
  echo "ERROR: /api/state returned HTTP $http_code after cutover!" >&2
  tail -n 20 "$HOME/.ip-fleet/logs/fleetd.err.log" >&2 || true
  exit 1
fi

echo "Cutover succeeded: /api/state HTTP 200"
ps -Ao pid,ppid,command | grep -E "Fleetd\.app|fleetd\.server" | grep -v grep || true
tail -n 5 "$HOME/.ip-fleet/logs/fleetd.err.log" || true
