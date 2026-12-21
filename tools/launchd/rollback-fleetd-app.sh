#!/bin/zsh
# rollback-fleetd-app.sh: restore the pre-Fleetd.app LaunchAgent plist and reload com.imaginativeprompting.fleetd.
# Takes ~3-4 seconds; existing agent sessions survive in their own process groups.
set -euo pipefail

here=${0:A:h}
. "$here/launchctl-safe.sh"
label=com.imaginativeprompting.fleetd
dst_plist="$HOME/Library/LaunchAgents/$label.plist"
backup_dir="$HOME/.ip-fleet/backups"
uid=$(id -u)

backup_plist="${1:-}"
if [[ -z "$backup_plist" ]]; then
  backup_plist=$(ls -1t "$backup_dir/$label.plist.pre-fleetd-app"* 2>/dev/null | head -n 1 || true)
fi

if [[ -z "$backup_plist" || ! -f "$backup_plist" ]]; then
  echo "ERROR: no pre-Fleetd.app backup plist found in $backup_dir" >&2
  exit 1
fi

plutil -lint "$backup_plist" >/dev/null
cp -f "$backup_plist" "$dst_plist"
chmod 644 "$dst_plist"

fleet_launchctl_job bootout "$label" 2>/dev/null || true
sleep 1
fleet_launchctl_job bootstrap "$label" "$dst_plist"
sleep 2

http_code=$(curl -sS -m 5 -o /dev/null -w "%{http_code}" http://127.0.0.1:7399/api/state || echo 000)
if [[ "$http_code" != "200" ]]; then
  echo "ERROR: /api/state returned HTTP $http_code after rollback!" >&2
  exit 1
fi

echo "Rollback succeeded from $backup_plist: /api/state HTTP 200"
ps -Ao pid,ppid,command | grep -E "Fleetd\.app|fleetd\.server" | grep -v grep || true
