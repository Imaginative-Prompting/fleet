# Safe launchctl helper for Fleet shell scripts (bash and zsh compatible).
# Without a validated label, `launchctl bootout gui/<uid>/` ends the entire macOS login session.
# Modeled on Vault's scripts/launchd.sh named() / job().

fleet_launchctl_named() {
  local label="${1:-}"
  local action="${2:-print}"
  case "$label" in
    com.imaginativeprompting.fleetd|\
    com.imaginativeprompting.fleet-seats|\
    com.imaginativeprompting.fleet-one-tap|\
    com.imaginativeprompting.fleet-awake|\
    com.imaginativeprompting.fleet-vapid-signer)
      return 0 ;;
    com.imaginative-prompting.vault)
      if [[ "$action" == "print" ]]; then
        return 0
      fi ;;
  esac
  printf 'Refused: %s is not an allowlisted Fleet launchd job for action %s. Nothing was done.\n' "${label:-<empty>}" "${action:-<empty>}" >&2
  return 1
}

fleet_launchctl_job() {
  local action="${1:-}"
  local label="${2:-}"
  local plist="${3:-}"
  local uid_num
  uid_num="$(id -u 2>/dev/null || true)"
  case "$uid_num" in
    ""|*[!0-9]*)
      printf 'Refused: invalid numeric uid (%s). Nothing was done.\n' "${uid_num:-<empty>}" >&2
      return 1 ;;
  esac
  case "$action" in
    print|bootout|kickstart|bootstrap) ;;
    *)
      printf 'Refused: unknown launchctl action %s. Nothing was done.\n' "${action:-<empty>}" >&2
      return 1 ;;
  esac
  fleet_launchctl_named "$label" "$action" || return 1
  case "$action" in
    print)     launchctl print "gui/${uid_num}/${label}" ;;
    bootout)   launchctl bootout "gui/${uid_num}/${label}" ;;
    kickstart) launchctl kickstart -k "gui/${uid_num}/${label}" ;;
    bootstrap)
      if [[ -z "$plist" || ! -f "$plist" ]]; then
        printf 'Refused: bootstrap requires an existing plist file for %s. Nothing was done.\n' "$label" >&2
        return 1
      fi
      local plist_label
      plist_label="$(/usr/bin/plutil -extract Label raw -o - "$plist" 2>/dev/null || true)"
      if [[ -z "$plist_label" || "$plist_label" != "$label" ]]; then
        printf 'Refused: plist %s Label (%s) does not match %s. Nothing was done.\n' "$plist" "${plist_label:-<missing>}" "$label" >&2
        return 1
      fi
      launchctl bootstrap "gui/${uid_num}" "$plist" ;;
  esac
}
