# Vault's launchd jobs: every launchctl call of these scripts goes through job(). Sourced by install.sh, rollback.sh and
# e2e.sh. LABEL names the job, PLIST its file.

# Without a name, `launchctl bootout gui/501/` ends your whole login session and every program in it. So only these names,
# or nothing: in a test home the tests' own, otherwise Vault's.
named() {
  if [[ -n ${VAULT_TEST_HOME:-} ]]; then
    [[ ${LABEL:-} =~ '^com\.imaginativeprompting\.vault-e2e\.[0-9a-f]{8}$' ]] && return 0
  elif [[ ${LABEL:-} == com.imaginative-prompting.vault ]]; then
    return 0
  fi
  print -u2 "Refused: '${LABEL:-}' is not a launchd job of Vault's. Nothing was done."
  return 1
}

job() {   # job print | bootout | kickstart | bootstrap (which reads PLIST)
  named || return 1
  case $1 in
    print|bootout|kickstart) launchctl $1 gui/$UID/$LABEL ;;
    bootstrap) launchctl bootstrap gui/$UID "${PLIST:?}" ;;
    *) print -u2 "job: unknown command '$1'"; return 1 ;;
  esac
}

# `launchctl bootout` returns while the old Vault is still quitting, and launchd refuses to start a job it hasn't finished
# removing. Only launchd knows when that is: pgrep no longer sees a process that is on its way out. Going on a moment too
# early leaves Vault stopped.
stop_job() {
  named || return 1
  local i
  job print >/dev/null 2>&1 || return 0
  job bootout 2>/dev/null || true
  for i in {1..300}; do job print >/dev/null 2>&1 || return 0; sleep 0.1; done   # up to 30 s
  print "Vault was told to stop but hasn't yet. Nothing was replaced. Run this again in a minute."
  return 1
}

start_job() {
  named || return 1
  local i out
  for i in {1..20}; do
    out=$(job bootstrap 2>&1) && return 0
    job print >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  print -r -- "$out"
  print "macOS didn't start Vault. Start it with:\n  launchctl bootstrap gui/$UID \"$PLIST\""
  return 1
}
