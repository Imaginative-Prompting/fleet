#!/bin/zsh
# End-to-end test of the real Vault.app binary and the real `vault` CLI, in test mode
# (VAULT_TEST_HOME: a throwaway store, a file key, a private pasteboard, Fleet records faked by
# vault-testkit). Every key used here is generated now and is fake. Output never prints one.
#
#   scripts/build.sh && scripts/e2e.sh            (E2E_NET=1 adds `vault http` against httpbin.org)
#   scripts/e2e.sh phone agent                    only these parts
#   VAULT_OLD_APP=<Vault.app> [VAULT_OLD_KEYHOLDER=<file>] scripts/e2e.sh upgrade
#                                                 the update from that version to this one, and back. Before every
#                                                 release: the copies in use are in ~/Applications and in
#                                                 ~/Library/Application Support/Vault/keyholder
#
# The parts run side by side. Each has its own Vault, in its own test home, with its own keys.
setopt pipefail
cd "${0:A:h}/.."
PARTS=(basics phone release undo agent stop)
[[ -n ${VAULT_OLD_APP:-} ]] && PARTS+=(upgrade)
APP=$PWD/build/Vault.app
CLI=$APP/Contents/Helpers/vault
TK=$PWD/build/vault-testkit
[[ -x $CLI && -x $TK ]] || { print "run scripts/build.sh first"; exit 2 }

if [[ -z ${E2E_PART:-} ]]; then
  (( $# )) && PARTS=("$@")
  LOGS=$(mktemp -d ${TMPDIR:-/tmp}/vl.XXXX) || exit 2
  typeset -A pid; total=0; failed=0
  trap 'for p in $PARTS; do rm -f "${LOGS:?}/$p"; done; rmdir "${LOGS:?}"' EXIT
  trap 'kill ${(v)pid} 2>/dev/null; wait; exit 143' TERM INT HUP
  for p in $PARTS; do
    E2E_PART=$p /bin/zsh scripts/e2e.sh > $LOGS/$p 2>&1 &
    pid+=($p $!)
  done
  for p in $PARTS; do
    wait $pid[$p]; rc=$?
    print "\n═══ $p"; cat $LOGS/$p
    n=$(grep -E '^[0-9]+ passed, [0-9]+ failed$' $LOGS/$p | tail -1)
    if [[ -n $n ]]; then (( total += ${n%% *}, failed += ${${n#*, }%% *} ))
    else print "  ✗ $p stopped before its end (exit $rc)"; (( failed += 1 )); fi
  done
  print "\nall parts: $total passed, $failed failed"
  exit $(( failed > 0 ))
fi

export VAULT_TEST_HOME=$(mktemp -d ${TMPDIR:-/tmp}/vt.XXXX)
[[ -d $VAULT_TEST_HOME ]] || { print "could not make a test home"; exit 2 }   # empty would mean the real one
. scripts/launchd.sh   # job(): every launchctl call here, and only for these tests' own names
PAT=$(mktemp -d ${TMPDIR:-/tmp}/vp.XXXX)      # fake values as grep pattern files, outside the test home
WORK=$(mktemp -d ${TMPDIR:-/tmp}/vw.XXXX)     # fake projects, sweep targets
pass=0; fail=0
ok()  { print "  ✓ $1"; (( pass += 1 )) }
bad() { print "  ✗ $1"; (( fail += 1 )); [[ -n ${2:-} ]] && print -r -- "$2" | mask | sed 's/^/      /' | head -20 }
mask() { python3 -c '
import sys,os
d=sys.argv[1]; s=sys.stdin.read()
for f in os.listdir(d):
    v=open(os.path.join(d,f)).read()
    if v: s=s.replace(v,"<FAKE:"+f+">")
print(s,end="")' $PAT }
ap_of() { print -r -- "$1" | grep -oE 'ap-[0-9a-f]{10}' | tail -1 }   # the approval a request was queued into (new or batched)
fake() { print -rn -- "$2" > $PAT/$1 }                 # remember a fake value (for leak checks)
pats() { python3 -c 'import os,sys
d=sys.argv[1]
for f in os.listdir(d):
    for line in open(os.path.join(d,f)).read().splitlines():
        if line.strip(): print(line)' $PAT }
leaks_in() { grep -rlF -f <(pats) "$@" 2>/dev/null }   # files under $@ containing any fake value
as() { local who=$1 role=$2; shift 2; $TK outside -- $TK fake-host "$who" "$role" -- "$@" }
V() { $TK outside -- $CLI "$@" }   # The owner's own terminal: a process outside Fleet
sha() { print -rn -- "$1" | shasum -a 256 | cut -d' ' -f1 }
wait_for() { local i; for i in {1..200}; do eval "$1" >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1 }   # up to 20 s (the Mac is often busy)

cleanup() {
  [[ -n ${SVC_LOADED:-} ]] && job bootout 2>/dev/null
  [[ -n ${APP_PID:-} ]] && kill $APP_PID 2>/dev/null
  [[ -n ${NM_PID:-} ]] && kill $NM_PID 2>/dev/null
  wait 2>/dev/null
  if (( fail > 0 )); then   # keep the logs for diagnosis (section 17 checks they hold no values)
    local keep=$PWD/scratch/e2e-fail-$(date +%Y%m%d-%H%M%S); mkdir -p $keep
    cp $WORK/app.log $VAULT_TEST_HOME/ui.log $keep/ 2>/dev/null; print "logs kept in $keep"
  fi
  rm -rf "$VAULT_TEST_HOME" "$PAT" "$WORK"
  $TK pb-write </dev/null
}
trap cleanup EXIT
trap 'exit 143' TERM INT HUP   # an interrupted run still stops its Vault and deletes its folders

# ---- shared pieces

fake_wranglers() {   # p1 and p2: a `wrangler` that records only a SHA-256 of what it is given
for p in p1 p2; do
  mkdir -p $WORK/$p/node_modules/.bin
  cat > $WORK/$p/node_modules/.bin/wrangler <<'SH'
#!/bin/sh
LOG="$(cd "$(dirname "$0")/../.." && pwd)/calls.log"
case "$*" in *"--name vault-missing"*) echo '✘ [ERROR] Worker "vault-missing" not found.' >&2; exit 1;; esac
case "$1 $2" in
  "secret put") h=$(shasum -a 256 | cut -d' ' -f1); echo "put $3 sha=$h argv=$*" >> "$LOG"; echo "Success! Uploaded secret $3";;
  "secret list") n=$(grep '^put ' "$LOG" 2>/dev/null | awk '{print $2}' | sort -u | sed 's/.*/{"name":"&","type":"secret_text"}/' | paste -sd, -); echo "[$n]";;
  *) echo "unexpected: $*" >&2; exit 1;;
esac
SH
  chmod +x $WORK/$p/node_modules/.bin/wrangler
done
}
write_plist() {  # write_plist <label>: the job's plist, running the current $CLI (its bundle's app must be the running one)
  python3 - "$VAULT_TEST_HOME/LaunchAgents/$1.plist" "$1" "$CLI" "$WORK" "$VAULT_TEST_HOME" <<'PY'
import plistlib,sys
pl,label,cli,work,home=sys.argv[1:]
plistlib.dump({"Label":label,"ProgramArguments":[cli,"run","-k","svc/TOKEN=SVC_TOKEN","--","/bin/sh",work+"/svc.sh"],
               "EnvironmentVariables":{"VAULT_TEST_HOME":home,"SVC_MODE":"from-plist"},"StandardOutPath":work+"/svc.out","StandardErrorPath":work+"/svc.out",
               "RunAtLoad":False},open(pl,"wb"))
PY
}
new_label() { LABEL="com.imaginativeprompting.vault-e2e.$($TK gen-hex 8)" }   # Fleet's prefix: delegates may decide its jobs
make_job() {
new_label
mkdir -p $VAULT_TEST_HOME/LaunchAgents
print -r -- 'printf "token:%s\n" "$SVC_TOKEN"; echo "env: mode=$SVC_MODE launchd=$XPC_SERVICE_NAME home=${HOME:+set}"; [ ${#SVC_TOKEN} -eq 40 ] && echo len-ok' > $WORK/svc.sh
PL=$VAULT_TEST_HOME/LaunchAgents/$LABEL.plist; PLIST=$PL
write_plist $LABEL
}
make_phone() {
PK=$WORK/phone.key; PUB=$($TK webauthn-keygen $PK); CRED=phonecred1; RP=deck.test; ORIGIN=https://$RP
mkdir -p $VAULT_TEST_HOME/fleet
python3 -c "
import json,sys,base64,textwrap
body=''.join(l for l in sys.argv[2].splitlines() if not l.startswith('-----'))
pem='-----BEGIN PUBLIC KEY-----\n'+'\n'.join(textwrap.wrap(body,76))+'\n-----END PUBLIC KEY-----\n'   # Fleet wraps at 76 like this
json.dump([{'id':sys.argv[1],'label':'Test iPhone','public_key_pem':pem,'sign_count':0,'created_at':0,'last_used_at':0}], open(sys.argv[3],'w'))" $CRED "$PUB" $VAULT_TEST_HOME/fleet/passkeys.json
}
phone() {  # phone <approve|deny> <approval id> [key]: what Fleet Deck does after Face ID
  V approval-challenge $2 --for $1 --json > $WORK/ch.json 2>&1 || { cat $WORK/ch.json; return 1 }
  $TK webauthn-sign ${3:-$PK} $RP $ORIGIN $CRED < $WORK/ch.json > $WORK/proof.json && V $1 $2 --via deck --proof-stdin < $WORK/proof.json
}
cdh() { codesign -dvvv $1 2>&1 | sed -n 's/^CDHash=//p' }
mkvariant() {  # mkvariant <name> <build number> [identifier]: a new build of Vault.app, re-signed
  local d=$WORK/rel/$1; rm -rf $d; mkdir -p $d; ditto $APP $d/Vault.app
  plutil -replace CFBundleVersion -string $2 $d/Vault.app/Contents/Info.plist
  codesign --force --sign - --options runtime --identifier ${3:-com.imaginative-prompting.vault} $d/Vault.app 2>/dev/null
  print -r -- $d/Vault.app }
run_app() {  # run_app <Vault.app>: stop the running one, start this one, wait until it is up or has refused
  kill $APP_PID 2>/dev/null; wait $APP_PID 2>/dev/null
  CLI=$1/Contents/Helpers/vault   # the CLI only talks to the Vault.app of its own bundle
  $1/Contents/MacOS/Vault >> $WORK/app.log 2>&1 &
  APP_PID=$!
  local i; for i in {1..100}; do
    st=$(V status 2>&1)
    [[ $st == *"TEST MODE"* || $st == *"could not open its store"* ]] && return 0
    kill -0 $APP_PID 2>/dev/null || { st="(the app did not run)"; return 0 }
    sleep 0.1
  done }
request_and_phone() {  # request_and_phone <Vault.app>: ask for approval as a session, approve on the phone
  out=$(as vault director $CLI release request $1 2>&1); RAP=$(ap_of "$out")
  summ=$(V approvals --json | python3 -c "import json,sys; print([a['summary'] for a in json.load(sys.stdin)['data'] if a['id']=='$RAP'][0])" 2>&1)
  pout=$(phone approve $RAP 2>&1) }
cos() { as lead director "$@" }
ip12() { as ops worker "$@" }
# Match captured output, never pipe vault into grep -q: grep quits at the first match, vault then gets SIGPIPE
# writing the rest, and pipefail turns the pipeline into a failure.
has() { local out; out=$("${@:2}" 2>&1); [[ $out == *"$1"* ]] }
grants_of() { V policy --json | python3 -c "import json,sys; print([g['grantedBy'] for g in json.load(sys.stdin)['data']['grants'] if g['session']==sys.argv[1]])" "$1" }

# ---- what a part can start from

owner() { touch $VAULT_TEST_HOME/owner-approves; V "$@" >/dev/null 2>&1; local rc=$?; rm -f $VAULT_TEST_HOME/owner-approves; return $rc }   # with Touch ID
need() { "$@" || { print "setup failed: $*"; exit 1 } }
save_key() { fake "$1" "$3"; print -rn -- "$3" | V add $2 --stdin >/dev/null 2>&1 }   # save_key <label> <name> <value>

setup_roles() {
  need owner directors --set "shop=shop director" --set "docs=docs director"
  need owner all-keys lead
}
setup_shop() {   # the shop's keys and two destinations that have the first one
  setup_roles
  OR="sk-or-v1-$($TK gen-hex 64)"; need save_key openrouter shop/OPENROUTER_API_KEY "$OR"
  GO="GOCSPX-$($TK gen-hex 28)"; need save_key google shop/GOOGLE_CLIENT_SECRET "$GO"
  need save_key openrouter2 shop/OR_MINTED "sk-or-v1-$($TK gen-hex 64)"
  need save_key stripe shop/STRIPE_SECRET_KEY_LIVE "sk_live_$($TK gen-hex 40)"
  fake_wranglers
  local n; for n in 1 2; do
    need owner dest add wrangler:p$n --kind wrangler --project shop dir=$WORK/p$n worker=vault-fake-$n
    need owner push shop/OPENROUTER_API_KEY --to wrangler:p$n
  done
}
setup_phone() {   # setup_phone <batch seconds>: the owner's travel policy, and a phone they trust
  make_phone
  need owner policy apply --short-grants on --queue-outside on --batch $1 --trust-passkey $CRED --rp-id $RP
}
setup_job() {   # an approved background job, loaded nowhere yet
  need save_key svctoken svc/TOKEN "$($TK gen-hex 40)"
  make_job
  need owner service add svc --label $LABEL
}

# ---- the parts

part_basics() {
print "\n1. status"
out=$(V status 2>&1) && [[ $out == *"TEST MODE"* ]] && ok "app answers, in test mode" || bad "status" "$out"

print "\n1b. a new Vault trusts no session; the owner names the directors"
out=$(as "shop director" director $CLI whoami 2>&1); [[ $out == *"no keys unless granted"* ]] && ok "before that, every session is a worker with no keys" || bad "first-run whoami" "$out"
out=$(V directors shop "shop director" 2>&1); [[ $? -ne 0 ]] && ok "naming a director needs the owner (declined without Touch ID)" || bad "directors without owner" "$out"
touch $VAULT_TEST_HOME/owner-approves
out=$(V directors --set "shop=shop director" --set "docs=docs director" 2>&1 && V all-keys lead 2>&1) && ok "the owner names two directors and one all-keys session" || bad "directors" "$out"
rm -f $VAULT_TEST_HOME/owner-approves

print "\n2. paste → save → clipboard wiped (the owner's flow, from outside Fleet)"
OR="sk-or-v1-$($TK gen-hex 64)"; fake openrouter "$OR"
print -rn -- "$OR" | $TK pb-write
out=$(V add shop/OPENROUTER_API_KEY 2>&1) && [[ $out == *"Saved shop/OPENROUTER_API_KEY (OpenRouter API key, sk-or-v1-…"* ]] \
  && ok "saved, confirmed by name + hint only" || bad "add from clipboard" "$out"
$TK pb-empty && ok "clipboard wiped after save" || bad "clipboard not wiped"
GO="GOCSPX-$($TK gen-hex 28)"; fake google "$GO"
print -rn -- "$GO" | $TK pb-write
out=$(V add --project shop 2>&1) && [[ $out == *"shop/GOOGLE_CLIENT_SECRET"* ]] \
  && ok "name guessed from the key's shape (GOOGLE_CLIENT_SECRET)" || bad "auto-name" "$out"
ST="sk_live_$($TK gen-hex 40)"; fake stripe "$ST"
out=$(print -rn -- "$ST" | V add shop/STRIPE_SECRET_KEY --stdin 2>&1) && ok "saved from stdin" || bad "add --stdin" "$out"
out=$(V ls --json 2>&1)
[[ $(print -r -- $out | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(sorted(k["name"] for k in d))') == "['shop/GOOGLE_CLIENT_SECRET', 'shop/OPENROUTER_API_KEY', 'shop/STRIPE_SECRET_KEY']" ]] \
  && ok "vault ls lists the three names" || bad "ls" "$out"
[[ -z $(print -r -- $out | grep -F -f <(pats)) ]] && ok "ls output carries no value" || bad "ls leaked a value"
out=$(V show shop/STRIPE_SECRET_KEY 2>&1); [[ $out == *"push only"* ]] && ok "live Stripe key defaults to push-only" || bad "stripe default" "$out"

print "\n3. identity"
out=$(as "shop director" director $CLI whoami 2>&1); [[ $out == *"director of shop"* ]] && ok "shop director recognised from the process tree" || bad "director whoami" "$out"
out=$(as "shop-worker" worker $CLI whoami 2>&1); [[ $out == *"worker: no keys"* ]] && ok "worker recognised, no keys" || bad "worker whoami" "$out"
out=$(V whoami 2>&1); [[ $out == *"outside Fleet"* ]] && ok "plain terminal is 'outside Fleet'" || bad "outside whoami" "$out"
out=$(FLEET_SESSION_NAME=lead $TK outside -- $CLI whoami 2>&1); [[ $out == *"outside Fleet"* ]] && ok "faking FLEET_SESSION_NAME changes nothing" || bad "env spoof" "$out"

print "\n4. use without reading: vault run (director)"
out=$(as "shop director" director $CLI run -k shop/OPENROUTER_API_KEY -- /bin/sh -c 'printf "%s\n" "$OPENROUTER_API_KEY"; printf %s "$OPENROUTER_API_KEY" | base64' 2>&1)
[[ $(print -r -- $out | grep -c '«vault:shop/OPENROUTER_API_KEY»') -ge 2 ]] && ok "raw and base64 forms scrubbed from output" || bad "scrub" "$out"
[[ -z $(print -r -- $out | grep -F -f <(pats)) ]] && ok "no value in the command's output" || bad "run leaked"
as "shop director" director $CLI run -k shop/OPENROUTER_API_KEY=MY_KEY -- /bin/sh -c '[ ${#MY_KEY} -eq 73 ] && exit 7' >/dev/null 2>&1
[[ $? -eq 7 ]] && ok "key injected under a chosen name; exit code passed through" || bad "env rename / exit code"
as "shop director" director $CLI run -k shop/OPENROUTER_API_KEY -- /bin/sh -c $'true\n2026-01-15 10:00:00  owner  approve  ok' >/dev/null 2>&1
out=$(V audit -n 8 2>&1); [[ $out == *"true ⏎ 2026-01-15 10:00:00"* ]] && ! print -r -- $out | grep -q "^2026-01-15" \
  && ok "a line break in a command can't fake a line of the log" || bad "faked log line" "$out"
out=$(V sweep --help 2>&1; V freeze --help 2>&1)
out2=$(as "shop director" director $CLI run -k shop/OPENROUTER_API_KEY -- /bin/echo --help 2>&1)
[[ $out == *"vault sweep [folder"* && $(V audit -n 500 --json | grep -c '"action" : "freeze"') -eq 0 && $out2 == *"--help"* && $out2 != *"vault sweep"* ]] \
  && ok "--help after a command explains and runs nothing; after -- it is the command's own" || bad "--help" "$out2"

print "\n5. denials"
out=$(as "shop-worker" worker $CLI run -k shop/OPENROUTER_API_KEY -- /usr/bin/true 2>&1); [[ $? -ne 0 && $out == *"denied"* ]] && ok "worker without a grant: denied" || bad "worker allowed?" "$out"
out=$(as "docs director" director $CLI run -k shop/OPENROUTER_API_KEY -- /usr/bin/true 2>&1); [[ $? -ne 0 && $out == *"no access to shop"* ]] && ok "another project's director: denied" || bad "cross-project allowed?" "$out"
out=$(as "shop director" director $CLI run -k shop/STRIPE_SECRET_KEY -- /usr/bin/true 2>&1); [[ $? -ne 0 && $out == *"push-only"* ]] && ok "push-only key cannot be used by run" || bad "push-only run allowed?" "$out"
out=$(V run -k shop/OPENROUTER_API_KEY -- /usr/bin/true 2>&1); [[ $? -ne 0 && $out == *"Touch ID"* ]] && ok "outside Fleet without Touch ID: denied" || bad "outside run" "$out"
out=$(as "shop director" director $CLI rm shop/OPENROUTER_API_KEY 2>&1); [[ $? -eq 3 ]] && ok "director delete becomes a request for the owner (not done)" || bad "director rm" "$out"
APRM=$(as "shop director" director $CLI approvals --json | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["data"] if a["kind"]=="rm"][0])')
as "shop director" director $CLI deny $APRM >/dev/null 2>&1 && ok "requester can withdraw its own request" || bad "withdraw"
out=$(as "shop director" director $CLI mv shop/STRIPE_SECRET_KEY shop/STRIPE_SECRET_KEY_LIVE 2>&1) && V show shop/STRIPE_SECRET_KEY_LIVE >/dev/null 2>&1 \
  && ok "director renames its own key (vault mv)" || bad "mv" "$out"
out=$(as "shop-worker" worker $CLI mv shop/STRIPE_SECRET_KEY_LIVE shop/X 2>&1); [[ $? -eq 3 ]] && ok "worker rename goes to the owner" || bad "worker mv" "$out"
[[ $(V audit -n 50 2>&1 | grep -c denied) -ge 3 ]] && ok "denials are in the audit log" || bad "audit denials"

print "\n6. push to a destination (fake wrangler that records only a SHA-256 of stdin)"
fake_wranglers
out=$(as "shop director" director $CLI dest add wrangler:p1 --kind wrangler --project shop dir=$WORK/p1 worker=vault-fake-1 2>&1) && ok "director adds a destination for its project" || bad "dest add" "$out"
out=$(as "shop-worker" worker $CLI dest add wrangler:evil --kind wrangler --project shop dir=$WORK/p1 2>&1); [[ $? -eq 3 ]] && ok "worker's destination becomes a request for the owner" || bad "worker dest add" "$out"
out=$(as "shop director" director $CLI push shop/OPENROUTER_API_KEY --to wrangler:p1 2>&1); rc=$?
[[ $rc -eq 3 ]] && ok "first push to a new place waits for the owner" || bad "first push should queue (rc $rc)" "$out"
AP=$(V approvals --json | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["data"] if a["kind"]=="push"][0])')
out=$(V approve $AP 2>&1); [[ $? -ne 0 ]] && ok "approve without Touch ID fails" || bad "approve without owner" "$out"
touch $VAULT_TEST_HOME/owner-approves
out=$(V approve $AP 2>&1) && [[ $out == *"✓ shop/OPENROUTER_API_KEY"* ]] && ok "the owner approves (Touch ID) → pushed" || bad "approve push" "$out"
rm -f $VAULT_TEST_HOME/owner-approves
grep -q "put OPENROUTER_API_KEY sha=$(sha $OR)" $WORK/p1/calls.log && ok "wrangler received exactly the value, on stdin" || bad "pushed value mismatch"
[[ -z $(leaks_in $WORK/p1/calls.log) ]] && ok "value never on wrangler's command line" || bad "value in argv"
out=$(as "shop director" director $CLI push shop/OPENROUTER_API_KEY --to wrangler:p1 2>&1) && ok "re-push to an existing deployment needs no approval" || bad "re-push" "$out"
out=$(as "shop-worker" worker $CLI push shop/OPENROUTER_API_KEY --to wrangler:p1 2>&1); [[ $? -ne 0 && $out == *denied* ]] && ok "worker push: denied" || bad "worker push" "$out"
out=$(V show shop/OPENROUTER_API_KEY 2>&1); [[ $out == *"wrangler:p1 as OPENROUTER_API_KEY"* ]] && ok "deployment recorded on the key" || bad "deployment record" "$out"
out=$(V dest check wrangler:p1 2>&1); [[ $out == *"present there: OPENROUTER_API_KEY"* ]] && ok "dest check reads names back from the destination" || bad "dest check" "$out"
as "shop director" director $CLI dest add wrangler:missing --kind wrangler --project shop dir=$WORK/p1 worker=vault-missing >/dev/null 2>&1
touch $VAULT_TEST_HOME/owner-approves
out=$(V push shop/OPENROUTER_API_KEY --to wrangler:missing 2>&1); rm -f $VAULT_TEST_HOME/owner-approves
[[ $? -ne 0 || $out == *"does not exist yet"* ]] && [[ $out == *"does not exist yet; nothing was sent"* ]] && ! grep -q "argv=secret put OPENROUTER_API_KEY --name vault-missing" $WORK/p1/calls.log \
  && ok "a missing Worker is never created: push refused before anything is sent" || bad "missing worker" "$out"

print "\n7. move: repush everything from one destination to another (lead)"
as lead director $CLI dest add wrangler:p2 --kind wrangler --project shop dir=$WORK/p2 worker=vault-fake-2 >/dev/null 2>&1
out=$(as lead director $CLI repush --from wrangler:p1 --to wrangler:p2 2>&1); [[ $? -eq 3 ]] && ok "repush to a new place waits for the owner" || bad "repush queue" "$out"
AP=$(V approvals --json | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["data"] if a["kind"]=="push"][0])')
touch $VAULT_TEST_HOME/owner-approves; out=$(V approve $AP 2>&1); rm -f $VAULT_TEST_HOME/owner-approves
grep -q "put OPENROUTER_API_KEY sha=$(sha $OR)" $WORK/p2/calls.log && ok "moved to the new destination" || bad "repush" "$out"

print "\n8. grants"
out=$(as "shop director" director $CLI grant shop-worker shop --use --hours 2 2>&1) && ok "director grants its worker use for 2h" || bad "grant" "$out"
out=$(as "shop-worker" worker $CLI run -k shop/OPENROUTER_API_KEY -- /bin/sh -c 'printf %s "$OPENROUTER_API_KEY"' 2>/dev/null) && [[ $out == "«vault:shop/OPENROUTER_API_KEY»" ]] && ok "granted worker can use it (still scrubbed)" || bad "granted run" "$out"
out=$(as "shop director" director $CLI grant shop-worker docs --use 2>&1); [[ $? -eq 3 ]] && ok "director cannot grant another project (goes to the owner)" || bad "cross grant" "$out"

out=$(as "shop director" director $CLI set shop/STRIPE_SECRET_KEY_LIVE --agent-use on 2>&1); [[ $? -ne 0 && $out == *"time-limited grant"* ]] \
  && ok "a session cannot flip a push-only key to agent-usable (told to ask for a grant)" || bad "permanent flip" "$out"
out=$(as "shop director" director $CLI grant "shop director" shop/STRIPE_SECRET_KEY_LIVE --use --hours 1 2>&1); [[ $? -eq 3 && $out == *"for 1 hour"* && $out == *"expires by itself"* ]] \
  && ok "use of a push-only key: a 1-hour grant request goes to the owner, worded plainly" || bad "push-only grant request" "$out"
AP=$(V approvals --json | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["data"] if a["kind"]=="grant"][-1])')
touch $VAULT_TEST_HOME/owner-approves; out=$(V approve $AP 2>&1); rm -f $VAULT_TEST_HOME/owner-approves
out=$(as "shop director" director $CLI run -k shop/STRIPE_SECRET_KEY_LIVE -- /bin/sh -c 'printf %s "$STRIPE_SECRET_KEY_LIVE"' 2>/dev/null)
[[ $out == "«vault:shop/STRIPE_SECRET_KEY_LIVE»" ]] && ok "after the owner's approval the director can use it (scrubbed), for that hour only" || bad "granted push-only use" "$out"
out=$(as "shop-worker" worker $CLI run -k shop/STRIPE_SECRET_KEY_LIVE -- /usr/bin/true 2>&1); [[ $? -ne 0 ]] && ok "nobody else got it" || bad "grant leaked to another session" "$out"
grep -q "notify: Approved — done" $VAULT_TEST_HOME/ui.log && ok "the owner sees an 'Approved — done' confirmation" || bad "no confirmation"

out=$(as "shop director" director $CLI set shop/OPENROUTER_API_KEY --no-push "exposed: never deploy" 2>&1) && ok "director blocks a key from being pushed" || bad "no-push set" "$out"
out=$(as "shop director" director $CLI push shop/OPENROUTER_API_KEY --to wrangler:p1 2>&1); [[ $? -ne 0 && $out == *"do-not-push"* && $out == *"exposed: never deploy"* ]] \
  && ok "push of a do-not-push key is refused with the reason" || bad "no-push push" "$out"
out=$(as "shop director" director $CLI set shop/OPENROUTER_API_KEY --no-push "" 2>&1); [[ $? -eq 3 ]] && ok "lifting the block goes to the owner" || bad "no-push lift" "$out"
AP=$(V approvals --json | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["data"] if a["kind"]=="unblock"][-1])')
touch $VAULT_TEST_HOME/owner-approves; V approve $AP >/dev/null 2>&1; rm -f $VAULT_TEST_HOME/owner-approves
out=$(as lead director $CLI grant bridge shop/STRIPE_SECRET_KEY_LIVE --use --standing 2>&1); [[ $? -eq 3 && $out == *"NO expiry"* ]] \
  && ok "a standing grant goes to the owner even from lead" || bad "standing grant request" "$out"
AP=$(V approvals --json | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["data"] if a["kind"]=="grant"][-1])')
touch $VAULT_TEST_HOME/owner-approves; V approve $AP >/dev/null 2>&1; rm -f $VAULT_TEST_HOME/owner-approves
out=$(as bridge worker $CLI run -k shop/STRIPE_SECRET_KEY_LIVE -- /usr/bin/true 2>&1) && ok "standing grant works (no expiry)" || bad "standing use" "$out"
GRANT_ID=$(V policy --json | python3 -c 'import json,sys; print([g["id"] for g in json.load(sys.stdin)["data"]["grants"] if g["session"]=="bridge" and g.get("expiresAt") is None][0])')
as lead director $CLI revoke $GRANT_ID >/dev/null 2>&1
out=$(as bridge worker $CLI run -k shop/STRIPE_SECRET_KEY_LIVE -- /usr/bin/true 2>&1); [[ $? -ne 0 ]] && ok "revoked: use stops at once" || bad "revoke standing" "$out"

print "\n9. tripwire: two live hosts claiming one session name"
as "shop director" director /bin/sh -c "$CLI whoami >/dev/null; sleep 3" &
BG=$!; sleep 1
out=$(as "shop director" director $CLI whoami 2>&1); [[ $out == *"two live Fleet hosts"* ]] && ok "impostor refused" || bad "tripwire" "$out"
grep -q "ALERT" $VAULT_TEST_HOME/ui.log && ok "the owner alerted" || bad "no alert"
wait $BG

print "\n10. mint: open the page, arm the clipboard, save the next matching copy"
out=$(as "shop director" director $CLI mint openrouter shop --name OR_MINTED 2>&1) && ok "armed" || bad "mint" "$out"
grep -q "open-url: https://openrouter.ai/settings/keys" $VAULT_TEST_HOME/ui.log && ok "opened the exact dashboard page" || bad "no open-url"
print -rn -- "just some text" | $TK pb-write; sleep 0.8
V ls 2>&1 | grep -q OR_MINTED && bad "captured a non-matching copy" || ok "ignores a copy that is not an OpenRouter key"
OR2="sk-or-v1-$($TK gen-hex 64)"; fake openrouter2 "$OR2"
print -rn -- "$OR2" | $TK pb-write
wait_for 'V ls | grep -q "shop/OR_MINTED"' && ok "saved the minted key as it was copied" || bad "capture"
$TK pb-empty && ok "clipboard wiped" || bad "capture did not wipe"

print "\n11. rotate: new value goes everywhere the old one was"
out=$(as "shop director" director $CLI rotate shop/OPENROUTER_API_KEY 2>&1) && ok "rotation armed" || bad "rotate" "$out"
OR3="sk-or-v1-$($TK gen-hex 64)"; fake openrouter3 "$OR3"
print -rn -- "$OR3" | $TK pb-write
wait_for "grep -q 'put OPENROUTER_API_KEY sha=$(sha $OR3)' $WORK/p2/calls.log"
grep -q "put OPENROUTER_API_KEY sha=$(sha $OR3)" $WORK/p1/calls.log && grep -q "put OPENROUTER_API_KEY sha=$(sha $OR3)" $WORK/p2/calls.log \
  && ok "re-pushed to both destinations" || bad "rotation re-push"
out=$(V show shop/OPENROUTER_API_KEY 2>&1); [[ $out == *"version 2"* ]] && ok "version 2, old value kept for rollback" || bad "version" "$out"
touch $VAULT_TEST_HOME/owner-approves
V push shop/GOOGLE_CLIENT_SECRET --to wrangler:p2 --as shop/GOOGLE_CLIENT_SECRET=OPENROUTER_API_KEY >/dev/null 2>&1
a=$(V show shop/OPENROUTER_API_KEY 2>&1); b=$(V show shop/GOOGLE_CLIENT_SECRET 2>&1)
[[ $a != *"wrangler:p2 as OPENROUTER_API_KEY"* && $a == *"wrangler:p1 as OPENROUTER_API_KEY"* && $b == *"wrangler:p2 as OPENROUTER_API_KEY"* ]] \
  && ok "a key pushed into another key's slot takes over its record (rotating the old key can't overwrite it, e.g. _TEST after _LIVE)" || bad "slot takeover" "$a / $b"
V push shop/OPENROUTER_API_KEY --to wrangler:p2 >/dev/null 2>&1   # back as it was, for later sections
b=$(V show shop/GOOGLE_CLIENT_SECRET 2>&1); rm -f $VAULT_TEST_HOME/owner-approves
[[ $b != *"wrangler:p2"* ]] && ok "…and back again" || bad "slot back" "$b"

print "\n12. sweep → import → delete plaintext copies"
mkdir -p $WORK/repo $WORK/dl
GH="ghp_$($TK gen-hex 36)"; fake github "$GH"
AU=$($TK gen-hex 40); fake authsecret "$AU"
print -r -- "OPENROUTER_API_KEY=$OR3
GITHUB_TOKEN=$GH
AUTH_SECRET=$AU
PORT=8787" > $WORK/repo/.env
PK=$($TK gen-hex 60); fake pk "$PK"
python3 -c "import json,sys; json.dump({'type':'service_account','project_id':'p','private_key':'-----BEGIN '+'PRIVATE KEY-----\n'+sys.argv[1]+'\n-----END PRIVATE KEY-----\n','client_email':'svc@p.iam.gserviceaccount.com'}, open(sys.argv[2],'w'))" "$PK" $WORK/dl/p-123.json
for i in {1..10}; do print "$($TK gen-hex 5)-$($TK gen-hex 5)"; done > $WORK/dl/github-recovery-codes.txt
cat $WORK/dl/github-recovery-codes.txt > $PAT/codes
mkdir -p $VAULT_TEST_HOME/legacy-keychain/old-tool
ES=$($TK gen-hex 48); fake oldtool "$ES"; print -rn -- "$ES" > $VAULT_TEST_HOME/legacy-keychain/old-tool/me
out=$(as lead director $CLI sweep $WORK/repo $WORK/dl --out $WORK/sweep.json 2>&1) && ok "sweep ran" || bad "sweep" "$out"
[[ -z $(leaks_in $WORK/sweep.json) ]] && ok "sweep report has no values" || bad "sweep report leaked"
python3 - $WORK/sweep.json $WORK/plan.json <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
items=[]
for f in r["findings"]:
    if f["inVault"]: continue
    name={"GITHUB_TOKEN":"GITHUB_TOKEN","AUTH_SECRET":"AUTH_SECRET"}.get(f.get("label") or "", None)
    if f.get("kindId")=="google-service-account": name="GCP_SERVICE_ACCOUNT"
    if f.get("kindId")=="recovery-codes": name="GITHUB_RECOVERY_CODES"
    if not name: continue
    items.append({"source":"file","path":f["path"],"locator":f["locator"],"name":"sweeptest/"+name,"fingerprint":f["fingerprint"],"gitEverCommitted":f["gitEverCommitted"]})
items.append({"source":"keychain","service":"old-tool","account":"me","name":"shop/OLD_TOOL_TOKEN"})
json.dump(items,open(sys.argv[2],"w"))
print(len(items))
PY
grep -q '"inVault": \[\s*"shop/OPENROUTER_API_KEY"' $WORK/sweep.json || python3 -c "import json,sys; f=[x for x in json.load(open(sys.argv[1]))['findings'] if x.get('label')=='OPENROUTER_API_KEY']; sys.exit(0 if f and f[0]['inVault']==['shop/OPENROUTER_API_KEY'] else 1)" $WORK/sweep.json \
  && ok "sweep recognised a copy of a key already in Vault (fingerprint match)" || bad "inVault match"
out=$(as lead director $CLI import --plan $WORK/plan.json 2>&1); [[ $? -eq 3 ]] && ok "import waits for the owner" || bad "import queue" "$out"
AP=$(V approvals --json | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["data"] if a["kind"]=="import"][0])')
touch $VAULT_TEST_HOME/owner-approves; out=$(V approve $AP 2>&1); rm -f $VAULT_TEST_HOME/owner-approves
[[ $out == *"Imported 5 of 5"* ]] && ok "imported 5 (3 from files, 1 document set of codes, 1 legacy Keychain item)" || bad "import" "$out"
out=$(V show sweeptest/GCP_SERVICE_ACCOUNT 2>&1); [[ $out == *"kind         document"* ]] && ok "service-account file stored as a document" || bad "document kind" "$out"
python3 -c "import json,sys; json.dump({'mcpServers':{'x':{'command':'npx','env':{'GITHUB_TOKEN':sys.argv[1]}}}}, open(sys.argv[2],'w'), indent=1)" "$GH" $WORK/repo/.mcp.json
print -r -- "STRAY_TOKEN=$($TK gen-hex 40)" > $WORK/repo/.env.stray
print -r -- '[{"mode":"redact","path":"'$WORK/repo/.mcp.json'"},{"mode":"file","path":"'$WORK/repo/.env'"},{"mode":"file","path":"'$WORK/dl/p-123.json'"},{"mode":"file","path":"'$WORK/dl/github-recovery-codes.txt'"},{"mode":"file","path":"'$WORK/repo/.env.stray'"},{"mode":"keychain","service":"old-tool","account":"me"}]' > $WORK/del.json
touch $VAULT_TEST_HOME/owner-approves; out=$(V delete-copies --plan $WORK/del.json 2>&1); rm -f $VAULT_TEST_HOME/owner-approves
[[ ! -e $WORK/repo/.env && ! -e $WORK/dl/p-123.json && ! -e $WORK/dl/github-recovery-codes.txt && ! -e $VAULT_TEST_HOME/legacy-keychain/old-tool/me ]] \
  && ok "verified copies deleted (files + legacy Keychain item)" || bad "delete-copies" "$out"
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d['mcpServers']['x']['env']['GITHUB_TOKEN']=='vault:sweeptest/GITHUB_TOKEN' and d['mcpServers']['x']['command']=='npx' else 1)" $WORK/repo/.mcp.json \
  && [[ -z $(leaks_in $WORK/repo/.mcp.json) ]] && ok "config file kept, its key replaced by vault:sweeptest/GITHUB_TOKEN (still valid JSON)" || bad "redact" "$out"
[[ -e $WORK/repo/.env.stray && $out == *"not in Vault"* ]] && ok "a file with an un-imported secret is kept" || bad "stray kept" "$out"
out=$(V rotation-report 2>&1); [[ $out == *"sweeptest/GITHUB_TOKEN"* && $out == *"vault rotate"* ]] && ok "rotation report lists exposed keys" || bad "rotation report" "$out"

# The way a new user does it: one plan from the sweep, used for both steps.
mkdir -p $WORK/Blog.site/.git $WORK/Blog.site/tests
BT=$($TK gen-hex 40); fake blogtoken "$BT"
print -r -- "MAIL_TOKEN=$BT
PORT=3000" > $WORK/Blog.site/.env
print -r -- "FAKE_TOKEN=$($TK gen-hex 40)" > $WORK/Blog.site/tests/.env
out=$(V sweep $WORK/Blog.site --plan $WORK/blog-plan.json 2>&1)
[[ $out == *"1 key(s) to import, 1 file(s) to blank afterwards, 1 finding(s) left out"* && -z $(leaks_in $WORK/blog-plan.json) ]] \
  && ok "sweep --plan writes an editable plan without values; a test file's key is left out" || bad "sweep --plan" "$out"
touch $VAULT_TEST_HOME/owner-approves
out=$(V import --plan $WORK/blog-plan.json 2>&1); out2=$(V delete-copies --plan $WORK/blog-plan.json 2>&1); rm -f $VAULT_TEST_HOME/owner-approves
[[ $out == *"Imported 1 of 1"* && $(< $WORK/Blog.site/.env) == "MAIL_TOKEN=vault:blog-site/MAIL_TOKEN
PORT=3000" ]] && ok "the same file imports the key and then blanks its copy, leaving the rest of the file alone" || bad "plan round trip" "$out / $out2 / $(sed 's/=.*/=…/' $WORK/Blog.site/.env)"

if [[ ${E2E_NET:-0} == 1 ]]; then
  print "\n13. vault http (Vault makes the call; key never enters the agent)"
  touch $VAULT_TEST_HOME/owner-approves
  V set sweeptest/AUTH_SECRET --agent-use on --allowed-hosts httpbin.org --http-auth 'header:Authorization:Bearer {}' >/dev/null 2>&1
  rm -f $VAULT_TEST_HOME/owner-approves
  out=$(as lead director $CLI http sweeptest/AUTH_SECRET https://httpbin.org/headers 2>&1)
  [[ $out == *"Bearer «vault:sweeptest/AUTH_SECRET»"* ]] && ok "server echoed the header; Vault scrubbed it on the way back" || bad "http echo" "$out"
  meta=$(as lead director $CLI http sweeptest/AUTH_SECRET https://httpbin.org/headers --meta-json 2>&1 >/dev/null)
  [[ $meta == *'"status":200'* && $meta == *'"headers":{'* ]] && ok "--meta-json gives status and headers as one JSON line" || bad "meta-json" "$meta"
  out=$(as lead director $CLI http sweeptest/AUTH_SECRET https://example.com/ 2>&1); [[ $? -ne 0 && $out == *"may only be sent to"* ]] && ok "other hosts refused" || bad "host allowlist" "$out"
  out=$(as lead director $CLI http sweeptest/AUTH_SECRET 'https://httpbin.org/redirect-to?url=https%3A%2F%2Fwww.httpbin.org%2Fheaders' 2>&1)
  [[ $out == *'"Host": "www.httpbin.org"'* && $out != *[Aa]uthorization* && $out != *"«vault:"* ]] && ok "credential dropped on a redirect to another host" || bad "redirect" "$out"
fi

print "\n14. background job (real launchd): service identity"
make_job
SVT=$($TK gen-hex 40); fake svctoken "$SVT"
print -rn -- "$SVT" | V add svc/TOKEN --stdin >/dev/null 2>&1
out=$(V service add svc --label $LABEL 2>&1); [[ $? -ne 0 ]] && ok "registering a job needs the owner (declined without Touch ID)" || bad "service add without owner" "$out"
touch $VAULT_TEST_HOME/owner-approves; out=$(V service add svc --label $LABEL 2>&1); rm -f $VAULT_TEST_HOME/owner-approves
[[ $out == *"Approved the background job svc"* && $out == *"svc.sh"* ]] && ok "the owner approves the job; its plist and script are pinned" || bad "service add" "$out"
job bootstrap 2>/dev/null; SVC_LOADED=1
job kickstart
wait_for "grep -q len-ok $WORK/svc.out" && grep -q '«vault:svc/TOKEN»' $WORK/svc.out && [[ -z $(leaks_in $WORK/svc.out) ]] \
  && ok "launchd's job used its key; its log shows only «vault:svc/TOKEN»" || bad "service run" "$(cat $WORK/svc.out 2>/dev/null)"
grep -q 'env: mode=from-plist launchd= home=set' $WORK/svc.out && ok "its command gets a small fixed environment plus what its pinned plist sets, nothing else" || bad "service env" "$(cat $WORK/svc.out)"
out=$($TK outside -- $CLI run -k svc/TOKEN=SVC_TOKEN -- /bin/sh $WORK/svc.sh 2>&1); [[ $out != *len-ok* ]] && ok "same command from a process launchd didn't start: refused" || bad "outside impostor" "$out"
out=$($TK outside-exec -- $CLI run -k svc/TOKEN=SVC_TOKEN -- /bin/sh $WORK/svc.sh 2>&1); [[ $out != *len-ok* && $out == *"launchd does not report"* ]] \
  && ok "even with launchd as parent and identical arguments: refused (launchd doesn't vouch for it)" || bad "exec impostor" "$out"
print '# edited' >> $WORK/svc.sh; : > $WORK/svc.out
job kickstart
wait_for "grep -q 'changed since the owner approved' $WORK/svc.out" && ! grep -q len-ok $WORK/svc.out \
  && ok "after its script changed, the job is refused until the owner approves it again" || bad "tampered service" "$(cat $WORK/svc.out)"
grep -q "ALERT: Vault refused the background job svc" $VAULT_TEST_HOME/ui.log && ok "the owner alerted" || bad "no service alert"
job bootout 2>/dev/null; SVC_LOADED=
out=$(as lead director $CLI service add svc --label $LABEL 2>&1); AP=$(ap_of "$out")
[[ $out == *"It runs: /bin/sh $WORK/svc.sh"* ]] && ok "asking again names the command the job runs" || bad "service request text" "$out"
print '# edited after asking' >> $WORK/svc.sh
touch $VAULT_TEST_HOME/owner-approves; out=$(V approve $AP 2>&1); rm -f $VAULT_TEST_HOME/owner-approves
out2=$(V service ls --json 2>&1)
[[ $out == *"changed after you were asked"* && $out2 != *"$(shasum -a 256 $WORK/svc.sh | cut -d' ' -f1)"* ]] \
  && ok "a script edited between the request and the approval: nothing is approved" || bad "pins at request" "$out"
}

part_phone() {
setup_shop
print "\n15. phone approvals (Face ID proof), travel policy, batching"
make_phone
mkdir -p $WORK/p3/node_modules/.bin && cp $WORK/p1/node_modules/.bin/wrangler $WORK/p3/node_modules/.bin/
out=$(as lead director $CLI policy apply --short-grants on --queue-outside on --batch 10 --trust-passkey $CRED --rp-id $RP 2>&1)
[[ $? -eq 3 && $out == *"Trust the passkey"*"Settings → Face ID → Trust for Vault"* && $out == *"3 h"* && $out == *"queue"* ]] && ok "policy + phone passkey queued as ONE Mac approval" || bad "policy apply" "$out"
APO=$(ap_of "$out")
out=$(V approval-challenge $APO --for approve --json 2>&1); [[ $out == *"Mac only"* ]] && ok "trusting a new passkey (inside a policy change) cannot be approved from the phone" || bad "mac-only challenge" "$out"
out=$($TK outside -- /usr/bin/python3 -c '
import json,socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]+"/vault.sock")
s.sendall((json.dumps({"op":"approval-challenge","args":{"id":sys.argv[2]}})+"\n").encode())
print(s.makefile().readline())' "$VAULT_TEST_HOME" "$APO" 2>&1)
out2=$(V approval-challenge $APO --json 2>&1)
[[ $out == *'"ok":false'* && $out == *"--for approve or --for deny"* && $out != *nonce* && $out2 == *"usage"* ]] \
  && ok "a phone challenge must say approve or deny; there is no default" || bad "challenge default" "$out $out2"
touch $VAULT_TEST_HOME/owner-approves; V approve $APO >/dev/null 2>&1; rm -f $VAULT_TEST_HOME/owner-approves
V passkey ls 2>&1 | grep -q $CRED && ok "the owner's Touch ID: policy on, passkey trusted" || bad "passkey trust"
out=$(V passkey trust --rp-id $RP made-up-id 2>&1); out2=$(V passkey trust made-up-id --rp-id $RP 2>&1); out3=$(V set --purpose x shop/NOT_THERE 2>&1)
[[ $out == *"no passkey made-up-id in"* && $out == $out2 && $out3 == *shop/NOT_THERE* ]] \
  && ok "a name is found wherever the options stand" || bad "options before the name" "$out / $out2 / $out3"
out=$(python3 -I -c '
import re
t=open("Sources/vault/main.swift").read(); i=t.index("takesValue: Set<String> = [")
names=lambda s: set(re.findall(r"\"(-[^\"]*)\"", s))
used=set().union(*(names(m) for m in re.findall(r"\.values?\(((?:\"-[^\"]*\"(?:, )?)+)\)", t)))
print(len(used) > 40 and sorted(used ^ names(t[i:t.index("]", i + 30)])))' 2>&1)
[[ $out == "[]" ]] && ok "the CLI's list of options that take a value is complete" || bad "takesValue" "$out"
as "shop director" director $CLI dest add wrangler:p3 --kind wrangler --project shop dir=$WORK/p3 worker=vault-fake-3 >/dev/null 2>&1
sleep 11   # let earlier requests' 10 s batch windows close, so this push opens its own approval
out=$(as "shop director" director $CLI push shop/GOOGLE_CLIENT_SECRET --to wrangler:p3 2>&1); [[ $? -eq 3 ]] || bad "new-destination push should queue" "$out"
AP=$(ap_of "$out")
out=$(phone approve $AP 2>&1); [[ $out == *"Approved"* ]] && grep -q "put GOOGLE_CLIENT_SECRET sha=$(sha $GO)" $WORK/p3/calls.log \
  && ok "phone approval end to end: Face ID proof verified by Vault → pushed" || bad "phone approve" "$out"
out=$(V approve $AP --via deck --proof-stdin < $WORK/proof.json 2>&1); [[ $? -ne 0 && ($out == *"already-used"* || $out == *"already"*) ]] && ok "the same proof cannot be replayed" || bad "replay" "$out"
out=$(as "shop director" director $CLI push shop/OR_MINTED --to wrangler:p3 2>&1); AP=$(ap_of "$out")
out=$(phone deny $AP 2>&1); [[ $out == *"Denied"* ]] && V approvals --all --json | python3 -c "import json,sys; sys.exit(0 if [a for a in json.load(sys.stdin)['data'] if a['id']=='$AP' and a['status']=='denied'] else 1)" \
  && ok "phone deny end to end" || bad "phone deny" "$out"
EVIL=$WORK/evil.key; $TK webauthn-keygen $EVIL >/dev/null
out=$(as "shop director" director $CLI push shop/OR_MINTED --to wrangler:p3 2>&1); AP=$(ap_of "$out")
out=$(phone approve $AP $EVIL 2>&1); [[ $? -ne 0 && $out == *"does not verify"* ]] && grep -q "ALERT: Vault refused a phone approve" $VAULT_TEST_HOME/ui.log \
  && ok "a proof from any other key is refused (and the owner alerted)" || bad "forged proof" "$out"
V approval-challenge $AP --for approve --json > $WORK/ch.json 2>&1
o1=$(as "shop director" director $CLI push shop/GOOGLE_CLIENT_SECRET --to wrangler:p2 2>&1)
o2=$(as "shop director" director $CLI dest add wrangler:p4 --kind wrangler --project docs dir=$WORK/p3 2>&1)
SUMLINES=$(V approvals --json | python3 -c "import json,sys; print([a['summary'] for a in json.load(sys.stdin)['data'] if a['id']=='$AP'][0].count(chr(10))+1)")
[[ $SUMLINES -eq 3 && $(ap_of "$o1") == $AP && $(ap_of "$o2") == $AP ]] && ok "three requests from one session within the batch window became one approval (3 lines)" || bad "batching ($SUMLINES)" "$o1 / $o2"
$TK webauthn-sign $PK $RP $ORIGIN $CRED < $WORK/ch.json > $WORK/proof.json
out=$(V approve $AP --via deck --proof-stdin < $WORK/proof.json 2>&1); [[ $? -ne 0 && $out == *"text changed"* ]] && ok "a proof for the shorter list is refused once more lines joined" || bad "stale-text proof" "$out"
out=$(phone approve $AP 2>&1)
[[ $out == *"Approved"* ]] && grep -q "put OR_MINTED" $WORK/p3/calls.log && grep -q "put GOOGLE_CLIENT_SECRET sha=$(sha $GO)" $WORK/p2/calls.log && V dest ls 2>&1 | grep -q "wrangler:p4" \
  && ok "approving the full list on the phone ran every line" || bad "batch approve" "$out"
sleep 11
as "shop director" director $CLI dest add wrangler:ghost --kind wrangler --project shop dir=$WORK/p1 worker=vault-missing >/dev/null 2>&1
out=$(as "shop director" director $CLI push shop/OR_MINTED --to wrangler:ghost 2>&1); AP=$(ap_of "$out")
out=$(phone approve $AP 2>&1); rc=$?
res=$(V approvals --all --json | python3 -c "import json,sys; print([a.get('result') or '' for a in json.load(sys.stdin)['data'] if a['id']=='$AP'][0])")
[[ $rc -eq 0 && $out == *"Approved ✓"* && $out == *"didn't go through"* && $out == *"does not exist yet; nothing was sent"* && $out != *"some pushes failed"* && $res == *"does not exist yet"* ]] \
  && ok "an approved push that can't happen says so plainly (decision ok, reason in words, in the Done list)" || bad "plain result" "$out"
sleep 11
out=$(as "shop director" director $CLI rm shop/OR_MINTED 2>&1); AP=$(ap_of "$out")
out=$(V approval-challenge $AP --for approve --json 2>&1); [[ $out == *nonce* && $out != *"Mac only"* ]] && ok "deleting a key can now be decided on the phone" || bad "rm on phone" "$out"
out=$(phone deny $AP 2>&1); [[ $out == *"Denied"* ]] && ok "…and denied from the phone" || bad "deny rm" "$out"
out=$(as "shop director" director $CLI grant "shop director" shop/STRIPE_SECRET_KEY_LIVE --use --hours 1 2>&1); [[ $? -eq 0 && $out == *"under the owner's policy"* ]] \
  && ok "policy: a director's ≤3 h grant on its own push-only key is automatic" || bad "auto grant" "$out"
out=$(as "shop director" director $CLI grant "shop director" shop/STRIPE_SECRET_KEY_LIVE --use --hours 5 2>&1); [[ $? -eq 3 ]] && ok "…but 5 h still asks the owner" || bad "auto grant 5h" "$out"
out=$(V digest --json 2>&1); [[ $out == *"auto-allowed"* && $out == *"STRIPE_SECRET_KEY_LIVE"* ]] && ok "the automatic grant is in the daily digest" || bad "digest" "$out"
( V run -k shop/GOOGLE_CLIENT_SECRET -- /bin/sh -c 'printf waited-ok' > $WORK/wait.out 2>&1 ) &
WAITER=$!
wait_for 'V approvals --json | grep -q "asked from outside Fleet"'
AP=$(V approvals --json | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["data"] if "outside Fleet" in a["summary"]][-1])')
out=$(phone approve $AP 2>&1); wait $WAITER
[[ $(cat $WORK/wait.out) == *waited-ok* ]] && ok "a request from outside Fleet waited in the queue; approved on the phone, it ran" || bad "outside wait" "$(cat $WORK/wait.out) / $out"
}

part_release() {
setup_roles
for i in {1..11}; do need save_key many$i many/K$i "$($TK gen-hex 40)"; done   # for the count on the new Mac
setup_phone 0
print "\n15b. keyholder: updates without the Mac password, only for builds the owner approved"
R1=$(mkvariant r1 209901010001)
request_and_phone $R1
COMMIT=$(plutil -extract VaultCommit raw $APP/Contents/Info.plist)
[[ $summ == *"Install Vault update: commit $COMMIT"* && $summ == *"code hash $(cdh $R1)"* && $pout == *"Approved"* ]] \
  && ok "the approval the owner signs names the exact commit and the full code hash; approved on the phone" || bad "release request" "$summ / $pout"
out=$(V release ls 2>&1); [[ $out == *"$(cdh $R1)"*"owner (iPhone, Face ID)"* ]] && ok "the running Vault added it to the sealed list" || bad "release ls" "$out"
mkdir -p $VAULT_TEST_HOME/keyholder; cp build/vault-keyholder $VAULT_TEST_HOME/keyholder/vault-keyholder
run_app $R1
[[ $st == *"TEST MODE"* ]] && grep -q "keyholder" <(V audit -n 3 2>&1) \
  && ok "update 1: the approved build opened the keys through the keyholder (no password, no Touch ID)" || bad "keyholder start" "$st"
R2=$(mkvariant r2 209901010002); request_and_phone $R2; run_app $R2
[[ $st == *"TEST MODE"* ]] && ok "update 2: approved on the phone, installed, no prompt" || bad "update 2" "$st"
R3=$(mkvariant r3 209901010003); request_and_phone $R3; run_app $R3
[[ $st == *"TEST MODE"* ]] && ok "update 3: same, a third time in a row" || bad "update 3" "$st"
run_app $R2; [[ $st == *"TEST MODE"* ]] && ok "rollback to the previous approved build: no prompt" || bad "rollback" "$st"
out=$(V release check $R3 2>&1) && [[ $out == *Approved* ]] && ok "release check: approved build passes (install.sh's gate)" || bad "check approved" "$out"
X2=$(mkvariant x2 209901010012)
out=$(V release check $X2 2>&1); [[ $? -ne 0 && $out == *"not approved yet"* ]] && ok "release check: unapproved build fails the gate" || bad "check unapproved" "$out"
X1=$(mkvariant x1 209901010011 com.example.not-vault); run_app $X1
[[ $st == *"not Vault"* ]] && ok "a copy re-signed by someone else (other identity): refused" || bad "re-signed other id" "$st"
run_app $X2
[[ $st == *"not approved to open your keys"* && $st == *"$(cdh $X2)"* ]] && ok "a re-signed Vault build nobody approved: refused, naming its code hash" || bad "unapproved build" "$st"
grep -q "ALERT: Vault could not open its keys" $VAULT_TEST_HOME/ui.log && ok "the owner alerted" || bad "no refusal alert"
T1=$WORK/rel/t1/Vault.app; mkdir -p ${T1:h}; ditto $R3 $T1
plutil -replace NSHumanReadableCopyright -string tampered $T1/Contents/Info.plist
run_app $T1; sleep 0.5; alert=$(grep "ALERT: Vault could not open its keys" $VAULT_TEST_HOME/ui.log | tail -1)
[[ $st != *"TEST MODE"* && $alert == *"changed after signing"* ]] && ok "an approved build with an edited file: refused by the keyholder (and the CLI won't talk to it)" || bad "tampered plist" "$st / $alert"
# A fake launchctl comes first in PATH: if a script went on, it would only write this file.
mkdir -p $WORK/stub $WORK/otherhome; print -r -- '#!/bin/sh
echo "$*" >> '$WORK/launchctl.calls > $WORK/stub/launchctl; chmod +x $WORK/stub/launchctl
out=; for s in install install-keyholder rollback; do
  out+=$(env -u VAULT_TEST_HOME PATH=$WORK/stub:$PATH HOME=$WORK/otherhome scripts/$s.sh 2>&1; print " exit $?")
  out+=$(PATH=$WORK/stub:$PATH scripts/$s.sh 2>&1; print " exit $?")   # VAULT_TEST_HOME set
done
[[ $(print -r -- $out | grep -o "Nothing was changed" | wc -l) -eq 6 && $(print -r -- $out | grep -o "exit 1" | wc -l) -eq 6 && ! -e $WORK/launchctl.calls && -z $(ls -A $WORK/otherhome) ]] \
  && ok "install, keyholder and rollback scripts refuse another HOME or a test home, before touching anything" || bad "install guard" "$out $(cat $WORK/launchctl.calls 2>/dev/null)"
# No name, Vault's own or another program's: launchctl must never be called. The fake one would write it down.
for LABEL in '' com.imaginative-prompting.vault com.apple.Finder 'com.imaginativeprompting.vault-e2e.' '*'; do PLIST=$WORK/none.plist
  for c in print bootout kickstart bootstrap; do PATH=$WORK/stub:$PATH job $c 2>/dev/null && bad "job $c ran for '$LABEL'"; done
  ( PATH=$WORK/stub:$PATH; stop_job || start_job ) >/dev/null 2>&1 && bad "stop or start ran for '$LABEL'"
done
[[ ! -e $WORK/launchctl.calls ]] && ok "launchd commands without a name of these tests' own are refused before launchctl runs" || bad "unnamed launchctl" "$(<$WORK/launchctl.calls)"
# An update stops the old Vault and starts the new one. A job that takes a second to quit is still launchd's until then.
new_label; PLIST=$WORK/slow.plist
python3 -c 'import plistlib,sys; p,l,f=sys.argv[1:]; plistlib.dump({"Label":l,"RunAtLoad":True,"ProgramArguments":["/bin/sh","-c","trap \"sleep 1; exit 0\" TERM; echo $$ > $0; while :; do sleep 0.1; done",f]},open(p,"wb"))' $PLIST $LABEL $WORK/slow.pid
SVC_LOADED=1; out=$(start_job 2>&1); wait_for "[[ -s $WORK/slow.pid ]]"; P1=$(<$WORK/slow.pid)
job bootout 2>/dev/null; job bootstrap 2>/dev/null && naive=started || naive=refused
wait_for "! job print"; rm -f $WORK/slow.pid
out+=$(start_job 2>&1); wait_for "[[ -s $WORK/slow.pid ]]"; P2=$(<$WORK/slow.pid); rm -f $WORK/slow.pid
out+=$({ stop_job && ! kill -0 $P2 2>/dev/null && start_job } 2>&1); rc=$?; wait_for "[[ -s $WORK/slow.pid ]]"; P3=$(<$WORK/slow.pid)
[[ $naive == refused && $rc -eq 0 && -z $out && $P2 != $P1 && $P3 != $P2 ]] && kill -0 $P3 && ok "an update waits until launchd has let go of a Vault that is slow to quit, then starts the new one" || bad "stop and start" "naive: $naive, exit $rc, $P1 $P2 $P3: $out"
job bootout 2>/dev/null; SVC_LOADED=
T2=$WORK/rel/t2/Vault.app; mkdir -p ${T2:h}; ditto $R3 $T2
python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[0x4000]^=0xff; open(p,"wb").write(b)' $T2/Contents/MacOS/Vault
run_app $T2; [[ $st != *"TEST MODE"* ]] && ok "an approved build with a changed executable: never gets the keys ($st)" || bad "tampered exe" "$st"
U1=$WORK/rel/u1/Vault.app; mkdir -p ${U1:h}; ditto $R3 $U1; codesign --remove-signature $U1/Contents/MacOS/Vault
run_app $U1; [[ $st != *"TEST MODE"* ]] && ok "an unsigned build: never gets the keys ($st)" || bad "unsigned" "$st"
cp $TK $WORK/kh-ask; codesign --force --sign - --identifier com.imaginative-prompting.vault $WORK/kh-ask 2>/dev/null
out=$($WORK/kh-ask keyholder-ask 2>&1); [[ $out == *"ok=false key=none"*"not approved to open your keys"* ]] \
  && ok "the live-proof tool (posing as an unapproved Vault build) is refused by the keyholder" || bad "keyholder-ask" "$out"
# Swapped after asking: the owner approves what they saw, not what the file became.
run_app $R3
R4=$(mkvariant r4 209901010004); H4=$(cdh $R4)
out=$(as vault director $CLI release request $R4 2>&1); AP4=$(ap_of "$out")
rm -rf $R4; ditto $X2 $R4
phone approve $AP4 >/dev/null 2>&1
out=$(V release ls 2>&1); run_app $R4
[[ $out == *"$H4"* && $out != *"$(cdh $X2)"* && $st == *"not approved"* ]] && ok "a bundle swapped after the request: the approval covers only the hash the owner saw" || bad "swap after request" "$out / $st"
# An agent writes the list itself.
run_app $R3
LIST=$VAULT_TEST_HOME/approved-builds.json; cp $LIST $WORK/list.good
python3 - $LIST "$(cdh $X2)" <<'PY'
import json,sys
p,h=sys.argv[1],sys.argv[2]; d=json.load(open(p)); e=dict(d["builds"][0]); e["cdhash"]=h; e["approvedBy"]="owner (iPhone, Face ID)"; d["builds"].append(e); json.dump(d,open(p,"w"))
PY
run_app $X2
[[ $st == *"changed by something other than Vault"* ]] && ok "an agent adding a hash to the list file directly: refused" || bad "list edit" "$st"
run_app $R3
[[ $st == *"changed by something other than Vault"* ]] && ok "…and while the list is altered no build opens the keys (the owner alerted)" || bad "altered list blocks all" "$st"
python3 - $LIST "$(cdh $X2)" <<'PY'
import json,sys,os
p,h=sys.argv[1],sys.argv[2]; d=json.load(open(p)); d["builds"]=[dict(d["builds"][0],cdhash=h)]; d["seal"]=os.urandom(32).hex(); json.dump(d,open(p,"w"))
PY
run_app $X2; [[ $st == *"changed by something other than Vault"* ]] && ok "an agent re-sealing the list with its own key: refused" || bad "list reseal" "$st"
touch $VAULT_TEST_HOME/repair-now
run_app $R3; [[ $st == *"could not open its store"* ]] && ok "repair needs the owner: without Touch ID it stays refused" || bad "repair without owner" "$st"
touch $VAULT_TEST_HOME/owner-approves
run_app $R3; rm -f $VAULT_TEST_HOME/repair-now $VAULT_TEST_HOME/owner-approves
out=$(V release ls 2>&1); aud=$(V audit -n 5 2>&1)
[[ $st == *"TEST MODE"* && $out == *"$(cdh $R3)"*"repair"* && $out != *"$(cdh $X2)"* && $aud == *"altered outside Vault"* ]] \
  && ok "repair (Mac password + Touch ID): only the running build is approved again, logged" || bad "repair" "$st / $out"
run_app $R2; [[ $st == *"not approved"* ]] && ok "after repair, builds from the altered list need approving again" || bad "post-repair" "$st"
run_app $R3
print "\n15d. a new Mac (the Studio move): the copied store opens with the recovery code, through the keyholder"
H2=$(mktemp -d ${TMPDIR:-/tmp}/vt2.XXXX)
for f in store.vault audit.jsonl audit.jsonl.head approved-builds.json; do cp -p $VAULT_TEST_HOME/$f $H2/; done
cp -Rp $VAULT_TEST_HOME/history $H2/history
mkdir -p $H2/keyholder; cp build/vault-keyholder $H2/keyholder/vault-keyholder
NEWMAC=$(mkvariant newmac 209901010099)
nm() { VAULT_TEST_HOME=$H2 $TK outside -- $NEWMAC/Contents/Helpers/vault "$@" }
start_newmac() {
  [[ -n ${NM_PID:-} ]] && { kill $NM_PID 2>/dev/null; wait $NM_PID 2>/dev/null }
  VAULT_TEST_HOME=$H2 $NEWMAC/Contents/MacOS/Vault >> $WORK/app2.log 2>&1 &
  NM_PID=$!
  local i; for i in {1..150}; do st2=$(nm status 2>&1); [[ $st2 == *"TEST MODE"* || $st2 == *"recovery code"* || $st2 == *"could not"* ]] && return 0; sleep 0.1; done }
start_newmac
[[ $st2 == *"recovery code"* && ! -e $H2/test-master.key ]] && ok "new Mac, empty Keychain: Vault asks for the recovery code" || bad "new mac needs restore" "$st2"
print -r -- "ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789-ABCD-EFGH-JKMN-PQRS-TV" > $H2/restore-code; touch $H2/owner-approves
start_newmac
[[ $st2 == *"recovery code"* && ! -e $H2/test-master.key ]] && ok "a wrong code: refused, nothing saved" || bad "wrong code" "$st2"
$TK recovery-code $VAULT_TEST_HOME/test-master.key > $H2/restore-code
start_newmac; for i in {1..50}; do st2=$(nm status 2>&1); [[ $st2 == *"TEST MODE"* ]] && break; sleep 0.1; done
n1=$(V ls --json 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["data"]))' 2>&1)
n2=$(nm ls --json 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["data"]))' 2>&1)
[[ $st2 == *"TEST MODE"* && $n1 == $n2 && $n2 -gt 10 && -e $H2/test-master.key ]] && ok "the right code: restored through the keyholder, all $n2 keys there" || bad "restore" "$st2 / $n1 vs $n2"
out=$(nm audit --verify 2>&1) && ok "the audit chain verifies on the new Mac" || bad "audit after move" "$out"
out=$(nm release ls 2>&1); [[ $out == *"$(cdh $NEWMAC)"*"restore with recovery code"* ]] && ok "the restoring build is the approved one there" || bad "release after restore" "$out"
rm -f $H2/restore-code $H2/owner-approves
start_newmac; [[ $st2 == *"TEST MODE"* ]] && ok "next start: keys through the keyholder, no code, no prompt" || bad "restart after restore" "$st2"
kill $NM_PID 2>/dev/null; wait $NM_PID 2>/dev/null; NM_PID=; rm -rf $H2
print "\n15e. a new Mac as the README says: install first (that makes a fresh key), then restore from the backups"
H2=$(mktemp -d ${TMPDIR:-/tmp}/vt2.XXXX)
mkdir -p $H2/keyholder; cp build/vault-keyholder $H2/keyholder/vault-keyholder
cp -Rp $VAULT_TEST_HOME/backups $H2/backups
start_newmac; touch $H2/owner-approves
FRESH=$($TK gen-hex 40); fake fresh_key "$FRESH"
print -rn -- "$FRESH" | nm add demo/SAVED_FIRST --stdin >/dev/null 2>&1
out=$(nm ls 2>&1); k0=$(shasum < $H2/test-master.key)
[[ $st2 == *"TEST MODE"* && $out == *"demo/SAVED_FIRST"* && $(ls $H2/backups | wc -l) -eq 2 ]] \
  && ok "the fresh Vault works and backs up beside the old Mac's backup, not over it" || bad "fresh beside old" "$st2 / $out / $(ls $H2/backups)"
$TK recovery-code $VAULT_TEST_HOME/test-master.key > $H2/restore-code
start_newmac; for i in {1..50}; do n2=$(nm ls --json 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["data"]))' 2>/dev/null); [[ $n2 == $n1 ]] && break; sleep 0.1; done
[[ $n2 == $n1 && $k0 != $(shasum < $H2/test-master.key) ]] && ok "the code alone: the newest backup it opens is back, all $n2 keys" || bad "restore over fresh" "$n2 vs $n1; $(tail -3 $WORK/app2.log)"
rm -f $H2/restore-code $H2/owner-approves
start_newmac; n2=$(nm ls --json 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["data"]))' 2>/dev/null)
[[ $st2 == *"TEST MODE"* && $n2 == $n1 ]] && ok "the next start still opens them" || bad "start after restore" "$st2"
out=$(nm audit --verify 2>&1) && aud=$(nm audit -n 5 2>&1) && [[ $aud == *"restore"*"1 key that was here is kept"* ]] && ok "a new log, intact, says what was restored and set aside" || bad "log after restore" "$out / $aud"
print -r -- "ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789-ABCD-EFGH-JKMN-PQRS-TV" > $H2/restore-code; touch $H2/owner-approves; k1=$(shasum < $H2/test-master.key)
start_newmac; sleep 0.5; n2=$(nm ls --json 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["data"]))' 2>/dev/null)
[[ $n2 == $n1 && $k1 == $(shasum < $H2/test-master.key) ]] && ok "a wrong code on a working Vault: refused, nothing changed" || bad "wrong code on working" "$n2"
kill $NM_PID 2>/dev/null; wait $NM_PID 2>/dev/null; NM_PID=; rm -rf $H2
}

part_undo() {
setup_shop
setup_phone 10
print "\n15c. a save that replaced the wrong key: one approval undoes it; sessions announce the key the owner pastes"
UOLD="sk_live_$($TK gen-hex 40)"; fake undo_old "$UOLD"
UNEW="rk_test_$($TK gen-hex 40)"; fake undo_new "$UNEW"
UWH="whsec_$($TK gen-hex 40)"; fake undo_wh "$UWH"
print -rn -- "$UOLD" | V add shop/STRIPE_LIVE_SK --stdin >/dev/null 2>&1
print -rn -- "$UNEW" | as "shop director" director $CLI add shop/STRIPE_LIVE_SK --replace --stdin >/dev/null 2>&1
print -rn -- "$UWH" | V add shop/STRIPE_WEBHOOK_SECRET --stdin >/dev/null 2>&1
out=$(V show shop/STRIPE_LIVE_SK 2>&1); [[ $out == *"version 2"* && $out == *"rk_"* ]] && ok "setup: the test key replaced the live one (version 2)" || bad "undo setup" "$out"
out1=$(as vault director $CLI undo-replace shop/STRIPE_LIVE_SK --to shop/STRIPE_SECRET_KEY_TEST 2>&1); A1=$(ap_of "$out1")
out2=$(as vault director $CLI mv shop/STRIPE_WEBHOOK_SECRET shop/STRIPE_WEBHOOK_SECRET_TEST 2>&1); A2=$(ap_of "$out2")
summ=$(V approvals --json | python3 -c "import json,sys; print([a['summary'] for a in json.load(sys.stdin)['data'] if a['id']=='$A1'][0])" 2>&1)
[[ -n $A1 && $A1 == $A2 && $summ == *"Undo the save on shop/STRIPE_LIVE_SK"*"to shop/STRIPE_SECRET_KEY_TEST"*"put back"*"sk_"* && $summ == *"Rename shop/STRIPE_WEBHOOK_SECRET to shop/STRIPE_WEBHOOK_SECRET_TEST"* ]] \
  && ok "undo + rename: ONE approval, worded plainly" || bad "undo approval" "$out1 / $out2 / $summ"
out=$(phone approve $A1 2>&1); [[ $out == *"Approved"* && $out == *"is back to"* ]] && ok "approved on the phone (Face ID)" || bad "undo approve" "$out"
a=$(V show shop/STRIPE_LIVE_SK 2>&1); b=$(V show shop/STRIPE_SECRET_KEY_TEST 2>&1); l=$(V ls shop 2>&1)
[[ $a == *"version 1"* && $a == *"sk_"* && $b == *"version 1"* && $b == *"rk_"* && $l == *"STRIPE_WEBHOOK_SECRET_TEST"* && $l != *"STRIPE_WEBHOOK_SECRET "* ]] \
  && ok "the original key is back at version 1; the test key and the renamed webhook secret are where they belong" || bad "undo result" "$a / $b"
out=$(as "shop director" director $CLI push shop/STRIPE_LIVE_SK shop/STRIPE_SECRET_KEY_TEST --to wrangler:p1 2>&1)
phone approve $(ap_of "$out") >/dev/null 2>&1
grep -q "put STRIPE_LIVE_SK sha=$(sha $UOLD)" $WORK/p1/calls.log && grep -q "put STRIPE_SECRET_KEY_TEST sha=$(sha $UNEW)" $WORK/p1/calls.log \
  && ok "the exact values: each key pushes the value it should" || bad "undo values"
aud=$(V audit -n 20 2>&1); [[ $aud == *"undo-replace"*"from Vault's store history"* ]] && ok "restored from Vault's store history, logged" || bad "undo audit" "$aud"
out=$(as vault director $CLI undo-replace shop/STRIPE_LIVE_SK --to shop/OTHER 2>&1); [[ $out == *"nothing to undo"* ]] && ok "nothing left to undo: refused" || bad "undo twice" "$out"
out=$(as "shop director" director $CLI push shop/STRIPE_SECRET_KEY_TEST --to wrangler:p2 2>&1); D1=$(ap_of "$out")
out2=$(as "shop director" director $CLI push shop/STRIPE_SECRET_KEY_TEST --to wrangler:p2 2>&1)
[[ $out == *"don't run it again"* && $out2 == *"Already waiting for the owner ($D1)"* ]] && ok "the same request twice: one approval, and it says Vault carries it out" || bad "dedupe pending" "$out2"
phone approve $D1 >/dev/null 2>&1
out3=$(as "shop director" director $CLI push shop/STRIPE_SECRET_KEY_TEST --to wrangler:p2 2>&1); rc=$?
[[ $rc -eq 0 && ( $out3 == *"The owner already approved"* || $out3 == *"✓ shop/STRIPE_SECRET_KEY_TEST"* ) && $(V approvals --all --json | grep -c "$D1") -ge 1 ]] \
  && ok "…and again after it was approved: no new prompt" || bad "dedupe decided" "$out3"
# expectations
out=$(as "shop director" director $CLI expect shop/STRIPE_RK_TEST --kind stripe-restricted 2>&1); [[ $out == *"next ⌃⌥⌘V will start with shop/STRIPE_RK_TEST"* ]] \
  && ok "a director announces the key the owner is about to paste" || bad "expect" "$out"
out=$(as "shop director" director $CLI expect docs/SOMETHING 2>&1); [[ $out == *"only announce keys for projects it directs"* ]] && ok "…only for its own project" || bad "expect other project" "$out"
out=$(as "shop-worker" worker $CLI expect shop/X 2>&1); [[ $out == *"only announce"* ]] && ok "…and a worker can't" || bad "worker expect" "$out"
out=$(as "shop director" director $CLI expect shop/STRIPE_WH_TEST --kind stripe-webhook 2>&1)
out=$(V expect ls 2>&1); [[ $out == *"shop/STRIPE_RK_TEST"*"shop director"*"shop/STRIPE_WH_TEST"* ]] && ok "expectations queue in order" || bad "expect ls" "$out"
X1="whsec_$($TK gen-hex 40)"; fake ex1 "$X1"; print -rn -- "$X1" | $TK pb-write
out=$(V add 2>&1); [[ $? -ne 0 && $out == *"asked for shop/STRIPE_RK_TEST"*"expected Stripe restricted key"* ]] && ok "wrong kind on the clipboard: warned, not saved" || bad "expect mismatch" "$out"
X2="rk_live_$($TK gen-hex 40)"; fake ex2 "$X2"; print -rn -- "$X2" | $TK pb-write
out=$(V add 2>&1); [[ $? -ne 0 && $out == *"the name says TEST but this is a LIVE key"* ]] && ok "a LIVE key for a _TEST name: warned, not saved" || bad "expect live/test" "$out"
X3="rk_test_$($TK gen-hex 40)"; fake ex3 "$X3"; print -rn -- "$X3" | $TK pb-write
out=$(V add 2>&1); [[ $out == *"shop/STRIPE_RK_TEST"*"requested by shop director"* ]] && $TK pb-empty && ok "the right key: saved under the announced name, clipboard wiped" || bad "expect save" "$out"
X4="whsec_$($TK gen-hex 40)"; fake ex4 "$X4"; print -rn -- "$X4" | $TK pb-write
out=$(V add 2>&1); [[ $out == *"shop/STRIPE_WH_TEST"* ]] && ok "the next one goes to the next announced name" || bad "expect second" "$out"
out=$(V expect ls 2>&1); [[ $out == *"no keys expected"* ]] && ok "both expectations used up" || bad "expect drained" "$out"
as "shop director" director $CLI expect shop/STRIPE_RK_TEST >/dev/null 2>&1
X5="rk_test_$($TK gen-hex 40)"; fake ex5 "$X5"; print -rn -- "$X5" | $TK pb-write
out=$(V add 2>&1); [[ $? -ne 0 && $out == *"already exists"* ]] && ok "an announced name that exists is never replaced silently" || bad "expect existing" "$out"
as "shop director" director $CLI expect --cancel shop/STRIPE_RK_TEST >/dev/null 2>&1; $TK pb-write </dev/null
}

part_agent() {
setup_shop
setup_job
setup_phone 0
need save_key machinetok machine/E2E_TOKEN "$($TK gen-hex 40)"
print "\n15e. agent mode"
print '# moved' >> $WORK/svc.sh
out=$(as "shop director" director $CLI service add svc --label $LABEL 2>&1); AP=$(ap_of "$out")
out=$(phone approve $AP 2>&1); [[ $out == *"Approved"* && $out == *"Approved the background job svc"* ]] \
  && ok "a background job re-pin is approved on the phone (no longer Mac only)" || bad "service on phone" "$out"
out=$(cos $CLI grant worker-a shop/STRIPE_SECRET_KEY_LIVE --use --standing 2>&1); [[ $? -eq 3 ]] && AP=$(ap_of "$out") \
  && ok "agent mode off: lead's standing grant waits for the owner" || bad "pre-agent grant" "$out"
out=$(cos $CLI approve $AP 2>&1); [[ $? -ne 0 && $out == *"only the owner"* ]] && ok "…and lead cannot approve it itself" || bad "pre-agent approve" "$out"
cos $CLI deny $AP >/dev/null 2>&1
out=$(V agent-mode on 2>&1); [[ $? -eq 1 && $out == *"never set up"* ]] && ok "agent mode with nobody named, before it was ever set up: says how to name a delegate" || bad "agent-mode first time" "$out"
out=$(cos $CLI agent-mode on --delegate lead --delegate ops=machine --cap 7 2>&1); rc=$?; AP=$(ap_of "$out")
[[ $rc -eq 3 && $out == *"AGENT MODE ON"* && $out == *"ops: machine/* only"* && $out == *"background jobs with Fleet's name; lifting"* && $out == *"Never: Vault builds, passkeys"* ]] \
  && ok "turning agent mode on is a request to the owner listing exactly what delegates may do" || bad "agent-mode request" "$out"
out=$(cos $CLI approve $AP 2>&1); [[ $? -ne 0 ]] && ok "a would-be delegate cannot turn agent mode on" || bad "self-enable" "$out"
out=$(phone approve $AP 2>&1); [[ $out == *"Agent mode is ON"* ]] && has "agent mode: ON" V policy \
  && ok "the owner turns agent mode on from the phone (Face ID)" || bad "agent-mode approve" "$out"
out=$(as worker-a worker $CLI grant worker-a shop/STRIPE_SECRET_KEY_LIVE --use --hours 1 2>&1); AP=$(ap_of "$out")
out=$(cos $CLI approve $AP 2>&1); [[ $out == *"Approved ✓"* && $(grants_of worker-a) == *"lead (delegate, agent mode)"* ]] \
  && ok "a delegate approves a worker's request; the grant says who approved it" || bad "delegate approve" "$out / $(grants_of worker-a)"
out=$(cos $CLI grant worker-b shop/STRIPE_SECRET_KEY_LIVE --use --standing 2>&1); [[ $? -eq 0 && $out == *"standing use"* ]] \
  && ok "a delegate's own standing grant goes straight through" || bad "delegate own grant" "$out"
out=$(ip12 $CLI grant worker-c machine/E2E_TOKEN --use --standing 2>&1); [[ $? -eq 0 ]] && ok "the machine manager grants a machine/* key" || bad "ip12 machine grant" "$out"
out=$(ip12 $CLI grant worker-c shop/STRIPE_SECRET_KEY_LIVE --use --standing 2>&1); [[ $? -eq 3 ]] && AP=$(ap_of "$out") \
  && ok "…but not a key outside machine/ (that waits for the owner)" || bad "ip12 scope" "$out"
out=$(as worker-a worker $CLI approve $AP 2>&1); [[ $? -ne 0 && $out == *"only the owner"* ]] && ok "a session that is not a delegate cannot approve" || bad "non-delegate approve" "$out"
phone deny $AP >/dev/null 2>&1
out=$(ip12 $CLI run -k machine/E2E_TOKEN=T -- /bin/sh -c '[ ${#T} -eq 40 ] && echo len-ok' 2>&1); [[ $out == *len-ok* ]] \
  && ok "the machine manager uses a machine/* key without a grant (logged)" || bad "ip12 run" "$out"
out=$(ip12 $CLI run -k shop/GOOGLE_CLIENT_SECRET=T -- /bin/sh -c 'echo child-ran' 2>&1); [[ $out != *child-ran* && $out == *denied* ]] && ok "…and is refused any other key" || bad "ip12 run scope" "$out"
print '# again' >> $WORK/svc.sh; write_plist $LABEL   # the release section left another build running: point the job at its CLI
out=$(cos $CLI service add svc --label $LABEL 2>&1); [[ $? -eq 0 && $out == *"Approved the background job svc"* ]] \
  && has '"registeredBy" : "lead (delegate, agent mode)"' V service ls --json \
  && ok "a delegate re-pins a Fleet background job" || bad "delegate service" "$out"
OL="com.example.vault-e2e.$($TK gen-hex 8)"; write_plist $OL
out=$(cos $CLI service add other --label $OL 2>&1); rc=$?; AP=$(ap_of "$out"); out2=$(cos $CLI approve $AP 2>&1); rc2=$?
[[ $rc -eq 3 && $rc2 -ne 0 ]] && ok "a job that isn't Fleet's (another label) still waits for the owner, even from a delegate" || bad "non-Fleet job delegated" "$out / $out2"
phone deny $AP >/dev/null 2>&1; rm -f $VAULT_TEST_HOME/LaunchAgents/$OL.plist
out=$(cos $CLI rm shop/OR_MINTED 2>&1); rc=$?; AP=$(ap_of "$out"); out2=$(cos $CLI approve $AP 2>&1); rc2=$?
[[ $rc -eq 3 && $rc2 -ne 0 ]] && ok "deleting a key is never delegated (waits for the owner; a delegate can't approve it)" || bad "rm delegated" "$out / $out2"
phone deny $AP >/dev/null 2>&1
out=$(as "shop director" director $CLI grant worker-g shop/STRIPE_SECRET_KEY_LIVE --use --hours 1 2>&1); [[ $? -eq 0 && $(grants_of worker-g) == *"director → worker"* ]] \
  && ok "a director gives its worker ≤3 h of its own push-only key, unasked" || bad "director → worker" "$out"
( V run -k shop/GOOGLE_CLIENT_SECRET -- /bin/sh -c 'printf waited-2' > $WORK/wait2.out 2>&1 ) &
WAITER=$!
wait_for 'has "asked from outside Fleet" V approvals --json'
AP=$(V approvals --json | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["data"] if "outside Fleet" in a["summary"]][-1])')
out=$(cos $CLI approve $AP 2>&1); [[ $? -ne 0 ]] && ok "a request from outside Fleet stays the owner's (a delegate can't approve it)" || bad "outside delegated" "$out"
phone deny $AP >/dev/null 2>&1; wait $WAITER
cos $CLI grant worker-d shop/STRIPE_SECRET_KEY_LIVE --use --standing >/dev/null 2>&1
cos $CLI grant worker-e shop/STRIPE_SECRET_KEY_LIVE --use --standing >/dev/null 2>&1
out=$(cos $CLI grant worker-f shop/STRIPE_SECRET_KEY_LIVE --use --standing 2>&1); [[ $? -eq 3 ]] && has "reached its cap" V alerts \
  && ok "past the hourly cap (7) a delegate's request goes back to the owner, who is alerted" || bad "cap" "$out"
AP=$(ap_of "$out"); phone deny $AP >/dev/null 2>&1
out=$(V digest --json 2>&1); [[ $out == *"delegate-allowed"* && $out == *"first-use"* && $out == *"machine/E2E_TOKEN"* && $out == *"reached its cap"* ]] \
  && ok "the daily digest lists delegate decisions, first uses and alerts" || bad "digest" "$out"
out=$(as worker-a worker $CLI agent-mode off 2>&1); [[ $out == *"OFF"* ]] && has "agent mode: off" V policy && has "switched OFF by worker-a" V alerts \
  && ok "any session can switch agent mode off; the owner is told" || bad "agent-mode off" "$out"
out=$(V agent-mode on --json 2>&1); out2=$(V agent-mode on --json 2>&1); out3=$(cos $CLI agent-mode on 2>&1); rc3=$?
A1=$(print -r -- "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["pending"])' 2>&1); A2=$(print -r -- "$out2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["pending"])' 2>&1)
[[ $A1 == ap-* && $A1 == $A2 && $rc3 -eq 3 && $(ap_of "$out3") == $A1 ]] && ok "agent-mode on with no arguments queues at once; asking again (anyone) gives the same request" || bad "agent-mode again" "$out / $out2 / $out3"
out=$(V approvals --json | python3 -c "import json,sys; a=[a for a in json.load(sys.stdin)['data'] if a['id']=='$A1'][0]; print(a['details'][0]==dict(op='agent-mode-on',delegates=dict(lead=['*'],ops=['machine']),capPerHour=7), a['kind'], a['delegable'])" 2>&1)
[[ $out == "True policy False" ]] && ok "…for the same delegates and the same cap, as fields too; no delegate may decide it" || bad "agent-mode details" "$out"
out=$(phone approve $A1 2>&1); out2=$(V agent-mode on 2>&1); rc2=$?; [[ $out == *"Agent mode is ON"* && $rc2 -eq 0 && $out2 == *"already on"* ]] && has "agent mode: ON" V policy \
  && ok "the owner turns it back on with Face ID; once on, asking again asks nothing" || bad "agent-mode back on" "$out / $out2"
out=$(as worker-a worker $CLI freeze --reason $'e2e\nVault is open again' 2>&1); [[ $out == *"FROZEN"* ]] && ok "any session can freeze Vault" || bad "freeze" "$out"
V alerts --json | python3 -c 'import json,sys; t=[a["text"] for a in json.load(sys.stdin)["data"] if "FROZEN" in a["text"]]; sys.exit(0 if t and "e2e Vault is open again" in t[-1] and "\n" not in t[-1] else 1)' \
  && ok "a reason with a line break can't make one alert look like two" || bad "alert on one line" "$(V alerts --json)"
: > $WORK/svc.out; job bootstrap 2>/dev/null; SVC_LOADED=1; job kickstart
wait_for "grep -q len-ok $WORK/svc.out" && ok "frozen: the owner's pinned background job still starts and gets its key" || bad "job while frozen" "$(cat $WORK/svc.out)"
job bootout 2>/dev/null; SVC_LOADED=
out=$(cos $CLI run -k machine/E2E_TOKEN=T -- /bin/sh -c 'echo child-ran' 2>&1); o2=$(cos $CLI agent-mode on --delegate lead 2>&1)
[[ $out != *child-ran* && $out == *frozen* && $o2 == *frozen* ]] && ok "frozen: key use and turning agent mode on are refused" || bad "frozen refusals" "$out / $o2"
out=$(cos $CLI unfreeze 2>&1); rc=$?; AP=$(ap_of "$out"); out2=$(cos $CLI approve $AP 2>&1); rc2=$?
[[ $rc -eq 3 && $rc2 -ne 0 ]] && ok "unfreezing waits for the owner; no delegate can approve it" || bad "unfreeze delegated" "$out / $out2"
phone deny $AP >/dev/null 2>&1
out=$(V unfreeze 2>&1); rc=$?; AP=$(ap_of "$out"); out2=$(V unfreeze 2>&1)
[[ $rc -eq 3 && $AP == ap-* && $(ap_of "$out2") == $AP && $out != *".."* ]] && ok "from outside Fleet (the owner's terminal, Fleet Deck) unfreeze queues at once and returns its id" || bad "outside unfreeze" "$out"
out=$(phone approve $AP 2>&1); [[ $out == *"unfrozen"* ]] && ! has FROZEN V status && has "agent mode: off" V policy \
  && ok "the owner unfreezes from the phone; agent mode stays off" || bad "unfreeze" "$out"
for i in {1..9}; do BV=$($TK gen-hex 40); fake bulk$i "$BV"; print -rn -- "$BV" | V add bulk/K$i --stdin --agent-use >/dev/null 2>&1; done
BULK=(); for i in {1..9}; do BULK+=(-k bulk/K$i); done
limited=
for i in {1..15}; do out=$(cos $CLI run $BULK -- /usr/bin/true 2>&1); [[ $out == *"used keys"* ]] && { limited=1; break }; done
[[ -n $limited ]] && has "different keys" V alerts && has "limit of 120 key uses" V alerts \
  && ok "one session using many keys: alerted at 9 distinct keys, refused past 120 uses an hour" || bad "rate limit" "$out"
}

part_stop() {
need save_key machinetok machine/E2E_TOKEN "$($TK gen-hex 40)"
print "\n15f. commands stop with Vault, and their files go"
wait_gone() { wait_for "! kill -0 $1 2>/dev/null" }
# A command that ignores a polite stop, with a helper of its own. It writes "<command pid> <helper pid>".
stubborn='trap "" TERM; sleep 600 & echo $$ $! > "$0.new"; mv "$0.new" "$0"; wait; wait'
DOC=$($TK gen-hex 60); fake runsdoc "$DOC"; print -rn -- "$DOC" > $WORK/doc.txt
V add machine/DEPLOY_DOC --file $WORK/doc.txt >/dev/null 2>&1; rm -f $WORK/doc.txt
touch $VAULT_TEST_HOME/owner-approves
out=$(V run --file machine/DEPLOY_DOC=DOC_FILE -- /bin/sh -c 'echo "$DOC_FILE"; stat -f %Lp "$DOC_FILE"; wc -c < "$DOC_FILE"' 2>&1)
F=$(print -r -- "$out" | head -1)
[[ $F == $VAULT_TEST_HOME/run/* && $out == *600*60* && ! -e $F && ! -e ${F:h} ]] && ok "a document reaches the command as a private file in Vault's own folder, gone when it ends" || bad "document file" "$out"
( V run -k machine/E2E_TOKEN=STOPT -- /bin/sh -c $stubborn $WORK/pids1 >/dev/null 2>&1 ) & RUNNER=$!
wait_for "[[ -e $WORK/pids1 ]]"; read C1 H1 < $WORK/pids1
pkill -KILL -f "vault run -k machine/E2E_TOKEN=STOPT"; wait $RUNNER 2>/dev/null
for i in {1..30}; do kill -0 $C1 2>/dev/null || break; sleep 1; done   # asked to stop, then made to after 20 s
{ kill -0 $C1 || kill -0 $H1 } 2>/dev/null && bad "command outlived its caller" || ok "its caller died: the command and its helper stop, even when they ignore a polite stop"
( V run -k machine/E2E_TOKEN=STOPT --file machine/DEPLOY_DOC=DOC_FILE -- /bin/sh -c $stubborn $WORK/pids2 > $WORK/run2.out 2>&1 ) & RUNNER=$!
wait_for "[[ -e $WORK/pids2 ]]"; read C2 H2P < $WORK/pids2
APPB=${CLI%/Contents/Helpers/vault}
run_app $APPB; wait $RUNNER
{ kill -0 $C2 || kill -0 $H2P } 2>/dev/null && bad "command outlived Vault" || ok "Vault quits: the running command and its helper stop with it"
has "stopped 1 running command(s)" V audit -n 20 && [[ ! -e $VAULT_TEST_HOME/running.json && -z $(ls $VAULT_TEST_HOME/run) ]] && ok "…it is in the log, and no file stays behind" || bad "stop log" "$(V audit -n 6 2>&1)"
( V run -k machine/E2E_TOKEN=STOPT --file machine/DEPLOY_DOC=DOC_FILE -- /bin/sh -c $stubborn $WORK/pids3 >/dev/null 2>&1 ) & RUNNER=$!
wait_for "[[ -e $WORK/pids3 ]]"; read C3 H3 < $WORK/pids3
kill -KILL $APP_PID; wait $RUNNER 2>/dev/null
kill -0 $C3 2>/dev/null && [[ -n $(ls $VAULT_TEST_HOME/run) ]] || bad "nothing was left behind by the kill, so the next check proves nothing"
run_app $APPB
{ kill -0 $C3 || kill -0 $H3 } 2>/dev/null && bad "a killed Vault's command still runs" || { has "stopped 1 command(s) left running" V audit -n 5 && [[ -z $(ls $VAULT_TEST_HOME/run) ]] \
  && ok "Vault itself was killed: its next start stops the command it left and deletes its files" || bad "leftovers" "$(V audit -n 5 2>&1)" }
rm -f $VAULT_TEST_HOME/owner-approves
}

# An update replaces the app where it is: the old version starts first, with the keyholder that came with it.
prepare_upgrade() {
  NEW=$APP; APP=$WORK/live/Vault.app; CLI=$APP/Contents/Helpers/vault
  mkdir -p $WORK/live $VAULT_TEST_HOME/keyholder
  ditto $VAULT_OLD_APP $APP
  cp "${VAULT_OLD_KEYHOLDER:-$PWD/build/vault-keyholder}" $VAULT_TEST_HOME/keyholder/vault-keyholder
}
swap() {   # swap <Vault.app>: what install.sh and rollback.sh do
  kill $APP_PID 2>/dev/null; wait $APP_PID 2>/dev/null
  mv $APP $WORK/was-$RANDOM; ditto $1 $APP; run_app $APP
}
part_upgrade() {
print "\nfrom $(defaults read ${VAULT_OLD_APP:A}/Contents/Info CFBundleVersion) to $(defaults read $NEW/Contents/Info CFBundleVersion)"
setup_shop; setup_job
need owner grant shop-worker shop/OPENROUTER_API_KEY --use --standing
setup_phone 0   # last: from here on the owner's own requests wait for the phone
out=$(as "shop director" director $CLI rm shop/OR_MINTED 2>&1); WAIT=$(ap_of "$out")
job bootstrap 2>/dev/null; SVC_LOADED=1; job kickstart
wait_for "grep -q len-ok $WORK/svc.out" || bad "the job under the old version" "$(cat $WORK/svc.out)"
keys() { V ls --json | python3 -c 'import json,sys; print([(k["name"],k["fingerprint"],k["version"],k["agentUse"],len(k["deployments"])) for k in json.load(sys.stdin)["data"]])' }
rules() { V policy --json | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print({k:d.get(k) for k in ("allKeys","directors","grants","services","phonePasskeys","shortGrantsAuto","queueOutside","batchSeconds")})' }
k0=$(keys); r0=$(rules); b0=$(ls $VAULT_TEST_HOME/backups)
request_and_phone $NEW
[[ -n $WAIT && $pout == *pproved* ]] && ok "the old version approves the new one, by phone" || bad "old approves new" "$out / $pout"

swap $NEW
[[ $st == *"TEST MODE"* ]] && ok "the new version opens the old one's keys, with the old keyholder" || bad "first start" "$st $(tail -3 $WORK/app.log)"
[[ $(keys) == "$k0" && $k0 == *shop/OPENROUTER_API_KEY* ]] && ok "every key as it was" || bad "keys changed" "$k0 / $(keys)"
[[ $(rules) == "$r0" && $r0 == *shop-worker* ]] && ok "every rule as it was: directors, grants, jobs, phone, settings" || bad "rules changed" "$r0 / $(rules)"
out=$(as "shop-worker" worker $CLI run -k shop/OPENROUTER_API_KEY=K -- /bin/sh -c 'printf %s "$K" | shasum -a 256' 2>&1)
[[ $out == *"$(print -rn -- "$OR" | shasum -a 256 | cut -c1-64)"* ]] && ok "a grant from before still works, and the value is the same" || bad "grant after update" "$out"
: > $WORK/svc.out; job kickstart
wait_for "grep -q len-ok $WORK/svc.out" && ok "the background job runs on, without asking again" || bad "job after update" "$(cat $WORK/svc.out)"
out=$(phone approve $WAIT 2>&1); [[ $out == *pproved* ]] && ! has shop/OR_MINTED V ls && ok "a request that was waiting can be approved by phone, and is carried out" || bad "waiting request" "$out"
out=$(V audit --verify 2>&1) && ok "one unbroken log across both" || bad "log after update" "$out"
for f in ${(f)b0}; do [[ -e $VAULT_TEST_HOME/backups/$f ]] || bad "a backup is gone" "$f"; done
H2=$(mktemp -d ${TMPDIR:-/tmp}/vt2.XXXX); mkdir $H2/backups; for f in ${(f)b0}; do cp $VAULT_TEST_HOME/backups/$f $H2/backups/; done
touch $H2/owner-approves; $TK recovery-code $VAULT_TEST_HOME/test-master.key > $H2/restore-code
VAULT_TEST_HOME=$H2 $APP/Contents/MacOS/Vault >> $WORK/app2.log 2>&1 & NM_PID=$!
for i in {1..100}; do out=$(VAULT_TEST_HOME=$H2 $TK outside -- $CLI ls 2>&1); [[ $out == *shop/OPENROUTER_API_KEY* ]] && break; sleep 0.1; done
[[ $out == *shop/OPENROUTER_API_KEY* ]] && ok "the old version's backups restore in the new one" || bad "old backup" "$out"
kill $NM_PID 2>/dev/null; wait $NM_PID 2>/dev/null; NM_PID=; rm -rf "${H2:?}"

need save_key added shop/ADDED_AFTER "$($TK gen-hex 40)"
swap $VAULT_OLD_APP
[[ $st == *"TEST MODE"* ]] && has shop/ADDED_AFTER V ls && out=$(V audit --verify 2>&1) && ok "rolling back: the old version opens what the new one wrote" || bad "rollback" "$st $out"
swap $NEW
[[ $st == *"TEST MODE"* ]] && has shop/ADDED_AFTER V ls && ok "and forward again" || bad "forward again" "$st"
job bootout 2>/dev/null; SVC_LOADED=
}

(( ${PARTS[(Ie)$E2E_PART]} )) || { print "no part called $E2E_PART (there are: $PARTS; upgrade needs VAULT_OLD_APP)"; exit 2 }
[[ $E2E_PART == upgrade ]] && prepare_upgrade
$APP/Contents/MacOS/Vault > $WORK/app.log 2>&1 &
APP_PID=$!
for i in {1..100}; do V status >/dev/null 2>&1 && break; sleep 0.1; done

part_$E2E_PART

print "\naudit log integrity"
out=$(V audit --verify 2>&1) && ok "chain intact ($(wc -l < $VAULT_TEST_HOME/audit.jsonl | tr -d ' ') entries)" || bad "verify" "$out"
python3 - $VAULT_TEST_HOME/audit.jsonl <<'PY'
import sys; p=sys.argv[1]; L=open(p).read().split("\n"); L[3]=L[3].replace('"actor":"','"actor":"X',1); open(p,"w").write("\n".join(L))
PY
out=$(V audit --verify 2>&1); [[ $? -ne 0 && $out == *"edited"* ]] && ok "an edited entry is detected" || bad "tamper undetected" "$out"

print "\nnothing readable at rest"
LEAKS=$(leaks_in $VAULT_TEST_HOME)
[[ -z $LEAKS ]] && ok "no fake value appears in any file Vault wrote (store, history, backups, audit, ui log)" || bad "plaintext found in: $LEAKS"
[[ -z $(leaks_in $WORK/app.log) ]] && ok "app log clean" || bad "app log leaked"

print "\n$pass passed, $fail failed"
exit $(( fail > 0 ))
