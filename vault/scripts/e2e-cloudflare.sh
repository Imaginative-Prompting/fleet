#!/bin/zsh
# Real push to Cloudflare through the real wrangler (your own wrangler login), with Vault in
# test mode. Deploys a throwaway Worker that answers only with the SHA-256 of the secret it holds,
# pushes a fake secret generated here, checks the hash, then deletes the Worker.
#   WRANGLER_FROM=<a folder with node_modules/wrangler>  scripts/e2e-cloudflare.sh
setopt pipefail
cd "${0:A:h}/.."
APP=$PWD/build/Vault.app; CLI=$APP/Contents/Helpers/vault; TK=$PWD/build/vault-testkit
[[ -x ${WRANGLER_FROM:-}/node_modules/.bin/wrangler ]] || { print "set WRANGLER_FROM to a folder where you ran: npm install wrangler"; exit 2 }
export VAULT_TEST_HOME=$(mktemp -d ${TMPDIR:-/tmp}/vt.XXXX)
[[ -d $VAULT_TEST_HOME ]] || { print "could not make a test home"; exit 2 }   # empty would mean the real one
SCR=$(mktemp -d ${TMPDIR:-/tmp}/cf.XXXX)
NAME="vault-scratch-$($TK gen-hex 8)"
V() { $TK outside -- $CLI "$@" }
pass=0; fail=0
ok() { print "  ✓ $1"; (( pass += 1 )) }; bad() { print "  ✗ $1"; (( fail += 1 )); [[ -n ${2:-} ]] && print -r -- "$2" | sed 's/^/      /' | tail -8 }
cleanup() {
  ( cd $SCR && ./node_modules/.bin/wrangler delete --name $NAME --force >/dev/null 2>&1 ) && print "  (scratch Worker $NAME deleted)"
  [[ -n ${APP_PID:-} ]] && kill $APP_PID 2>/dev/null; wait 2>/dev/null
  rm -rf "$VAULT_TEST_HOME" "$SCR"
}
trap cleanup EXIT

print "Real Cloudflare push via wrangler — scratch Worker $NAME"
ln -s $WRANGLER_FROM/node_modules $SCR/node_modules
cat > $SCR/wrangler.toml <<T
name = "$NAME"
main = "index.js"
compatibility_date = "2026-11-01"
workers_dev = true
T
cat > $SCR/index.js <<'J'
export default {
  async fetch(req, env) {
    const v = env.VAULT_SCRATCH_SECRET;
    if (!v) return new Response("missing");
    const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v));
    return new Response([...new Uint8Array(d)].map(b => b.toString(16).padStart(2, "0")).join(""));
  }
};
J
out=$(cd $SCR && ./node_modules/.bin/wrangler deploy 2>&1); URL=$(print -r -- $out | grep -oE "https://$NAME\.[a-z0-9.-]+\.workers\.dev" | head -1)
[[ -n $URL ]] && ok "scratch Worker deployed" || { bad "deploy" "$out"; exit 1 }

$APP/Contents/MacOS/Vault > $SCR/app.log 2>&1 &
APP_PID=$!
for i in {1..100}; do V status >/dev/null 2>&1 && break; sleep 0.1; done
touch $VAULT_TEST_HOME/owner-approves
SECRET="scratch-$($TK gen-hex 48)"
out=$(print -rn -- "$SECRET" | V add scratch/VAULT_SCRATCH_SECRET --stdin 2>&1) && ok "fake secret saved in Vault" || bad "add" "$out"
out=$(V dest add wrangler:cf-scratch --kind wrangler --project scratch dir=$SCR 2>&1) && ok "destination added" || bad "dest add" "$out"
out=$(V push scratch/VAULT_SCRATCH_SECRET --to wrangler:cf-scratch 2>&1) && ok "pushed through the real wrangler" || bad "push" "$out"
out=$(V dest check wrangler:cf-scratch 2>&1); [[ $out == *"present there: VAULT_SCRATCH_SECRET"* ]] && ok "Cloudflare lists the secret's name" || bad "dest check" "$out"
WANT=$(print -rn -- "$SECRET" | shasum -a 256 | cut -d' ' -f1)
got=""; for i in {1..30}; do got=$(curl -s --max-time 10 $URL); [[ $got == $WANT ]] && break; sleep 2; done
[[ $got == $WANT ]] && ok "the Worker holds exactly the pushed value (SHA-256 matches)" || bad "worker hash (got '${got:0:20}')"
GHOST="vault-ghost-$($TK gen-hex 8)"
V dest add wrangler:ghost --kind wrangler --project scratch dir=$SCR worker=$GHOST >/dev/null 2>&1
out=$(V push scratch/VAULT_SCRATCH_SECRET --to wrangler:ghost 2>&1)
[[ $out == *"does not exist yet; nothing was sent"* ]] && ok "push to a Worker that does not exist is refused" || bad "ghost push" "$out"
gone=$(cd $SCR && ./node_modules/.bin/wrangler secret list --name $GHOST 2>&1)
[[ $gone == *"not found"* ]] && ok "and no Worker named $GHOST was created on Cloudflare" || { bad "a ghost Worker exists" "$gone"; ( cd $SCR && ./node_modules/.bin/wrangler delete --name $GHOST --force >/dev/null 2>&1 ) }
[[ -z $(grep -rlF -- "$SECRET" $VAULT_TEST_HOME $SCR/app.log 2>/dev/null) ]] && ok "no plaintext in Vault's files" || bad "plaintext at rest"
print "\n$pass passed, $fail failed"
exit $(( fail > 0 ))
