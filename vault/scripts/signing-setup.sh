#!/bin/zsh
# One-time: a stable code-signing identity for Vault.app and its CLI, so the macOS privacy grants
# you give Vault (Full Disk Access, Files and Folders) survive rebuilds. An ad-hoc signature's
# designated requirement is its code hash, which changes with every build, so each build lost them.
# With this identity it is `identifier "…" and certificate root = H"…"`, the same for every build.
#
# What this identity does NOT do: open keys. The keyholder still gives the master key only to a
# build whose exact code hash you approved (vault release request), whatever certificate signed it.
# Its private key lives in its own keychain with an empty password, which is no weaker than any
# password stored on this Mac: every agent here runs as you. A copy of it lets someone sign an app
# that macOS treats as Vault for privacy grants, and that opens no key. If you never give Vault any
# privacy grant (only its sweep for stray keys wants one), you don't need this script at all.
# The keychain is not added to the search list.
#
# The keyholder keeps its ad-hoc signature (its Keychain access is tied to it; re-signing it would
# ask for your password). build.sh signs with this identity whenever the keychain exists, and
# install.sh refuses an ad-hoc Vault.app once it does.
set -euo pipefail
KC="$HOME/Library/Keychains/vault-signing.keychain-db"
NAME="Vault Local Signing (Imaginative Prompting)"
T() { perl -e 'alarm 60; exec @ARGV' "$@" }   # a surprise dialog must never hang an unattended run

if [[ -e $KC ]]; then
  print "Already set up: $KC"
  security find-identity -p codesigning "$KC" | sed -n 3p
  exit 0
fi
before=$(security list-keychains -d user)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/vsign.XXXX"); chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/req.cnf" <<CNF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = $NAME
O = Imaginative Prompting
[ext]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
CNF
# 20 years: a new certificate means a new identity, which would lose the grants again.
/usr/bin/openssl req -x509 -newkey rsa:3072 -nodes -keyout "$TMP/key8.pem" -out "$TMP/cert.pem" -days 7300 -config "$TMP/req.cnf" 2>/dev/null
/usr/bin/openssl rsa -in "$TMP/key8.pem" -out "$TMP/key.pem" 2>/dev/null   # PKCS#1: what `security import -f openssl` reads
rm -f "$TMP/key8.pem"
T security create-keychain -p "" "$KC"
T security set-keychain-settings "$KC"   # no auto-lock
T security unlock-keychain -p "" "$KC"
T security import "$TMP/key.pem" -k "$KC" -t priv -f openssl -T /usr/bin/codesign
rm -f "$TMP/key.pem"
T security import "$TMP/cert.pem" -k "$KC" -t cert -f x509
T security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "" "$KC" >/dev/null   # codesign uses it with no dialog
if [[ $(security list-keychains -d user) != "$before" ]]; then
  print "warning: the keychain search list changed; it should not have" >&2
fi
print "Created $KC"
security find-identity -p codesigning "$KC" | sed -n 3p
print "Next: scripts/build.sh signs Vault.app and its CLI with it."
