#!/bin/zsh
# ensure-fleetd-signing-identity.sh: create (once) and verify a stable local self-signed
# Code Signing identity for Fleetd.app (com.imaginativeprompting.fleetd).
#
# Stores the signing keychain outside git in ~/.ip-fleet/signing/ (mode 0700) so:
#   - macOS TCC grants (Full Disk Access, Screen Recording, Accessibility) anchor on
#     `identifier "com.imaginativeprompting.fleetd" and certificate root = H"<sha1>"`
#     instead of an ad-hoc `cdhash` that lapses on every rebuild.
#   - Signing never touches the user's login.keychain-db or prompts for Keychain UI.
#   - Re-running this script is idempotent and NEVER replaces an existing identity.
set -euo pipefail

SIGN_DIR="${FLEETD_SIGNING_DIR:-$HOME/.ip-fleet/signing}"
KEYCHAIN="$SIGN_DIR/fleetd-codesign.keychain-db"
PASS_FILE="$SIGN_DIR/keychain.pass"
CERT_PEM="$SIGN_DIR/fleetd-codesign.crt"
SHA1_FILE="$SIGN_DIR/fleetd-codesign.sha1"
P12_FILE="$SIGN_DIR/fleetd-codesign.p12"
CN="Imaginative Prompting Fleetd Code Signing"

mkdir -p "$SIGN_DIR"
chmod 700 "$SIGN_DIR"

verify_existing() {
  local pass sha1 sha1_up
  pass=$(cat "$PASS_FILE")
  sha1=$(tr -d '[:space:]' < "$SHA1_FILE" | tr '[:upper:]' '[:lower:]')
  sha1_up=$(echo "$sha1" | tr '[:lower:]' '[:upper:]')
  if [[ ! "$sha1" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: invalid SHA-1 in $SHA1_FILE" >&2
    exit 1
  fi
  security unlock-keychain -p "$pass" "$KEYCHAIN"
  trap 'security lock-keychain "$KEYCHAIN" 2>/dev/null || true' EXIT
  if ! security find-identity -p codesigning "$KEYCHAIN" | grep -qi "$sha1_up"; then
    echo "ERROR: identity $sha1_up not found in $KEYCHAIN" >&2
    exit 1
  fi
  echo "Signing identity ready: $CN"
  echo "  keychain: $KEYCHAIN"
  echo "  cert_pem: $CERT_PEM"
  echo "  sha1:     $sha1"
}

if [[ -f "$KEYCHAIN" && -f "$PASS_FILE" && -f "$SHA1_FILE" ]]; then
  verify_existing
  exit 0
fi

if [[ -f "$KEYCHAIN" || -f "$PASS_FILE" || -f "$SHA1_FILE" ]]; then
  echo "ERROR: partial signing state in $SIGN_DIR — refusing to overwrite automatically." >&2
  ls -la "$SIGN_DIR" >&2
  exit 1
fi

umask 077
TMP_DIR=$(mktemp -d "$SIGN_DIR/.init.XXXXXX")
cleanup() {
  rm -rf "$TMP_DIR"
  security lock-keychain "$KEYCHAIN" 2>/dev/null || true
}
trap cleanup EXIT

cat > "$TMP_DIR/openssl.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no

[dn]
CN = Imaginative Prompting Fleetd Code Signing
O = Imaginative Prompting

[ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
subjectKeyIdentifier = hash
EOF

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TMP_DIR/key.pem" -out "$TMP_DIR/cert.pem" \
  -days 3650 -sha256 -config "$TMP_DIR/openssl.cnf" 2>/dev/null

PASS=$(openssl rand -hex 32)
printf '%s\n' "$PASS" > "$PASS_FILE"
chmod 600 "$PASS_FILE"

# macOS security import requires legacy PBE/SHA1 MAC for OpenSSL 3+/4+ PKCS#12 archives.
openssl pkcs12 -export \
  -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
  -out "$P12_FILE" -inkey "$TMP_DIR/key.pem" -in "$TMP_DIR/cert.pem" \
  -passout "pass:$PASS"
chmod 600 "$P12_FILE"

cp "$TMP_DIR/cert.pem" "$CERT_PEM"
chmod 644 "$CERT_PEM"

SHA1=$(openssl x509 -in "$CERT_PEM" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g' | tr '[:upper:]' '[:lower:]')
printf '%s\n' "$SHA1" > "$SHA1_FILE"
chmod 644 "$SHA1_FILE"

security create-keychain -p "$PASS" "$KEYCHAIN"
chmod 600 "$KEYCHAIN"
security set-keychain-settings "$KEYCHAIN"
security unlock-keychain -p "$PASS" "$KEYCHAIN"
security import "$P12_FILE" -k "$KEYCHAIN" -P "$PASS" -T /usr/bin/codesign -T /usr/bin/security >/dev/null
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$PASS" "$KEYCHAIN" >/dev/null

SHA1_UP=$(echo "$SHA1" | tr '[:lower:]' '[:upper:]')
if ! security find-identity -p codesigning "$KEYCHAIN" | grep -qi "$SHA1_UP"; then
  echo "ERROR: imported identity $SHA1_UP not visible in $KEYCHAIN" >&2
  exit 1
fi

echo "Created stable signing identity: $CN"
echo "  keychain: $KEYCHAIN"
echo "  cert_pem: $CERT_PEM"
echo "  sha1:     $SHA1"
echo "  valid:    10 years (3650 days)"
