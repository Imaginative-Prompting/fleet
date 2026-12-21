#!/bin/zsh
# Install the keyholder: the one small program the Keychain item trusts. Vault.app then never
# reads the Keychain itself; it asks the keyholder, which hands the key only to approved builds.
# Once per Mac; scripts/install.sh runs it on a first install, and the keyholder then makes the key
# itself, so macOS asks nothing. Replacing it later changes its code hash, so macOS asks for your
# Mac login password ("Always Allow") the next time it opens the key: that needs --replace.
set -euo pipefail
cd "${0:A:h}/.."
. scripts/real-home.sh
SRC=build/vault-keyholder
DIR="$HOME/Library/Application Support/Vault/keyholder"
DEST=$DIR/vault-keyholder
[[ -x $SRC ]] || { print "run scripts/build.sh first"; exit 1 }
codesign --verify --strict "$SRC"
if [[ -e $DEST ]]; then
  if cmp -s "$SRC" "$DEST"; then print "keyholder already installed (identical)"; exit 0; fi
  [[ ${1:-} == --replace ]] || { print "A keyholder is already installed. Replacing it makes macOS ask for your Mac login password once; re-run with --replace only if you mean to, at the Mac."; exit 1 }
fi
mkdir -p "$DIR"; chmod 700 "$DIR"
cp "$SRC" "$DEST.new"; chmod 700 "$DEST.new"; mv "$DEST.new" "$DEST"
codesign --verify --strict "$DEST"
print "installed $DEST (code hash $(codesign -dvvv "$DEST" 2>&1 | sed -n 's/^CDHash=//p'))"
if launchctl print gui/$UID/com.imaginative-prompting.vault >/dev/null 2>&1; then
  print "Vault uses it from its next start: launchctl kickstart -k gui/$UID/com.imaginative-prompting.vault"
fi
