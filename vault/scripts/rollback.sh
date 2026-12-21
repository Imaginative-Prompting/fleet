#!/bin/zsh
# Put back the Vault build that the last install replaced (kept by install.sh). macOS already
# trusts that build's Keychain access, so this needs no password. Same running-job caution as an
# install: it restarts Vault and ends every `vault run` child.
set -euo pipefail
. "${0:A:h}/real-home.sh"
. "${0:A:h}/launchd.sh"
PREV="$HOME/Library/Application Support/Vault/previous/Vault.app"
DEST=$HOME/Applications/Vault.app
LABEL=com.imaginative-prompting.vault
PLIST=$HOME/Library/LaunchAgents/$LABEL.plist
[[ -d $PREV ]] || { print "no previous build kept"; exit 1 }
codesign --verify --strict "$PREV"
stop_job
rm -rf "$DEST.new"; ditto "$PREV" "$DEST.new"; rm -rf "$DEST"; mv "$DEST.new" "$DEST"
start_job
for i in {1..100}; do $HOME/.local/bin/vault status >/dev/null 2>&1 && break; sleep 0.2; done
$HOME/.local/bin/vault status
