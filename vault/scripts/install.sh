#!/bin/zsh
# Install build/Vault.app for real: ~/Applications/Vault.app, a LaunchAgent that starts it at
# login (and restarts it only if it crashes, not when you quit it), and ~/.local/bin/vault.
# On a Mac that has never had Vault it installs the keyholder first, so the keyholder makes the
# master key, this first build is approved as part of that, and macOS asks for nothing. Every later
# build must be approved first (vault release request), and then installs without any dialog.
set -euo pipefail
cd "${0:A:h}/.."
. scripts/real-home.sh
. scripts/launchd.sh
SRC=build/Vault.app
DEST=$HOME/Applications/Vault.app
LABEL=com.imaginative-prompting.vault
PLIST=$HOME/Library/LaunchAgents/$LABEL.plist
[[ -d $SRC ]] || { print "run scripts/build.sh first"; exit 1 }
codesign --verify --strict "$SRC"
# Once Vault has its stable signing identity, never install an ad-hoc build: macOS would drop the
# privacy grants you gave Vault (Full Disk Access) and want you at the screen again.
if [[ -e $HOME/Library/Keychains/vault-signing.keychain-db && $(codesign -dr - "$SRC" 2>/dev/null) == *'cdhash H"'* ]]; then   # no `| grep -q`: pipefail + SIGPIPE
  print "Not installing: $SRC is ad-hoc signed, so macOS would drop Vault's privacy grants. Rebuild with scripts/build.sh."
  exit 1
fi
# ~/.local/bin/vault must be ours or free: other programs are called `vault` too (HashiCorp's).
LINK=$HOME/.local/bin/vault
if [[ -e $LINK || -L $LINK ]] && [[ $(readlink "$LINK") != "$DEST/Contents/Helpers/vault" ]]; then
  print "Not installing: $LINK belongs to another program. Move it away first, then run this again."
  exit 1
fi
ROOT="$HOME/Library/Application Support/Vault"
KEYHOLDER="$ROOT/keyholder/vault-keyholder"
if [[ ! -e $ROOT/store.vault && ! -e $DEST ]]; then
  print "First install on this Mac."
  scripts/install-keyholder.sh
elif [[ -x $KEYHOLDER && -e $ROOT/store.vault ]]; then
  # With the keyholder installed, only builds you approved can open the keys: check first, so an
  # install never leaves Vault unable to start.
  if ! $LINK release check "$PWD/$SRC"; then
    print "Not installing. Approve this build first:\n  vault release request $PWD/$SRC\n(Face ID on the phone or Touch ID on the Mac), then run scripts/install.sh again."
    exit 1
  fi
fi

stop_job
mkdir -p $HOME/Applications $HOME/Library/LaunchAgents $HOME/.local/bin $HOME/Library/Logs
rm -rf "$DEST.new"
ditto "$SRC" "$DEST.new"
# Keep the build being replaced: macOS already trusts it, so going back to it needs no password.
PREV="$ROOT/previous"
if [[ -d $DEST ]]; then
  mkdir -p "$PREV"; rm -rf "$PREV/Vault.app"; ditto "$DEST" "$PREV/Vault.app"
fi
rm -rf "$DEST"
mv "$DEST.new" "$DEST"

cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$DEST/Contents/MacOS/Vault</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>$HOME/Library/Logs/Vault.log</string>
  <key>StandardErrorPath</key><string>$HOME/Library/Logs/Vault.log</string>
</dict>
</plist>
PL
plutil -lint "$PLIST" >/dev/null
ln -sfn "$DEST/Contents/Helpers/vault" "$LINK"
start_job
for i in {1..300}; do "$LINK" status >/dev/null 2>&1 && break; sleep 0.2; done   # up to a minute
"$LINK" status
# What `vault` means in a new terminal of yours.
FOUND=$(zsh -lic 'whence -p vault' 2>/dev/null </dev/null | grep '^/' | tail -1) || true   # a shell may print a greeting too
if [[ $FOUND != "$LINK" ]]; then
  print
  [[ -n $FOUND ]] && print "Note: typing \`vault\` runs another program, $FOUND. Vault's is $LINK."
  print "To use it as \`vault\`, add this line to ~/.zshrc and open a new terminal:"
  print '  export PATH="$HOME/.local/bin:$PATH"'
fi
