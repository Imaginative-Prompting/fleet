#!/bin/zsh
# Build Vault.app into build/: release binaries, app bundle, signature with the hardened runtime
# (no debugger attach, no library injection). The CLI is a separately signed helper (its own
# identifier) so it never shares the app's Keychain trust. App and CLI are signed with Vault's
# stable local identity when scripts/signing-setup.sh has made it (macOS privacy grants then
# survive rebuilds), else ad-hoc. The keyholder and the testkit always stay ad-hoc.
set -euo pipefail
cd "${0:A:h}/.."
swift build -c release
BIN=$(swift build -c release --show-bin-path)
APP=build/Vault.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers" "$APP/Contents/Resources"
cp "$BIN/VaultApp" "$APP/Contents/MacOS/Vault"
cp "$BIN/vault" "$APP/Contents/Helpers/vault"
BUILD_NO=$(date +%Y%m%d%H%M)
# The exact commit, shown to the owner when they approve this build (vault release request).
COMMIT=$(git rev-parse --short=7 HEAD 2>/dev/null || print unknown)
[[ -z $(git status --porcelain -- Sources Package.swift 2>/dev/null) ]] || COMMIT="$COMMIT plus uncommitted changes"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>com.imaginative-prompting.vault</string>
  <key>CFBundleName</key><string>Vault</string>
  <key>CFBundleDisplayName</key><string>Vault</string>
  <key>CFBundleExecutable</key><string>Vault</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>${BUILD_NO}</string>
  <key>VaultCommit</key><string>${COMMIT}</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHumanReadableCopyright</key><string>Imaginative Prompting</string>
  <key>NSDocumentsFolderUsageDescription</key><string>Vault's sweep looks for plaintext secrets in your Documents folder so they can be moved into Vault.</string>
  <key>NSDownloadsFolderUsageDescription</key><string>Vault's sweep looks for downloaded secret files (service-account JSON, recovery codes) so they can be moved into Vault.</string>
  <key>NSDesktopFolderUsageDescription</key><string>Vault's sweep looks for plaintext secrets on your Desktop so they can be moved into Vault.</string>
</dict>
</plist>
PLIST
SIGN_KC="$HOME/Library/Keychains/vault-signing.keychain-db"
CODESIGN=(codesign)
if [[ -e $SIGN_KC ]]; then
  security unlock-keychain -p "" "$SIGN_KC"
  SIGN_ID=$(security find-certificate -c "Vault Local Signing" -Z "$SIGN_KC" | awk '/SHA-1/{print $3}')
  [[ -n $SIGN_ID ]] || { print "no Vault Local Signing certificate in $SIGN_KC"; exit 1 }
  SIGN=(--keychain "$SIGN_KC" --sign "$SIGN_ID")
  # macOS 26's codesign finds an identity only in a keychain on the search list, whatever --keychain says. The list is a
  # file in the home folder, so codesign gets a throwaway home whose list is Vault's keychain alone. Yours is never written:
  # a build that stopped halfway could otherwise leave your Mac without its login keychain.
  SIGN_HOME=$(mktemp -d "${TMPDIR:-/tmp}/vault-sign.XXXXXX"); trap 'rm -rf "$SIGN_HOME"' EXIT
  LIST="$SIGN_HOME/Library/Preferences/com.apple.security.plist"; mkdir -p "${LIST:h}"
  plutil -create xml1 "$LIST"
  plutil -insert DLDBSearchList -array "$LIST"
  plutil -insert DLDBSearchList.0 -dictionary "$LIST"
  plutil -insert DLDBSearchList.0.DbName -string "$SIGN_KC" "$LIST"
  plutil -insert DLDBSearchList.0.GUID -string "{87191ca3-0fc9-11d4-849a-000502b52122}" "$LIST"   # Apple's file keychains
  plutil -insert DLDBSearchList.0.SubserviceId -integer 0 "$LIST"
  plutil -insert DLDBSearchList.0.SubserviceType -integer 6 "$LIST"
  CODESIGN=(env HOME="$SIGN_HOME" codesign)
else
  SIGN=(--sign -)
  print "signed ad hoc, which is fine. Only if you want to give Vault Full Disk Access: run scripts/signing-setup.sh first, so it outlasts updates."
fi
"${CODESIGN[@]}" --force "${SIGN[@]}" --options runtime --identifier com.imaginative-prompting.vault.cli "$APP/Contents/Helpers/vault"
"${CODESIGN[@]}" --force "${SIGN[@]}" --options runtime --identifier com.imaginative-prompting.vault "$APP"
cp "$BIN/vault-keyholder" build/vault-keyholder
codesign --force --sign - --options runtime --identifier com.imaginative-prompting.vault.keyholder build/vault-keyholder
cp "$BIN/vault-testkit" build/vault-testkit
codesign --force --sign - --identifier com.imaginative-prompting.vault.testkit build/vault-testkit
codesign --verify --strict --verbose=1 "$APP"
codesign -dv "$APP" 2>&1 | grep -E "Identifier|flags|CDHash|Authority" || true
codesign -dr - "$APP" 2>/dev/null | sed 's/^/  /' || true
echo "built $APP (build $BUILD_NO, commit $COMMIT)"
