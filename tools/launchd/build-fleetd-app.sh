#!/bin/zsh
# build-fleetd-app.sh: compile and sign Fleetd.app (com.imaginativeprompting.fleetd).
#
# Signs with the stable self-signed local Code Signing identity in
# ~/.ip-fleet/signing/fleetd-codesign.keychain-db + Hardened Runtime (`--options runtime`),
# so macOS TCC grants (Full Disk Access, Screen Recording, Accessibility) anchor on
#   identifier "com.imaginativeprompting.fleetd" and certificate root = H"<sha1>"
# instead of a volatile ad-hoc CDHash that lapses on every rebuild.
#
# Because Fleetd.app is a generic supervisor that spawns `/opt/homebrew/bin/python3` at runtime,
# it rarely needs rebuilding; when it does, the stable certificate keeps TCC grants intact.
#
# IMPORTANT: With `--install`, refuses to overwrite an existing `~/Applications/Fleetd.app`
# unless `--force` is passed. For the initial ad-hoc -> signed transition at a sitting, use
# `tools/launchd/swap-fleetd-app-signed.sh` instead.
#
# NEVER touches ~/Library/LaunchAgents or any running fleetd process.
set -euo pipefail

here=${0:A:h}
repo_root=${here:h:h}
src_c="$here/fleetd-launcher/fleetd_launcher.c"
build_app="$repo_root/build/Fleetd.app"
install_app="$HOME/Applications/Fleetd.app"
sign_dir="${FLEETD_SIGNING_DIR:-$HOME/.ip-fleet/signing}"

do_install=0
do_force=0
use_adhoc=0
custom_build_no=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install)       do_install=1; shift ;;
    --force)         do_force=1; shift ;;
    --ad-hoc)        use_adhoc=1; shift ;;
    --out)           build_app="$2"; shift 2 ;;
    --build-version) custom_build_no="$2"; shift 2 ;;
    *)
      echo "Usage: $0 [--install] [--force] [--ad-hoc] [--out <Fleetd.app>] [--build-version <ver>]" >&2
      exit 2
      ;;
  esac
done

if [[ "$do_install" -eq 1 && -e "$install_app" && "$do_force" -ne 1 ]]; then
  echo "Refusing to overwrite existing $install_app without --force (use swap-fleetd-app-signed.sh for the sitting swap)." >&2
  exit 2
fi

keychain="$sign_dir/fleetd-codesign.keychain-db"
pass_file="$sign_dir/keychain.pass"
sha1_file="$sign_dir/fleetd-codesign.sha1"
cert_sha1=""
cert_sha1_up=""

if [[ "$use_adhoc" -eq 0 ]]; then
  if [[ ! -f "$keychain" || ! -f "$pass_file" || ! -f "$sha1_file" ]]; then
    echo "ERROR: stable signing identity missing in $sign_dir." >&2
    echo "Run: $here/ensure-fleetd-signing-identity.sh (or pass --ad-hoc explicitly for unsigned dev tests)." >&2
    exit 1
  fi
  cert_sha1=$(tr -d '[:space:]' < "$sha1_file" | tr '[:upper:]' '[:lower:]')
  cert_sha1_up=$(echo "$cert_sha1" | tr '[:lower:]' '[:upper:]')
  if [[ ! "$cert_sha1" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: invalid SHA-1 in $sha1_file" >&2
    exit 1
  fi
fi

prev_kcs=()
kc_list_modified=0

restore_keychain_list() {
  if [[ "$kc_list_modified" -eq 1 && ${#prev_kcs[@]} -gt 0 ]]; then
    kc_list_modified=0
    security list-keychains -d user -s "${prev_kcs[@]}" >/dev/null 2>&1 || true
  fi
}

cleanup() {
  if [[ "$use_adhoc" -eq 0 && -f "$keychain" ]]; then
    security lock-keychain "$keychain" 2>/dev/null || true
  fi
  restore_keychain_list
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

mkdir -p "$(dirname "$build_app")"
rm -rf "$build_app"
mkdir -p "$build_app/Contents/MacOS" "$build_app/Contents/Resources"

sdk_path=""
xcode_sdk="$(xcode-select -p 2>/dev/null || true)/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
if [[ -d "$xcode_sdk" ]]; then
  sdk_path="$xcode_sdk"
else
  sdk_path="$(xcrun --sdk macosx --show-sdk-path)"
fi

xcrun clang -O2 -Wall -Wextra -Werror -arch "$(uname -m)" -mmacosx-version-min=14.0 \
  -isysroot "$sdk_path" \
  "$src_c" -o "$build_app/Contents/MacOS/Fleetd"
chmod 755 "$build_app/Contents/MacOS/Fleetd"

build_no="${custom_build_no:-$(date +%Y%m%d%H%M)}"
commit=$(git -C "$repo_root" rev-parse --short=7 HEAD 2>/dev/null || echo unknown)

cat > "$build_app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>com.imaginativeprompting.fleetd</string>
  <key>CFBundleName</key><string>Fleetd</string>
  <key>CFBundleDisplayName</key><string>Fleetd</string>
  <key>CFBundleExecutable</key><string>Fleetd</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>${build_no}</string>
  <key>FleetCommit</key><string>${commit}</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHumanReadableCopyright</key><string>Imaginative Prompting</string>
  <key>NSDocumentsFolderUsageDescription</key><string>Fleetd monitors project status, locks, and agent sessions inside your Documents/GitHub workspaces.</string>
  <key>NSDownloadsFolderUsageDescription</key><string>Fleetd accesses workspace files for managed coding sessions.</string>
  <key>NSDesktopFolderUsageDescription</key><string>Fleetd accesses workspace files for managed coding sessions.</string>
</dict>
</plist>
PLIST

if [[ "$use_adhoc" -eq 1 ]]; then
  codesign --force --sign - --options runtime \
    --identifier com.imaginativeprompting.fleetd \
    "$build_app"
else
  # On macOS 26+, `codesign --keychain <path>` fails with "no identity found" unless
  # `<path>` is also in the user keychain search list (`security list-keychains -d user`).
  # Temporarily append `$keychain` only if reading the prior list succeeded (>=1 entry)
  # and `$keychain` is absent, then restore the exact prior list afterwards and on EXIT/INT/TERM.
  kc_list_out=""
  kc_list_rc=0
  kc_list_out="$(security list-keychains -d user 2>/dev/null)" || kc_list_rc=$?
  if [[ "$kc_list_rc" -eq 0 && -n "$kc_list_out" ]]; then
    while IFS= read -r _line; do
      _line="$(printf '%s' "$_line" | sed -E 's/^[[:space:]]*"?//; s/"?[[:space:]]*$//')"
      [[ -n "$_line" ]] && prev_kcs+=("$_line")
    done <<< "$kc_list_out"
  fi
  if [[ "$kc_list_rc" -eq 0 && ${#prev_kcs[@]} -gt 0 ]]; then
    kc_abs="${keychain:A}"
    kc_present=0
    for _item in "${prev_kcs[@]}"; do
      if [[ "$_item" == "$keychain" || "${_item:A}" == "$kc_abs" ]]; then
        kc_present=1
        break
      fi
    done
    if [[ "$kc_present" -eq 0 ]]; then
      if security list-keychains -d user -s "${prev_kcs[@]}" "$keychain" >/dev/null 2>&1; then
        kc_list_modified=1
      fi
    fi
  fi

  kc_pass=$(cat "$pass_file")
  security unlock-keychain -p "$kc_pass" "$keychain"
  codesign --force --sign "$cert_sha1_up" --keychain "$keychain" \
    --options runtime --timestamp=none \
    --identifier com.imaginativeprompting.fleetd \
    "$build_app"
  security lock-keychain "$keychain"
  restore_keychain_list
fi

# Verify AFTER locking the signing keychain (matches runtime / tccd verification).
codesign --verify --deep --strict --verbose=1 "$build_app"

dr_line=$(codesign -d -r - "$build_app" 2>&1 | grep '^designated =>' || true)
if [[ "$use_adhoc" -eq 0 ]]; then
  expected_dr="designated => identifier \"com.imaginativeprompting.fleetd\" and certificate root = H\"${cert_sha1}\""
  if [[ "$dr_line" != "$expected_dr" ]]; then
    echo "ERROR: unexpected designated requirement!" >&2
    echo "  got:      $dr_line" >&2
    echo "  expected: $expected_dr" >&2
    exit 1
  fi
fi

echo "Built: $build_app (build $build_no, commit $commit)"
codesign -dvvv "$build_app" 2>&1 | grep -E "Identifier=|flags=|Authority=|CDHash=|Signature=" || true
echo "$dr_line"

if [[ "$do_install" -eq 1 ]]; then
  mkdir -p "$HOME/Applications"
  staging="$HOME/Applications/.Fleetd.app.install.$$"
  rm -rf "$staging"
  ditto "$build_app" "$staging"
  if [[ -e "$install_app" ]]; then
    old_tmp="$HOME/Applications/.Fleetd.app.old.$$"
    rm -rf "$old_tmp"
    mv "$install_app" "$old_tmp"
    mv "$staging" "$install_app"
    rm -rf "$old_tmp"
  else
    mv "$staging" "$install_app"
  fi
  codesign --verify --deep --strict --verbose=1 "$install_app"
  echo "Installed: $install_app"
fi
