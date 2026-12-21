#!/bin/bash
# Build, assemble and sign Sentinel.app (container) with the embedded network system extension.
#
#   TEAM_ID=ABCDE12345 \
#   SIGN_ID="Developer ID Application: Example Corp (ABCDE12345)" \
#   APP_PROFILE=/path/Sentinel_App.provisionprofile \
#   EXT_PROFILE=/path/Sentinel_NetExt.provisionprofile \
#   ./build.sh [version]
#
# Both provisioning profiles are Developer ID profiles that carry the Network Extension
# capability (Content Filter + DNS Proxy "system extension" variants) and, for the app, System
# Extension install. Without a signing identity and profiles the script stops after `swift build`.
# UNVERIFIED: written without access to macOS or a Swift toolchain; expect small fixes on first run.
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${1:-0.1.0}"
OUT=build
EXT_ID=com.sentinel.agent.networkextension
APP="$OUT/Sentinel.app"
EXT="$APP/Contents/Library/SystemExtensions/$EXT_ID.systemextension"

swift build -c release --arch arm64 --arch x86_64
BIN=".build/apple/Products/Release"

if [[ -z "${SIGN_ID:-}" || -z "${TEAM_ID:-}" ]]; then
  echo "SIGN_ID/TEAM_ID not set: built unsigned executables in $BIN only"; exit 0
fi

rm -rf "$OUT"; mkdir -p "$APP/Contents/MacOS" "$EXT/Contents/MacOS"
cp "$BIN/SentinelHost" "$APP/Contents/MacOS/"
cp "$BIN/SentinelNetExt" "$EXT/Contents/MacOS/"
sub() { sed -e "s/@VERSION@/$VERSION/g" -e "s/@TEAM_ID@/$TEAM_ID/g" "$1"; }
sub Resources/Info.host.plist      > "$APP/Contents/Info.plist"
sub Resources/Info.extension.plist > "$EXT/Contents/Info.plist"
sub Resources/host.entitlements      > "$OUT/host.entitlements"
sub Resources/extension.entitlements > "$OUT/extension.entitlements"
[[ -n "${EXT_PROFILE:-}" ]] && cp "$EXT_PROFILE" "$EXT/Contents/embedded.provisionprofile"
[[ -n "${APP_PROFILE:-}" ]] && cp "$APP_PROFILE" "$APP/Contents/embedded.provisionprofile"

# Inside-out: extension first, then the app.
codesign --force --timestamp --options runtime --entitlements "$OUT/extension.entitlements" --sign "$SIGN_ID" "$EXT"
codesign --force --timestamp --options runtime --entitlements "$OUT/host.entitlements"      --sign "$SIGN_ID" "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

# Notarize (stapling makes it install offline). Needs a notarytool keychain profile.
if [[ -n "${NOTARY_PROFILE:-}" ]]; then
  ditto -c -k --keepParent "$APP" "$OUT/Sentinel.zip"
  xcrun notarytool submit "$OUT/Sentinel.zip" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$APP"
fi
echo "built $APP"
echo "install:   cp -R $APP /Applications/ && /Applications/Sentinel.app/Contents/MacOS/SentinelHost --activate"
