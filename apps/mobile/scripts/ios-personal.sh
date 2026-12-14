#!/usr/bin/env bash
# Builds OpenPassword for your own iPhone with Xcode and your Apple account, and optionally installs it.
# Free "Personal Team" accounts work only with --without-autofill; see docs/CODE_SIGNING.md.
#
#   scripts/ios-personal.sh --team TEAMID --bundle-id com.yourname.openpassword [--device UDID] [--without-autofill]
#
#   --team              your Team ID (Xcode → Settings → Accounts)
#   --bundle-id         an identifier only you use
#   --device            install on this device (xcrun xctrace list devices); it gets registered to your team
#   --without-autofill  leave out password AutoFill: a free team isn't allowed to sign it
#
# Result: .build-ios/personal/app-v<version>-personal-signed.ipa, signed for your team and registered devices.
# A free team's profile lasts 7 days: run the same command again to renew it (your data stays on the phone).
# This regenerates the ios/ folder.
set -euo pipefail
self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
cd "$(dirname "$self")/.."
usage() { sed -n '2,16p' "$self" | sed 's/^# \{0,1\}//' >&2; exit 2; }
TEAM= BUNDLE= DEVICE= AUTOFILL=1
while [ $# -gt 0 ]; do
  case "$1" in
    --team) TEAM=${2:-}; shift 2 ;;
    --bundle-id) BUNDLE=${2:-}; shift 2 ;;
    --device) DEVICE=${2:-}; shift 2 ;;
    --without-autofill) AUTOFILL=0; shift ;;
    *) usage ;;
  esac
done
[[ "$TEAM" =~ ^[A-Z0-9]{10}$ ]] || { echo "Give your 10-character Team ID with --team." >&2; usage; }
[[ "$BUNDLE" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] || { echo "Give a bundle identifier with --bundle-id." >&2; usage; }
command -v xcodebuild >/dev/null || { echo "Xcode is needed (macOS only)." >&2; exit 1; }

export OPENPASSWORD_BUNDLE_ID=$BUNDLE OPENPASSWORD_APPLE_TEAM_ID=$TEAM OPENPASSWORD_IOS_AUTOFILL=$AUTOFILL
version=$(node -p 'require("./package.json").version')
if [ "$AUTOFILL" = 0 ]; then
  echo "Building WITHOUT password AutoFill: the app won't appear under Settings → Passwords and can't fill in other"
  echo "apps or Safari. Everything inside the app works."
fi

[ -d node_modules ] || npm ci --no-audit --no-fund
CI=1 npx expo prebuild --platform ios --clean

out=.build-ios/personal
mkdir -p "$out"
log=$out/xcodebuild.log
destination=${DEVICE:+id=$DEVICE}
echo "Building (log: $log)…"
if ! xcodebuild -workspace ios/OpenPassword.xcworkspace -scheme OpenPassword -configuration Release \
  -destination "${destination:-generic/platform=iOS}" -derivedDataPath "$out/derived" \
  -allowProvisioningUpdates -allowProvisioningDeviceRegistration \
  DEVELOPMENT_TEAM="$TEAM" CODE_SIGN_STYLE=Automatic build >"$log" 2>&1; then
  grep -E "error:|requires a provisioning profile" "$log" | sort -u | head -15 >&2
  if grep -qiE "personal development team|do(es)? not support.*(autofill|capabilit)" "$log"; then
    echo >&2
    echo "Apple doesn't let a free Personal Team sign the AutoFill extension. Either use a paid team, or run this" >&2
    echo "again with --without-autofill." >&2
  fi
  exit 1
fi

app=$out/derived/Build/Products/Release-iphoneos/OpenPassword.app
codesign --verify --deep --strict "$app"
codesign -dv "$app" 2>&1 | grep -E "^(Identifier|TeamIdentifier)="
expires=$(security cms -D -i "$app/embedded.mobileprovision" 2>/dev/null | plutil -extract ExpirationDate raw -o - -)
echo "Signature verified. The provisioning profile expires $expires."

ipa=$out/app-v$version-personal-signed.ipa
stage=$(mktemp -d "${TMPDIR:-/tmp}/opw-ipa.XXXXXX")
mkdir "${stage:?}/Payload"
cp -R "$app" "$stage/Payload/"
(cd "$stage" && zip -qry app.ipa Payload)
mv "$stage/app.ipa" "$ipa"
find "${stage:?}" -delete
echo "Wrote $ipa (don't share it: it names your Apple account and devices)."

if [ -n "$DEVICE" ]; then
  xcrun devicectl device install app --device "$DEVICE" "$app"
  echo "Installed. First start: Settings → General → VPN & Device Management → trust your Apple account."
fi
