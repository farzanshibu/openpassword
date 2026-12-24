#!/usr/bin/env bash
# Signs an unsigned release APK and AAB and verifies both. Used by .github/workflows/release-signed.yml and by hand.
#
#   ANDROID_KEYSTORE=key.p12 ANDROID_KEYSTORE_PASSWORD=… ANDROID_KEY_ALIAS=… ANDROID_KEY_PASSWORD=… \
#     scripts/signing/sign-android.sh <unsigned.apk> <unsigned.aab> <new-out-dir> <name> [<unsigned Wear OS .apk>]
#
# Writes <new-out-dir>/<name>.apk and <name>.aab, and <name>-wear.apk when given. Fails unless both carry the certificate in signing/identities.env;
# nothing is left in the output folder then. Passwords reach the tools through the environment, never as arguments.
set -euo pipefail
[ $# -eq 4 ] || [ $# -eq 5 ] || { echo "usage: $0 <unsigned.apk> <unsigned.aab> <new-out-dir> <name> [<wear.apk>]" >&2; exit 2; }
apk=$1 aab=$2 out=$3 name=$4 wear=${5:-}
root=$(cd "$(dirname "$0")/../.." && pwd)
: "${ANDROID_KEYSTORE:?}" "${ANDROID_KEYSTORE_PASSWORD:?}" "${ANDROID_KEY_ALIAS:?}" "${ANDROID_KEY_PASSWORD:?}" "${ANDROID_HOME:?}"
export ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_PASSWORD
expected=$(sed -n 's/^ANDROID_CERT_SHA256=//p' "$root/signing/identities.env")
[ -n "$expected" ] || { echo "signing/identities.env names no Android certificate" >&2; exit 1; }
tools=$ANDROID_HOME/build-tools/$(ls "$ANDROID_HOME/build-tools" | grep -v rc | sort -V | tail -1)
[ ! -e "$out" ] || { echo "$out already exists: give a folder that doesn't" >&2; exit 2; }
# everything is made in a private folder next to the output, and moved there only once both have been verified
work=$(mktemp -d "${TMPDIR:-/tmp}/opw-sign.XXXXXX")
cleanup() { find "${work:?}" -type f -delete && rmdir "${work:?}"; }
trap cleanup EXIT
fail() { echo "✗ $*" >&2; exit 1; }
normalize() { tr -d ': \r\n' | tr 'A-F' 'a-f'; }

# an input that's already signed (with the debug key, say) is a build mistake
signed_already() { unzip -Z1 "$1" | grep -E '^META-INF/[^/]+\.(SF|RSA|DSA|EC)$' >/dev/null; }
if signed_already "$aab"; then fail "$aab is already signed"; fi
for f in "$apk" ${wear:+"$wear"}; do
  if "$tools/apksigner" verify "$f" >/dev/null 2>&1; then fail "$f is already signed"; fi
done

# sign_apk <unsigned.apk> <name>
sign_apk() {
  local report got
  "$tools/zipalign" -f -P 16 4 "$1" "$work/aligned.apk"
  "$tools/apksigner" sign --ks "$ANDROID_KEYSTORE" --ks-type pkcs12 --ks-key-alias "$ANDROID_KEY_ALIAS" \
    --ks-pass env:ANDROID_KEYSTORE_PASSWORD --key-pass env:ANDROID_KEY_PASSWORD --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false \
    --out "$work/$2.apk" "$work/aligned.apk"

  report=$("$tools/apksigner" verify --verbose --print-certs "$work/$2.apk") || fail "$2: the APK signature doesn't verify"
  # the apps need Android 9 or later, where v3 is what's checked (apksigner reports only that one here)
  printf '%s\n' "$report" | grep -E '^Verified using v3 scheme.*: true' >/dev/null || fail "$2: the APK has no v3 signature"
  got=$(printf '%s\n' "$report" | sed -n 's/^.*certificate SHA-256 digest: //p' | sort -u | normalize)
  [ "$got" = "$expected" ] || fail "$2: the APK is signed by another certificate: $got"
  "$tools/zipalign" -c -P 16 4 "$work/$2.apk" || fail "$2: the APK isn't aligned"
  echo "✓ $2.apk signed and verified ($got)"
}
sign_apk "$apk" "$name"
if [ -n "$wear" ]; then sign_apk "$wear" "$name-wear"; fi

jarsigner -keystore "$ANDROID_KEYSTORE" -storetype PKCS12 -storepass:env ANDROID_KEYSTORE_PASSWORD \
  -keypass:env ANDROID_KEY_PASSWORD -sigalg SHA256withRSA -digestalg SHA-256 \
  -signedjar "$work/$name.aab" "$aab" "$ANDROID_KEY_ALIAS" >/dev/null
# jarsigner exits 0 for an unsigned jar, so read what it says
report=$(jarsigner -J-Duser.language=en -verify -verbose "$work/$name.aab") || fail "the AAB signature doesn't verify"
printf '%s\n' "$report" | grep '^jar verified' >/dev/null || fail "the AAB isn't signed"
if printf '%s\n' "$report" | grep 'unsigned entries' >/dev/null; then fail "the AAB has unsigned entries"; fi
got=$(keytool -J-Duser.language=en -printcert -jarfile "$work/$name.aab" | awk '/SHA256:/ {print $2}' | sort -u | normalize)
[ "$got" = "$expected" ] || fail "the AAB is signed by another certificate: $got"
echo "✓ $name.aab signed and verified ($got)"

mkdir -p "$out"
mv "$work/$name.apk" "$work/$name.aab" ${wear:+"$work/$name-wear.apk"} "$out/"
