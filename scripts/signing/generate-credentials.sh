#!/usr/bin/env bash
# Creates the release signing identities ONCE, on your own computer, never in CI. See docs/CODE_SIGNING.md.
#
#   scripts/signing/generate-credentials.sh            create what's missing (never overwrites)
#   scripts/signing/generate-credentials.sh --upload   also store them as GitHub Actions secrets (needs gh)
#
# Everything private goes to $OPENPASSWORD_SIGNING_DIR (default ~/.openpassword-signing), readable only by you.
# BACK THAT FOLDER UP: GitHub secrets can't be read back, and without the Android key no update can ever be shipped.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
REPO=$PWD
DIR=${OPENPASSWORD_SIGNING_DIR:-$HOME/.openpassword-signing}
ALIAS=openpassword
UPLOAD=
case "${1:-}" in --upload) UPLOAD=1 ;; "") ;; *) echo "usage: $0 [--upload]" >&2; exit 2 ;; esac
mkdir -p "$DIR"
chmod 700 "$DIR"
case "$(cd "$DIR" && pwd -P)/" in "$(pwd -P)"/*) echo "The signing folder must be outside the repository: $DIR" >&2; exit 1 ;; esac

password() { printf '%s' "$(openssl rand -hex 24)" >"$1"; }
# intermediate files (the unencrypted Windows key among them) live in a private temporary folder
work=$(mktemp -d "${DIR:?}/.tmp.XXXXXX")
cleanup() { find "${work:?}" -type f -delete && rmdir "${work:?}"; }
trap cleanup EXIT

# ── Android ──────────────────────────────────────────────────────────────────
KS=$DIR/android-release.p12
if [ -e "$KS" ]; then
  echo "Android keystore exists, keeping it: $KS"
else
  [ -s "$DIR/android-password.txt" ] || password "$DIR/android-password.txt"
  # PKCS12 has one password for the store and the key
  keytool -genkeypair -noprompt -keystore "$KS" -storetype PKCS12 -alias "$ALIAS" -keyalg RSA -keysize 4096 \
    -sigalg SHA256withRSA -validity 10000 -dname "CN=OpenPassword, O=OpenPassword" \
    -storepass:file "$DIR/android-password.txt" -keypass:file "$DIR/android-password.txt"
  echo "Created the Android keystore: $KS"
fi
ANDROID_SHA256=$(keytool -J-Duser.language=en -list -v -keystore "$KS" -storetype PKCS12 -alias "$ALIAS" -storepass:file "$DIR/android-password.txt" |
  awk '/SHA256:/ {print $2; exit}' | tr -d ':' | tr 'A-F' 'a-f')

# ── Windows ──────────────────────────────────────────────────────────────────
PFX=$DIR/windows-codesign.pfx
CER=$DIR/windows-signing-certificate.cer
if [ -e "$PFX" ]; then
  echo "Windows certificate exists, keeping it: $PFX"
else
  [ -s "$DIR/windows-password.txt" ] || password "$DIR/windows-password.txt"
  openssl req -x509 -newkey rsa:4096 -sha256 -days 1825 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" \
    -subj "/CN=OpenPassword Self-Signed Code Signing" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=critical,codeSigning" 2>/dev/null
  openssl pkcs12 -export -name OpenPassword -inkey "$work/key.pem" -in "$work/cert.pem" -out "$PFX" -passout "file:$DIR/windows-password.txt"
  openssl x509 -in "$work/cert.pem" -outform DER -out "$CER"
  echo "Created the Windows certificate: $PFX (valid for 5 years)"
fi
fingerprint() { openssl x509 -inform DER -in "$CER" -noout -fingerprint "-$1" | cut -d= -f2 | tr -d ':'; }

# ── public identities, committed: CI refuses to sign with anything else ───────
mkdir -p "$REPO/signing"
cp "$CER" "$REPO/signing/windows-signing-certificate.cer"
cat >"$REPO/signing/identities.env" <<EOF
# Public fingerprints of the release signing certificates (nothing here is secret). The signing workflow fails if a
# secret holds any other key. Changing a line is a key rotation: read docs/CODE_SIGNING.md first.
ANDROID_CERT_SHA256=$ANDROID_SHA256
WINDOWS_CERT_SHA1=$(fingerprint sha1)
WINDOWS_CERT_SHA256=$(fingerprint sha256)
EOF
chmod 644 "$REPO/signing/identities.env" "$REPO/signing/windows-signing-certificate.cer"
echo
cat "$REPO/signing/identities.env"

if [ -n "$UPLOAD" ]; then
  # values go over stdin: never on a command line, never printed
  base64 <"$KS" | tr -d '\n' | gh secret set ANDROID_KEYSTORE_BASE64
  gh secret set ANDROID_KEYSTORE_PASSWORD <"$DIR/android-password.txt"
  printf '%s' "$ALIAS" | gh secret set ANDROID_KEY_ALIAS
  gh secret set ANDROID_KEY_PASSWORD <"$DIR/android-password.txt"
  base64 <"$PFX" | tr -d '\n' | gh secret set WINDOWS_CERTIFICATE_BASE64
  gh secret set WINDOWS_CERTIFICATE_PASSWORD <"$DIR/windows-password.txt"
fi
echo
echo "Back up $DIR now (encrypted drive or your password manager)."
