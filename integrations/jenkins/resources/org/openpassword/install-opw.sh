#!/bin/sh
# Puts the opw command-line tool in $OPW_INSTALL_DIR and checks its SHA-256.
#   OPW_DOWNLOAD_BASE_URL  directory holding opw-<os>-<arch> and SHA256SUMS (empty: use the opw already on PATH)
#   OPW_SHA256             expected checksum (recommended); otherwise it is read from SHA256SUMS
#   OPW_DOWNLOAD_HEADER    optional request header, e.g. "Authorization: Bearer …"
set -eu

fail() {
  echo "opw install: $*" >&2
  exit 1
}

if [ -z "${OPW_DOWNLOAD_BASE_URL:-}" ]; then
  command -v opw >/dev/null 2>&1 || fail "opw isn't installed and OPW_DOWNLOAD_BASE_URL is empty (there are no public release downloads: host the binaries yourself)"
  opw --version
  exit 0
fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) fail "unsupported system $(uname -s)" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=x64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "unsupported CPU $(uname -m)" ;;
esac
name="opw-$os-$arch"
base=${OPW_DOWNLOAD_BASE_URL%/}
dir=${OPW_INSTALL_DIR:?OPW_INSTALL_DIR is not set}
mkdir -p "$dir"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The header goes through stdin so it doesn't show up in the process list.
fetch() {
  printf '%s\n' "${OPW_DOWNLOAD_HEADER:-}" | curl -fsSL --retry 3 -H @- -o "$2" "$1" || fail "couldn't download $1"
}

fetch "$base/$name" "$tmp/opw"
want=${OPW_SHA256:-}
if [ -z "$want" ]; then
  fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
  want=$(awk -v n="$name" '$2 == n || $2 == "*" n { print $1; exit }' "$tmp/SHA256SUMS")
  [ -n "$want" ] || fail "SHA256SUMS has no line for $name"
fi
if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$tmp/opw" | cut -d ' ' -f 1)
else
  got=$(shasum -a 256 "$tmp/opw" | cut -d ' ' -f 1)
fi
[ "$got" = "$want" ] || fail "checksum mismatch for $name: expected $want, got $got"
chmod 0755 "$tmp/opw"
mv "$tmp/opw" "$dir/opw"
"$dir/opw" --version
