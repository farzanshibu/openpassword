#!/bin/sh
# Compiles the AutoFill extension's shared Swift code (targets/autofill/OpwShared.swift) for macOS and checks the
# Public Suffix List and website matching. Kotlin: (cd android && ./gradlew :opw-autofill:testDebugUnitTest)
set -e
cd "$(dirname "$0")/../.."
dir="$(mktemp -d "${TMPDIR:-/tmp}/opw-psl-match.XXXXXX")"
cp tests/native/psl-match.swift "$dir/main.swift" # top-level code must live in main.swift when compiling several files
xcrun swiftc -O -o "$dir/psl-match" "$dir/main.swift" targets/autofill/OpwShared.swift
"$dir/psl-match" targets/autofill/public_suffix_list.txt
rm -rf "$dir"
