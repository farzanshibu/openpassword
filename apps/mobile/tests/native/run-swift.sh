#!/bin/sh
# Compiles the AutoFill extension's shared Swift code (targets/autofill/OpwShared.swift) for macOS and checks the
# Public Suffix List and website matching, and the password-rules parser / generator (generate-password requests).
# Kotlin: (cd android && ./gradlew :opw-autofill:testDebugUnitTest)
set -e
cd "$(dirname "$0")/../.."
dir="$(mktemp -d "${TMPDIR:-/tmp}/opw-swift-tests.XXXXXX")"
trap 'rm -rf "$dir"' EXIT
# top-level code must live in main.swift when compiling several files
mkdir "$dir/psl" "$dir/rules"
cp tests/native/psl-match.swift "$dir/psl/main.swift"
cp tests/native/password-rules.swift "$dir/rules/main.swift"
xcrun swiftc -O -o "$dir/psl-match" "$dir/psl/main.swift" targets/autofill/OpwShared.swift
"$dir/psl-match" targets/autofill/public_suffix_list.txt
xcrun swiftc -O -o "$dir/password-rules" "$dir/rules/main.swift" targets/autofill/OpwShared.swift
"$dir/password-rules" targets/autofill/wordlist.txt
