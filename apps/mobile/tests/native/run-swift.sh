#!/bin/sh
# Compiles the AutoFill extension's shared Swift code (targets/autofill/OpwShared.swift) for macOS and checks the
# Public Suffix List and website matching, and the password-rules parser / generator (generate-password requests).
# Also post-quantum passkeys, both ways against @openpassword/core, the PRF extension's known answers, and the Apple Watch app's encrypted store.
# Kotlin: (cd android && ./gradlew :opw-autofill:testDebugUnitTest)
set -e
cd "$(dirname "$0")/../.."
dir="$(mktemp -d "${TMPDIR:-/tmp}/opw-swift-tests.XXXXXX")"
trap 'rm -rf "$dir"' EXIT
# top-level code must live in main.swift when compiling several files
mkdir "$dir/psl" "$dir/rules" "$dir/mldsa" "$dir/prf" "$dir/watch"
cp tests/native/psl-match.swift "$dir/psl/main.swift"
cp tests/native/password-rules.swift "$dir/rules/main.swift"
xcrun swiftc -O -o "$dir/psl-match" "$dir/psl/main.swift" targets/autofill/OpwShared.swift targets/autofill/OpwTotp.swift
"$dir/psl-match" targets/autofill/public_suffix_list.txt
xcrun swiftc -O -o "$dir/password-rules" "$dir/rules/main.swift" targets/autofill/OpwShared.swift targets/autofill/OpwTotp.swift
"$dir/password-rules" targets/autofill/wordlist.txt
cp tests/native/mldsa.swift "$dir/mldsa/main.swift"
xcrun swiftc -O -o "$dir/mldsa-test" "$dir/mldsa/main.swift" targets/autofill/OpwShared.swift targets/autofill/OpwTotp.swift
"$dir/mldsa-test" tests/mldsa-vectors.json "$dir/made.json"
[ ! -f "$dir/made.json" ] || node --experimental-strip-types --no-warnings --import ./tests/resolve-core.mjs tests/native/verify-mldsa.ts "$dir/made.json"
cp tests/native/prf.swift "$dir/prf/main.swift"
xcrun swiftc -O -o "$dir/prf-test" "$dir/prf/main.swift" targets/autofill/OpwShared.swift targets/autofill/OpwTotp.swift
"$dir/prf-test" tests/prf-vectors.json
cp tests/native/watch-store.swift "$dir/watch/main.swift"
xcrun swiftc -O -o "$dir/watch-store" "$dir/watch/main.swift" targets/watch/OpwWatchStore.swift targets/watch/OpwWatchBox.swift
"$dir/watch-store" "$dir/items.box"
