# OpenPassword AutoFill (macOS credential provider extension)

A Swift app extension that lets macOS offer OpenPassword's passwords, one-time codes and passkeys in Safari, other
browsers and apps, and save new passkeys. It's embedded in the desktop app as
`OpenPassword.app/Contents/PlugIns/OpenPassword AutoFill.appex`.

| File | |
|---|---|
| `AutoFill/CredentialProviderViewController.swift` | `ASCredentialProviderViewController`: unlock (password / Touch ID), credential list with search, passkey assertion and registration, one-time codes (macOS 15+), configuration UI, QuickType identities |
| `AutoFill/Store.swift` | the shared file (`autofill-v1.json`), unlocking it, the pending queue, the Touch ID Keychain item, domain matching |
| `AutoFill/Crypto.swift` | `@openpassword/core` crypto in Swift: 2SKD (PBKDF2-SHA256 + HKDF), AES-256-GCM EncBlobs |
| `AutoFill/Passkeys.swift` | `@openpassword/core` passkeys in Swift: ES256, "none" attestation, BE+BS flags, the OpenPassword AAGUID, the PRF extension |
| `AutoFill/TOTP.swift` | RFC 6238 one-time codes |
| `Snippets/` | not part of the extension: the helper for text snippets, `Matcher.swift` (pure, tested) and `main.swift` (key events). See "Text snippets" in `../../README.md`; built by `npm run build:snippets` |
| `OpenPasswordAutoFill.xcodeproj` | one `com.apple.product-type.app-extension` target, macOS 14+, universal |
| `tests/` | `@openpassword/core` ↔ Swift compatibility test (`npm run test:native`) and the e2e helper used by `tests/autofill.e2e.ts` |

The file format and the encryption are described in `../../src/shared/autofill.ts` and `../../README.md`.

## Build

```sh
npm run build:autofill -w @openpassword/desktop          # → native/macos/build/Build/Products/Release/OpenPassword AutoFill.appex
npm run package:mac-arm64 -w @openpassword/desktop       # embeds it (build/after-pack.cjs); electron-builder leaves its signature alone (mac.signIgnore)
```

By default xcodebuild compiles without signing and `scripts/build-macos-autofill.mjs` signs ad-hoc with
`AutoFill/AutoFill.entitlements` (App Group `group.org.openpassword.autofill`). That build is enough to register the
extension with `pluginkit`, but **macOS won't run it**: the AutoFill entitlement is restricted, and AMFI rejects it
without a provisioning profile.

## WebAuthn PRF (macOS 15+)

A passkey item keeps `hmac: { uv, noUv }`, 32 random bytes each (base64url), made only when the site asked for `prf` at
creation and never added later. The output for an input is `HMAC-SHA-256(uv, SHA-256("WebAuthn PRF" || 0x00 || input))`, as in
the browser extension, so a passkey gives the same result everywhere. macOS hands the extension the site's inputs **without** that inner hash:
WebKit passes them on unchanged (`WebAuthenticatorCoordinatorProxy.mm`), and Chromium's own credential provider for iOS hashes them
itself (`ios/chrome/credential_provider_extension/passkey_util.mm`). The calculation is tested against `@openpassword/core`; the way through
Safari isn't, because it needs a signed extension.

## Shipping it (needs an Apple Developer Program team)

1. In the developer portal: App IDs `org.openpassword.desktop` and `org.openpassword.desktop.autofill` with the
   **AutoFill Credential Provider** capability; an **App Group** (e.g. `TEAMID.org.openpassword.autofill`) on both;
   Developer ID provisioning profiles for both.
2. Build the extension signed by your team:
   ```sh
   OPENPASSWORD_DEVELOPMENT_TEAM=TEAMID OPENPASSWORD_PROVISIONING_PROFILE="OpenPassword AutoFill Developer ID" \
   OPENPASSWORD_APP_GROUP=TEAMID.org.openpassword.autofill npm run build:autofill -w @openpassword/desktop
   ```
   The App Group goes into the extension's Info.plist (`OpenPasswordAppGroup`); the app reads it from there to find
   the shared container, so both sides always agree.
3. Package and notarize the app with the same team (`npm run package:mac-signed`, see `../../README.md`), adding the
   app's provisioning profile (`-c.mac.provisioningProfile=…`) and the App Group to `build/entitlements.mac.plist`
   (`com.apple.security.application-groups`), so macOS lets the app write into the group container without asking.
4. Install the app in /Applications, open it once, then enable *OpenPassword* in System Settings → General → AutoFill
   & Passwords (Settings → Security → Desktop app has an *Open Settings* button).

With a team, the Touch ID key is stored in a data-protection Keychain item that itself requires biometry
(`kSecAccessControlBiometryCurrentSet`); ad-hoc builds fall back to a Keychain item gated by LocalAuthentication.

## What was verified without a team

* `xcodebuild` builds it (arm64 + x86_64, macOS 14 deployment target, compiled against the macOS 27.2 SDK).
* `npm run test:native`: JavaScript (`@openpassword/core`) makes an autofill file with real account keys; the Swift code opens
  it with the password (non-ASCII, NFKD-normalized), rejects a wrong password, computes the same TOTP code, signs a
  passkey assertion that WebCrypto verifies with the stored public key, and creates a passkey whose attestation
  object, COSE key and queued vault entry JavaScript decodes — and `@openpassword/core` can sign with it.
* `tests/autofill.e2e.ts`: the real app writes the index; the Swift code opens it and queues a passkey; the app saves
  it to the server.
* Packaged with the app; `codesign --verify --deep --strict` passes; `pluginkit -a` registers it (after
  `lsregister -f` on the app) and `pluginkit -e use` enables it.
* Not verified: the extension's UI and the system AutoFill flows (macOS refuses to run the ad-hoc signed binary).
