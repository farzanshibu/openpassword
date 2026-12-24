# Autofill index format (v1)

The app writes one index per signed-in account after every sync and every local change, while
**Settings → Autofill & Passkeys → Use OpenPassword for Autofill** is on. JavaScript builds the JSON
(`src/lib/autofill-index.ts`, unit-tested in `tests/autofill-index.test.ts`) and hands it to native code, which
encrypts it immediately; JavaScript never sees the native keys.

## JSON

`meta` — what may be shown before the person authenticates (Android suggestions) — no secrets:

```jsonc
{
  "v": 1, "accountId": "…", "accountName": "Family", "email": "me@example.com", "writtenAt": 1765650000000,
  "entries": [{
    "id": "<item id>", "vaultId": "…", "type": "login" | "card" | "identity",
    "title": "GitHub", "subtitle": "mia-mobile", "username": "mia-mobile",
    "urls": [{ "url": "https://github.com", "match": "default" | "exact", "domain": "github.com" }],   // "never" websites are left out;
                                                                               // domain = registrable domain (full PSL), null for a bare suffix
    "apps": ["com.github.android"],                                            // from androidapp://<package> websites
    "iosApps": ["ABCDE12345.com.example.app"],                                 // optional: from iosapp://<App ID> websites
                                                                               // (logins saved in iOS apps without a website)
    "hasPassword": true, "hasOtp": false,
    "passkeys": [{ "credentialId": "<b64url>", "rpId": "github.com", "userName": "mia", "userHandle": "<b64url>",
                   "alg": "ML-DSA-65" }],                                      // alg: post-quantum passkeys only; absent = ES256
    "signIn": [{ "provider": "google", "name": "Google", "account": "me@gmail.com" }],   // optional reminders
    "updatedAt": 1765650000000
  }]
}
```

Cards: `subtitle` is `"Visa •••• 1111"`. Identities: `subtitle` is `"First Last · email"`.
Only active (not archived / deleted) LOGIN and PASSWORD items, items with passkeys, CREDIT_CARD and IDENTITY items
are included.

`secrets` — only after biometrics / device credential:

```jsonc
{ "v": 1, "entries": { "<item id>": {
  "password": "…", "otp": "otpauth://totp/…",
  "card": { "holder", "number", "cvv", "expMonth": "08", "expYear": "2029", "type" },
  "identity": { "firstName", "lastName", "fullName", "email", "phone", "street", "city", "state", "zip", "country", "company", "username" },
  "passkeys": [{ "credentialId", "rpId", "userHandle", "userName", "signCount",
                 "d", "x", "y"                    // ES256: the P-256 JWK parts, b64url
                 | "alg": "ML-DSA-65", "seed"     // ML-DSA-44 / -65 / -87: the 32-byte seed (FIPS 204 ξ), b64url
                 "hmac": { "uv", "noUv" } }]  // only passkeys made with the PRF extension: 32 bytes each, b64url
} } }
```

Passkeys whose key is neither are left out of `meta` and `secrets`.

### Passkey algorithms

| | COSE | iOS (CryptoKit) | Android (Bouncy Castle, `OpwMlDsa.kt`) |
| --- | --- | --- | --- |
| ES256 | -7 | yes | yes (platform provider) |
| ML-DSA-44 | -48 | no: CryptoKit doesn't have it | yes |
| ML-DSA-65 | -49 | iOS 26+ | yes |
| ML-DSA-87 | -50 | iOS 26+ | yes |

A reader never offers a passkey it can't sign with: `OpwWebAuthn.canUse(alg)` filters the lists, the QuickType identities
and the Credential Manager entries. A new passkey uses the first algorithm in the site's list that the device can make
(no list: ES256). The vault stores ML-DSA keys as `privateKeyJwk: {"kty": "AKP", "alg", "pub", "priv": seed}`
(packages/core/src/mldsa.ts). Signatures are pure ML-DSA with an empty context over
`authenticatorData ‖ SHA-256(clientDataJSON)`. `tests/mldsa-vectors.json` (made by core) checks both readers.

### PRF extension

A passkey created for a site that asks for `prf` gets two random secrets, stored as `hmac` in the vault and in `secrets`
(never in `meta`). An output is `HMAC-SHA-256(hmac.uv, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input))`; `noUv` is for requests
without user verification, which these providers never answer. A passkey without `hmac` gives no results, and it's never
added later. `tests/prf-vectors.json` checks core and both readers.

## Android (modules/opw-autofill/android, `OpwStore.kt`)

| Key (AndroidKeyStore) | Algorithm | Protection | Used for |
| --- | --- | --- | --- |
| `opw_autofill_meta` | AES-256-GCM | unlocked device required, no user auth | `meta`, the inbound queue, pending-passkey refs |
| `opw_autofill_secrets` | RSA-2048 OAEP (SHA-256, MGF1-SHA1) | user auth (BIOMETRIC_STRONG or device credential) within 15 s | wraps a fresh AES-256 data key per write |

Files in `<filesDir>/opw-autofill/`:

* `index-<account>.meta` — `iv(12) ‖ AES-GCM(meta key, meta JSON)`
* `index-<account>.secrets` — `{"v":1,"wrapped":b64(RSA-OAEP(dataKey)),"iv":b64,"ct":b64}` (AES-GCM with the data key)
* `pending/<uuid>.json` — a passkey created by the Credential Manager provider that the vault doesn't have yet:
  `{"ref": b64(meta-key AES-GCM(ref)), "secret": <same shape as .secrets>}`; deleted once an index write contains it
* `dal-cache` — `iv ‖ AES-GCM(meta key, {origin: {at, links: [{p: package, f: [cert SHA-256]}] | null}})`: Digital Asset
  Links answers (OpwDal.kt), kept 24 h (a site without assetlinks.json: 1 h). Fetch failures are never cached: the
  autofill service has no network while the app is in the background, so an unverified website login for an app
  becomes a "Login · check N" entry and OpwAuthActivity (foreground) verifies it before filling. Deleted on sign-out.
* `assets/privileged_browsers.json` (in the APK) — browsers trusted with web origins: package + release signing
  certificate SHA-256 (scripts/gen-privileged-browsers.mjs). A web domain in a form is believed only from one of them.
* `assets/public_suffix_list.txt` (in the APK) — the full Public Suffix List (scripts/gen-psl.mjs).
* `inbound/<time>-<uuid>.bin` — `iv ‖ AES-GCM(meta key, event)`; events are
  `{"type":"save","kind":"login"|"card"|"identity",…}`, `{"type":"passkey","accountId","origin","passkey":PasskeyData}` and
  `{"type":"usage","accountId","itemId","vaultId","action":"fill","field":"username"|"password"|"otp"|"card"|"other","at"}`
  (item usage for the account's reports — ids and the kind of field only; the app sends it when that account is unlocked).
  The app reads them with `takeInbound()` and deletes each one with `ackInbound([id])` only after it has saved it.

## iOS (targets/autofill/OpwShared.swift and OpwTotp.swift, shared with the app module)

| Keychain item | Access group | Protection | Used for |
| --- | --- | --- | --- |
| `com.openpassword.autofill.unlock` (P-256 private key) | `<TEAM>.<bundle>.shared` (app + extension) | `WhenUnlockedThisDeviceOnly` + `.userPresence` | decrypts the index and pending passkeys |
| `com.openpassword.autofill.inbound` (P-256 private key) | `<TEAM>.<bundle>` (app only) | `WhenUnlockedThisDeviceOnly` | decrypts what the extension queued for the app |
| `com.openpassword.biometric` / `bio.<account>` | `<TEAM>.<bundle>` (app only) | `WhenPasscodeSetThisDeviceOnly` + `.biometryCurrentSet` | account key for "Unlock with Face ID" |

App Group container `group.<bundle>/opw-autofill/`:

* `unlock.pub`, `inbound.pub` — public keys (X9.63)
* `index-<account>.bin` — ECIES(unlock.pub, `{"meta":…,"secrets":…}`)
  (`kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`)
* `pending/<credentialId>.bin` — ECIES(unlock.pub, PendingPasskey) so a passkey created in the extension signs in right away
* `pending-pw/<token>.bin` — ECIES(unlock.pub, PendingPassword `{id, accountId, host, app, title, user, password,
  generated, createdAt}`): a password saved through an iOS 26.2 save request, fillable until the app has it; deleted
  with its inbound file (`ackInbound`)
* `pending-pw/<token>.gen` — `salt(16) ‖ SHA-256(salt ‖ password)` of a password OpenPassword generated and the system
  filled into a form (`generatedPasswordFilled`), so the same form's submit is saved without asking again
* `inbound/<time>-<token>.bin` — ECIES(inbound.pub, event) — same events as Android. `<token>` is a fresh UUID, or for
  saved passwords `s` + 24 hex digits of SHA-256(the form's `sessionID`): a later event of the same form replaces the
  earlier file. iOS save events carry `{"type":"save","kind":"login","source":"ios-extension","username","password",
  "webDomain","webScheme" | "iosApp","title"?,"accountId" ("" = whichever account is unlocked),"event":"userInitiated" |
  "formDidDisappear" | "generatedPasswordFilled","confirmed","generated"}`; the app adds confirmed new logins without
  asking, drops ones the vault has and shows the Save screen for the rest (`src/lib/save-request.ts`)

Keychain item `com.openpassword.autofill.recent-fills` (shared group, `WhenUnlockedThisDeviceOnly`, no user presence):
salted SHA-256s of site (registrable domain or `app:<App ID>`), user name and password that the extension filled in
the last 15 minutes — a save request for one of them is answered "saved" without asking.

The extension bundles `public_suffix_list.txt` (targets/autofill, scripts/gen-psl.mjs); without it, matching falls
back to the same host only.

The app also mirrors the index into `ASCredentialIdentityStore` (QuickType): password identities per website host,
passkey identities, (iOS 18+) one-time-code identities and (iOS 26.2+) App ID identities for `iosApps`;
`recordIdentifier` is `<account>|<item>|pw|otp|pk|…` (`<account>|<item>|pw|app` for App IDs). The extension adds
`pending|pw|<token>` for a password it saved (when the app's QuickType setting, mirrored to the App Group defaults
as `opwQuickType`, is on); `ackInbound` removes it once the app has the login.
