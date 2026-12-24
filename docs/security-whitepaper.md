# Security design

This describes how OpenPassword protects data, as implemented in this repository. It is written so that someone can
check each statement against the code. **Nobody independent has reviewed it yet**: OpenPassword is not audited, not
certified, and not FIPS-validated. See [threat-model.md](threat-model.md) for what is and isn't defended against, and
[audit-scope.md](audit-scope.md) for what a review should cover.

## Summary

- Vault contents (items, vault names and descriptions, attachments) are encrypted on the device with AES-256-GCM. The
  server stores ciphertext and wrapped keys.
- Opening an account needs the account password **and** a 160-bit Secret Key that the server never receives (or, for
  single sign-on, a trusted device).
- Wherever a key is encrypted to someone's public key, it uses the hybrid KEM **X-Wing** (X25519 + ML-KEM-768). Device
  linking mixes ML-KEM-768 into its password-authenticated key exchange.
- Signing in (SRP-6a), passkeys and security keys, SSH keys, hardware-bound local keys, TLS certificates and identity
  providers' signatures are **classical** cryptography. See [What is classical](#what-is-classical).

## Primitives

| Use | Algorithm | Implementation |
| --- | --- | --- |
| Data encryption | AES-256-GCM, random 96-bit nonces | WebCrypto |
| Key derivation | HKDF-SHA256; PBKDF2-HMAC-SHA256 (650,000 iterations) for passwords | WebCrypto |
| Public-key wrapping | X-Wing (draft-connolly-cfrg-xwing-kem) + HKDF-SHA256 + AES-256-GCM | `@noble/post-quantum` 0.8.0 (JavaScript) |
| Device linking | CPace over P-256 + ML-KEM-768 (FIPS 203 algorithm) | WebCrypto ECDH; `@noble/post-quantum` |
| Sign-in | SRP-6a, RFC 5054 4096-bit group, SHA-256 | our code (`srp.ts`, BigInt) |
| Server-side secrets | AES-256-GCM, HMAC-SHA256 | Node `crypto` |

The protocol lives in `packages/core` and is shared by the web app, browser extension, desktop app, CLI, SDK and
mobile app. On mobile, WebCrypto is `react-native-quick-crypto` (OpenSSL); ML-KEM and X25519 run as JavaScript.

X-Wing is checked against the draft's test vectors (`packages/core/src/kem.test.ts`). `@noble/post-quantum` is not
itself FIPS-validated, and JavaScript can't promise constant-time execution or wipe secrets from memory.

## Keys

```
account password ── PBKDF2-SHA256(650k, salt) ──┐
                                               XOR ─► MUK ── HKDF "OPW-ENC"  ─► unlock key
Secret Key (160 bits) ── HKDF(email) ──────────┘          └─ HKDF "OPW-AUTH" ─► SRP secret

account key (random AES-256)   wrapped by the unlock key; encrypts the private key, recovery backups, key pins
X-Wing keypair                 private key = 32-byte seed, stored encrypted by the account key
vault key (random AES-256)     one per vault; wrapped to each person, group and the account recovery key
```

The password is NFKD-normalised. The PBKDF2 salt is derived from a random per-user salt and the email address.
The unlock key and the SRP secret are independent HKDF outputs: learning the SRP secret doesn't give the unlock key.

### Public keys and wrapped keys

A public key is `{"kty":"AKP","alg":"X-Wing","pub":<base64url, 1216 bytes>}`. A wrapped key is

```
0x01 ‖ X-Wing ciphertext (1120) ‖ nonce (12) ‖ AES-256-GCM(kek, key) (32 + 16)
kek = HKDF-SHA256(ikm = X-Wing shared secret,
                  salt = SHA-256(ciphertext ‖ recipient public key),
                  info = "OPW-XWING-WRAP-v1:" ‖ purpose)          AAD = info
purpose = "key" (vault, group and recovery holder keys) | "account-key"
```

The recipient's public key and the ciphertext are bound into the key, and the purpose separates the two kinds of
wrap. There is no other public-key encryption in the protocol, no algorithm negotiation and no fallback. The server
rejects anything that isn't a well-formed X-Wing key (including FIPS 203's encapsulation-key check) or wrap.

On unlock, the client derives the public key from its own seed and refuses a keyset whose public key doesn't match.

**A wrap doesn't say who made it.** Public-key encryption lets anyone who knows your public key create one, and the
protocol has no signatures. A dishonest server could therefore present a vault of its own making as shared with you.
It could not read your existing vaults that way.

### Checking other people's public keys

Public keys come from the server, so it could hand out its own. Two client-side defences (`key-trust.ts`):

- **Fingerprint:** the first 128 bits of the SHA-256 thumbprint of a public key, shown as 8 groups of 4 hex digits on
  your own profile, people's profiles and sharing dialogs. Compare it with the person over a channel the server
  doesn't control, then **Mark as verified**.
- **Pins:** the first key a device sees for a person, group, emergency contact or account recovery key is remembered.
  A different key later is flagged, and nothing is wrapped to it until the person confirms (the CLI needs
  `--accept-changed-key` when it can't ask; the SCIM bridge shares nothing and logs a warning).

Pins are stored on the device (browser storage or the CLI's configuration directory), encrypted with the account key,
so the server can't read or rewrite them. They don't sync between devices. This is trust on first use: a server that
substitutes a key *before* a device first sees it is only caught by comparing fingerprints. The mobile app and browser
extension don't share vaults, so they show your own fingerprint at most.

## Data

- **Items** are JSON encrypted with the vault key, with the item id as associated data. Vault attributes are bound to
  the vault id. Item versions, state and vault membership are not authenticated against the server: it can roll back,
  withhold or delete records.
- **Attachments** (up to 50 MB) are `nonce ‖ AES-256-GCM(vault key, file)` with `"OPW-FILE-v1:" ‖ SHA-256(file)` as
  associated data. The digest is stored in the file's field **inside the encrypted item**. Every client checks it on
  every download, preview, copy, move and export; a file that doesn't match is not opened. File names, types and sizes
  are inside the item too; the server sees ciphertext sizes.
- **Share links** carry a random 32-byte secret in the URL fragment. HKDF derives the share id, a retrieval token (the
  server keeps its hash) and the AES-256 key of a snapshot of the item. The item keeps its last 20 links (encrypted, like
  the rest of it) as its sharing history, visible to everyone with the vault. A deleted link's secret is removed from it.
- **Places** (an item's locations) are encrypted with the item and never part of a share link's snapshot. The browser is asked
  for the current position only on a click; opening a map gives the place to openstreetmap.org, without a referrer.
- **What was used on a device** (item ids, counts and times, for "Recently opened" and sorting) stays in that browser
  profile in the clear, never titles. It's removed on sign-out, and ids of items that disappear go at the next sync.
- **Offline copies** are the server's ciphertext: encrypted keyset, wrapped vault keys, encrypted items.
- **Changes made offline** (web app, and the desktop app that loads it) wait in a queue next to the offline copy: each
  item encrypted with its vault key exactly as `PUT /api/items/{id}` takes it, plus what that request sends in the
  clear anyway (item and vault ids, state, attachment ids, the version it's based on) and the server's own ciphertext
  of the version it's based on. Nothing is stored in plaintext. See [Offline changes](#offline-changes).
- **Exports:** the encrypted export is scrypt + segmented AES-256-GCM ([import-export.md](import-export.md)). CSV, JSON
  and CXF exports are plain text.

### Offline changes

When the server can't be reached, the web app keeps working on its offline copy (password accounts with offline
access on; single sign-on accounts stay read-only). New items, edits, favorites, archiving, moving to Recently Deleted
and restoring are queued on the device (`packages/core/src/outbox.ts`, IndexedDB `opw-offline` → `outbox`), shown
right away marked "Waiting to sync", and kept across reloads, locking and restarts. Several changes to one item fold
into one entry, which keeps its place in the queue. Before queueing, the app checks the change against the vault
permissions it last synced (`permissionsForSave`), so it doesn't keep what the server would refuse. What needs the
server stays unavailable offline, with the reason shown: deleting permanently (a change made elsewhere couldn't be
checked first), moving items to another vault, attachments, share links, imports, vault management, account and
admin settings.

At the next sync the queue is sent first, in order, one item at a time (one tab at a time, using Web Locks), and each
save is conditional: `PUT /api/items/{id}` carries `baseVersion`, and the server answers 409 `conflict` with its
`current` record when the item has moved on, or 410 `deleted` when it was deleted permanently. Then:

- the server already has exactly this change (an earlier attempt whose answer was lost) → done;
- the other device changed other things → both changes are merged (fields, sections, websites, places and share links by id;
  tags as sets; history from both sides) and saved on top of the server's version. When both moved the item between
  active, Archive and Recently Deleted differently, the other device's choice stands and the person is told;
- both changed the same thing → the server's version stays, and this device's is saved as a new item,
  "… (conflicted copy)", in the same vault. Nothing is overwritten;
- deleted permanently elsewhere → this device's version is saved as a new item, unless the change was moving it to
  Recently Deleted;
- refused (permissions changed meanwhile, vault gone) → dropped, with the server's reason shown;
- network down, server busy or the session ended → the queue stays and is tried again later.

Copies get an id derived from the queue entry, so a replay that's interrupted and run again never makes two. The
queue is deleted when the account is signed out or the server asks the device to forget it; signing out asks first
when changes are waiting, and offline access can't be turned off until they've synced.

## Signing in

SRP-6a: the server stores a verifier; neither the password nor the Secret Key is sent, and both sides prove knowledge
of the session key. Unknown addresses get decoy parameters. Sessions are bearer tokens or `Secure`, `HttpOnly`
cookies. Attempts are rate limited per address, IP and account.

Second factors: TOTP (with replay protection), security keys (WebAuthn, signature counter checked) or Duo. See
[account-security.md](account-security.md).

**Account passkeys** unlock with the authenticator's WebAuthn PRF output, turned into an AES-256-GCM key that wraps the
account key. The server holds the passkey's public key and that wrapped key, never the PRF output.

**Single sign-on** accounts have no password. Each trusted device holds a random key (in the browser's local storage
for the web app) that decrypts a copy of the account key the server stores for that device. A new device gets the
account key from a trusted device, or an administrator, over **device linking** ([device-linking.md](device-linking.md)):
a 6-character code typed by a person keys CPace, and an ephemeral ML-KEM-768 exchange is mixed into the session key so
that recorded traffic doesn't later reveal the account key even if P-256 falls.

## Ways back into an account

| Way | Who can read what | How the account key travels |
| --- | --- | --- |
| Administrator recovery (family, business) | Holders of the recovery key can open vault keys wrapped to it | X-Wing wraps |
| Emergency access ([account-security.md](account-security.md#ways-back-in)) | A confirmed contact, after the waiting period | X-Wing wrap of the account key to the contact |
| Recovery codes ([recovery-codes.md](recovery-codes.md)) | Whoever has the code **and** the email inbox (and second factor) | AES-256-GCM under a key from the 256-bit code |
| Start over | Nobody: the data is erased | — |

The server can't recover anything by itself. Note what these mean: the account recovery key and an emergency contact
are, by design, additional parties able to decrypt.

## The server

- Holds: emails, names, membership, permissions, item and file counts, sizes and times, IP addresses in the activity
  log, SRP verifiers, ciphertext and wrapped keys. TOTP secrets, the SSO client secret and the Duo secret are sealed
  with `server.secret`, which lives next to the database: they protect a leaked database file, not a stolen server.
- Enforces vault permissions. Permissions beyond "can this person decrypt" (view-only, no export, no share) are
  enforced by the server and clients, not by cryptography: someone who can read an item can copy it
  ([vault-permissions.md](vault-permissions.md)).
- Sends a strict Content-Security-Policy with per-request nonces, Trusted Types and no `eval`.
- **Serves the web app's code.** A malicious or compromised server can send web users modified JavaScript that steals
  keys or passwords. No browser-delivered application can prevent this. The extension, desktop, CLI and mobile apps
  run code installed on the device (the desktop app loads the web app's pages from your server, so it shares this
  limit).

## Keys on devices

| Client | What it keeps | Protected by |
| --- | --- | --- |
| Web | Secret Key, offline copy and changes waiting to sync, key pins, SSO device key, ids of items used | Browser profile. Offline copy and queued changes need the password; the SSO device key does not |
| Extension | Unlocked keys in `chrome.storage.session` (memory); offline copy | Browser; password |
| Desktop | Optional Touch ID / Windows Hello copy of the account key | macOS Keychain (`safeStorage`) after a Touch ID prompt; on Windows a key derived from a Hello (TPM) RSA signature |
| Desktop, if turned on | `~/.openpassword/ssh-config`: addresses and user names of SSH servers, public keys | File permissions (not secret) |
| Mobile | Secret Key, session token, optional biometric copy of the account key; autofill index | iOS Keychain / Android Keystore; autofill keys are Secure Enclave P-256 (iOS) and Keystore RSA-2048 (Android) |
| CLI | Secret Key (OS keychain, or a 0600 file), session, offline copy, key pins | OS account |

## Transport

HTTPS is required (browsers disable WebCrypto otherwise). The bundled Caddy (checked with Caddy 2.11.9, Go 1.27.3,
`caddy:2-alpine`) negotiates the hybrid TLS 1.3 key exchange **X25519MLKEM768** with clients that offer it, and plain
X25519 with clients that don't. Certificates and their signatures are classical. A reverse proxy you bring yourself
decides this for itself. To check:

```bash
openssl s_client -connect vault.example.com:443 -groups X25519MLKEM768 </dev/null | grep "Negotiated TLS1.3 group"
```

(needs OpenSSL 3.5 or later). Connections from the server to SMTP, S3, identity providers and Duo use whatever those
services negotiate.

## What is classical

A large quantum computer would break these. None of them is what keeps recorded vault data secret.

| Part | Algorithm | What a future quantum attacker could do |
| --- | --- | --- |
| SRP sign-in | Finite-field discrete log, 4096-bit | From a recorded or stolen verifier or handshake, recover the SRP secret and sign in as the person, or impersonate the server. Not the unlock key |
| Passkeys and security keys | ECDSA P-256, Ed25519, RSA (WebAuthn), chosen by the authenticator | Forge sign-ins. The account-passkey wrap itself is AES; the PRF exchange with the authenticator is classical and local |
| Passkeys stored as items | ES256, or ML-DSA (post-quantum) where the website asks for it | Forge sign-ins to sites using ES256 |
| SSH keys | The user's own (Ed25519, RSA, ECDSA) | Forge SSH authentication |
| Device linking authentication | CPace over P-256 | Break an *active* link in real time; recorded traffic stays protected by ML-KEM |
| Hardware-bound local keys | Secure Enclave P-256, Android Keystore RSA-2048, Windows Hello RSA-2048 | Attack copies of those on-device files, given the public key |
| TLS certificates, SAML/OIDC, Duo, SMTP DKIM | RSA/ECDSA | Impersonation |
| TOTP | HMAC (symmetric) | Nothing new |

Symmetric cryptography (AES-256, SHA-256, HKDF) and the Secret Key are expected to keep a large margin: Grover's
algorithm at best halves the exponent of the 160-bit Secret Key, with the full password derivation inside every step.
X-Wing and ML-KEM are young; the hybrid construction means breaking a wrap needs both X25519 and ML-KEM-768 to fail.
