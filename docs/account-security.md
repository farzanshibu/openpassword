# Account security: security keys, Secret Key regeneration, removing devices

_See also [device linking](device-linking.md) (P0-2) and [recovery codes](recovery-codes.md) (P0-6)._

## Security keys (WebAuthn) as a second factor

Settings → Security → Two-factor authentication now lists **Authenticator app**, **Security keys** and **Two-factor
recovery codes**. Two-factor is "on" when either method is set up; the first one turns it on and shows 10 two-factor
recovery codes. Keys can be named, renamed and removed (removing needs the account password; the last second factor
can't be removed while an administrator requires two-factor). The **"Require two-factor authentication" policy accepts
either method**, and the "turn on two-factor" screen offers both.

Sign-in: the two-factor step starts with **Use Security Key** when the account has keys, with the app code and recovery
codes a click away (`MfaChallenge.methods` tells clients what's set up).

Server-side verification is our own code (`packages/core/src/webauthn.ts`), WebCrypto only, rather than a library:
the surface is small (no attestation trust, three algorithms), it runs unchanged in Node, browsers and React Native, and
it's tested against a software authenticator (`webauthn-soft.ts`), OpenPassword's own passkeys and Chrome's virtual
authenticator. Checks, per WebAuthn L3 §7.1/§7.2:

- client data: `type`, single-use challenge (5 minutes, stored server-side), exact **origin** (the server's public URL),
  `crossOrigin` refused;
- authenticator data: **RP ID hash** (the server's host name), **user presence** (UV not required — this is a second
  factor), attested credential data on registration;
- signature over `authenticatorData ‖ SHA-256(clientDataJSON)` with the stored COSE key — ES256, EdDSA (Ed25519), RS256;
- **signature counter**: if either the stored or the received counter is non-zero and the new one isn't larger, the
  sign-in is refused, logged (`mfa.security_key_clone_warning`) and the person is emailed — a cloned key. Synced
  passkeys report 0 and are unaffected;
- strict CBOR decoding (definite lengths, no tags, depth ≤ 16, no duplicate keys or trailing bytes); `attestation:
  "none"` — attestation statements are ignored, not trusted; the user handle is an opaque HMAC, never the email.

Also fixed: the authenticator app's replay counter (`mfa_last_counter`) is reset when a new secret is set up and when
two-factor is reset, so turning it back on within the same 30 seconds works.

## Regenerate the Secret Key

Settings → Account → **Regenerate Secret Key…** (needs the account password): a new Secret Key is made on the device,
with a new salt and SRP verifier and the account key re-wrapped (`POST /api/me/secret-key`). Every other session ends,
the person is emailed with the list of devices that were signed out, and the dialog won't close until the new Emergency
Kit has been downloaded or printed. The keyset doesn't change, so vaults don't need re-sharing.

## Remove a device

Settings → Devices lists signed-in devices with **Sign out** and **Remove…**. Remove ends the session *and* tells the
device, the next time it contacts the server, to delete what it keeps for the account (offline copy, saved Secret Key,
SSO device key, desktop Touch ID unlock). For SSO accounts, removing a trusted device does the same and deletes its
wrapped key server-side. If a device was lost, also regenerate the Secret Key.

## How other devices find out (the client contract)

Two mechanisms, both safe against probing:

1. **Ended-session notices.** When the server ends sessions on purpose it keeps a tombstone (token hash → reason) until
   the session would have expired. A request with such a token gets
   `401 {"code":"session_revoked","reason":…,"wipe":true|false}` instead of a bare 401. `srp/start` sent with a
   tombstoned token that has `wipe` answers the same way (and clears the cookie). Reasons: `signed_out_elsewhere`,
   `device_removed` (wipe), `password_changed`, `secret_key_changed`, `recovered`, `two_factor_reset`.
2. **Credential stamps.** Every sign-in returns `credentialStamp` (`SessionInfo`). Clients keep it with the account and
   send it to `srpStart(email, stamp)`. If it's a *previous* stamp of that account, the answer includes
   `credentialsChanged: {kind: "password" | "secret_key" | "recovery", at}`. `@openpassword/core`'s `login()` then throws
   `CredentialsChangedError` — before SRP for `secret_key`/`recovery` (the saved Secret Key can't work), and only after a
   failed proof for `password`. Stamps are 144 random bits seen only by the account's own devices; unknown or random
   stamps reveal nothing, so this isn't an account-probing oracle.

What each client does:

| Client | Status |
| --- | --- |
| **Web app** | Done. `session_revoked` with `wipe`, `secret_key_changed` or `recovered` → forget the account on this device (offline copy, Secret Key, device key, desktop unlock) and show the reason on the sign-in page with the email prefilled; other reasons → lock with the reason shown. `CredentialsChangedError` → the same. |
| **Desktop app** | Loads the web app: inherits all of the above. Touch ID unlock (`unlockWithAccountKey`) calls `/api/me` first, so a revoked session falls back to the password, which then hits the stamp check. |
| **CLI** (`apps/cli`) / SDK | Done: the account keeps `credentialStamp`; `CredentialsChangedError` (`secret_key`/`recovery`) and `session_revoked` with `wipe` delete the account's session, offline copy, saved Secret Key and config entry, with "sign in again with the new Emergency Kit". |
| **Browser extension** | To do (other team): pass `stamp` to `login()`, store `session.credentialStamp`; on `CredentialsChangedError` (non-password) or `session_revoked` + `wipe`/`secret_key_changed`/`recovered`, delete the offline copy and saved Secret Key and show the message; offer "Use security key" only by opening the web sign-in page (WebAuthn needs the server's origin) — `MfaRequiredError.methods` says whether the account has keys or only an app. |
| **Mobile app** | To do (other team): same as the extension. Security keys would need the platform's FIDO API with the server's RP ID (or, again, the web sign-in page). SSO linking: see device-linking.md. |

## Passkeys: sign in and unlock

Settings → Security → **Passkeys** (account password needed to add one). The sign-in page then has **Sign in with a
passkey** (no email address, password or Secret Key) and the lock screen **Unlock with a passkey**.

**End-to-end encryption.** The authenticator's WebAuthn **PRF** output is turned into an AES-256-GCM key
(HKDF-SHA256, bound to the user and credential) that wraps the account's symmetric key, on the device. The server
stores the public key and the wrapped account key; the PRF output never leaves the browser (the client strips
extension results from what it sends). Authenticators without PRF are refused. The PRF input is one constant for all
credentials, so a sign-in can start before anyone knows which credential will be picked.

**Server checks** (`apps/web/src/server/passkeys.ts`): single-use challenge (5 minutes), origin, RP ID, **user
verification**, signature, user handle, and the signature counter (refused, logged and emailed on a cloned
authenticator). Credentials must be discoverable, so no list of credential ids is ever handed out and there's nothing
to probe by email address. Adding one is tied to the session that proved the password.

A passkey with user verification counts as two factors: the person's authenticator app and security keys aren't
asked for. **Duo is** (it's the administrator's policy). The "require two-factor authentication" policy still applies
to the account.

| Event | What happens to passkeys |
| --- | --- |
| Password change, new Secret Key | They keep working (the account key doesn't change); the email lists them |
| Recovery with a recovery code | Removed (add them again) |
| Administrator recovery | Removed when the person makes new keys. Signing in with one while the recovery waits cancels it, like a password sign-in |
| Administrator resets two-factor | Kept |
| Suspended / removed member | Refused / deleted with the person |
| Single sign-on accounts | Not available |
| "Require single sign-on" on | Only owners (who keep a password as a fallback) |
| Travel Mode | None can be added while it's on. A passkey sign-in sees only travel-safe vaults and can't turn it off (that needs the password and Secret Key) |
| Policy "Passkey sign-in" off | Can't be added or used; can still be removed |

A device signed in **only** with a passkey doesn't have the Secret Key, so it has no password unlock and no offline
unlock, and changes that need the password (or showing the Secret Key) ask for one full sign-in first.

## Duo

Admin console → Integrations → **Duo** (owners): API hostname, client ID and client secret of a Duo "Web SDK"
application. The secret is sealed like the SSO secret and never sent back; turning Duo on runs Duo's health check
first. While it's on, Duo is **the** second factor for everyone who signs in with an account password (including
passkey sign-ins and recovery-code recoveries): authenticator apps, security keys and two-factor recovery codes
aren't accepted. Single sign-on and service accounts are not affected. Turning Travel Mode off also asks for Duo.
Duo usernames must be people's email addresses.

Protocol (`apps/web/src/server/duo.ts`, no SDK): `health_check`, then the authorize URL with an HS512 request JWT;
Duo returns `duo_code` to `/api/auth/duo/callback`; the server exchanges it at `/oauth/v1/token` with a
client-assertion JWT and checks the `id_token` (signature, issuer, audience, expiry, username, `allow`). Clients call
`duoStart(mfaToken)`, open the URL, and poll `mfaVerify({ duo })` until it stops answering `409 duo_pending`.

- Only `api-….duosecurity.com` / `.duofederal.com` hosts are contacted. `OPENPASSWORD_TEST_DUO_ALLOW_HTTP=1` additionally
  allows `http://localhost:port` for the mock in `apps/web/tests/duo-mock.ts` (never set it in production).
- Duo unreachable means sign-in fails. An operator locked out by a broken setup can set `OPENPASSWORD_DUO_BYPASS=1`.
- Because apps poll for the result, the prompt isn't tied to the browser that started it: someone who already has a
  person's password and Secret Key could send them the prompt's address and hope they approve it.


## Ways back in

Nobody, the server's operator included, can decrypt anyone's data, so the only ways back are the ones set up in
advance. **Settings → Recovery** lists them all, says which are set up and lets the person test them; **Can't sign in?**
(`/recover/help`, linked from the sign-in and unlock screens) explains them to someone who is locked out. A banner
stays on the vault until there is at least one besides the password and Secret Key.

| Way back | What it does | Test / renew |
| --- | --- | --- |
| Emergency Kit | Secret Key (and the password, if written on the printed copy). Sign-up can't finish until it was downloaded or printed and the person acknowledged that nobody can recover their data | Test My Kit (checked on the device); Regenerate Secret Key |
| Passkey | Signs in without password or Secret Key, then **Set New Password…** | Test |
| Trusted device | Shows the Secret Key again (SSO: approves a new device) | Settings → Devices |
| [Recovery code](recovery-codes.md) | New password and Secret Key, with the email inbox and second factor | Test My Code, Replace |
| Administrator (family, business) | Account recovery key | admin console |
| Emergency contact | See below | key codes, "Ready" |
| Start over | Erases the person's data; see below | — |

**A new password with a passkey.** The device already holds the account key, so it wraps it under a new password and a
new Secret Key (`POST /api/me/recovery/passkey`). Instead of the old password the server wants a fresh assertion from
one of *that person's* passkeys (same checks as passkey sign-in, user verification included), ends every other session
and emails them. Passkeys keep working. Recovery by code or by an administrator removes passkeys.

### Emergency access

`emergency_grants`: invited → accepted (by the contact) → active (the grantor confirmed) → requested → approved.

- The grantor's device wraps the account key to the contact's public key (core's `wrapVaultKey`). Before that, the two
  compare the contact's key code, so a server can't slip in its own key; confirming needs the password (SRP proof).
  Inviting never reveals whether an address has an account.
- The server releases the wrapped key only after the grantor's waiting period (1 to 90 days, default 7) has passed
  since the request without a rejection, or after the grantor approved early (password again). Request, halfway,
  "access available", use, rejection and removal are emailed; the request email has a reject link that needs no sign-in.
- **View**: read-only, the grantor's own vaults (everything in a one-person account, otherwise the Personal vault).
- **Take over**: the contact sets a new password and Secret Key on the account. Two-factor, passkeys, the recovery code
  and all emergency grants of that account (both directions) are removed and every session ends.
- Contacts in another account are allowed for individual accounts (view or take over) and families (view only, so
  shared family vaults never go to an outsider). Business accounts: team members only, view only; take-over would hand
  company vaults over without an administrator (admin recovery exists for that). SSO grantors, and accounts with Duo:
  view only. Guests and service accounts: none.
- Changing the password or Secret Key keeps grants working (the account key doesn't change). New keys (administrator
  recovery, starting over) make them unusable until confirmed again. Suspension of either side blocks release;
  removal deletes the grant.
- Travel Mode: no new contacts, confirmations or early approval; only travel-safe vaults are released; take-over is
  refused unless the grantor has been away for 30 days.
- Administrators can turn it off (Policies → Emergency access).
- **Limit:** a contact who has once received the key keeps it. Revoking stops the server from serving data, it can't
  make them forget, and there is no account key rotation yet.

### Starting over

For when every way in is lost (`/recover/reset`): an emailed code, then the person types *erase my data*, then a wait
(`ACCOUNT_RESET_DELAY_HOURS`, default 168). It is cancelled by the link in any of the emails (first one and daily
reminders), from a banner on any signed-in device, or by any full sign-in; after a cancel, 24 hours pass before a new
one. After the wait the link in the email completes it: that person's data is erased and new keys installed in one
step. Someone who only has the email inbox can therefore destroy data after the full wait if the owner ignores every
email and doesn't sign in, but can never read it. `ALLOW_ACCOUNT_RESET=false` turns self-service off.

A person alone in their account loses the whole account's content. With others in it, only their Personal vault and
keys go; shared vaults stay, and an owner or administrator confirms them again (a second owner is demoted to member).
Self-service refuses: the only owner of an account other people use, members of a business account with other people,
accounts with only service accounts besides the person, SSO users, suspended people and recoveries in progress.

**Operator command**, for the first three of those:

```sh
node scripts/reset-account.mjs person@example.com                                  # says what would happen
node scripts/reset-account.mjs person@example.com --transfer-to other@example.com --yes
# Docker: docker compose exec web node scripts/reset-account.mjs person@example.com
```

It erases nothing itself: it prints a one-time link (7 days) that the person completes. `--transfer-to` is required
for an only owner. It never erases another person's data.
