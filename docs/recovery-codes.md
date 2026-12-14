# Recovery codes (individual and family accounts)

_Code:
[`packages/core/src/recovery-code.ts`](../packages/core/src/recovery-code.ts) (tested in `recovery-code.test.ts`),
[`apps/web/src/server/recovery-code.ts`](../apps/web/src/server/recovery-code.ts),
`apps/web/src/app/api/auth/recovery-code/**`, `apps/web/src/app/api/me/recovery-code`, UI in
`components/vault/account-security.tsx` (Settings) and `components/auth/recover-with-code.tsx` (`/recover/code`)._

People in individual and family accounts had no way back if they lost their password or Secret Key: nobody, not even
the server's operators, can reset them. A recovery code is that way back. Team (business) accounts keep
administrator-assisted recovery (the account recovery key) and can't create recovery codes.

## Using it

**Set up** — Settings → Security → Recovery code → **Create Recovery Code…**: choose a wait (none, 24 or 72 hours),
enter the account password. The code is shown once (54 characters, 9 groups of 6, alphabet without 0/1/I/O), with
**Print**, **Download Sheet** (a printable page with the sign-in address, email, the code and a QR code) and **Copy**;
then the person types one random group back to show they saved it. **Replace Code…** makes a new one (the old one
stops working); **Turn Off** deletes it. Both need the account password; the person is emailed.

**Recover** — sign-in page → **Forgot your password?** → **Use a Recovery Code** (`/recover/code`):

1. email + recovery code (typos are caught locally by a 14-bit checksum);
2. the 6-digit code emailed to the account's address;
3. if the code has a wait: "come back after …" — any sign-in in the meantime cancels the recovery;
4. if two-factor authentication is on: a security key, an authenticator-app code or a two-factor recovery code;
5. a new account password; a **new Secret Key** is made on the device; the new Emergency Kit is shown;
6. the device is signed in; every other device is signed out and told the account was recovered (they need the new
   Emergency Kit). The recovery code keeps working; the completion screen suggests replacing it if it may have been seen.

## Cryptography

```
rc        = 32 random bytes (device)                      shown as base32(rc ‖ 14-bit checksum) = 54 chars
codeId    = HKDF-SHA256(rc, info "OPW-RECOVERY-CODE-ID-v1", 16 bytes)    which code (server lookup)
authKey   = HKDF-SHA256(rc, info "OPW-RECOVERY-CODE-AUTH-v1")             SRP-6a x; server keeps v = g^x mod N
encKey    = HKDF-SHA256(rc, info "OPW-RECOVERY-CODE-ENC-v1")              AES-256-GCM key
encSymKey = AES-GCM(encKey, account symmetric key, AAD "OPW-RC-SYM-KEY")  stored on the server
backup    = AES-GCM(account symmetric key, rc, AAD "OPW-RC-BACKUP")       stored, for a future keyset rotation
checksum  = first 14 bits of SHA-256("OPW-RC-CHECK" ‖ rc)
```

The code never leaves the device. The server stores `codeId`, the SRP verifier, `encSymKey` and the backup — none of
which lets it open the account key (256-bit secret behind HKDF/SRP). On recovery the client proves knowledge of the code
with SRP (and checks the server's proof `M2`, so a fake server can't pretend), the server releases `encSymKey` and the
keyset, and the device re-wraps the account symmetric key under the new password + Secret Key. The keyset (X-Wing key pair,
vault keys) doesn't change, so nothing has to be re-shared.

## Server rules (anti-takeover)

| Rule | Why |
| --- | --- |
| The code alone isn't enough: the emailed 6-digit code (valid 30 minutes, 5 tries) **and**, when two-factor is on, the second factor are required before the wrapped key is released | a stolen sheet can't be used without the inbox (and 2FA) |
| Refused within **1 hour** of the person signing in | someone who can sign in doesn't need recovery (WP §12.6.3) |
| **Any full sign-in cancels** a recovery in progress and **locks the code for 24 hours**; the person is emailed "a recovery was cancelled… someone has your recovery code" | the real owner wins every race |
| Running out of email-code tries locks the code for 24 hours | no grinding the 6-digit code |
| Optional **wait (24/72 h)** chosen at setup: after the email check the recovery waits, emails the person, and any sign-in during the wait cancels it | a "dead-man" delay for people who fear the code being found |
| `start` answers identically for unknown emails/codes and sends nothing | no probing for accounts or codes |
| Rate limits per IP (30/h), per email (10/h), per code (10/h); attempts are single use; tokens hashed at rest | bounded abuse |
| Emails: code created/replaced, recovery started (with the code), waiting, cancelled, completed; family owners/admins are told when a member recovers | nothing happens silently |
| Completion ends **every** session (with a "recovered" notice), rotates the credential stamp, logs `recovery_code.*` | old devices stop working cleanly |

Two-factor challenges for a recovery are separate from sign-in challenges (`mfa_challenges.purpose`), so a token from
one can't complete the other.

## Security boundary (documented)

Control of the account's **email inbox** becomes part of the security boundary for anyone who has the recovery code. With two-factor on, the second factor is required too. Keep the sheet offline and apart
from the Emergency Kit, choose a wait if you worry about it being found, and replace it if it may have been seen.
