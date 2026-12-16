# Threat model

Companion to the [security design](security-whitepaper.md). OpenPassword has had **no independent review**; treat the
claims here as the authors' intent and reasoning, not as verified results. The short version for reporters is in
[SECURITY.md](../SECURITY.md).

## Assets

1. Vault contents: passwords, notes, cards, identities, SSH keys, passkeys, attachments.
2. Keys: account password, Secret Key, account key, private keys, vault keys, recovery codes.
3. Account control: the ability to sign in, share, recover or delete.
4. Metadata: who shares what with whom, sizes, times, IP addresses. **Weakly protected**: the server sees it.

## Trust boundaries and assumptions

- The person's device, its operating system and browser are trusted. Malware there wins.
- Client code is what this repository builds. For the web app that code comes from the server on each load.
- The server is trusted for availability, access control and freshness, **not** for confidentiality of vault contents.
- Administrators are trusted to manage membership. Holders of the account recovery key can decrypt, by design.
- The person compares fingerprints and link codes honestly when asked.

## Attackers

| Attacker | Can | Defences | What remains |
| --- | --- | --- | --- |
| Passive network observer, now or recording for later | See TLS traffic | TLS (hybrid X25519MLKEM768 with Caddy); contents also end-to-end encrypted; wraps use X-Wing; device linking mixes in ML-KEM | Sizes and timing. If TLS was classical and later broken: metadata, session tokens (expired), and the SRP handshake (see whitepaper) |
| Active network attacker | Intercept, block | Certificate validation, HSTS, SRP mutual authentication | Denial of service |
| Stolen database or backup | Offline analysis | End-to-end encryption; 160-bit Secret Key makes password guessing against verifiers or keysets infeasible; optional backup encryption | All metadata; `server.secret` unseals TOTP, SSO and Duo secrets |
| Malicious or compromised server | Change responses, stored data, and web app code | Client-side encryption; public key fingerprints and pins; matching of own public key to private key; per-item and per-file integrity; code-authenticated device linking; signed desktop/extension/mobile builds are not yet published | **Web users can be served hostile code.** Also: roll back, hide or delete data; substitute a public key a device hasn't seen yet; show a vault of its own as shared with you; lie about permissions, policies and activity; hand out an older copy of a group or recovery key state |
| Malicious administrator | Manage people, grant access, start recovery | Admins only decrypt vaults they hold a key for; recovery needs the person's action and is cancelled by their sign-in; activity log | A recovery key holder can read vaults wrapped to the recovery key if they also get the ciphertext (which the server operator, or completing a recovery, provides) |
| Another user or account on the server | Call the API | Every query scoped to account and vault access; wrapped keys validated | Bugs in that scoping |
| Person who shares a vault with you | Write items and files | Items are rendered as data (CSP, Trusted Types); file digests | They can put misleading content in a shared vault, and keep copies of what they could read |
| Former member | Keeps what they saw, and any vault key they had | Access removed on the server | **Vault keys are not rotated** when someone is removed: if they later get the ciphertext (stolen backup, compromised server), their old key opens it. Change the secrets themselves |
| Online guesser | Try to sign in | Rate limits, decoy parameters, second factor | Weak password *plus* a stolen Secret Key |
| Thief of a locked device | Read storage | Offline copy and changes waiting to sync need the password; OS keystores | SSO web device key and saved Secret Key are readable by someone with the browser profile. Remove the device, regenerate the Secret Key |
| Thief of an unlocked device | Use the app | Auto-lock, remote sign-out | Whatever is unlocked |
| Phisher | Trick the person | SRP (a fake site learns nothing from the handshake alone); passkeys bound to origin; link codes with a warning | A convincing copy of the sign-in page on another origin can collect the password and Secret Key if the person types both |
| Future quantum computer | Break elliptic curves, RSA, discrete logs | X-Wing for wraps, ML-KEM in linking, AES-256 for data | Sign-in, passkeys, SSH, certificates, identity providers (see "What is classical") |
| Supply chain | Ship a bad dependency or build | Small protocol dependency set (WebCrypto and `@noble`), lockfile, pinned `@noble/post-quantum` version | No reproducible builds, no signed releases |

## Out of scope

Malware or a hostile extension on the person's device; physical attacks on hardware; side channels in JavaScript
engines; denial of service; self-hosting mistakes the documentation warns about (exposing the app port without the
proxy, publishing Mailpit, unprotected backups).

## Known gaps, in the order we would close them

1. Web app code delivery is trusted on every load.
2. No signatures: wraps and public keys aren't authenticated by their authors, and there is no key transparency log.
3. No vault key rotation when access is removed.
4. Records have no client-verified version chain, so rollback and deletion by the server go unnoticed.
5. Key pins are per device and trust the first key seen.
6. No independent audit, no signed or reproducible releases.
