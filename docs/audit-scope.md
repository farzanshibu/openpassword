# Audit scope

What an independent security review of OpenPassword should cover, and what to hand the reviewers. **No such review has
happened yet.** Until one has, nothing in this project should be described as audited.

Read first: [security-whitepaper.md](security-whitepaper.md), [threat-model.md](threat-model.md),
[device-linking.md](device-linking.md), [account-security.md](account-security.md).

## Priority 1: cryptography and protocol

| Area | Code | Questions |
| --- | --- | --- |
| Key derivation, encryption | `packages/core/src/crypto.ts`, `session.ts` | 2SKD construction, nonce use, associated data, what can be swapped or replayed |
| Hybrid wrapping | `packages/core/src/kem.ts`, `kem.test.ts` | X-Wing use, KEM-DEM binding, domain separation, input validation; suitability of `@noble/post-quantum` |
| SRP | `packages/core/src/srp.ts`, `apps/web/src/server/auth.ts` | Parameter and proof checks, enumeration, reauthentication |
| Device linking | `packages/core/src/device-link.ts`, `apps/web/src/server/device-link.ts` | Our CPace variant (not the draft byte for byte) with ML-KEM mixed in; transcript binding; attempt limits; BigInt on public values |
| Public key trust | `packages/core/src/key-trust.ts` and every caller | Any path that wraps a key without checking it |
| Attachments | `crypto.ts` (`encryptFile`, `decryptFile`) and every download path | A path that skips verification |
| Passkeys and WebAuthn | `account-passkey.ts`, `passkey.ts`, `webauthn.ts`, `apps/web/src/server/passkeys.ts` | PRF use, assertion checks, our CBOR parser |
| Recovery | `recovery-code.ts`; server `recovery*.ts`, `emergency.ts`, `account-reset.ts` | Takeover paths, delays and cancellation, who ends up able to decrypt |

## Priority 2: server

Authorisation on every route (`apps/web/src/app/api/**`, `apps/web/src/app/scim/**`): tenancy, vault permissions,
roles, service accounts, the SCIM bridge's limits; sessions and revocation; rate limiting; SSO (OIDC/SAML) and Duo;
attachment storage (local and S3); share links; CSP, Trusted Types, CSRF; backups and restore; the Docker setup.

## Priority 3: clients

- Browser extension: origin matching for autofill and passkeys, content script isolation, messaging, storage.
- Desktop: Electron isolation and IPC, SSH agent, Touch ID / Windows Hello unlock, update path, macOS AutoFill.
- Mobile: autofill providers and their on-device index, keystore use, deep links, screenshots and clipboard.
- CLI and SDK: secrets on disk and in the environment, session files, shell plugins.
- Web: XSS surface, service worker, offline copy.
- Automation: Connect (access tokens, OIDC trust rules in `apps/cli/src/workload.ts`, permission filtering), the MCP
  server and agent hooks, `opw signin` approval by the desktop app (`apps/desktop/src/main`), service account
  rotation, the Users API, the GitHub Action and the Kubernetes operator.

## Out of scope

The person's operating system and hardware, third-party services (identity providers, Duo, SMTP, S3), and the
cryptographic strength of the underlying primitives.

## To provide

- A commit or tag to review, with `npm ci && npm test` passing.
- A disposable server: `docker compose up -d` ([self-hosting.md](self-hosting.md)) with test accounts for an owner,
  administrator, member, guest, service account and SCIM bridge.
- The end-to-end suites (`apps/web/tests`, and each app's own) as executable descriptions of intended behaviour.
- The open gaps listed at the end of the threat model, so effort goes into finding new ones.

## Deliverables to ask for

Findings with severity and reproduction steps, a statement of what was and wasn't covered, and a retest of fixes.
Publish the report as it is, including its limits.
