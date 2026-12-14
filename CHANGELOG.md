# Changelog

All notable changes to OpenPassword. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
versions follow [Semantic Versioning](https://semver.org/). The server's version is `version` in
`apps/web/package.json`; `GET /api/health` reports it.

To release: set that version, rename the section below from `Unreleased` to the date (`## [X.Y.Z] - YYYY-MM-DD`),
then push the tag `vX.Y.Z` — the release workflow publishes the Docker image, CLI binaries and extension zips with
this section as release notes.

## [0.1.0] - Unreleased

First self-hostable version.

### Added

- **Environments** ([docs/environments.md](docs/environments.md)): a new item category for named variables, in the web
  app and `opw environment`; `opw run --environment`, `.env` mounting through a named pipe, AWS Secrets Manager push,
  SDK and Connect access.
- **AI agents** ([docs/ai-agents.md](docs/ai-agents.md)): `opw mcp serve`, agent hooks, Claude Code and Cursor plugins.
- **CI/CD and infrastructure:** GitHub Action, CircleCI orb, GitLab include, Jenkins step; Connect clients and
  integrations for Go, Terraform, Kubernetes, Python, Ansible and Pulumi; OIDC workload identity in Connect.
- **Administration:** `opw user` and `opw group`, Users API, service account rotation, expiry and usage view; `opw` and
  the SDK now report item usage.
- **Developer tools:** custom shell plugins and 42 more built-in ones, VS Code extension, SDK share links and vault
  management.
- **SSH and desktop:** agent key selection file, activity log, per-host setup, WSL instructions; SSH public key fill in
  the extension; `opw signin` can be approved in the desktop app (off by default, macOS and Linux).

- **SCIM 2.0 provisioning** ([docs/scim.md](docs/scim.md)): `/scim/v2` Users and Groups, and `opw scim-bridge`, which
  holds the group keys and confirms the people your identity provider invites.
- **REST server for secrets** ([docs/connect.md](docs/connect.md)): `opw connect serve`, with Compose profiles for it and
  the SCIM bridge.
- **Post-quantum key wrapping.** Vault, group and recovery keys (and emergency access) are wrapped with the hybrid KEM
  X-Wing (X25519 + ML-KEM-768); there is no RSA left in the protocol and no fallback. Device linking mixes ML-KEM-768
  into its key exchange. **Data created by earlier development builds no longer opens: start with an empty data
  directory.**
- **Attachment integrity:** each file's SHA-256 is kept inside its encrypted item and checked on every download.
- **Public key verification:** fingerprints on profiles and sharing dialogs, "mark as verified", and a confirmation
  before anything is shared with a key that changed.
- [Security design](docs/security-whitepaper.md), [threat model](docs/threat-model.md) and
  [audit scope](docs/audit-scope.md). OpenPassword has not been independently audited.
- Web app and admin console (vaults, 22 item categories, Watchtower, sharing, import/export, families and teams,
  groups, policies, activity log, SSO with OIDC, admin-assisted account recovery), browser extension, CLI and
  desktop app; Docker Compose deployment with automatic HTTPS, email and verified, optionally encrypted backups.
- **Database migrations.** The server upgrades older databases at startup inside one write transaction (safe when
  several processes open it at once), after saving a copy next to it (`openpassword-v<N>-pre-migration-<time>.db`).
  Databases from a newer version are refused with a clear message, and the server exits instead of starting.
  Schema v3 adds indexes for sync, sessions, the activity log and email verifications.
- **Account security** (schema v6). SSO device approval is **code-checked**: the approving device (or an administrator
  with the recovery key) shows a 6-character code that is typed on the new device; a CPace PAKE keyed by it carries the
  account key, so a malicious server can no longer substitute its own key (the old unauthenticated approval endpoints
  answer `410 link_required`). **Recovery codes** for individual and family accounts (code + email + second factor,
  optional 24/72-hour wait, any sign-in cancels; printable sheet). **Security keys (WebAuthn)** as a second factor next
  to the authenticator app, accepted by the "require two-factor" policy. **Regenerate Secret Key** and **Remove this
  device**: other devices are signed out with a reason (`401 session_revoked`) and told to delete their offline copy;
  sign-in with out-of-date details reports what changed (`credentialStamp` → `CredentialsChangedError`). See
  `docs/device-linking.md`, `docs/recovery-codes.md`, `docs/account-security.md`.

- **Persistent rate limits**, stored in SQLite: they survive restarts and hold across processes.
- **Structured logs**: one JSON line per API request (or pretty lines in development) with a request id (an
  incoming `X-Request-Id` is honoured and every response returns one), method, path, route, status, duration,
  user id and client IP; errors with their stack. Never bodies, tokens, codes or query strings. `LOG_FORMAT`, `LOG_LEVEL`.
- **Prometheus metrics** at `GET /api/metrics`, off unless `METRICS_TOKEN` is set: requests by route and status,
  latency histograms, sign-ins and failures, syncs, active sessions, database size, attachment storage, time since
  the last backup.
- **Attachment storage quota** per account (`ATTACHMENT_QUOTA_MB`, default 1 GB, `0` = unlimited), with usage and
  limit in `GET /api/me` (`storage`) and `GET /api/files`.
- **Account recovery safeguard**: if the person signs in with their current password (and two-factor) while an
  administrator's recovery is pending, the recovery is cancelled, its link stops working, the administrators who
  started it and the person are emailed, the activity log records it (`recovery.cancel_signin`), and a new recovery
  for that person must wait `RECOVERY_COOLDOWN_HOURS` (default 24).
- `GET /api/health` reports the version and database schema version.
- **Granular vault permissions** (schema v5): twelve vault permissions for people and groups, with
  presets (Fill only, View, View & Edit, Manage) and a label saying how each is enforced — by encryption, by the
  server, or only by the apps. Earlier view/edit/manage grants are converted. See `docs/vault-permissions.md`.
- **Guests**: invited to exactly one shared vault, no Personal vault, no groups, can't see other people or share.
- **Collections** of vaults per person (end-to-end encrypted, synced), and **related items** shown in both directions.
- **Attachments are deleted with their item** (and vault); unused ones are cleaned up, and migration v5 removes
  rows of attachments whose vault no longer exists. Settings → Account shows storage used and the limit.
- **Events API** for SIEM tools: sign-in attempts, item usage and audit events with cursors and scoped, expiring,
  revocable tokens (`docs/events-api.md`); apps report item usage (ids and actions only) for Reports.
- CI (typecheck, lint, unit tests, standalone server build with API end-to-end, migration and load tests, Docker
  image, extension builds) and a release workflow (Docker image on GHCR for amd64/arm64, CLI binaries, extension
  zips); `scripts/ci.sh` runs the same steps locally.
- `scripts/load-test.ts`: creates an account with 10,000 items through the API with the real client crypto and
  measures sync, unlock and server response times.
- `SECURITY.md` and `/.well-known/security.txt`.
- Passkeys that sign in to and unlock an account (WebAuthn PRF), with an account policy to turn them off.
- Duo Universal Prompt as an account-wide second factor.

### Changed

- Restoring a backup from an older version is allowed; the database is upgraded when OpenPassword starts. Backups
  record their result in `backup-status.json` in the data directory (used by the metrics).
- Full syncs build their response without re-parsing every item (about 40% less server time for 10,000 items);
  saving an item commits once instead of twice; prepared statements are reused.
- With email not configured, messages to the same address in the same millisecond no longer overwrite each other
  in the outbox.

### Fixed

- Share-link pages hid every secret from the recipient.
- `opw connect` returned concealed values for items in vaults where the account lacked "View and copy passwords",
  damaged binary attachments, and echoed rejected values in error messages.
- `opw export` and `opw item share` checked the account policy as it was at sign-in, not the current one.

- Turning the authenticator app on again within the same 30 seconds failed (the replay counter wasn't reset).
- Single sign-on start/callback now go through the API wrapper (request log line, metrics, request id).
- Email logging goes through the structured logger and doesn't log recipient addresses in production.
