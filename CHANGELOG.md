# Changelog

All notable changes to OpenPassword. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
versions follow [Semantic Versioning](https://semver.org/). The server's version is `version` in
`apps/web/package.json`; `GET /api/health` reports it.

To release: set that version (web, CLI, desktop, extension), give the changes below a
`## [X.Y.Z] - YYYY-MM-DD` heading, then push the tag `vX.Y.Z`. The release workflow publishes the Docker image, CLI
binaries, desktop installers and extension zips with that section as release notes.

## [Unreleased]

## [0.3.0] - 2026-12-15

### Added

- Browser extension: a sign-in bar at the top of login pages (the matching login, a Sign in button that fills and
  submits, and other logins under “Other logins”); a “Finish signing in on this page” prompt for the second step of
  a two-step sign-in; and a one-time “what's new” card. The bar can be turned off in the extension's settings.
- Browser extension: a two-pane popup. Search, the password generator and “save login” sit across the top; the list
  on the left switches between Suggestions for the current page and All Items; the open item on the right has
  Autofill, its fields and a live one-time code. Small windows keep the one-pane layout.
- Browser extension: offers to save the one-time password when a page sets up an authenticator app (the setup key,
  an `otpauth://` link, or the QR code where the browser can read one), then fills the first code for you.

## [0.2.0] - 2026-12-15

### Added

- Import password-protected Bitwarden exports (“.json (Encrypted)”): enter the password you chose when exporting.
  Argon2id and account-restricted exports still need a plain “.json” export.
- A quick search box at the top of the item list.
- Small animations across the web app, desktop, browser extension and mobile apps (all off with “reduce motion”).

### Changed

- Less on screen: the recovery reminder is one line, Watchtower cards and item warnings keep their explanations in a
  tooltip, and single-person accounts no longer see team-only tiles and settings. The Settings dialog keeps one height
  on every tab. The mobile Watchtower list no longer repeats each alert's description.
- The admin activity log shows an import as one entry (“imported 309 items into Personal”); every item is still
  recorded for the events API.

### Project

- OpenPassword is open source under AGPL-3.0, with contribution and security guidelines.
- Signed builds (Android, Windows) published as `vX.Y.Z-signed`; see [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md).
- Android release builds work (they failed on a missing resource) and are no longer signed with the debug key.

## [0.1.0] - 2026-12-14

The first release: a self-hosted, end-to-end encrypted password manager. **It has not had an independent security
audit**, so don't treat it as audited.

### Server and security

- Vault web app and admin console: 23 item categories, Watchtower, sharing links, import from 1Password, Bitwarden,
  LastPass, browsers and others, export, offline access, six translations.
- Accounts for individuals, families and teams; people, groups and guests; twelve vault permissions; policies,
  activity log and reports.
- Sign-in with account password plus Secret Key (SRP), authenticator apps, security keys, Duo, passkeys, and single
  sign-on (OIDC) with code-checked device approval. Recovery codes, admin recovery and emergency access.
- Post-quantum key wrapping (X-Wing: X25519 + ML-KEM-768), attachment integrity and public-key verification
  ([security design](docs/security-whitepaper.md), [threat model](docs/threat-model.md)).
- SCIM 2.0 provisioning, Events API and Users API.
- Docker Compose deployment with automatic HTTPS, email, verified and optionally encrypted backups, database
  migrations, structured logs, Prometheus metrics, local or S3 attachment storage.

### Apps

- Browser extension for Chrome, Edge, Brave and Firefox (Safari builds from source): autofill, save prompts, one-time
  codes, passkeys.
- Desktop app for macOS, Windows and Linux: Touch ID / Windows Hello unlock, Quick Access, auto-type, SSH agent with
  Git commit signing.
- `opw` command line: items, documents, `run` / `inject` / `read`, people and groups, shell plugins.
- iOS and Android apps with system autofill and passkeys build from source (not part of this release).

### For developers

- [Environments](docs/environments.md), [AI agents (MCP)](docs/ai-agents.md), [CI/CD](docs/ci-cd.md),
  [Connect REST server](docs/connect.md) with OIDC sign-in, [infrastructure](docs/infrastructure.md) (Go, Terraform,
  Kubernetes), [Python, Ansible and Pulumi](docs/automation-python.md), JavaScript SDK, VS Code extension. These are
  used from the repository; none is published to a registry or marketplace yet.

### Known limits

- Desktop installers and macOS binaries are not signed with a developer certificate; system AutoFill on macOS needs
  one and isn't included.
- The server is a single instance (SQLite, sign-in handshakes in memory). Offline access is read-only.
- Not tried on real Windows hardware, WSL, Safari, AWS, or real identity providers and CI services; translations have
  had no native-speaker review.
- Upgrading from a development build made before post-quantum wrapping isn't possible: start with an empty data
  directory.
