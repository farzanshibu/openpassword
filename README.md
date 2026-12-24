<p align="center">
  <img src="brand/masters/mark.svg" alt="" width="96" height="96">
</p>

# OpenPassword

[![CI](https://github.com/farzanshibu/openpassword/actions/workflows/ci.yml/badge.svg)](https://github.com/farzanshibu/openpassword/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/farzanshibu/openpassword)](https://github.com/farzanshibu/openpassword/releases)
[![Licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-blue)](LICENSE)

A free, open-source, self-hosted, end-to-end encrypted password manager: a three-pane vault app, Watchtower
password health reports, item sharing, and an admin console for families and teams, with apps for the browser,
desktop, phone and command line.

> **Not independently audited.** Read the [known limitations](#known-limitations) before trusting it with real data.

[Self-host it](#self-host-it-docker) · [Security model](#security-model) · [Contributing](CONTRIBUTING.md) ·
[Report a vulnerability](SECURITY.md)

```
apps/web        Next.js 16.5 app: vault web app, admin console, share pages and the API (route handlers + SQLite)
apps/extension  Browser extension for Chrome/Edge/Brave, Firefox and Safari: autofill, save prompts, passkeys
apps/desktop    Electron desktop app (macOS, Windows, Linux): Touch ID / Windows Hello, Quick Access, SSH agent, macOS AutoFill
apps/mobile     Expo / React Native app for iOS and Android with system autofill and passkeys (own dependencies)
apps/cli        The `opw` command-line tool: items, environments, secrets for scripts, shell plugins, connect, MCP
packages/core   Platform-neutral TypeScript: crypto, SRP, client protocol, offline copies, passkeys (WebAuthn),
                permissions, social sign-in, importers/exporters, data model, TOTP, generator, Watchtower, API client
packages/sdk    `@openpassword/sdk`: typed client for scripts and services (service accounts, secret references)
integrations    CI/CD, infrastructure, AI agent and editor integrations
brand           Logo, app icons for every platform, and the scripts that generate them
scripts         Backup/restore, CI, migration tests, load test
docker          Caddyfile and entrypoint for docker-compose.yml
signing         Public signing certificates and fingerprints (docs/CODE_SIGNING.md)
docs            Self-hosting, security design, import/export, permissions, account security, events API
```

`packages/core` uses only WebCrypto, so every app — web, extension, desktop, mobile, CLI and SDK — shares the same protocol and talks to the same API.

## Self-host it (Docker)

```bash
cp .env.example .env        # set DOMAIN, and SMTP_URL for real email
docker compose up -d        # web app + Caddy (automatic HTTPS) + Mailpit + scheduled backups
```

Open `https://<DOMAIN>` and create your account; with the defaults the sign-up code arrives in Mailpit at <http://127.0.0.1:8025> (bound to the server only). Then set `ALLOW_SIGNUPS=false` if only invited people should join. Backups land in `./backups` every 24 hours (optionally encrypted with `BACKUP_PASSPHRASE`) and are verified after writing; restore with `docker compose run --rm backup node scripts/restore.mjs /backups/<file>`.

Everything — HTTPS for public and local domains, bringing your own reverse proxy, SMTP, backup schedule/retention/encryption, restore, upgrades, configuration reference and security notes — is in **[docs/self-hosting.md](docs/self-hosting.md)**.

## Run it for development

```bash
git clone https://github.com/farzanshibu/openpassword.git && cd openpassword
```

Requires Node.js 22.13 or later (it uses the built-in `node:sqlite`).

```bash
npm install
npm run dev          # http://localhost:3000 → create an account at /signup (the code is printed in the console)
```

Without Docker: `npm run build && npm start`, behind a reverse proxy with HTTPS (the browser's WebCrypto needs a secure context, and the session cookie is marked `Secure` automatically). Data (SQLite database, `server.secret`, encrypted attachments) is stored in `apps/web/.data/`; set `OPENPASSWORD_DATA_DIR` to put it elsewhere. `npm run backup` / `npm run restore` work from a checkout too.

### Tests

```bash
npm test                                   # unit tests in every workspace (core, cli, sdk, extension, desktop)
npm run test:e2e -- http://localhost:3000 <data dir>   # end-to-end API test against a running server (no SMTP_URL set),
                                           # using the real client protocol: email-verified sign-up, SRP, offline copies,
                                           # 2FA, security keys, recovery codes, SSO device linking, groups, permissions,
                                           # guests, Travel Mode, share links, recovery, events API
npm run test:migrations -- <standalone build dir>      # database upgrades (see scripts/test-migrations.ts)
npm run ci                                 # what CI runs (scripts/ci.sh), incl. the Docker build
npm run load-test -- <url> --data-dir <dir>             # 10,000-item load test
```

Each app has its own end-to-end suites: apps/extension (Chrome + Firefox harness), apps/desktop (`npm run test:e2e -w @openpassword/desktop`), apps/cli (`npm run test:e2e -w @openpassword/cli`), packages/sdk and apps/mobile — see their READMEs.

## Browser extension

```bash
npm run build:all -w @openpassword/extension         # → apps/extension/dist (Chrome/Edge/Brave), dist-firefox, dist-safari
```

Chrome/Edge/Brave: `chrome://extensions` → Developer mode → **Load unpacked** → `apps/extension/dist`. Firefox and Safari: see [apps/extension/README.md](apps/extension/README.md). Sign in from the toolbar popup with your server URL, email, Secret Key and password — or paste a setup code (Settings → Devices → Set up another device).

- **Autofill**: logins, credit cards and addresses (split fields, selects, payment iframes), one-time codes; inline menu, popup, keyboard shortcut and right-click menu. Never offers https logins on http, only fills matching frames, matches sites with the full Public Suffix List.
- **Save and update prompts** for logins, cards and addresses, and **"Sign in with Google/Apple/…"**: it notices when you sign in through a provider and offers to save that sign-in method, then reminds you next time.
- **Passkeys**: create and sign in with passkeys stored in your vault, including passkey autofill.
- **Clickjacking-resistant**: the inline menu and prompts run in an extension-origin frame the page can't read or cover; card and address fills need a confirmation the page can't fake.
- **Offline**: an encrypted copy lets it unlock and fill when the server can't be reached. Follows vault permissions and Travel Mode.
- **Single sign-on** accounts sign in through your identity provider, with code-checked approval of each new browser;
  **Duo** works as a second factor.

## Apps

- **Desktop** ([apps/desktop](apps/desktop/README.md)): your server's web app in a hardened Electron shell, plus Touch ID / Windows Hello unlock, lock on sleep/screen lock, a menu-bar icon, **Quick Access** (⌘⇧Space: search, copy, type or fill into any app), an **SSH agent** with per-app approval and Git commit signing, **text snippets** on macOS (type `;sig`, get your signature; off by default), auto-update from your own feed, and a macOS AutoFill extension (passwords, one-time codes, passkeys system-wide — needs a Developer ID–signed build). Packages for macOS, Windows and Linux.
- **Mobile** ([apps/mobile](apps/mobile/README.md)): iOS and Android with Face ID/fingerprint unlock, offline copy, all item types, and system autofill — Android Autofill with save prompts for logins, cards and addresses, iOS AutoFill with save prompts and password suggestions (iOS 26.2+), and passkeys through Credential Manager / the iOS credential provider.
- **CLI** ([apps/cli](apps/cli/README.md)): `opw` for every item and vault operation, `opw read opw://vault/item/field`, `opw inject`, `opw run -- cmd`, environments (`opw environment`, `opw run --environment`), people and group management, shell plugins for 70 tools (gh, aws, stripe, …) and your own, import/export, a local REST server for secrets ([`opw connect`](docs/connect.md)), the SCIM bridge (`opw scim-bridge`), and single-file binaries for macOS, Linux and Windows.
- **SDKs**: [`@openpassword/sdk`](packages/sdk/README.md) for TypeScript, and native [Python](integrations/python/README.md) and [Go](integrations/go/README.md) SDKs that sign in to the server and decrypt locally (no Connect server needed) — for scripts and services using service-account tokens.

## Security model

Full description: [docs/security-whitepaper.md](docs/security-whitepaper.md), with the [threat model](docs/threat-model.md) and what an [audit](docs/audit-scope.md) should cover. OpenPassword has not been independently audited.

| Secret | Where it lives |
| --- | --- |
| Account password | Only in your head. |
| Secret Key (160-bit, `K2-…`) | Generated in the browser, stored on devices you've signed in on and in your Emergency Kit. Never sent to the server. |
| Master unlock key | `PBKDF2-SHA256(password, 650k) XOR HKDF(Secret Key)`. Derived on the device, never stored. |
| Sign-in | **SRP-6a** (4096-bit group, SHA-256) with `x = HKDF(MUK, "auth")`. The server stores only the verifier, and both sides prove knowledge of the session key. Optional two-factor: authenticator app (TOTP, replay-protected), security keys (WebAuthn, counter/clone checks) and single-use recovery codes. |
| Account symmetric key + X-Wing keypair (X25519 + ML-KEM-768) | Wrapped by the MUK (or, for SSO users, by a key that only exists on each trusted device) and stored as ciphertext. A new SSO device gets it over a **code-checked PAKE** (CPace on P-256) with a device that has it, so the server can't swap in its own key ([docs/device-linking.md](docs/device-linking.md)). |
| Recovery code (individual/family accounts, optional) | 256 bits made on the device; HKDF gives an SRP secret (the server keeps a verifier) and a key that wraps the account symmetric key. Using it also needs the account's email inbox (and the second factor when on); any sign-in cancels a recovery ([docs/recovery-codes.md](docs/recovery-codes.md)). |
| Vault keys (AES-256-GCM) | One per vault, wrapped to each member's public key, or to a **group** public key (the group's private key is encrypted with a group key that's wrapped to each member). |
| Account recovery key (family/team accounts) | X-Wing keypair whose private key is wrapped for owners/admins. Every vault key also gets a recovery copy, so an admin can restore access for someone who forgot their password without ever seeing their data in plaintext on the server. |
| Items, vault names, attachments | AES-256-GCM with the vault key. Items and vaults are bound to their id with AAD; each attachment to the SHA-256 kept in its encrypted item, checked on every download. |
| Share links | A random key that only exists in the link's `#fragment`. |
| Offline copy (per device, optional) | The same ciphertext the server holds — encrypted keyset, wrapped vault keys, encrypted items — plus the key-derivation salt, in IndexedDB (web) or extension storage, plus changes made offline that haven't synced yet, encrypted with the vault keys. Opening it needs the account password; deleted on sign-out, when the server ends the session, or when you turn offline access off. |

The server can't read items, vault names or attachments, and it can't reset a password. Unlocked keys live only in memory: reloading the tab, idle timeout or ⌘⇧L locks the app. Cookie-authenticated mutations require a custom header (CSRF), sign-in is rate limited, and unknown emails get decoy SRP parameters.

### Offline access

Each browser keeps an encrypted copy of the accounts unlocked in it (**Settings → Security → Offline access**, on by default; SSO accounts excluded because they unlock through the identity provider). When the server can't be reached — no network, the server is down, or the proxy in front of it answers 502/503/504 — the lock screen unlocks that copy with your account password and the app opens with an "offline" banner. You can still create, edit, favorite, archive, delete and restore items: changes are kept on the device, encrypted like the copy itself, marked "Waiting to sync", and sent in order as soon as the server answers again. If the same item changed elsewhere meanwhile, changes to different fields are merged; when both changed the same thing, the other version stays and yours is saved as "… (conflicted copy)" — you're told either way. Sharing, attachments, moving items to another vault, deleting permanently, imports, vault management and account settings need the server; single sign-on accounts stay read-only offline. In production builds a service worker caches the app's code (never API responses), so the page itself loads without the server.

### Sign-up

New accounts confirm their email address with a 6-digit code before the account is created (the response is the same whether or not the address already has an account; that address gets an email saying so instead). Invitations and single sign-on already prove the address. Two settings control sign-up on a self-hosted server:

| Variable | Default | |
| --- | --- | --- |
| `ALLOW_SIGNUPS` | `true` | `false`: new accounts only by invitation. The very first account on an empty server is always allowed, so create yours before exposing the server. |
| `SIGNUP_EMAIL_VERIFICATION` | `true` | `false`: skip the email code (only if the server can't send email). |

### Email

Set `SMTP_URL` (for example `smtps://user:pass@smtp.example.com:465`) and `MAIL_FROM` to send invitations, share verification codes, recovery links and new-sign-in alerts. Without SMTP, messages are written to `apps/web/.data/outbox/` (and, in development, printed to the server console — handy for sign-up codes), and admins also see invitation/recovery links in the console. Set `PUBLIC_URL` when running behind a proxy so links point to the right host.

### Provisioning and automation

**SCIM 2.0** ([docs/scim.md](docs/scim.md)): Okta, Microsoft Entra ID and others invite and suspend people and manage groups. The server holds no keys, so a small bridge you run (`opw scim-bridge`, `docker compose --profile scim up -d`) confirms people and wraps group keys to them. **REST server** ([docs/connect.md](docs/connect.md)): `opw connect serve` gives programs a local API over a service account's vaults (`docker compose --profile connect up -d`).

**Environments** ([docs/environments.md](docs/environments.md)): named variables for programs, end-to-end encrypted and shared through vaults. `opw run --environment`, mount as a `.env` pipe, or push to AWS Secrets Manager.

**CI/CD** ([docs/ci-cd.md](docs/ci-cd.md)): a GitHub Action, a CircleCI orb, a GitLab include, and a Jenkins plugin (credential type, `withOpenPassword` step, Freestyle wrapper, credentials provider — [integrations/jenkins](integrations/jenkins/README.md)). Connect also accepts OIDC ID tokens from CI, so jobs need no stored token ([docs/connect.md](docs/connect.md)).

**Infrastructure** ([docs/infrastructure.md](docs/infrastructure.md), [docs/automation-python.md](docs/automation-python.md)): clients and integrations built on Connect for Go, Terraform, Kubernetes, Python, Ansible and Pulumi.

**AI agents** ([docs/ai-agents.md](docs/ai-agents.md)): `opw mcp serve` lets an agent work with secrets without seeing their values, with hooks and plugins for Claude Code and Cursor. With `--allow-sign-in` an agent can sign in to websites in a browser it drives — OpenPassword fills the login, the agent never sees it. `opw item change-password` (and an MCP tool) changes a website's password: run in a sandbox browser the agent can't reach, rules first, an optional small model (Gemini, Claude or a local one) that never sees the old or new password, and the new password saved as pending before the site gets it ([docs/password-changer.md](docs/password-changer.md)).

**Editor and SSH**: a [VS Code extension](integrations/vscode/README.md) and SSH agent setup including WSL ([docs/ssh.md](docs/ssh.md)).

**Users API** ([docs/users-api.md](docs/users-api.md)): list, suspend and reactivate people with a scoped token. **Service accounts** can be rotated and can expire ([docs/service-accounts.md](docs/service-accounts.md)).

Nothing above is published to a registry or marketplace yet; use it from this repository.

### Single sign-on

Owners configure any OpenID Connect provider (Okta, Entra ID, Google Workspace, Keycloak, Authentik…) in **Admin console → Integrations**: issuer URL, client ID/secret, and the redirect URI shown there. SSO members have no account password or Secret Key. Each browser they use is a trusted device holding its own key; a new device is approved from an existing device or by an administrator (through the recovery key) by typing a one-time code the approver shows — a PAKE keyed by that code protects the transfer, so even the server can't intercept it ([details](docs/device-linking.md)). The ID token is verified (issuer, audience, signature via JWKS, nonce, PKCE).

## What's in the web app

- **Accounts**: Individual, Family, and Teams & Business sign-up with Secret Key generation and a printable Emergency Kit. SRP sign-in, two-factor authentication (authenticator app, security keys, recovery codes; can be required by policy), single sign-on with code-checked device approval, recovery codes for individual and family accounts, admin-assisted account recovery, Secret Key regeneration, Travel Mode, unlock screen, multiple accounts per device, auto-lock (idle, tab hidden, capped by admin policy), session/device list with remote sign-out and "remove this device" (it deletes its offline copy on next contact), password change, account deletion, new-sign-in email alerts.
- **Vault app**: sidebar (account menu, Start here checklist, All Items, Favorites, Watchtower, Vaults, nested Tags with rename/delete, Archive, Recently Deleted with 30-day retention), list with category filter, sort and grouping, multi-select, drag to vault/tag/favorites/archive/trash, right-click menus, keyboard shortcuts, resizable columns, light/dark themes, mobile layout.
- **Items**: all 23 categories with their templates, custom sections and fields (text, URL, email, address, date, one-time password with QR-from-image, password, phone, "sign in with", security questions, file attachments), multiple websites with autofill behavior, Markdown notes, tags. Also item history with restore, password history, large type, duplicate, move/copy between vaults (attachments re-encrypted), favorites, archive, and print. SSH keys can be generated (Ed25519) or pasted.
- **Search**: words in any order, "exact phrases", and filters: `=passkey`, `=otp`, `=favorite`, `=file`, `=untagged`, `=tag:work`, `=vault:"Team A"`.
- **Password generator**: random, memorable (4096-word list) and PIN, inline in the editor and standalone.
- **Watchtower**: score and breakdown; weak, reused, unsecured (http), missing two-factor, expiring and duplicate items. Vulnerable passwords (Have I Been Pwned, k-anonymity) and compromised websites (breach list) are opt-in. Alerts can be ignored per item.
- **Sharing**: end-to-end encrypted links with expiry, one-time view, and optional restriction to specific email addresses (verified with an emailed code); revoke from the item. Vaults can be shared with people or with groups.
- **Import/Export**: a guided import from 1Password (.1pux), Bitwarden, LastPass, Chrome/Edge/Brave, Firefox, Safari/Apple Passwords, Dashlane, Proton Pass, KeePass, Keeper, Enpass and NordPass, plus the FIDO Credential Exchange Format (CXF); exports as an encrypted `.opwex`, CXF or CSV ([docs/import-export.md](docs/import-export.md)).
- **Look and feel**: shadcn/ui components in a three-pane layout, ⌘K command palette, websites' own logos (fetched and cached by your server), and "Sign in with Google · you@gmail.com" on items.
- **Vaults and permissions**: 12 vault permissions with presets ([docs/vault-permissions.md](docs/vault-permissions.md)), single-vault guests, collections, item templates, related items, attachment storage quotas.
- **Admin console** (`/admin`): Dashboard, People (confirm, roles, suspend, remove, reset two-factor, Travel Mode, recover accounts, approve SSO devices), Groups (with keys, so they grant vault access), Invitations (emailed), Vaults (people and group access, safe for travel), Reports, Activity log, Policies (incl. required two-factor), Integrations (activity webhook, single sign-on, Events API tokens for SIEM tools — [docs/events-api.md](docs/events-api.md)), Developer (service accounts for automation).

## Known limitations

- **Signing and stores**: macOS builds are not signed with a Developer ID (no system AutoFill or notarized auto-update), Windows builds are at most self-signed ([docs/CODE_SIGNING.md](docs/CODE_SIGNING.md)), and nothing is in an app store or extension store.
- **Watch apps**: the Apple Watch and Wear OS apps compile and their encryption is tested, but they haven't run on a watch yet.
- **Limits**: with SQLite (the default) run one server process; for several behind a load balancer use PostgreSQL (`DATABASE_URL`, see `compose.ha.yml` and [docs/self-hosting.md](docs/self-hosting.md#several-server-instances-postgresql)). Offline, single sign-on accounts are read-only, and sharing, attachments, moves between vaults and permanent deletion need the server. On iPhone, save prompts for passwords typed in Safari and other apps need iOS 26.2 or later; on older iOS add logins in the app (passkeys are saved on every version).
- **Lightly tested**: not tried on physical phones, a real Windows PC, WSL or real Safari; Duo, SCIM, AWS and the CI integrations were tested against mocks or locally. Translations have no native-speaker review.
- **Before 1.0**: an independent security review.

## Contributing

Issues and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md), the
[Code of Conduct](CODE_OF_CONDUCT.md) and [getting help](SUPPORT.md). Report security problems privately, as
[SECURITY.md](SECURITY.md) describes.

## Licence

[GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`). If you run a modified version for other people,
you must offer them its source. Third-party material is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Product names mentioned in this repository belong to their owners and are used only to say what OpenPassword can
import from or work with. OpenPassword is an independent project, not affiliated with or endorsed by any of them.
