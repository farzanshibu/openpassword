# Changelog

All notable changes to OpenPassword. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
versions follow [Semantic Versioning](https://semver.org/). The server's version is `version` in
`apps/web/package.json`; `GET /api/health` reports it.

To release: set that version (web, CLI, desktop, extension), give the changes below a
`## [X.Y.Z] - YYYY-MM-DD` heading, then push the tag `vX.Y.Z`. The release workflow publishes the Docker image, CLI
binaries, desktop installers and extension zips with that section as release notes.

## [Unreleased]

## [0.7.0] - 2026-12-24

### Added

- **Item templates**: "Save as Template…" in an item's menu keeps its sections, field names, websites and tags (nothing
  you filled in). Templates are at the top of New Item, in the web and desktop apps and on phones. They are encrypted
  items, so they sync, work offline and are shared through their vault, and they stay out of lists, search, filling
  and Watchtower. Older apps show a template as a normal item.
- **Collections on phones**: choose which vaults the app shows, and create, edit and delete collections. They were in
  the web and desktop apps already. The choice is kept per device and works offline; the web app now also shows your
  collections when it's unlocked offline.
- **More shell plugins**: CockroachDB, MotherDuck (DuckDB), LocalXpose, Octopus Deploy, OpenBao, Postman, Spacelift,
  Stackhero, Grok, LocalStack, Sourcegraph, Gitea, Argo, Akamai and Exercism. If you made a plugin of your own with one
  of these names, rename it: the built-in one is used.
- **Environments in the CLI**: `opw environment secret list|get|create|edit|delete` changes one variable at a time, and
  `--format dotenv` prints an environment as a `.env` file.
- **Environments in the SDKs**: the native Go and Python SDKs create, rename, change and delete them; the TypeScript SDK
  renames them.
- **Google Workspace**: `opw provisioning google sync` invites, updates and suspends people and fills groups from Google,
  with a dry run, a watch mode and a limit on how many people one run may suspend ([docs/scim.md](docs/scim.md)).
- **Browser extension: save new API keys.** It offers to save a key that GitHub, GitLab, OpenAI, Anthropic, Stripe, AWS
  and 11 more services just made for you. A setting turns it off.
- Extension: a setting to suggest saved emails and usernames only where you sign in, and new items from a template.
- **Passkeys support PRF**, which some sites use to encrypt data: in the extension, on iOS 18, Android and macOS 15
  (AutoFill). It works for passkeys made from now on, and is kept on export and import.
- **SSH agent: "Once for all apps".** One approval lets every app on this computer use a key until OpenPassword locks.
  Requests from servers you connect to with agent forwarding are still asked about separately.
- **Text snippets (macOS)**: type a shortcut like `;sig` in any app and it's replaced by text from an item, with the date,
  time or clipboard filled in. Off by default; [how typing is watched, and what isn't kept](apps/desktop/README.md).
- **One-time password links** open in the desktop app (macOS "Set Up Codes In", Linux). It asks which login the code is
  for, and before replacing one.

### Changed

- `opw inject` warns when a value could change the structure of the file it's put in. `--no-warning` or
  `OPENPASSWORD_INJECT_NO_WARNING=1` turns that off; `--strict` still stops.
- Quick Access opens at once, also while the vault is loading. Fill doesn't type when the app in front has nowhere to type.
- Browsers connected to the desktop app stay connected when they update themselves. "Add Browser…" opens where you last
  looked.
- Extension: favorite passkeys come first. A QR code is only scanned for an item on that item's own website. Passkeys on
  your OpenPassword server's own pages are left to the browser.

### Fixed

- Extension: finds sign-in forms better (hidden forms, codes with one box per digit, PINs, read-only fields; more German,
  Italian, Hebrew, Japanese and Norwegian pages), and no longer puts usernames into sender, vendor or lead contact fields,
  or credit cards into loyalty card fields.
- Extension: birth dates follow the format the field shows, and card expiry menus that start in a later year work.
- Extension: a one-time code isn't sent twice on sites that submit it themselves, the sign-in bar goes away after signing
  in on single-page sites, and constantly changing pages stay responsive.

## [0.6.1] - 2026-12-24

### Security

- **macOS AutoFill** followed looser rules than the other apps: it ignored "exact host", and offered a login saved for
  a host shared by unrelated sites (`github.io`) on all of them, and one saved for a subdomain on its parent. It now
  uses the browser extension's rules. (Published Mac builds don't contain AutoFill; this is for builds you sign.)
- **Hosts shared by unrelated customers** that aren't on the Public Suffix List (Auth0, Azure's `cloudapp.azure.com`,
  Okta, OneLogin, Entra's `b2clogin.com` and `ciamlogin.com`, Kinde) count as separate sites in all apps. A login for
  `auth0.com` or `azure.com` itself was offered on customers' pages, and the warning about pasting a password into
  another website stayed silent between two customers. If you use one login on several such addresses, add each of
  them to the item.
- **Shell plugins** for Argo CD, Vault, Consul, Nomad and InfluxDB gave the item's token to the command even when it was
  pointed at another server (`argocd --server other`). Such a command now runs without the item's credentials, and
  `opw` says so. If the item doesn't name its server, add it.

## [0.6.0] - 2026-12-24

### Added

- **Browser extension: several accounts.** Add accounts on the same or other servers; switch, lock and sign out each on
  its own. Logins from every unlocked account are offered. Existing installs stay signed in.
- **Browser extension: create and edit items** in the popup, in all categories, with history, drafts kept in memory
  until you save, the generator, and scanning a one-time password's QR code from the page.
- **Unlock the extension with the desktop app** (Touch ID, or a question there; macOS and Linux, off by default). Each
  browser is connected once by comparing a code; "Add Browser…" covers other Chromium-based ones
  ([how it works](apps/desktop/README.md)). Not on Windows, for the reason given there.
- Extension: offers to save a login typed while it's locked, "Ask before filling" for logins, cards and addresses,
  saved logins for the browser's own sign-in window (HTTP authentication), password rules of websites (with Apple's
  list), generator history, large type, opt-in breach checks, tags and recently opened items in the popup.
- **Post-quantum passkeys** (ML-DSA) on sites that ask for them: extension, Android, iOS 26 and macOS 26 AutoFill.
  Earlier versions show these passkeys but can't sign in with them.
- **Places on items** (web and mobile), with a "Nearby" list in the mobile app. Off until you allow it; your position
  isn't stored or sent.
- **Expiry alerts** for any date field, with a choice of how many days before; optional reminders on desktop and mobile.
- **Sharing history** on items, a **default vault for new items**, **recently opened items** in search, and sorting by
  recent or frequent use.
- iPhone and iPad: Spotlight search (opt-in), Siri and Shortcuts, and opening `otpauth://` links. Android: app shortcuts.
- **Apple Watch and Wear OS apps** for the items you choose, encrypted to a key only the watch has. New, and not yet
  tried on a real watch.
- Mobile: a QR code to join a Wireless Router item's network, and hiding usernames in lists until touched.
- **SSH servers** on SSH Key items: open one in your terminal, and an optional `~/.openpassword/ssh-config` that offers
  each server only its own key. Servers from shared vaults have to be allowed one by one.
- Desktop: a check of the private keys in `~/.ssh` (unencrypted, weak, readable by others, already in your vault), and
  importing one. Time limits for SSH approvals.
- Watchtower: "Keep this one, delete the others" for duplicates (to Recently Deleted).
- SSH private keys in a chosen format (`?ssh-format=openssh` or `pkcs8` in a secret reference) in the CLI and all SDKs,
  `opw item list --query` and `opw item share --history`.

### Changed

- The extension asks for the `webRequest` permissions (for the browser's sign-in window) and, only when you connect the
  desktop app, `nativeMessaging`. Browsers may ask you to confirm the update.
- Deleting a share link erases its secret from the item at once; the link stays listed in the sharing history.

### Fixed

- Permanently deleting an item on a phone removes it from autofill at once.
- The desktop SSH agent serves keys saved in PEM format, which it skipped silently.

## [0.5.1] - 2026-12-24

0.5.0 was tagged but only its signed apps were released: its checks failed on an outdated GitHub Action bundle.

### Added

- Steam Guard codes, everywhere one-time passwords work (all apps, CLI, Go and Python SDKs): `steam://` secrets,
  Steam's own setup links and `encoder=steam`. Imported `steam://` secrets showed no code before, and Steam's setup
  links gave a wrong one.
- Search: "double quotes" look up an exact phrase, an item's id finds that item, and filters narrow the results in all
  apps: `=passkey`, `=otp`, `=favorite`, `=file`, `=untagged`, `=tag:work`, `=vault:"Team A"`.
- Watchtower lists duplicates: logins with the same website, username and password (`opw watchtower --only duplicate`).
- Web and desktop: "Copy Secret Reference" on a field, and a QR code that joins a Wireless Router item's Wi-Fi network.
- JSON Web Tokens kept in a field show what they say and when they expire (web, desktop and mobile).
- `opw inject --strict` fails, writing nothing, when a value has a line break, quote or other character that could
  change what the rest of the file means.
- Extension, pasting: a password saved for one website asks before it's pasted into another, and a Secret Key isn't
  pasted into a website the first time.
- Extension, filling: **Sign in automatically** (off by default), **Open and fill** from the popup, and typing in a
  username field narrows the inline menu.
- Extension popup: favorites and single vaults in the list, Watchtower notes on items, arrow keys and Enter,
  ⌘C / Ctrl+C for the username and with Shift for the password. A keyboard command locks OpenPassword.
- Extension settings: suggest cards, suggest addresses, passkeys on or off, sign-in bar at the top or bottom, hide
  suggested passwords, and show OpenPassword again on every site it was hidden on.
- Extension: passkeys work across the related websites a site lists (`/.well-known/webauthn`), and fields marked
  `data-1p-ignore`, `data-op-ignore` or `data-opw-ignore` are left alone.

### Changed

- "Hide inline menu on this page" is now "Hide OpenPassword on this page": the sign-in bar and save prompts go too.
- Suggested passwords in pages use your generator settings and fit the field's maximum length.

### Fixed

- A login saved on a port of its own (`nas.example.com:5001`) was suggested on every port of that host. New ones are
  saved for that exact host and port; for older ones, set the website to "exact host" in the item.
- The extension offered one-time codes in promo code, postcode and similar fields, and showed the sign-in bar for
  newsletter and guest checkout forms.
- The sign-in bar could press buttons such as "Send me a login link" or a CAPTCHA, didn't know most languages'
  sign-in buttons, and could submit before the page had finished loading.
- OpenPassword's badge and prompts no longer appear when a page is printed.

## [0.4.2] - 2026-12-16

### Fixed

- The password changer's sandbox browser didn't start on Linux when the temporary directory's path was long
  (Chromium stops with "Socket path too long"): the sandbox then goes in `/tmp`, and the browser's own temporary
  files and sockets go inside it, deleted with it. Playwright's Chromium for Linux on arm64 is found too.

## [0.4.1] - 2026-12-16

### Changed

- The password changer runs in a sandbox browser: DevTools over a pipe only, a new, empty profile in a private
  temporary directory that is deleted afterwards, no extensions, crash reports, downloads or permission prompts.
  `opw item change-password` no longer keeps a profile in opw's config directory (`--browser-profile` keeps one if
  you want).
- The `change_website_password` MCP tool uses that sandbox instead of the agent's browser, so an agent can't read
  the old or the new password from the page. It stays open after a `need_human` for the person, and closes when a
  change works, after 15 minutes unused, or with the server. `--password-change-browser headless` runs it without a
  window; `--password-change-browser agent` keeps the old behaviour. `--cdp-endpoint` with `--allow-password-change`
  alone is now an error (it is for `--allow-sign-in` and `agent`).

### Security

- Before the password changer fills a password or one-time code into a form, or submits one, it checks where the
  form is sent (`action`, `formaction`): a form that sends to another site, or over plain http, is refused.

## [0.4.0] - 2026-12-16

### Added

- Agent website sign-in: `opw mcp serve --allow-sign-in` gives agents a `sign_in_to_website` tool that fills a vault
  login into a browser tab they drive (over the Chrome DevTools Protocol) without the username, password or one-time
  code reaching the agent. The browser endpoint and approved sites are set by a person; every page is checked
  against the login's websites ([docs/ai-agents.md](docs/ai-agents.md)).
- Website password changer: `opw item change-password` and the `change_website_password` MCP tool. Rules first
  (`/.well-known/change-password`, known sites, page heuristics), then an optional small model (Gemini, Claude or an
  OpenAI-compatible local one) that sees only a sanitized page outline. The new password is saved in the item as
  pending before the site gets it, becomes the password once the site confirms (the old one goes to history), and
  stays marked unconfirmed otherwise ([docs/password-changer.md](docs/password-changer.md)).
- Native Python (`openpassword`, `integrations/python`) and Go (`integrations/go/native`) SDKs that sign in to the
  server and decrypt locally — no Connect server needed.
- A Jenkins plugin: an "OpenPassword Connect" credential, a `withOpenPassword` Pipeline step with log masking, a
  Freestyle build wrapper and a credentials provider ([integrations/jenkins](integrations/jenkins/README.md)).
- Offline changes in the web and desktop apps: create, edit, favorite, archive, move to Recently Deleted and restore
  items without the server. Changes are queued on the device (encrypted with the vault keys), marked "Waiting to
  sync", survive reloads, and are sent in order on reconnect. Non-overlapping changes merge; same-field conflicts
  keep both versions ("… (conflicted copy)"); items deleted elsewhere come back as new items; refusals are reported.
- PostgreSQL as an alternative to SQLite: set `DATABASE_URL=postgres://…`. SQLite stays the default; existing
  installations change nothing. With PostgreSQL, several server processes can run behind a load balancer:
  `compose.ha.yml` runs two behind Caddy, plus scheduled `pg_dump` backups (`docker/pg-backup.sh`).
  `OPENPASSWORD_SERVER_SECRET` for server processes that share no data directory.
- iOS 26.2+: OpenPassword asks to save passwords typed in Safari and other apps, and suggests passwords that follow
  the site's rules (AutoFill credential provider).

### Changed

- Sign-in handshakes, redeemed single sign-on extension handoffs and background-job runs are kept in the database
  (schema v10, migrated automatically on start); the hourly clean-up and reminder emails run in one process at a
  time. Two-factor codes, recovery codes, emailed and share codes and recovery-code tokens are checked and used in
  one atomic step, so concurrent requests can't use one twice or get extra guesses.
- The Python distribution in `integrations/python` is now named `openpassword` and ships both the Connect client and
  the native SDK (`[sdk]` extra). The Go module needs Go 1.24.
- The release's Docker image is built natively per architecture (amd64 and arm64) and joined into one multi-arch
  image.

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
