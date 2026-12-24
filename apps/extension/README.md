# OpenPassword browser extension

One Manifest V3 code base for **Chrome / Edge / Brave**, **Firefox** and **Safari (macOS)**. It talks only to
your own OpenPassword server; vault data is decrypted in the extension and never leaves it unencrypted.

What it does, in every browser:

- **Logins** — inline menu in username / password fields, Fill from the popup, keyboard shortcut, "Save login?" /
  "Update password?" after you sign in somewhere, password generator.
- **One-time codes** — fills the current TOTP code into one-time-code fields.
- **Passkeys** — creates passkeys (saved in the vault in the same `PasskeyData` format as the web, desktop and
  mobile apps), signs in with them, and offers them in the username field's menu (conditional mediation).
- **Credit cards and addresses** — detects card fields (number, including split boxes; expiry as one field or
  month / year inputs or selects; CVC; cardholder; card type) and address / identity fields (name parts, email,
  phone, company, street lines, city, state / region, postcode, country, birthday — `autocomplete` tokens first,
  then names, labels and placeholders in English, German, French, Spanish and Italian). Fills them from Credit Card
  and Identity items via the inline menu, the popup (suggested on pages with card or address forms) and the
  keyboard shortcut. After a checkout it offers **Save card / Save address**, or **Update card / Update address**
  when a saved one differs; "Never for this site" is remembered per site and per kind.
- **"Sign in with Google / Apple / Microsoft…"** — when you sign in to a site through a provider (a click on its
  "Continue with Google" button or Google's sign-in iframe, and/or the tab or a popup going to the provider's
  sign-in page) and come back signed in, OpenPassword offers **"Save sign-in method? You signed in to figma.com with
  Google"**. The account is taken from the provider's own sign-in page when you pick or type it there; otherwise you
  pick one of your provider-account logins or type it. It's saved into the site's login (or a new login with no
  password), linked to your Google login when you have one (`@openpassword/core` social-login format). Next time the inline
  menu and the popup show "Sign in with Google · you@gmail.com" and choosing it clicks the site's Google button.
  "Never for this site" has its own list.
- **Website logos** in the popup and the inline menu, from your server's icon service (`/api/icons`, so the browser
  never contacts the sites); letter tiles when there's no logo or the account policy turns icons off.
- **Right-click menu** in fields: Fill login / credit card / identity, Generate password (fills it and offers to
  save it right away), Hide OpenPassword on this page, Open OpenPassword. The popup's ⋯ menu has **Save login for this
  page** (what's typed, or updates the saved login with history) and **Hide / Show OpenPassword on this page** (badge, menu, sign-in bar and save prompts).
- **Pasting** — a password saved for one website asks before it goes into another (the page sees nothing until you
  decide), and a Secret Key isn't pasted into a website the first time.
- **Sign in automatically** (Settings, off by default) presses the page's sign-in button after filling a login you chose;
  **Open and fill** in the popup opens a login's website and fills it there.
- **For website authors**: fields with, or inside an element with, `data-opw-ignore` (also `data-1p-ignore` and
  `data-op-ignore`) are never offered, filled or saved.
- **Setup codes** — on the sign-in screen, "Paste a setup code" (or paste `openpassword://setup?…` anywhere in the
  form) fills the server, email and Secret Key. You get the code in OpenPassword on a signed-in device under
  Settings → Devices → Set up another device.
- **SSH public keys** on code hosts' key pages — see [SSH public keys](#ssh-public-keys).
- Auto-lock, offline mode (an encrypted copy of the vault in `storage.local`), clipboard clearing after 90 s.
- **Vault permissions** (the twelve of `docs/vault-permissions.md`, via `vaultCan` from `@openpassword/core`):
  - new logins, cards, addresses, passkeys and sign-in methods go to the **first vault with Create items**
    (Personal first); with none (a guest's view-only vault), nothing is offered for saving and "Save login" says why;
  - "Update password / card / address", adding a passkey or a sign-in method to an existing login need **Edit items**
    in its vault — a changed password for a login you can't edit is offered as a *new* login instead;
  - every save is checked with `permissionsForSave` before it's sent (the server checks the same) and sends `fileIds`;
  - without **View and copy passwords** the popup never receives concealed values (passwords, card numbers and
    CVCs, one-time password secrets, SSH keys): it shows them as hidden with no Reveal or Copy, and says why.
    **Filling them still works** (the background fills; that's what "Fill only" is for). The popup never gets item
    history or passkey private keys either;
  - there's no Share or Duplicate in the extension (so nothing to gate for *Copy and share items*);
  - **item usage** (`POST /api/items/usage`, when the account's `itemUsageReporting` policy is on): fills (logins,
    cards, addresses, passkeys, "Sign in with …"), opening an item in the popup, and reveal / copy there — item and
    vault ids and the field's kind only, batched every couple of seconds (kept while offline, sent after the next
    sync; lost if the browser stops the background first).
- **Guests** have one shared vault and no Personal vault: the extension never assumes one. Its private preferences
  (usage ranking, "never save" sites) are encrypted with the Personal vault's key, or the first vault's.
- **Travel Mode**: at the first sync after it's turned on, vaults the server no longer sends are dropped everywhere —
  their items and keys from memory, `storage.session` (keys, record cache) and the offline copy in `storage.local`;
  the website-logo cache starts over; pending save prompts that name their items and open menus / dialogs close;
  the private preferences are re-encrypted with a vault that's still there. The same happens when access to a vault
  is removed. The extension never offers turning Travel Mode off (that needs a full sign-in in the web app).
- **Sign-in details changed elsewhere**: when the server ends the session because the Secret Key was replaced, the
  account was recovered, or this device was removed (`401 session_revoked` with `reason` / `wipe`), or a full
  sign-in reports `credentialsChanged` (the extension keeps the server's `credentialStamp`), OpenPassword deletes the
  offline copy, the session, its encrypted preferences and the stored Secret Key, and shows the sign-in screen with
  the reason (server address and email kept). Other ended sessions (signed out elsewhere, password changed) show
  the server's reason on the lock screen; unlocking signs in again.

## SSH public keys

On the "add SSH key" and deploy key pages of **github.com, gitlab.com, bitbucket.org, codeberg.org, gitea.com,
meta.sr.ht and dev.azure.com**, the key box gets the OpenPassword badge and a menu of your SSH Key items (title, type,
fingerprint). Clicking one puts its **public** key into the box — without the key's comment, and nothing else is filled
or submitted. Keyboard: ArrowDown in the empty box, or the fill shortcut.

- The **exact host over https** and a key page on it (`src/shared/sshpages.ts`): no subdomains, look-alikes, other
  ports or self-hosted instances. GPG key boxes on the same pages are left alone.
- The background checks the page again from the URL the browser reports (top frame only), reads the public half of the
  stored key itself and sends only that. Private keys never leave the background.
- Public keys aren't secrets, so this also works in vaults shared without *View and copy passwords*.
- Archived and deleted items aren't offered; nor are keys stored as PEM, whose public half isn't read (use an OpenSSH
  format key).
- *The pages were tested with copies of their key boxes served locally, not with the real sites*: a site that renames
  its box, especially a modal built at run time (Bitbucket, Azure DevOps), may not be recognised.

## Build

```sh
npm install                  # once, at the repository root
npm run build -w @openpassword/extension            # Chrome  → apps/extension/dist
npm run build:firefox -w @openpassword/extension    # Firefox → apps/extension/dist-firefox
npm run build:safari -w @openpassword/extension     # Safari  → apps/extension/dist-safari (used by the Xcode project)
npm run build:all -w @openpassword/extension        # all three
npm run watch -w @openpassword/extension            # Chrome, rebuild on change (add `-- --target firefox` for Firefox)
```

Checks: `npm run typecheck -w @openpassword/extension`, `npm test -w @openpassword/extension` (field detection, frame policy, URL
matching), `tests/extension.e2e.ts` (the Chrome build in a real browser; its header says how), `npm run lint:firefox -w @openpassword/extension` (`web-ext lint`; currently 0 errors, 0 warnings).

## Single sign-on and Duo

- **Single sign-on**: enter the server and email, then **Sign in with SSO**. Your identity provider opens in a tab. The
  first time, another of your devices (or an administrator) approves this browser and you type the 6-character code it
  shows ([docs/device-linking.md](../../docs/device-linking.md)). After that, **Unlock with SSO** only needs the
  identity provider. The device key is a non-extractable key in the extension's IndexedDB; it's deleted on sign-out and
  when the device is removed. A trusted extension can approve your other new devices (the banner in the popup). There's
  no offline copy for these accounts.
- The extension gets its session from `POST /api/auth/sso/extension` with a one-time HttpOnly cookie that the identity
  provider round trip left in this browser, plus a secret only the extension has; no token is ever in an address. The
  server URL you enter must be the server's public address (`PUBLIC_URL`). *Not tried in Safari.*
- **Duo**: when your account requires it, **Verify with Duo** opens the Duo prompt in a tab; the extension signs in
  when it's done.

## Load it

### Chrome, Edge, Brave

1. `chrome://extensions` (or `edge://extensions`, `brave://extensions`) → turn on **Developer mode**.
2. **Load unpacked** → choose `apps/extension/dist`.
3. Pin OpenPassword, open it and sign in (server address, email, Secret Key, account password — or paste a setup code).

Keyboard shortcut: ⌘⇧X / Ctrl+Shift+X fills whatever the focused field is for (login, card or address). "Fill
credit card", "Fill address", "Lock OpenPassword" and opening the popup can get their own shortcuts at `chrome://extensions/shortcuts`.

### Firefox (140 or later)

- Try it: `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → choose
  `apps/extension/dist-firefox/manifest.json` (temporary add-ons are removed when Firefox quits), or
  `npx web-ext run --source-dir apps/extension/dist-firefox`.
- Package: `npm run zip:firefox -w @openpassword/extension` → `apps/extension/web-ext-artifacts/openpassword-<version>.zip`.
  Release Firefox only installs signed add-ons: sign it as an unlisted add-on on addons.mozilla.org
  (`web-ext sign`), or install the zip in Firefox Developer Edition / Nightly / ESR with
  `xpinstall.signatures.required` set to `false`.
- If Firefox shows "OpenPassword can't see websites yet" in the popup, choose **Allow** (or allow it under
  Add-ons → OpenPassword → Permissions): MV3 host permissions can be withheld in Firefox.
- Shortcuts: Add-ons → ⚙ → Manage Extension Shortcuts.

Add-on id: `openpassword@extension.self-hosted` (keep it stable: storage is tied to it).

### Safari (macOS 13 or later, Safari 17+ recommended)

```sh
npm run safari -w @openpassword/extension              # builds dist-safari and the app (Debug, "Sign to Run Locally")
npm run safari -w @openpassword/extension -- --open    # … and launches it, which registers the extension with Safari
DEVELOPMENT_TEAM=ABCDE12345 npm run safari -w @openpassword/extension   # sign with your Apple team instead
```

The app is built into `apps/extension/safari/build/Build/Products/Debug/OpenPassword.app` (set
`SAFARI_DERIVED_DATA=<dir>` to build elsewhere). Then, in Safari:

1. Unsigned (locally signed) builds only: **Safari ▸ Settings ▸ Advanced → Show features for web developers**,
   then **Develop ▸ Developer Settings… → Allow Unsigned Extensions** (asks for your password; Safari turns it
   off again every time it quits, so repeat after a restart). A build signed with your team doesn't need this.
2. **Safari ▸ Settings ▸ Extensions** → turn on **OpenPassword**.
3. Click the OpenPassword toolbar button → **Always Allow on Every Website** (or allow it per site). Without website
   access Safari doesn't run OpenPassword on pages, so nothing can be filled or saved.
4. Open the popup and sign in.

The Xcode project in `safari/OpenPassword` was generated by `xcrun safari-web-extension-converter dist-safari
--project-location safari --app-name OpenPassword --bundle-identifier local.openpassword.safari --swift --macos-only`
and adjusted: the app's bundle id (the converter mangles names that start with a digit), a macOS 13 deployment
target, a native-messaging handler that does nothing (OpenPassword doesn't use native messaging) and setup hints
in the app window. It references the files of `../../../dist-safari` one by one, so rebuild that first (the
script does) and **add any new file the build starts producing** to `OpenPassword.xcodeproj/project.xcproj` (the
"OpenPassword Extension/resources" group — `frame.html` and `frame.js` were added that way). Change the bundle ids to
your own reverse-DNS name before distributing.

Safari doesn't have IntersectionObserver v2 either, so card and identity choices in the inline menu are confirmed
in a separate OpenPassword window there, like in Firefox.

Safari differences:

- Safari ignores `"world": "MAIN"` for content scripts, so `inpage.js` (the WebAuthn wrapper for passkeys) starts
  in the isolated world and puts itself into the page as a web-accessible script. Sites whose Content Security
  Policy forbids that script get Safari's own passkey support instead.
- Safari has no `idle` API: auto-lock counts minutes since OpenPassword was last used instead of system idle time.
- The Safari build doesn't ask for clipboard reading, and OpenPassword never clears a clipboard it can't check, so copied
  secrets aren't cleared after 90 s there.
- The keyboard shortcut is fixed (Safari has no shortcut settings for extensions).

## How it fits together

```
src/background/   index.ts (messages, alarms, commands) · session.ts (sign-in, unlock, sync, offline copy)
                  autofill.ts (logins, frames, save prompts) · forms.ts (cards, addresses, their prompts)
                  social.ts ("Sign in with …" flows) · icons.ts (server logos) · menus.ts (right-click menu)
                  uiframes.ts (frame sessions, confirmation window) · menuhide.ts · passkeys.ts · clipboard.ts
src/content/      index.ts (focus, inline menu, capture on submit) · fields.ts (login fields)
                  forms.ts (card / address fields in the DOM) · social.ts ("Sign in with …" buttons, provider pages)
                  ui.ts (badge / toast in a closed shadow root; places our frames) · passkeys.ts
src/frame/        frame.ts — OpenPassword's UI inside pages (menu, prompts, passkey dialogs) as an extension-origin
                  iframe, and the fill confirmation window
src/inpage/       webauthn.ts — wraps navigator.credentials in the page (MAIN world)
src/shared/       formfields.ts (card / address classifier, values, capture — no DOM) · frames.ts (frame policy)
                  formitems.ts (Credit Card / Identity items ↔ form data) · geo.ts (countries, regions)
                  match.ts (which logins belong to a page) · psl.ts + psl-data.ts (full Public Suffix List)
                  social.ts (sign-in flow decisions) · messages.ts (protocol) · platform.ts
src/popup/        React popup
build.mjs         one source, three targets: manifest + background format per browser
```

Per browser: Chrome runs the background as a service worker and clears the clipboard through an offscreen
document; Firefox and Safari run a non-persistent background page (no offscreen document; the Firefox page
clears the clipboard itself). `__TARGET__` (set by `build.mjs`) drops code a browser can't run.

## Security model

- The server never sees passwords, Secret Keys, card numbers or any item contents. The session (token and
  unwrapped vault keys) lives in `storage.session` (memory only, extension contexts only); `storage.local` holds
  only ciphertext (the offline copy) and encrypted preferences (usage ranking, "never save" sites).
- Logins are only filled into frames whose own URL matches the item's websites; logins saved for `https` are never
  offered on `http` pages. "Same site" uses the **full Public Suffix List** (ICANN and private sections, bundled from
  publicsuffix.org under MPL-2.0 — `node scripts/update-psl.mjs` refreshes it; a test warns when it's over 180 days
  old): `alice.github.io` and `bob.github.io` are different sites, a website saved as `github.io` itself doesn't cover
  everyone under it, and passkeys never use a public suffix (`github.io`, `co.uk`…) as their RP ID.
- **The inline menu, save / update prompts and passkey dialogs are extension-origin iframes** (`frame.html`,
  web-accessible): the page can't read them (item titles, usernames and typed sign-in accounts never enter its DOM),
  restyle their contents or send them events. The content script only places them; its messages to a frame carry a
  per-session secret and are addressed to the extension's origin. Before acting on a choice it checks the frame is
  opaque, unfiltered, on screen and on top at several points; a click the frame registers within 250 ms of becoming
  visible is ignored.
- **Cards and identities need proof or confirmation**: a choice in the inline menu fills only when the frame could
  verify (IntersectionObserver v2, Chrome) that it was fully visible and on top; otherwise — Firefox and Safari,
  which don't have it, or a menu clipped inside a small payment iframe — a separate OpenPassword window asks "Fill card
  on shop.example?" and lists the origins that will get it. No page can cover or fake that window. The popup's Fill
  and the keyboard shortcut count as the confirmation.
- **Cards** (and addresses) go only to frames chosen by `src/shared/frames.ts`:
  - the top-level page, plus
  - frames whose origin is the origin of the frame where *you* picked the card (inline menu) or that has the
    focus (popup, shortcut) — and other frames of that same origin, so a payment provider that splits number,
    expiry and CVC into separate iframes is filled in one go;
  - never another cross-origin frame (an ad, a widget), never a sandboxed / opaque-origin frame;
  - cards only into secure contexts (`https`, or `localhost`; an `https` frame inside an `http` page doesn't
    count). On other pages the card menu doesn't appear and Fill says why.

  So picking a card in a shop's own "Name on card" field fills only the shop's page; to fill the payment
  provider's iframes, click into one of its fields first (or pick the card there).
- Which frame you picked comes from the browser (`MessageSender.frameId`), never from the page. Each fill message
  carries the origin the background checked; the content script ignores it if its document changed origin since
  (Chrome also binds the message to the document id).
- Only visible, enabled fields are filled; `type=password` fields never receive card data.
- All UI is built from DOM nodes and `textContent` (no HTML strings); only trusted clicks count in the page. The
  popup's React build has `dangerouslySetInnerHTML` disabled at build time.
- Website logos come from your server (`GET /api/icons`), cached in memory and `storage.session` only (not on disk:
  the domains say which sites are in the vault), and dropped when OpenPassword locks or vaults go away (Travel Mode).
- "Sign in with …": the account is read only on the provider's own https sign-in pages, only when you pick or type
  it, and only email-shaped values; flows are kept in `storage.session` and dropped on lock.
- Card numbers are offered for saving only when they pass the Luhn check, and only from secure pages. Prompts
  show the last four digits only.

## Tests

- Unit: `npm test -w @openpassword/extension` — the classifier on realistic checkout, billing, legacy, split-field,
  payment-iframe, login / OTP / search forms (`src/shared/formfields.test.ts`, using a tiny HTML reader in
  `src/shared/testhtml.ts`), the frame policy, and URL matching.
- Unit (also): the full Public Suffix List on shared hosts (`src/shared/psl.test.ts`) and the "Sign in with …"
  flow decisions (`src/shared/social.test.ts`).
- End to end (outside the repo): puppeteer with Chrome (CDP) and Firefox (WebDriver BiDi,
  `webExtension.install`) against a local server — sign-in (incl. setup code), login save / update / fill /
  shortcut, TOTP, passkeys (create, sign in, conditional), card and address fill (inline menu, popup, shortcut,
  split fields, payment iframes, confirmation window) and save / update / never prompts, "Sign in with …" against a
  local fake provider (redirect and popup flows), logos, the right-click actions, Save login, Hide inline menu,
  offline mode; and (`perms-suite.mjs`, a business account with an owner, a member and a guest) Fill only vaults
  (no concealed values in the popup, filling still works, "Save" instead of "Update"), item usage reports, Travel
  Mode dropping hidden vaults from memory / `storage.session` / the offline copy / the logo cache, a guest without a
  Personal vault (view-only, then View & Edit), and sign-outs after a replaced Secret Key (unlocked and locked) or
  a removed device.
- Unit (also): `src/shared/vaultrules.test.ts` — where new items go (Personal, guests, older servers), Edit items
  for updates, what the popup gets without View and copy passwords, vaults gone at a sync, which ended sessions
  make the device forget the account.
