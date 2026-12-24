# OpenPassword desktop app

The OpenPassword desktop app for macOS, Windows and Linux (Electron). It opens **your own OpenPassword server** in its
window — the vault UI and its API stay same-origin and always match the server's version — and adds what a browser
tab can't: Touch ID unlock, locking with the computer, a menu-bar/tray icon, **Quick Access** (a global search
window), **filling sign-in forms in other apps**, an **SSH agent** (with Git commit signing), approving
`opw signin` with Touch ID, self-hosted **auto-update**, and (macOS) **text snippets** and a system-wide **AutoFill
credential provider**.

```
apps/desktop
├── src/main/        main process: windows, tray, menu, power/idle lock, Touch ID, Quick Access, auto-type
├── src/preload/     sandboxed preload bridges (app window, Quick Access, first run, Desktop Settings)
├── src/renderer/    the app's own pages (opw-local://): first run, Quick Access, Desktop Settings, offline
├── src/shared/      pure modules (IPC contract, URL rules, auto-type plans, SSH keys/agent protocol, settings) + unit tests
├── docs/            web-app-changes.md — what the web app adds for sign-in methods and the SSH agent
├── native/macos/    AutoFill credential provider extension and the text snippets helper (Swift) — see native/macos/README.md
├── tests/           Playwright (Electron) end-to-end tests
├── scripts/         icon rendering, native build helpers
├── build/           electron-builder resources (icon, entitlements)
└── assets/          runtime icons (tray, window)
```

The web side lives in `apps/web`: `src/lib/desktop.ts` (bridge detection and types) and `src/components/desktop/*`
(state reporting, Quick Access answers, Touch ID unlock button, the *Settings → Security → Desktop app* section,
setup codes on the sign-in page). In a normal browser `window.openPasswordDesktop` doesn't exist and none of it runs
(the only change visible there: pasting a setup code into the sign-in page fills in the email and Secret Key).

## Build and run

From the repository root (npm workspaces):

```sh
npm install
npm run build -w @openpassword/desktop        # esbuild → apps/desktop/dist
npm start -w @openpassword/desktop            # build + launch (development build)
```

You need an OpenPassword server to connect to — the web app in development (`npm run dev`, `http://localhost:3000`) or
any https deployment. On first launch, enter the server address or paste a setup code. A development build keeps
its data in `~/Library/Application Support/OpenPassword Dev` (macOS), separate from an installed app.

### Setup codes

In the web app, *Settings → Devices → Show setup code* shows a QR code and a
`openpassword://setup?v=1&server=…&email=…&key=…` code: server address, email and Secret Key — never the password.
The desktop app accepts it:

* **Paste from Clipboard** on the first-run screen — the code as text, or a copied image / screenshot of its QR code
  (decoded locally with jsQR);
* typed or pasted into the first-run screen;
* as a **deep link** (`openpassword://setup?…`, registered by the installed app: `open-url` on macOS, a
  second-instance argument on Windows/Linux). For a different server than the configured one, the app asks first.

The app then opens `https://<server>/signin?add=1#setup=<code>`. The email and Secret Key travel only in the URL
**fragment**, which is never sent to the server (so it can't land in access logs); the sign-in page fills in the
form, removes the fragment from the address immediately and focuses the password field. In any browser, pasting a
setup code into the sign-in page's email or Secret Key field does the same.

## Features

| | |
|---|---|
| **Touch ID** (macOS) / **Windows Hello** (Windows) | Opt in at *Settings → Security → Desktop app*. See "What's stored". Windows Hello uses a `KeyCredentialManager` key (TPM-backed where the PC has a TPM) through a Windows PowerShell helper, no native module. There's no `UserConsentVerifier` fallback: a yes/no prompt can't protect a key, so without Windows Hello you unlock with the password. *Not yet tried on a real Windows PC.* Linux unlocks with the password. |
| **Lock** | On sleep, screen lock, fast user switching (macOS), after the auto-lock time of **system** idle (the smaller of the personal setting and the account policy), and from the tray/menu (⇧⌘L / Ctrl+Shift+L). While you're active anywhere on the computer, the page's in-window inactivity timer is kept from locking. After an auto-lock, Touch ID is offered the next time you come back to the window, not immediately. |
| **Tray / menu bar** | Open, Quick Access, Lock, Settings, Quit. Closing the window keeps the app (and Quick Access) running. |
| **Launch at login / start in tray** | Desktop app settings. Launch at login is registered only by the installed app (macOS/Windows login items; a freedesktop autostart entry on Linux). |
| **Quick Access** | ⌘⇧Space / Ctrl+Shift+Space (configurable, needs a modifier other than Shift). Search logins, cards, identities and all other items; **Copy** or **Type** any field (username, password, one-time code, card number, CVV, name, address…), **Fill** a login (username, Tab, password, optionally Return) into the app that was in front, open the website, open the item in the app, and **save a new login** with a generated password (personal vault) without opening the main window. When locked: Touch ID or password right there. Keys: ↵ Fill · ⌘C username · ⇧⌘C password · ⌥⌘C one-time code · ⌘O website · ⌘N new login · ⌘↵ open in OpenPassword · Esc close. The window opens at once and says so while your vault is still loading. |
| **Clipboard** | Copies from Quick Access are cleared by the main process after the vault's *Clear clipboard* time (if the clipboard still holds the copied value) and on quit; on macOS they're marked `org.nspasteboard.ConcealedType` so clipboard managers skip them. |
| **Offline** | The web app's service worker (production servers) and its encrypted offline copy work inside the app: with the server stopped, the app opens from the cache and unlocks with Touch ID or the password; changes to items are kept on the device and synced when the server is back (Quick Access can't save new logins offline). If nothing is cached yet, a local "Can't reach your OpenPassword server" page offers Try Again. |
| **AutoFill in other apps** (macOS 14+) | A credential provider extension (`native/macos`) supplies passwords, one-time codes (macOS 15+) and passkeys — including **creating** passkeys, saved to your Personal vault in the same `passkey` field format the web app and browser extension use — to Safari, other browsers and apps. Turn on at *Settings → Security → Desktop app → AutoFill in other apps*, then in *System Settings → General → AutoFill & Passwords*. **Running it requires a Developer Program team** (see below). |
| **One-time password links** (macOS, Linux) | The installed app opens `otpauth:` links (and Apple's `apple-otpauth:`), so macOS lists it under *System Settings → General → AutoFill & Passwords → Set Up Codes In*. It asks which login the code belongs to, or makes a new one, and asks before replacing a code. See "One-time password links" below. |
| **Text snippets** (macOS) | Off by default. See "Text snippets" below. |
| **Website logos** | Quick Access shows each site's logo from the server's icon service (`GET /api/icons?domain=…`). The main process fetches them with the app window's session cookie, accepts only raster images whose bytes match their type (≤ 200 KB), and hands Quick Access `data:` URLs (the local page can't reach the server); cached in memory (cleared on sign-out / server change) and by Chromium's HTTP cache. A 403 (the account turned icons off) or 404 keeps the letter tile. |
| **Sign-in methods** | Quick Access lists an item's "Sign in with Google · me@gmail.com" methods with the provider's logo, and opens the linked provider login. The vault page sends them once the web app includes them (`docs/web-app-changes.md`). |
| **SSH agent** | See "SSH agent" below. |
| **Unlocking opw** (macOS, Linux) | Off by default. See "Unlocking opw" below. |
| **Unlocking browsers** (macOS, Linux) | Off by default. See "Unlocking browsers" below. |
| **Updates** | electron-updater with your own feed (generic provider), off by default; see "Updates". |
| **Desktop Settings** | The app's own window (*OpenPassword → Desktop Settings…*, ⌘⌥, / Ctrl+Alt+,; also in the tray): start-up, Quick Access, SSH agent, updates. A local page — the server's web app can open it (bridge `openDesktopSettings`) but can't change what's in it. |
| **SSO** | Single sign-on runs in a separate window without the bridge; when the identity provider sends you back to the server, that window closes and the app window continues. (Not tested against a real identity provider.) |

### Fill into other apps

* **macOS** — `osascript` drives *System Events* `keystroke`. macOS requires the **Accessibility** permission for
  OpenPassword (Quick Access detects a missing permission and offers *Open Settings*; also *Help → Allow Filling into
  Other Apps…*) and asks once to let OpenPassword control *System Events* (Automation). The app that was frontmost when
  Quick Access opened is remembered (`lsappinfo`, no permission needed) and brought back before typing. If nothing there can
  take text (no window or field, OpenPassword itself, on X11 a desktop or panel), nothing is typed and Quick Access says so.
* **Windows** — PowerShell `System.Windows.Forms.SendKeys` (special characters escaped). *Untested: built on macOS.*
* **Linux** — `xdotool` (X11, re-activates the remembered window) or `ydotool` (Wayland). If neither is installed,
  Quick Access says what to install; the .deb recommends `xdotool`. *Untested: built on macOS.*

Secrets are never put on a command line (other processes can read those): the script / text goes to the tool on
stdin. Values with line breaks or other control characters are refused (they'd press other keys) — copy them instead.
Typing goes through the active keyboard layout; characters it can't produce may come out differently.

## Vault permissions, Travel Mode, usage reports

The desktop app follows docs/vault-permissions.md ("What every app must check"):

* **View and copy passwords** (rule 1). In a vault without it ("Fill only"), Quick Access shows concealed fields
  (passwords, one-time codes, card numbers, `concealed` fields) as *Fill only*: no Copy or Type, the keyboard
  shortcuts refuse, and the vault page refuses the value even if Quick Access asked anyway. **Fill stays allowed**
  (that's what Fill only is for), as does copying non-concealed fields such as the username. The macOS AutoFill index
  includes those logins (AutoFill fills; it never shows values) marked `fillOnly`. The **SSH agent** doesn't serve
  SSH Key items from such a vault: signing hands the private key out of the vault, so it needs the permission.
* **Create items**: *Save new login* (Quick Access) and passkeys saved by AutoFill go to the Personal vault when
  allowed, else the first vault with Create items; adding a passkey to an existing login needs Edit items there.
* **Travel Mode**: everything the app offers is limited to vaults marked safe for travel **as soon as** Travel Mode
  turns on (the vault page filters by the flag before the next sync removes the vaults): Quick Access results,
  `ssh-add -L`, the AutoFill index (rewritten immediately), and the main process drops its website-logo cache (and
  Quick Access its copies). QuickType suggestions macOS already shows are replaced the next time the AutoFill
  extension is unlocked (only the extension can change them); picking a stale one finds nothing and refreshes the list.
* **Item usage** (when the account's `itemUsageReporting` policy is on): Quick Access copies are reported as `copy`,
  Type and Fill as `fill`, AutoFill fills (queued by the extension, encrypted, and reported by the app) as `fill`
  — item and vault ids and the field kind only (`username`/`password`/`otp`/`card`/`other`), batched by the web
  app's `reportUsage`. SSH signatures aren't reported.
* **Session revoked** (`401 session_revoked` with `wipe`, or reason `secret_key_changed` / `device_removed` /
  `recovered`): Touch ID unlock and the AutoFill index for the account are deleted — when the vault page syncs or signs
  in (the web app's `forgetStaleAccount` → `forgetDesktopAccount`), when Touch ID unlock is tried (the lock screen shows
  the server's reason), and by the main process, which asks `GET /api/me` with the session cookie at start, every
  15 minutes while locked and on wake / screen unlock, so an app sitting in the menu bar forgets too.

## macOS AutoFill extension

`native/macos/` holds a Swift app extension (`ASCredentialProviderViewController`, AppKit UI built in code) built
with `xcodebuild` (`npm run build:autofill -w @openpassword/desktop`) and embedded by electron-builder's `afterPack` hook as
`OpenPassword.app/Contents/PlugIns/OpenPassword AutoFill.appex`. Details: [native/macos/README.md](native/macos/README.md).

How data gets there, without the extension ever talking to the server:

1. While the vault is unlocked, the vault page builds an **index** (logins: title, URLs, username, password, TOTP
   secret; passkeys: rpId, credential id, user handle, private key) and encrypts it with a random 256-bit
   **autofill key K** (AES-256-GCM). K is stored only **wrapped with the account's symmetric key**. The page hands
   the ciphertext to the main process, which writes `autofill-v1.json` into the App Group container
   (`~/Library/Group Containers/<group>/`). It's rewritten after every sync.
2. The extension opens it with the **account password** (+ the Secret Key and KDF parameters in the file, i.e. the
   same 2SKD derivation as `@openpassword/core`: PBKDF2-SHA256 650k + HKDF → unlock key → account symmetric key → K → index)
   or, after a first password unlock, with **Touch ID** (it keeps K in its own Keychain item: with a Keychain access
   group the item itself requires `biometryCurrentSet`; otherwise it's released after LocalAuthentication).
3. Passkeys the extension creates are **queued** in `pending/` encrypted with K. The app notices (file watcher, and on
   every unlock), decrypts them in the vault page, saves them to the vault (adding to a matching login or creating
   one), and deletes the queue entry. Until then the extension already uses them.
   A site that asks for the WebAuthn **PRF** extension when it creates a passkey (macOS 15+) gets one that supports it: two
   random 32-byte secrets are saved with the passkey, in the same format as in the browser extension. Passkeys made without
   them stay as they are, and sites that don't ask get none.
4. QuickType suggestions (`ASCredentialIdentityStore`) are filled by the extension after it's unlocked (domains,
   user names, credential ids — no secrets).

Turning AutoFill off, signing out and account recovery delete the shared file and queue.

Saving a password you typed or let the system suggest isn't offered to other password managers on macOS: Apple's API for it
(`ASSavePasswordRequest`) exists on iOS and visionOS only (marked unavailable for macOS up to SDK 27.2). Use *Save new
login* in Quick Access, or the browser extension.

Status on this machine (no Apple Developer team): the extension **builds** (universal), its crypto is **verified
against `@openpassword/core`** (`npm run test:native`), the whole data path app → index → extension code → new passkey →
vault is **tested end to end** (`tests/autofill.e2e.ts`, running the extension's Swift code outside the system UI),
the packaged app **embeds** it and passes `codesign --verify --deep --strict`, and `pluginkit` **registers and
enables** it. macOS **won't execute** it, though: `com.apple.developer.authentication-services.autofill-credential-provider`
is a restricted entitlement, and AMFI refuses an ad-hoc signature for it ("Code has restricted entitlements, but
the validation of its code signature failed"). To ship it you need a team with the *AutoFill Credential Provider*
capability, an App Group, provisioning profiles for the app and the extension, and a Developer ID signature — see
native/macos/README.md.

### One-time password links

A website or app can offer a code as an `otpauth:` link; in Safari, clicking a QR code opens one too. `src/main/code-links.ts`
checks the link (time-based codes only) and hands it to the vault page, which shows your logins, the likely ones first.
**Nothing is saved before you choose**, since any website can open such a link, and a login that already has a code asks once
more; the old code stays in the item's history. While OpenPassword is locked, the last link waits in memory for five minutes.
The schemes are in `electron-builder.yml`, not registered while running, so the choice of the app stays yours. Not on Windows,
where one app takes the scheme over without a question.

Windows: a third-party passkey provider for Windows 11 (the WebAuthn plug-in authenticator API) needs MSVC and the
Windows SDK; it isn't included, because it couldn't be built or tested here.

## SSH agent

*Desktop Settings → SSH Agent → Use the OpenPassword SSH agent* serves the **SSH Key items** of the unlocked vault
(OpenSSH-format Ed25519, RSA, ECDSA P-256/384/521 keys, or PKCS#1/PKCS#8/SEC1 PEM; keys with a passphrase are
skipped — the vault already encrypts them) to anything that speaks the agent protocol:

* socket `~/.openpassword/agent.sock` (macOS, Linux; `agent-dev.sock` for development builds), mode 0600 in a 0700
  folder; Windows: the named pipe `\\.\pipe\openssh-ssh-agent` that OpenSSH for Windows uses (stop the *OpenSSH
  Authentication Agent* service first) — **untested, built on macOS**;
* `~/.ssh/config`: `Host *` / `IdentityAgent "~/.openpassword/agent.sock"`, or `export SSH_AUTH_SOCK=…` (Desktop
  Settings shows both, with Copy buttons);
* **which keys, in what order**: an optional `~/.openpassword/ssh-agent.json` (create it from Desktop Settings), so
  servers that limit authentication attempts get the right key first. A file another user owns or could write, or one
  with a mistake, offers **no** keys;
* **one key for one host**: Desktop Settings saves a key's public half to `~/.openpassword/keys/` and copies the
  `ssh_config` entry (`IdentityFile` + `IdentitiesOnly yes`);
* **activity log**: every signature request (time, program, key, what for, allowed or denied), on this computer only,
  clearable;
* **Git commit signing**: `git config --global gpg.format ssh`, `user.signingkey "key::ssh-ed25519 AAAA…"`,
  `commit.gpgsign true` (Desktop Settings → *Copy Git signing setup* per key). Git runs `ssh-keygen -Y sign`, which
  signs through the agent.

**Approval.** Every signature needs the person's OK, naming the app asking and what for ("“ssh” (Terminal) wants to
sign in to an SSH server as “git”", "… sign a Git commit or tag"): Touch ID on Macs that have it, otherwise a
confirmation dialog. *Ask for approval* decides what is remembered, always for **one key** and never beyond a lock
(*Remember approvals* can end it after 1, 4 or 8 hours already):

* **Once per app** (default): for that command in that app.
* **Once for all apps**: for every program on this computer. Convenient with many tools, and any program running as you can
  then use the key silently until the lock.
* **Every time**: nothing.

*Once for all apps* is about **this computer**. With agent forwarding (`ssh -A`), people with access to the server at the other
end can ask too, through your `ssh`. OpenSSH 8.9 and later announce that (`session-bind@openssh.com`); such a request says
"asked by a server you're connected to", isn't covered by an approval for all apps, and approving it covers that `ssh` only,
as with *Once per app*. The same goes for everything that may be carrying someone else's requests: an older `ssh`, `sshd`,
`socat`, virtual machines and containers, PuTTY. A program that can't be named asks every time, on Windows that is all of them.
(`src/shared/ssh-approvals.ts`.)

The requesting process is found from the
socket's peer (`lsof` on macOS, `ss -xp` on Linux, from the `iproute2` package; Windows can't tell and says "An app"). While the vault
is locked, a request brings the app window forward and waits (up to a minute) for an unlock; otherwise no keys are
listed. The agent is read-only (no adding/removing keys, no agent locking).

The configuration file, per-host setup, WSL and the rest: [docs/ssh.md](../../docs/ssh.md).

**Keys never live in the main process.** Listing asks the vault page for public keys; each approved signature asks
for that one private key, signs with Node's crypto and drops it. This needs the web app to answer `ssh-keys` /
`ssh-private-key` (see `docs/web-app-changes.md`); until then the agent reports that the server's web app doesn't
offer SSH keys yet.

### Servers and key files

*Desktop Settings → SSH Servers* lists the `ssh://user@host:port` addresses in your items: the servers added to an SSH
Key item, and websites and URL fields of others. **Open** starts one in Terminal, iTerm, the system's terminal
(Linux), a console window (Windows, *untested*) or your own command. *Give each server its own key* (off by default)
writes `~/.openpassword/ssh-config`; *SSH Keys on This Computer* checks `~/.ssh` for keys without a passphrase.
Details and the rules for addresses: [docs/ssh.md](../../docs/ssh.md#servers).

Code: `src/shared/ssh-hosts.ts` (validation, configuration, command lines), `src/shared/ssh-disk.ts` (reading key files),
`src/main/ssh-hosts.ts` (files, terminal, import).

## Text snippets

*Desktop Settings → Text Snippets → Replace shortcuts while I type* (macOS; **off by default**). Type a shortcut like `;sig` in any
app and it's replaced by text from an item: its notes or a field. Add one with *Edit → add text snippet* in the item. In text
that isn't concealed, `{date}`, `{time}` and `{clipboard}` are filled in. It needs the Accessibility permission, as Fill does.

A shortcut starts with a sign, has 3 to 32 characters without spaces, and can't be part of another one; the editor refuses
others, and two that clash anyway (made on two devices) both do nothing until one is changed. Snippets in vaults other people can
edit are off unless you turn on *Include shared vaults*, and never win against your own. *Fill only* values can't be typed.

**Storage.** In the item, so encrypted and synced like the rest: a section with the id `snippet` with a text field
`snippet-shortcut` (the notes) or `snippet-shortcut-<field id>` for each shortcut (`packages/core/src/snippets.ts`). Other clients
show and keep it as an ordinary section.

### How typing is watched, and what isn't kept

A small program, `Contents/Helpers/openpassword-snippets` (`native/macos/Snippets`), listens for key presses. That is a lot of
trust, so it's kept small:

| | |
|---|---|
| **When it runs** | Only while the setting is on, the vault is unlocked, at least one shortcut works and macOS allows it. Locking, signing out, quitting or turning it off ends the process. |
| **What it remembers** | As many characters as the longest shortcut has, plus one, in memory. Forgotten on a click, Return, Tab, Escape, arrow and page keys, any ⌘ or ⌃ combination, a change of app, and after five seconds without typing. |
| **What leaves it** | Only "this shortcut was typed", to the app that started it. Nothing typed is saved, logged or sent. It has no network code. |
| **What it knows** | The shortcuts, not the texts. One text is asked from the vault page after its shortcut was typed, typed, and dropped. |
| **Where it does nothing** | In password fields (macOS's secure input, and fields marked as such), with input methods that compose text, in OpenPassword, other password managers and the system's password windows, and in the apps you add under *Not in these apps*. |
| **Where the text goes** | Into the app the shortcut was typed in: it stops when another one comes to the front, or after 3 seconds without an answer. |
| **Who turns it on** | You, in Desktop Settings. The vault page can neither turn it on nor be told what you type. |

Know this: an expanded password is visible where you typed it, and anyone at your unlocked computer can use the shortcuts.
Line breaks are typed as Shift+Return, which chat apps take as a new line; a terminal runs each line. Fields that complete what you type
(address bars) can leave a character over.

**Windows and Linux** don't have it: there is no reliable sign there that a password is being typed (and on Wayland no
way to listen at all). The setting is disabled and says so.

*Not tested*: the helper with real key presses, which needs the permission; its matching and the app around it are.

## Expiry notifications

*Desktop Settings → General → Notify me when items expire* (off by default): while unlocked, a notification once for each
date an item alerts you about (the *Alert* of its date fields). *Without titles* says only how many. *With titles* asks the vault
page for the titles and shows them, also on the lock screen if your system shows notifications there.
`expiry-notices.json` keeps the ids and dates already announced; it's emptied on sign-out and when turned off.

## Unlocking opw

*Desktop Settings → Command line → Unlock opw with OpenPassword* (macOS and Linux; **off by default**). While the app
is unlocked, `opw signin` at a terminal asks the app, which shows who is asking — Touch ID on Macs that have it, else a
dialog whose default is *Deny* — and on approval the CLI is signed in without the password:

```sh
eval $(opw signin)              # asks the app first when it offers this; --no-desktop types the password instead
```

It works for an account `opw` has already signed in to **with password and two-factor** on this computer and whose
server session it still holds (encrypted); it never signs `opw` in to a new account and creates no server session.
After `opw signout` the next sign-in needs the password again. The server's web app has to answer the desktop bridge's
`cli-unlock-key` request.

### Threat model

**What is handed over.** The account key: the key that opens the account's private key and, through it, every vault.
That is what typing the password gives `opw`, and approving is exactly as serious. Nothing else is sent — no password,
Secret Key, server session or item. `opw` can't work with less: it decrypts your vaults itself.

**Who can ask.** Only programs running as you (or as root): the socket `~/.openpassword/desktop.sock` is 0600 in a
0700 folder. So the thing to defend against is *another program of yours* asking.

| Threat | What stops it, and what doesn't |
|---|---|
| Another user on the computer | File permissions. |
| A program asking behind your back | Every request needs your approval; nothing is remembered. While locked, requests are refused without any prompt. |
| A program that pretends to be `opw` | **Nothing can verify it**: `opw` is a script or unsigned binary, so there is no signature to check. The prompt names the executable the kernel reports (`/proc/<pid>/exe`, `lsof`), not what the program says about itself — but for a Node.js `opw` that is `node`, which other scripts run in too. **Approve only a request you just made.** |
| Prompt bombing, or clicking through | One prompt at a time, none queued; after *Deny*, silence for 30 s (10 minutes after three in a row). Return and Escape deny. |
| Hiding behind another process | Refused when the caller can't be identified, or when more than one process holds the connection (a fork); identified again after you approve, and refused if it changed. |
| The app locking while the prompt is up | The approval is void. |
| Something else listening on the socket path | It learns the server address, email and account id `opw` sends, nothing secret, and what it sends back must open the account's keyset. |
| Theft of the session file and session variable later | A desktop session is sealed with the session secret **and** a second secret held only in the app's memory, given out only while unlocked. Lock, sign-out, quit or turning the setting off destroys it: `opw` (and the SDK) can't open the session any more. |
| **A program you approved by mistake** | **Not recoverable by locking.** It has the account key and can keep it. Treat it like a leaked password, and replace the Secret Key / recover the account. |
| Malware running as you with accessibility control, or a debugger | Out of scope, as for typing the password: it could click the dialog (Touch ID can't be clicked), read `opw`'s memory or capture your keystrokes. |

**Limits.** `opw` asks the app for the second secret on each command without a prompt; on its own that secret opens
nothing. Locking ends the sessions `opw` holds; it can't take back a key a program already copied. The prompt can't say
*which* script an interpreter is running (the command line is the program's own to rewrite, so it isn't shown).

**Windows** isn't supported: Node.js can neither restrict a named pipe to your user nor tell who is on the other end,
so the setting is disabled there.

## Unlocking browsers

*Desktop Settings → Browsers → Unlock browsers with OpenPassword* (macOS and Linux; **off by default**). The OpenPassword browser
extension then asks this app for the account key instead of the account password: Touch ID on Macs that have it, else a
dialog whose default is *Deny*. The app has to be signed in to the same account on the same server; if it's locked, its own
Touch ID unlock has to be on for that account. When the app locks, signs out or quits, the browser locks.

Setting it up: turn it on, add the extension's ID (Chromium-based browsers; the extension shows it), then *Connect…* in the
extension's settings and compare the codes. Chrome, Chromium, Edge, Brave, Vivaldi, Arc, Opera, Firefox and Zen are found by
themselves (Zen reads Firefox's folder); *Add Browser…* takes the profile folder of any other Chromium-based browser.
**DuckDuckGo** isn't among them: it does have native messaging, but installs only the extensions
[in its own list](https://duckduckgo.com/duckduckgo-help-pages/passwords-autofill/adding-third-party-extensions), so OpenPassword's can't be added.

A connected browser stays connected when it updates itself, also while it's running with its old program already replaced or
deleted: macOS's signature of the running process, or of the app now in its place, still has to be the same team's. *Connecting* a
browser in that state isn't possible; restart it first. (An AppImage browser gets a new path at each start and has to be
connected again.)

**How it's connected.** The app writes a [native messaging host manifest](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
into each browser's folder, naming only our extension ids, and a small relay script, `~/.openpassword/browser-relay`, that the browser
starts. It joins the browser's pipes to the socket `~/.openpassword/browser.sock`: with the system's `nc` on macOS, with the
app's own program (`--browser-relay`) on Linux. Both are rewritten at every start and removed when the setting is turned off.

### Threat model

As for opw, what is handed over is the **account key**, and the adversary is *another program of yours*. The relay, its file and
the manifest can be replaced by such a program, so nothing depends on them:

| Threat | What stops it, and what doesn't |
|---|---|
| Another user on the computer | File permissions: the socket is 0600 in a 0700 folder. |
| A program that pretends to be the browser | A browser is connected once: its extension makes a signing key that can't be exported through the browser's APIs, and the app remembers the public half. Every request must be signed by it, for this connection only. |
| Someone in between while connecting | Both sides show six digits made from the key and a random number from each side, committed to before the other's is known: one guess in a million. **Compare them.** |
| Someone in between later, e.g. a replaced relay | The account key is encrypted (P-256 ECDH, AES-256-GCM) to a key made for that one request and signed by the connected extension. A relay sees ciphertext. |
| The signing key copied from the browser's profile on disk | It isn't enough: the program asking must also be the one that was approved (on macOS the same signing team, else the same file), as the kernel reports the process that started the relay, and **every unlock is approved on screen**. |
| A program asking behind your back | Nothing is released without Touch ID or a click on *Unlock*. One prompt at a time, none queued; after *Deny*, silence for 30 s (10 minutes after three in a row). While locked without Touch ID unlock, requests are refused without a prompt. |
| Another extension in the same browser | The manifest's id list. An extension can carry any id someone gives it when loaded unpacked, so this is as strong as control over the browser's extensions. |
| The app locking while the prompt is up | The approval is void, and the program asking is identified again after it. |
| The session after a lock | The app tells the browser, which forgets its keys; a closed connection means the same. A browser that ignored it could keep what it has, as with a typed password. |
| Malware that controls the browser, reads its memory, or clicks for you | Out of scope, as for typing the password there. |

Stored: `browsers.json` in the app's data folder, with each connected browser's name, program, signing team and public key. No account
key or other secret is written to disk.

**Windows** isn't supported, for the same reason as opw: Node.js can neither restrict a named pipe to your user nor tell who
is on the other end, so the program asking couldn't be named or checked. The setting is disabled there and says so.

*Not tested*: Linux beyond unit tests (the relay mode itself was run on macOS), a packaged app, Firefox and its relatives, and browsers from Snap or
Flatpak, whose sandbox usually blocks native messaging. A development checkout only writes manifests into folders you add.

## Updates

*Desktop Settings → Updates*: turn on *Check for updates automatically* and set the **update address** — the https
folder where you publish what electron-builder produces (build with
`-c.publish.provider=generic -c.publish.url=https://downloads.example.com/openpassword/` so it writes
`latest-mac.yml` / `latest.yml` / `latest-linux.yml` (`latest-linux-arm64.yml` for arm64) next to the downloads). The app checks 30 s after start and every
6 hours (and on *Check for Updates…*), asks before downloading, and asks to restart. Only the app's own window can
change the address — the vault page can't (it could otherwise redirect updates).

What makes an update trustworthy:

* **macOS** — Squirrel.Mac installs only an update signed with the **same Developer ID** as the running app, so
  auto-update needs signed (and notarized) builds and the `.zip` target. Ad-hoc builds can check but not install.
* **Windows** — with an Authenticode-signed app, electron-updater verifies the installer's publisher matches; unsigned
  builds rely on the feed's sha512 only.
* **Linux** — the AppImage updates itself (sha512 from the feed, no signature); .deb installs are updated by the
  package manager.

Always serve the feed over https from a server you control.

## Security model

**Renderers.** Every window runs with `contextIsolation`, `sandbox` (plus `app.enableSandbox()`), no Node.js,
`webSecurity`, no `<webview>`, `navigateOnDragDrop: false`. The local pages have a strict CSP (`default-src 'none'`).

**Navigation.** The app window only shows the configured origin. Other `https:`/`http:`/`mailto:` links open in the
default browser; everything else (file:, javascript:, custom schemes, URLs with credentials) is blocked, as are
redirects away from the origin and sub-frames of other origins. `window.open` is always denied (web links go to the
browser). Certificate errors are never bypassed; client-certificate and HTTP-auth prompts fail closed. Permission
requests are denied except clipboard-write (and fullscreen) for the configured origin; no USB/HID/serial/Bluetooth
or screen capture. One instance only (`requestSingleInstanceLock`).

**The bridge** (`window.openPasswordDesktop`, `src/preload/app.ts`) is exposed only when the page's origin equals the
configured server origin (passed to the preload as `--opw-origin`). In the main process **every** IPC handler checks
again that the message came from the top frame of the app window showing that origin (`src/main/ipc-guard.ts`);
Quick Access and first-run handlers only answer their own local page. Through it the page can:

* report the vault's lock state and effective auto-lock / clipboard settings (no secrets);
* answer the main process's requests: Quick Access search results (titles, subtitles, field labels and *non-secret*
  previews such as a username — never passwords, card numbers or TOTP secrets), one value when the person chooses
  Copy/Type/Fill in Quick Access, lock/unlock, saving a new login;
* turn Touch ID unlock on/off for the signed-in user, and receive the account key after a successful Touch ID prompt;
* read/change desktop settings (shortcut, login item, start in tray, press Return) — **not** the server address,
  the update feed, the SSH agent, unlocking opw or browsers, or text snippets, which only change in the app's own windows;
* check/open the Accessibility settings, open Quick Access and the Desktop Settings window;
* answer `ssh-keys` (public keys and their vaults) and, after the person approved a signature in the app,
  `ssh-private-key` for that one key;
* answer `ssh-hosts` (server addresses, with item titles and public keys), `ssh-public-keys`, and `expiring` (ids and
  dates; titles only when the person chose them for notifications);
* receive a private key file's text (`save-ssh-key`), only after the person clicked *Import* for that key in Desktop
  Settings;
* be told which app Quick Access was opened over, and with *Suggest logins for the website in front* (macOS, off by
  default) the address of the browser's page, to list matching items first. That address goes to the vault page only,
  which doesn't send it to the server;
* answer `snippets` (shortcuts with item titles, no texts) and `snippet-text` (the text of one shortcut that was just typed),
  only while the person has text snippets turned on;
* be handed a one-time password link the person opened (`add-code`), to ask where it goes;
* answer `cli-unlock-key` with the account key after the person approved an `opw signin` or unlocking a browser in the app.

The page can't type into other apps, read the clipboard, open files or run programs: auto-type only happens on a
Quick Access user action, in the main process.

**What's stored** (in the app's data folder, e.g. `~/Library/Application Support/OpenPassword`):

* `desktop-settings.json` — server origin, shortcut, toggles, apps without text snippets. Nothing secret.
* Nothing for text snippets or one-time password links: shortcuts, texts and links are only ever in memory.
* `unlock-keys.json` — only while Touch ID / Windows Hello unlock is on: per (server origin, user id), the account's 256-bit
  symmetric key (the key that opens the account's private key — what the password + Secret Key unlock), encrypted
  with Electron `safeStorage` (on macOS an AES key held in the login Keychain under the app's name). It's decrypted
  only after `systemPreferences.promptTouchID` succeeds and only handed to the vault page of the same origin. It's
  deleted when Touch ID unlock is turned off, on sign-out / removing the account from the device, on password change,
  on account recovery, and when it no longer opens the account.
  On Windows the key is encrypted differently: the file holds a random per-install challenge and, per account, the key
  under AES-256-GCM with a key derived (HKDF-SHA256) from Windows Hello's signature of that challenge, so it can't be
  opened without a Hello prompt. The signature reaches the app over the helper's stdout and is never written; nothing
  is passed on a command line. Turning the last account off deletes the Hello credential too. Another program running
  as you could ask Windows Hello to sign with the same credential (Windows doesn't bind it to one unpackaged app), so
  only approve Hello prompts you started.
* `window-state.json` — window position.
* `ssh-activity.json` — the SSH agent's activity log (key titles and public fingerprints, program names; no keys).
  Cleared from Desktop Settings and when Travel Mode turns on.
* `expiry-notices.json` — ids and dates of items already announced (only with expiry notifications on).
* `~/.openpassword/ssh-config` and `keys/*.pub` — server addresses, user names and public keys (only with *Give each
  server its own key* on). It stays while locked, so ssh keeps working; it's emptied on sign-out and rewritten at once
  when Travel Mode turns on.
* Nothing for unlocking opw: its second secrets exist only in memory.
* `browsers.json` — connected browsers (names, programs, public keys; no secret).
* AutoFill (only if turned on): `~/Library/Group Containers/<group>/autofill-v1.json` — the encrypted index, K wrapped
  with the account key, the keyset's encrypted account key, KDF parameters, email and **Secret Key** (like the web
  app's offline copy: useless without the password), and `pending/*.json` (passkeys queued by the extension,
  encrypted with K).
* Chromium's profile: cookies (incl. the server session; encrypted, fuse `enableCookieEncryption`), the service
  worker cache, and the web app's IndexedDB offline copy (ciphertext only, as in a browser).

**Linux without a keyring** (no GNOME Keyring or KWallet; Electron's `basic_text` backend, which is obfuscation only):
nothing is kept with `safeStorage`, and the server session cookie stays in memory, so you sign in again after quitting.

No password, Secret Key or decrypted item is ever written to disk by the desktop app. Touch ID unlock uses the
existing server session: `/api/me` → keyset → `unlockKeysetWithSymKey`; server unreachable → the device's offline copy
opened with the same key; session ended → the password is required.

**Packaged builds** flip Electron fuses: no `ELECTRON_RUN_AS_NODE`, no `NODE_OPTIONS`, no `--inspect`, ASAR integrity
validation, load only from the ASAR, no extra `file://` privileges.

**Test hooks** (`src/main/env.ts`) exist only when `app.isPackaged` is false **and** `OPENPASSWORD_DESKTOP_TEST=1`:
`OPENPASSWORD_DESKTOP_TEST_BIOMETRICS=approve|deny` replaces the Touch ID prompt (on Linux also standing in a keychain),
`OPENPASSWORD_DESKTOP_TEST_HELLO=<script>` runs `tests/fake-hello.mjs` in place of the Windows Hello helper, and `OPENPASSWORD_DESKTOP_TEST_SSH_APPROVAL`
the SSH approval prompt, `OPENPASSWORD_DESKTOP_TEST_SNIPPETS=<script>` runs `tests/fake-snippets.mjs` in place of the helper that
watches typing (which never runs in tests), and `OPENPASSWORD_DESKTOP_TEST_CLI_APPROVAL` the `opw signin` one and `OPENPASSWORD_DESKTOP_TEST_BROWSER_APPROVAL` the browser ones; also a separate data folder,
socket paths, `~/.openpassword` (`OPENPASSWORD_DESKTOP_TEST_HOME`), `~/.ssh` (`OPENPASSWORD_DESKTOP_TEST_SSH_DIR`) and AutoFill folder, fake idle time, in-memory SSH
keys, canned Quick Access results, and `globalThis.__openPasswordTest` for Playwright. A packaged app ignores them all (and the inspect fuse prevents
attaching a debugger).

## Tests

```sh
npm test -w @openpassword/desktop          # unit tests (URL rules, auto-type plans, settings) — part of the root `npm test`
```

End-to-end (Playwright `_electron`, a real server, real crypto):

```sh
OPENPASSWORD_DATA_DIR=/path/to/scratch/data npm run dev -w @openpassword/web -- --port 3001
OPENPASSWORD_TEST_SERVER=http://localhost:3001 OPENPASSWORD_TEST_OUTBOX=/path/to/scratch/data/outbox \
OPENPASSWORD_TEST_TMP=/path/to/scratch/tmp npm run test:e2e -w @openpassword/desktop
```

`tests/desktop.e2e.ts`: first run (server address; setup code as text and as a QR image on the clipboard; deep link),
sign-in, lock/unlock (tray, simulated sleep and screen lock, system idle vs. policy), Settings → Desktop app, Touch ID
on / unlock / cancelled (test bypass), Quick Access (search, copy with clipboard clearing, one-time code, card and
identity fields, the generated auto-type command, open website, save a new login, unlock from Quick Access),
sign-out clearing the stored key, and the hardening rules.

`tests/autofill.e2e.ts` (macOS + Xcode): turns AutoFill on in Settings, checks no secret is in the shared file in
the clear, opens it with the extension's Swift code using the password (logins, one-time code), lets the Swift code
create a passkey, and checks the app saves it to the vault on the server and puts it in the next index; then turns
AutoFill off. `npm run test:native` checks the extension's crypto against `@openpassword/core` (2SKD unlock with a non-ASCII
password, TOTP, passkey assertion (also post-quantum: ML-DSA-65 and -87 on macOS 26 and later) and registration, the pending queue).

`tests/ssh.e2e.ts`: turns the agent on in Desktop Settings, then with OpenSSH's own tools: `ssh-add -L` lists the
keys, `ssh-keygen -Y sign` signatures (Ed25519, RSA, ECDSA) verify with `ssh-keygen -Y verify`, `git commit -S`
with `gpg.format ssh` verifies with `git verify-commit`, an SSH login to a throwaway non-root `sshd` on a high port
works, approvals are asked once per app and forgotten on lock, denied approvals fail, a locked vault lists no keys,
the activity log, the configuration file (order, selection, refusal when others can write it), a per-host public key
that `ssh` accepts, servers opened in a terminal, the ssh-config file with a real login through it, adding the Include
line (asked, backup, links refused), the check of `~/.ssh` and importing a key, approvals for a limited time, expiry
notifications, Quick Access suggestions, and turning it off removes the socket. `tests/cli-unlock.e2e.ts`: the real CLI against the app's
socket — off by default, approval without a password, the session ending on lock / setting off, refusals (locked, other
account, a forked client), and the back-off after a denial. With a server built before the web app's `cli-unlock-key`
and vault names, set `OPENPASSWORD_TEST_OLD_WEB=1`. `tests/browser-bridge.e2e.ts`: the built extension in Playwright's
Chromium, started through real native messaging: off by default, the code on both sides, unlocking, locking with the app, a stopped
background, a browser restart, other programs, and removal. `tests/updates.e2e.ts`: off by default, a local feed with a newer / older
version, invalid addresses refused, and the vault page can't change the feed or turn on the agent.
`tests/snippets.e2e.ts`: text snippets with a stand-in for the helper (off by default, what it's told and what it isn't,
placeholders, the item editor, locking), and one-time password links (choosing a login, replacing a code, while locked).
`npm run test:native` also runs the tests of the helper's matching, which watch no key press.
`tests/quick-access-icons.e2e.ts`: real logos from `/api/icons` (needs a network connection), letter tiles for sites
without one, sign-in methods, and the 403 fallback when the account turns icons off.

`tests/permissions.e2e.ts`: a business account whose member gets a shared vault with only View items — fill-only
fields in Quick Access (no Copy/Type, IPC refused, Fill works), full-access vaults still copy, Save new login lands
in a vault with Create items, the agent doesn't serve the fill-only vault's SSH key, AutoFill marks those logins
`fillOnly`, and copies/fills (incl. one queued by the extension's Swift code) appear in the account's usage report.
`tests/travel.e2e.ts`: turning Travel Mode on hides a non-travel-safe vault from Quick Access, `ssh-add -L` and the
AutoFill index within a second or two and clears the logo cache. `tests/revocation.e2e.ts`: "Remove this device"
elsewhere → the main process's session check deletes Touch ID unlock and AutoFill while the app is locked; the
Secret Key replaced elsewhere → trying Touch ID shows the server's reason and deletes both.

`tests/offline.e2e.ts` needs a production build of the server (`NEXT_OUTPUT=standalone npm run build -w @openpassword/web`,
copy `.next/static` and `public` into the standalone folder; `OPENPASSWORD_TEST_STANDALONE=<standalone>/apps/web/server.js`,
`OPENPASSWORD_TEST_SERVER=http://127.0.0.1:3425`). It signs in, stops the server, and checks that the app opens from the
service worker and unlocks the offline copy with Touch ID and with the password, and shows the error page when
nothing is cached. Without `OPENPASSWORD_TEST_STANDALONE` it's skipped.

## Packaging

```sh
npm run icons -w @openpassword/desktop             # re-install app + tray icons from brand/export (see brand/README.md; optional)
npm run package:mac-arm64 -w @openpassword/desktop # → release/OpenPassword-<version>-arm64.dmg + .zip (ad-hoc signed)
npm run package:mac -w @openpassword/desktop       # arm64 + x64
npm run package:win -w @openpassword/desktop       # NSIS installer (x64, arm64) — cross-builds on macOS (no Wine needed, unsigned)
npm run package:linux -w @openpassword/desktop     # AppImage + .deb — cross-builds on macOS
npm run build:snippets -w @openpassword/desktop    # macOS: the text snippets helper (the package scripts do it; needs Xcode's tools)
npm run build:autofill -w @openpassword/desktop    # macOS: build the AutoFill extension first to include it (ad-hoc signed)
```

Output goes to `apps/desktop/release` (pass `-c.directories.output=<dir>` to put it elsewhere; `ELECTRON_CACHE` and
`ELECTRON_BUILDER_CACHE` move the downloaded Electron builds and tools). Built on this Mac: macOS arm64 dmg + zip,
Windows x64 NSIS installer (`OpenPassword Setup <v>.exe`), Linux x64 AppImage and `openpassword_<v>_amd64.deb` (Depends on
the usual GTK/NSS libraries, Recommends `xdotool`). The Windows installer hasn't been run; the Linux arm64 packages were built, installed and run in a Debian 12 container. Set
`OPENPASSWORD_HOMEPAGE=https://…` when packaging to record your project's page in the packages (the .deb's `Homepage:`).

Local mac builds are **ad-hoc signed without the hardened runtime** (with the hardened runtime, an ad-hoc signature
fails library validation and the app won't start). Gatekeeper refuses a *downloaded* ad-hoc build: right-click → Open,
or `xattr -dr com.apple.quarantine /Applications/OpenPassword.app`. The Keychain ties the safeStorage key to the app's
signature, so after re-signing (every ad-hoc rebuild) macOS asks once more for Keychain access, and Touch ID unlock
may need to be turned on again.

**Signing and notarizing for distribution (macOS)** — with a Developer ID Application certificate:

```sh
export CSC_LINK=/path/to/DeveloperID.p12 CSC_KEY_PASSWORD=…        # or CSC_NAME="Developer ID Application: …"
export APPLE_ID=you@example.com APPLE_APP_SPECIFIC_PASSWORD=… APPLE_TEAM_ID=ABCDE12345
npm run package:mac-signed -w @openpassword/desktop                          # hardened runtime + notarization
```

`build/entitlements.mac.plist` grants what Electron needs under the hardened runtime plus
`com.apple.security.automation.apple-events` (Fill); Info.plist carries `NSAppleEventsUsageDescription`.

**Windows**: sign the installer with `CSC_LINK`/`CSC_KEY_PASSWORD` (Authenticode .pfx) or Azure Trusted Signing.
**Linux**: AppImage and .deb are unsigned.
