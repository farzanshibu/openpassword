# opw — the OpenPassword command-line tool

`opw` reads and changes your OpenPassword vaults from a terminal, and loads secrets into scripts, config files and
environment variables. It uses the same end-to-end encrypted client protocol as the web app and the browser
extension (`@openpassword/core`): your password, Secret Key and decrypted items never go to the server, and the CLI never
writes them to disk in plaintext.

```sh
eval $(opw signin)                                   # once per shell
opw item list --vault Personal
opw item get GitHub --fields username,password --reveal
opw read opw://Personal/GitHub/password
opw run --env-file .env -- ./deploy.sh               # .env values like DB_PASSWORD=opw://Prod/db/password
```

- [Install](#install)
- [Signing in and sessions](#signing-in-and-sessions)
- [Service accounts (CI and automation)](#service-accounts-ci-and-automation)
- [Offline use](#offline-use)
- [Shell plugins](#shell-plugins)
- [opw connect: a local REST server](#opw-connect-a-local-rest-server)
- [Command reference](#command-reference)
- [Secret references](#secret-references)
- [Creating and editing items](#creating-and-editing-items)
- [Password recipes](#password-recipes)
- [Output, JSON and exit codes](#output-json-and-exit-codes)
- [Environment variables](#environment-variables)
- [Files on disk](#files-on-disk)
- [Building and testing](#building-and-testing)
- [The JavaScript SDK](#the-javascript-sdk)
- [Security notes](#security-notes)

## Install

**Standalone binary** (no Node.js needed). Build them (see [Building](#building-and-testing)) or take them from a
release, then put the one for your platform on your `PATH`:

| Platform | File |
| --- | --- |
| macOS, Apple silicon | `dist/bin/opw-darwin-arm64` |
| macOS, Intel | `dist/bin/opw-darwin-x64` |
| Linux x64 / arm64 | `dist/bin/opw-linux-x64`, `dist/bin/opw-linux-arm64` |
| Windows x64 | `dist/bin/opw-windows-x64.exe` |

```sh
install -m 0755 dist/bin/opw-darwin-arm64 /usr/local/bin/opw
shasum -a 256 -c dist/bin/SHA256SUMS --ignore-missing     # check the download
```

On macOS, a binary you downloaded may need `xattr -d com.apple.quarantine /usr/local/bin/opw` (or code signing).

**Node.js bundle** (Node 20+): `npm run build -w @openpassword/cli` writes one self-contained file, `apps/cli/dist/opw.mjs`.
Run it with `node dist/opw.mjs …`, copy it anywhere (`install -m 0755 dist/opw.mjs /usr/local/bin/opw` — it has a
`#!/usr/bin/env node` line), or install the package so npm links its `bin` (`opw`). From a checkout you can also run the TypeScript directly: `npm run dev -w @openpassword/cli -- item list`.

**Shell completion:**

```sh
source <(opw completion bash)          # bash  (or save it to /etc/bash_completion.d/opw)
source <(opw completion zsh)           # zsh   (or save it as _opw on your $fpath)
opw completion fish | source           # fish  (or save it to ~/.config/fish/completions/opw.fish)
```

## Signing in and sessions

With *Unlock opw with OpenPassword* on in the desktop app (macOS, Linux), `opw signin` can be approved there instead of
typing the account password; the session ends when the app locks. `--no-desktop` skips it. See the threat model in the
[desktop README](../desktop/README.md).

Also in this tool, documented elsewhere: [environments](../../docs/environments.md), [MCP server and agent
hooks](../../docs/ai-agents.md), [Connect trust rules for CI](../../docs/connect.md), [service account
rotation](../../docs/service-accounts.md).

```sh
eval $(opw signin)                     # first time: asks for the server, email, Secret Key, password, 2FA code
eval $(opw signin --setup-code)        # paste an openpassword://setup?… code instead of typing server, email and Secret Key
opw signin --keychain                  # keep the session in the OS keychain instead of the shell
```

The first sign-in asks for the server address (you can paste a **setup code** there: web app → Settings →
Devices → *Set up another device*), your email address, Secret Key, account password and — if the account has
two-factor authentication — a code from your authenticator app or a recovery code. When the account uses Duo, the
CLI prints the Duo prompt's address (and opens it, unless `OPENPASSWORD_NO_BROWSER` is set) and waits for you to approve. After that the account is
remembered, and signing in again only asks for the password.

Prompts are written to the terminal (stderr) with hidden input for secrets. When stdin isn't a terminal, each
prompt reads one line of stdin instead, so scripts can pipe answers in; `OPENPASSWORD_PASSWORD`, `OPENPASSWORD_MFA_CODE`,
`OPENPASSWORD_SECRET_KEY` and `OPENPASSWORD_SETUP_CODE` are also read. Passwords are never accepted as command-line arguments.

### How sessions work

Signing in runs the normal protocol: SRP (the password and Secret Key never leave your computer), then the
two-factor check. The result is a server session token and the unlocked account keys. The CLI then:

1. creates a random 256-bit **session secret**;
2. encrypts the account's *symmetric key* (which opens your private key and, through it, every vault key) and
   the server token with that secret (AES-256-GCM, bound to the account and a session id) into
   `sessions/<user>.json`;
3. hands you the secret — **never** writing it to disk:
   - by default it prints `export OPENPASSWORD_SESSION_<shorthand>="…"`, which `eval $(opw signin)` puts in your shell's
     environment (`--shell fish|powershell` for other syntaxes, `--raw` for just the value);
   - with `--keychain` it goes in the OS keychain (macOS Keychain via `security`, Linux Secret Service via
     `secret-tool`, Windows Credential Manager via PowerShell), so every terminal can use it.

Each command needs both halves — the encrypted file and the secret — to unlock. Nothing else is cached in a
decryptable form: vault keys and items are decrypted in memory for the duration of one command.

**Expiry.** A session ends after **30 minutes without use** (`--idle-timeout 2h`, `OPENPASSWORD_IDLE_TIMEOUT`), capped by
your account's *auto-lock* policy (admin console → Policies; 10 minutes by default), and in any case after
**12 hours**. When it expires, the decryptable part is deleted. What stays is the server token encrypted with your
account key, so the next `opw signin` only needs the password: it re-derives the account key, opens that token and
reuses the server session — no new two-factor prompt and no "new sign-in" email until the server session itself
ends (30 days, `opw signout`, or removing the device in Settings → Devices).

`opw signin` when you're already signed in just prints the same session again, so `eval $(opw signin)` is cheap
in a shell profile. `--force` signs in from scratch.

`opw signout` ends the server session, deletes the session file, the keychain entry and the offline copy.
`--forget` (or `opw account forget`) also removes the account — Secret Key included — from this computer.

### Trade-offs

| | Environment variable (default) | OS keychain (`--keychain`) |
| --- | --- | --- |
| Scope | the shell that ran `eval` (and its children) | every process of your OS user |
| At rest | nothing on disk can unlock the session | the keychain protects the secret (login password / Secret Service) |
| Risk | other processes of the same user may read the environment (`/proc/<pid>/environ` on Linux, `ps eww`) | any program running as you can ask the keychain (macOS may prompt) |

Either way, someone who can run code as you while the session is valid can read your vaults — the same as any
unlocked password manager. Keep the idle timeout short on shared machines. Child processes inherit
`OPENPASSWORD_SESSION_*` (that's what lets scripts call `opw`); use `env -u OPENPASSWORD_SESSION_x cmd` to withhold it.

**The Secret Key** is kept in the OS keychain when there is one; otherwise (`OPENPASSWORD_KEYCHAIN=0`, headless Linux
without Secret Service) it is stored in `config.json` (mode 0600), like the web app and extension keep it in
browser storage. The Secret Key alone can't open the account — the password is still needed — but it is half of
what protects you if the server's data is stolen, so treat the config directory as sensitive.

**Several accounts:** each account has a *shorthand* (from the email address, or `--shorthand`), and its own
`OPENPASSWORD_SESSION_<shorthand>`. Commands use `--account <shorthand|email|user id|account name>`, then
`OPENPASSWORD_ACCOUNT`, then the account you signed in to most recently. `opw account list` shows them all.

## Service accounts (CI and automation)

Service accounts are non-human members that only see the vaults they're given. An administrator creates one in
the admin console (**Developer → New service account**), picks its vaults and permission, and copies the token
(`opw_sa_…`) once. Use it by setting one environment variable — no sign-in, no config:

```sh
export OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_…          # from your CI's secret store
opw read opw://Deploy/database/password
opw run --env-file .env -- ./deploy.sh
opw inject -i config.tpl -o config.yml
```

The token holds the server address and the service account's email, Secret Key and password (that's how the
admin console defines it; the server never sees it). Each command signs in with SRP. Because sign-in is rate
limited (10 per minute per account), the session is cached between commands in `sa-cache/` — encrypted with a key
derived from the token, so it's useless without it — for up to 30 idle minutes / 8 hours
(`OPENPASSWORD_SERVICE_ACCOUNT_CACHE=0` turns that off). `opw signout` with the token set ends the cached session. A token
wins over a signed-in user unless you pass `--account`. Service accounts have no offline copy.

To replace the token you're using, run `opw service-account rotate` (add `--yes` in scripts). It prints a new token
once (or writes it to `--out-file`, mode 0600), and the old one stops working immediately, so update wherever it is
stored. The account keeps its keys, vault access and expiry date. See [docs/service-accounts.md](../../docs/service-accounts.md).

## Offline use

After each sync the CLI keeps an **offline copy**: exactly the ciphertext the server holds (encrypted keyset,
wrapped vault keys, encrypted items — `@openpassword/core`'s `OfflineCopy`). When the server can't be reached (network
error, timeout, or a 502/503/504 from a proxy):

- read commands (`item list/get`, `read`, `inject`, `run`, `totp`, `watchtower`, …) work from the copy, with a
  warning saying when it was last synced;
- every change fails with **exit code 5** and "Nothing was saved" — nothing is queued;
- attachments aren't part of the copy, so `document get` and file references need the server;
- if your session expired while offline, `opw signin` unlocks the copy with your password (it is checked by
  decrypting the keyset). That session is read-only; run `opw signin` again when you're back online.

`--offline` reads the copy without contacting the server at all. The copy is deleted by `signout`, and when the
server rejects the session.

## Shell plugins

Shell plugins give command-line tools their credentials from OpenPassword as environment variables — only for the
one process, never exported to your shell, and not written to disk. (Tools that only read a file, such as `akamai`,
`exercism` or a plugin of your own that asks for one, get a private temporary file that is removed when they exit.)

```sh
opw plugin init gh --item "GitHub token"       # once: which item (and fields) the tool's variables come from
opw plugin run -- gh repo list                 # gh runs with GH_TOKEN set
source ~/.config/opw/plugins.sh                # or use the aliases: alias gh='opw plugin run -- gh'
gh repo list
```

| Command | |
| --- | --- |
| `opw plugin list` | The plugins, their variables, and which are set up |
| `opw plugin init <plugin>` | `--item <name\|id>` (asks with a numbered list on a terminal), `--create` (a new item from prompts; hidden input for secrets), `--vault`, `--title`, `--map VAR=field` (or `Section.field`), `--directory[=path]` |
| `opw plugin inspect [<plugin>]` | Which item and fields each variable comes from, whether they're filled in, and which configuration applies here — never values |
| `opw plugin clear <plugin>` | Removes the global configuration; `--directory[=path]` one directory's; `--all` |
| `opw plugin run [--plugin <id>] -- <command> …` | Runs the command with its variables set (the plugin comes from the command's name unless `--plugin`) |
| `opw plugin create [<id>]` | Define your own plugin (below); `opw plugin delete <id>` removes it and its setup |

Plugins: `gh` (GH_TOKEN, GH_HOST), `glab` (GITLAB_TOKEN, GITLAB_HOST), `aws`/cdk/sam/eksctl (AWS_ACCESS_KEY_ID,
AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_DEFAULT_REGION), `gcloud` (CLOUDSDK_AUTH_ACCESS_TOKEN,
CLOUDSDK_CORE_PROJECT — access tokens only: key files would have to be written to disk), `stripe`, `openai`,
`anthropic`, `heroku`, `doctl`, `hcloud`, `vercel`, `npm`/npx/pnpm (NPM_TOKEN, NODE_AUTH_TOKEN — npm reads it via
`.npmrc`: `//registry.npmjs.org/:_authToken=${NPM_TOKEN}`), `yarn` (YARN_NPM_AUTH_TOKEN), `wrangler`, `flyctl`,
`netlify`, `sentry`, `huggingface`, `snyk`, `ngrok`, `pulumi`, `terraform`, `circleci` (CIRCLE_TOKEN, and
CIRCLECI_CLI_TOKEN for the 0.1.x CLI), `linode`, `cargo`, `twilio`,
`databricks`, `psql`/pg_dump/… (PGHOST, PGPORT, PGDATABASE, PGUSER, PGPASSWORD from a Database item), `az`
(AZURE_DEVOPS_EXT_PAT, the Azure DevOps extension), `vault`, `consul`, `nomad`, `argocd`, `buildkite-agent`,
`datadog-ci`, `doppler`, `infisical`, `supabase`, `railway`, `render`, `turso`, `firebase`, `eas`/expo,
`deployctl`, `fastly`, `scw`, `vultr-cli`, `b2`, `openstack`, `govc`, `atlas`, `sonar-scanner`, `semgrep`,
`codecov`, `cachix`, `cloudsmith`, `twine`, `poetry`, `uv`, `gem`, `replicate`, `gemini`, `restic`, `borg`,
`rclone`, `redis-cli`, `influx`, `mysql`/mysqldump (MYSQL_PWD, MYSQL_HOST, MYSQL_TCP_PORT — pass the user with
`-u`; only `mysql` itself reads MYSQL_HOST), `sqlcmd`, `snowsql`, `cockroach` (COCKROACH_HOST, COCKROACH_PORT,
COCKROACH_DATABASE, COCKROACH_USER, PGPASSWORD), `duckdb` (motherduck_token), `loclx` (ACCESS_TOKEN), `octopus`
(OCTOPUS_URL, OCTOPUS_API_KEY, OCTOPUS_SPACE) and the older `octo`, `bao` (BAO_TOKEN, BAO_ADDR, BAO_NAMESPACE),
`postman`, `spacectl` (SPACELIFT_API_KEY_ENDPOINT, SPACELIFT_API_KEY_ID, SPACELIFT_API_KEY_SECRET), `stackhero`,
`grok` (XAI_API_KEY), `localstack`, `src` (SRC_ACCESS_TOKEN, SRC_ENDPOINT), `tea` (GITEA_TOKEN,
GITEA_INSTANCE_URL), `argo` (ARGO_TOKEN, ARGO_SERVER), `akamai` (attach your `.edgerc` file; AKAMAI_EDGERC,
AKAMAI_EDGERC_SECTION), `exercism` (attach your `user.json`; EXERCISM_CONFIG_HOME). `opw plugin list` has the full table, with every variable.

When a command names another server than the item's (`bao -address`, `octopus --server`, `src -endpoint`,
`cockroach --host`, `argocd --server`…), the tool runs without the item's credentials, and opw says so.

### Your own plugins

For a tool that isn't in the list, say which variables it reads:

```sh
opw plugin create acme --name "Acme CLI" --command acmectl \
  --env ACME_TOKEN=token,credential \
  --env ACME_URL=url,server --plain ACME_URL --optional ACME_URL
opw plugin init acme --item "Acme"          # like any other plugin
opw plugin run -- acmectl deploy
```

- `--env VAR[=labels]` — a variable and the field labels to look for (repeatable). `--optional VAR` may be left
  unset; `--plain VAR` isn't a secret.
- `--file VAR[=file name]` — the variable gets the **path of a temporary file** holding the field's value or an
  attachment, for tools that only read files: `--env GOOGLE_APPLICATION_CREDENTIALS=key --file
  GOOGLE_APPLICATION_CREDENTIALS=key.json`. The file is in a private directory (0700, file 0600; under
  `$XDG_RUNTIME_DIR` when set, else the temporary directory) and removed when the tool exits or `opw` is
  signalled. If `opw` is killed outright (SIGKILL, power loss) it stays behind. Don't use this with a tool that
  goes on reading the file after it returns (a daemon).
- `--command` (default: the id), `--name`, `--category` (for `init --create`), `--from <file.json>`, `--force`.

The definition is saved as `plugins.d/<id>.json` in the config directory, and can be edited there:

```json
{
  "version": 1,
  "id": "acme",
  "name": "Acme CLI",
  "executables": ["acmectl"],
  "vars": [
    { "env": "ACME_TOKEN", "labels": ["token", "credential"] },
    { "env": "ACME_CONFIG", "labels": ["config"], "file": "config.yml", "optional": true }
  ]
}
```

It is checked strictly each time it's read:

- It is data only: there's no setting for a command line, script or value, and unknown settings are refused.
  Command names are bare names (they become shell aliases); built-in plugins' names, shell words and tools like
  `sudo` or `ls` can't be taken.
- Variables that make programs find or run code are refused (`PATH`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`,
  `BASH_ENV`, `PYTHONPATH`, `GIT_CONFIG*`, `*_ASKPASS`, `*_COMMAND`, `*_OPTIONS`, `EDITOR`…), because their
  values come from items that others with access to a shared vault can edit. That list can't know every tool: a
  file a tool reads as configuration (a kubeconfig, say) can tell it to run commands, so take such values only
  from items that people you trust can edit.
- On macOS and Linux the file, `plugins.d` and the config directory must belong to you and not be writable by
  your group or others, and the file can't be a symbolic link; `--from` requires the same of the file it reads.
  Otherwise it is refused (`opw plugin list` says why). Windows has no such check: the profile folder is relied
  on.

How it works:

- **Mapping.** `init` maps each variable to a field once: `--map` first, then the usual labels (`token`,
  `credential`, `access key id`, `server`…) among fields that have a value, then — for the main secret — the
  item's password field. Optional variables are only set when their field has a value. The mapping stores field
  ids, so renaming fields doesn't break it. One-time password fields give the current code.
- **Scopes.** Without `--directory` the configuration applies everywhere; with it, in that directory and below
  (the deepest match wins), e.g. a work token for `~/work`.
- **What's stored.** `plugins.json` in the config directory holds item and field ids — no secrets — and
  `plugins.sh` / `plugins.fish` hold the aliases for configured tools (regenerated by `init` and `clear`).
- **What the tool sees.** Its variables, plus your environment *without* `OPENPASSWORD_SESSION_*` and
  `OPENPASSWORD_SERVICE_ACCOUNT_TOKEN` (a third-party tool doesn't need your opw session). It inherits the terminal (no
  output masking). Exit codes pass through.
- Signing in is needed as for any read (`opw plugin run` works offline from the offline copy).

## opw connect: a local REST server

For programs that can make an HTTP request but can't run `opw` or use the SDK:

```sh
opw connect token create --name deploy --vault Production          # prints opwc_… once (read-only)
OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_… opw connect serve --port 8484   # serves that account
curl -H "Authorization: Bearer opwc_…" "http://127.0.0.1:8484/v1/secrets?ref=opw://Production/db/password"
```

Endpoints (health, secrets, vaults, items), access tokens, Docker Compose and the security model:
**[docs/connect.md](../../docs/connect.md)**.

## SCIM provisioning: opw scim-bridge and opw provisioning

`OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_… opw scim-bridge` confirms the people your identity provider invites and keeps
group keys in step with its groups. It needs a bridge account an owner creates in the admin console. Setup for Okta,
Entra ID and Google: **[docs/scim.md](../../docs/scim.md)**.

`opw provisioning google sync` brings people and groups from Google Workspace into OpenPassword. It reads Google's
directory (read-only) and drives the server's SCIM endpoint; the bridge is still needed to hand out keys.

```sh
export OPENPASSWORD_SERVER=https://vault.example.com OPENPASSWORD_GOOGLE_ADMIN=admin@example.com
opw provisioning google sync --key google-key.json --token scim-token.txt --group eng@example.com --dry-run
opw provisioning google sync --key google-key.json --token scim-token.txt --group eng@example.com --watch 15m
```

| Flag | |
| --- | --- |
| `--key <file\|opw://…>`, `--token <file\|opw://…>` | The Google service account's JSON key and the SCIM token; or `OPENPASSWORD_GOOGLE_KEY` and `OPENPASSWORD_SCIM_TOKEN` |
| `--admin <email>`, `--server <url>` | The Google administrator to read as, and the OpenPassword server; or `OPENPASSWORD_GOOGLE_ADMIN` and `OPENPASSWORD_SERVER` |
| `--group <email>` (repeatable), `--all-groups`, `--all-users` | Who to sync |
| `--max-suspend <percent>` | Stop without changing anything when more people than this would be suspended (default 20) |
| `--take-over <email>` (repeatable) | Manage someone another provider manages now |
| `--dry-run`, `--watch <1m–7d>` | Only show the changes; or keep running |

## AI agents: opw mcp serve and opw agent hook

`opw mcp serve` is a Model Context Protocol server for agents such as Claude Code and Cursor: names and `opw://`
references, never values (`--vault`, `--environment`, `--read-only`; `--allow-run` and `--allow-mount` are opt-in).
With `--allow-sign-in`, an agent that drives a browser can have OpenPassword sign it in to a website: the login is
filled into the tab through the browser's DevTools endpoint and the agent hears only whether it worked. With
`--allow-password-change`, it can ask OpenPassword to change a login's password on its website, in a sandbox browser
the agent can't reach (you approve each one; see [docs/password-changer.md](../../docs/password-changer.md)).
`opw agent hook` is the hook that keeps those agents from reading `.env` files or printing secrets. Setup, the
plugin and what this does not protect against: **[docs/ai-agents.md](../../docs/ai-agents.md)**.

## Command reference

Every command has `--help`. Global flags: `--account`, `--format human|json`, `--offline`, `--no-color`.

### Accounts

| Command | |
| --- | --- |
| `opw signin` | Sign in (`--setup-code[=code]`, `--server`, `--email`, `--shorthand`, `--keychain`, `--raw`, `--shell`, `--idle-timeout`, `--force`) |
| `opw signout` | End the session and delete the offline copy (`--all`, `--forget`) |
| `opw whoami` | Account, user, session expiry, online/offline |
| `opw account list` | Accounts on this computer and their status (signed in, locked, expired…) |
| `opw account add` | Add another account (same flags as `signin`) |
| `opw account forget [<account>] [--all]` | Remove an account and everything about it from this computer |

### Vaults

| Command | |
| --- | --- |
| `opw vault list [--permission view\|edit\|manage]` | |
| `opw vault get <vault>` | |
| `opw vault create <name> [--description] [--icon] [--color]` | Creates a shared vault (keys made on this computer) |
| `opw vault edit <vault> [--name] [--description] [--icon] [--color] [--[no-]travel-safe]` | |
| `opw vault delete <vault>` | Deletes the vault and its items |
| `opw vault user list <vault>` | People with access |
| `opw vault user grant <vault> --user <email> [--permission view\|edit\|manage]` | Wraps the vault key to their public key (works for service accounts too) |
| `opw vault user revoke <vault> --user <email>` | |
| `opw vault group list\|grant\|revoke <vault> [--group <name>] [--permission …]` | Group access |

Vaults and items are named by name (case-insensitive) or id; ambiguous names are an error listing the ids.

### People and groups

The People, Invitations and Groups pages of the admin console. They need an owner or administrator (a member gets
"Administrator access required", exit 6; service accounts are refused), and the server applies the same rules as
in the web app: only owners change, invite or remove owners, an account keeps at least one, guests stay guests.
People are named by email address, id or name; groups by name or id.

| Command | |
| --- | --- |
| `opw user list [--state active\|invited\|suspended\|recovery] [--role …]` | |
| `opw user get <user>` | Role, state, groups, vault access, public key fingerprint |
| `opw user invite <email> [--role member\|admin\|guest\|owner]` | Prints the one-time sign-up link on stdout |
| `opw user invitation list [--accepted\|--all]`, `opw user invitation revoke <email\|id>` | |
| `opw user confirm <user>…` or `--all` | Shares the Everyone vaults you manage and the Team Members key; new owners and administrators also get the recovery and group keys |
| `opw user suspend <user>`, `opw user reactivate <user>` | |
| `opw user remove <user> [--yes]` | Deletes their Personal vault for good; asks first (scripts need `--yes`) |
| `opw user set-role <user> <role> [--yes]` | Promoting shares the recovery key and every group key you hold; running it again shares what's still missing |
| `opw group list`, `opw group get <group>` | `get` shows who can't open the group's vaults for lack of its key |
| `opw group create <name> [--description] [--member <email>]…` | The group's keys are made on this computer |
| `opw group rename <group> <name>`, `opw group edit <group> [--name] [--description]` | Built-in groups keep their names |
| `opw group delete <group>` | |
| `opw group user list <group>` | |
| `opw group user add <group> --user <email>…` | Wraps the group key to them; naming a member who is missing the key shares it |
| `opw group user remove <group> --user <email>…` | |

```sh
opw user invite alice@example.com           # send them the link
opw user confirm alice@example.com          # after they've created their account
opw group create Engineering --member alice@example.com
opw vault group grant Production --group Engineering --permission edit
```

Keys are wrapped on this computer for the recipient's public key, which comes from the server. As with vault
grants, the CLI remembers each key it has used: if one changes, nothing is shared (nor is the person promoted)
until you confirm it at the prompt or pass `--accept-changed-key`. Compare fingerprints (`opw user get`) over a
channel the server doesn't control.

Account recovery, two-factor resets, Travel Mode, approving single sign-on devices and "Set up vault access" for
a group that has no keys yet are done in the web app.

### Items

| Command | |
| --- | --- |
| `opw item list` | `--templates` lists item templates instead; `--vault`, `--categories login,password`, `--tags Work` (nested tags included), `--favorite`, `--include-archive`, `--include-deleted`, `--search <text>`, `--query <search>` (the apps' search, with filters such as `=passkey`, `=otp`, `=location`, `=tag:Work`, `=vault:Personal`) |
| `opw item get <item>` | `--reveal` shows concealed values; `--fields username,password` / `label=…,type=…,id=…,Section.label`; `--otp` prints the current code |
| `opw item create [assignments…]` | `--category`, `--title`, `--vault`, `--url` (repeatable), `--tags`, `--[no-]favorite`, `--notes`, `--generate-password[=recipe]`, `--sign-in-with provider[:account]` and `--sign-in-with-item <item>` (repeatable), `--template file\|-`, `--template-item <name\|id>`, `--ssh-generate-key`, `--dry-run` |
| `opw item edit <item> [assignments…]` | Same flags, plus `--remove-sign-in-with provider[:account]`; the previous version goes into the item's history |
| `opw item delete <item>` | To Recently Deleted; `--archive`; `--permanent` (with its files) |
| `opw item restore <item>` | Un-archive / un-delete |
| `opw item move <item> --destination-vault <vault> [--copy]` | Attachments are re-encrypted for the destination vault; moving keeps the item id |
| `opw item share <item>` | Share link: `--expires-in 1d`, `--view-once`, `--emails a@x,b@y`; `--list [--reveal]`, `--history` (the last 20, also expired, used and revoked), `--revoke <id\|all>` |
| `opw item change-password <item>` | Changes the password on the login's website in a browser and saves the new one (pending until the site confirms): `--url`, `--model gemini\|anthropic\|openai:<model>`, `--model-url`, `--cdp-endpoint`, `--browser`, `--recipe`, `--yes`; `--use-pending` / `--discard-pending` settle an unconfirmed change. See [docs/password-changer.md](../../docs/password-changer.md) |
| `opw item template list` | The 22 categories and their fields |
| `opw item template get <category> [-o file]` | A JSON template to fill in for `item create --template` |

`item get` hides concealed fields (passwords, card numbers, SSH private keys, OTP secrets) unless `--reveal`;
with `--fields` a concealed field without `--reveal` is an error rather than a placeholder (so scripts never
mistake a placeholder for a password). One-time password fields show the current code. **Passkeys** saved by the
browser extension or apps appear in `item get` (relying party, user name, created) and `item list`; their private
keys are never printed, in any format, and edits leave them untouched.

Share links work like the web app's: the item snapshot (without attachments, linked items or passkeys) is
encrypted with a key that only exists in the link's `#fragment`; the account's sharing policy (allowed, max days)
applies.

**Sign in with …** (social login): many sites are used through another account — Google, Apple, Microsoft,
GitHub… — instead of a password. Record that with `--sign-in-with google` or `--sign-in-with "google:me@gmail.com"`
(repeat for several; known providers: google, apple, microsoft, facebook, github, x, linkedin, amazon, gitlab,
discord, slack, yahoo, twitch — other names are kept as custom providers). When your item for that provider account
(e.g. your Google login) is in your vaults, it's linked automatically if it's unambiguous; otherwise the CLI
suggests candidates, and `--sign-in-with-item "<item>"` links one explicitly (the provider comes from the item's
website). `item get` shows a **Sign in with** section, `item list` shows "sign in with Google" in its details, the
JSON has `signInWith: [{ provider: { id, name }, account, item: { id, title } }]`, and
`opw read opw://Vault/Item/sign in with` prints `google:me@gmail.com`. Items are stored exactly as the apps store them
(a `reference` field labelled "sign in with" with `signIn: { provider, account }` — `@openpassword/core` social-login).

### Documents

| Command | |
| --- | --- |
| `opw document list [--vault] [--include-archive] [--all]` | Document items; `--all` also lists attachments on other items |
| `opw document get <item> [-o file] [--file-name name] [--file-mode 0600] [--force]` | Downloads and decrypts; to stdout unless `-o` (binary files need `-o` or a pipe) |
| `opw document create <file\|-> [--title] [--vault] [--tags] [--file-name]` | Encrypts with the vault key, uploads (max 50 MB) |
| `opw document edit <item> <file>` | Replaces the file (the old one stays reachable from the item's history) |
| `opw document delete <item> [--archive\|--permanent]` | |

Attach files to any item with a `file` assignment: `opw item edit Server 'Certs.server.pem[file]=./server.pem'`.

### Secrets in scripts

| Command | |
| --- | --- |
| `opw read <reference> [-o file] [-n] [--file-mode] [--force]` | Prints one secret (file fields print the file) |
| `opw inject [-i template] [-o file] [--file-mode] [--force] [--strict\|--no-warning]` | Replaces every `{{ opw://… }}` in a template |
| `opw run [--environment name]… [--vault] [--env-file .env]… [--no-masking] -- <command>` | Runs a command with an environment's variables, and references in its environment resolved |

`--environment` loads the variables of an [environment](#environments); later ones win: the current environment, then
each `--environment`, then each `--env-file`. `run` resolves environment variables (from the current environment and any `--env-file`) whose value is a
reference (`DB_PASSWORD=opw://Prod/db/password`) or contains `{{ opw://… }}` templates. Only the child process sees
the secrets. Its stdout/stderr are piped through a masker that replaces secret values with
`<concealed by OpenPassword>` (best effort: values shorter than 3 characters aren't masked, and a secret that is
printed in two pieces more than ~150 ms apart can slip through); `--no-masking` passes output through untouched
(and keeps the child's terminal). The exit code is the child's (127 when the command isn't found).

`inject` puts values in as they are. When one could change the structure of the output (a quote or a line break in a
JSON or YAML file, say), it prints a warning that names the reference, never the value. `--strict` stops with an error
instead, and `--no-warning` or `OPENPASSWORD_INJECT_NO_WARNING=1` turns the warning off.

Output files from `read`, `inject` and `document get` are created with mode 0600 (`--file-mode` to change it) and
aren't overwritten without `--force`.

### Environments

Named variables for programs, kept encrypted in a vault: **[docs/environments.md](../../docs/environments.md)**.
`opw env` is short for `opw environment`; all take `--vault`.

| Command | |
| --- | --- |
| `opw environment list` | |
| `opw environment get <env> [--reveal]` | Secret values are hidden without `--reveal`; `--format human\|json\|dotenv` |
| `opw environment create <name> [KEY=value…]` | `--plain`, `--notes` |
| `opw environment set <env> KEY=value… ` | A bare `KEY` reads the value from stdin or a hidden prompt; `--plain` / `--secret` |
| `opw environment unset <env> KEY…` | |
| `opw environment rename <env> <new name>`, `delete <env>` | `delete`: to Recently Deleted; `--permanent`, `--archive` |
| `opw environment secret list <env>`, `secret get <env> KEY` | One variable at a time; `get` prints the value. `--format human\|json\|dotenv` |
| `opw environment secret create <env> KEY[=value]` | Fails if the variable exists; `--plain` |
| `opw environment secret edit <env> KEY[=value]` | `--name <new name>`, `--plain` / `--secret`; add `--value` to ask for a new value as well |
| `opw environment secret delete <env> KEY…` | |
| `opw environment import <env> <file\|->` | From a `.env` file; creates the environment if needed; `--replace`, `--plain` |
| `opw environment export <env>` | `--format dotenv\|json`, `-o file` (0600), `--force` |
| `opw environment mount <env> <path>` | A `.env` served through a named pipe, never written to disk (macOS, Linux) |
| `opw environment push <env> --to aws-secrets-manager --secret-id <id>` | Through your `aws` CLI; `--region`, `--profile`, `--create` |

### Utilities

| Command | |
| --- | --- |
| `opw generate` | `--recipe`, `--length`, `--words`, `--memorable`, `--pin`, `--[no-]digits`, `--[no-]symbols`, `--separator`, `--[no-]capitalize`, `--syllables`, `--count` |
| `opw totp <item>` | Current one-time password |
| `opw watchtower [--vault] [--only weak,reused,…] [--breaches]` | Weak, reused, `http://`, missing-2FA and expiring items, checked on this computer; `--breaches` downloads the server's (public) breach list |
| `opw sync [--full]` | Sync now and refresh the offline copy |
| `opw completion bash\|zsh\|fish` | Shell completion |
| `opw --version`, `opw version` | |

## Secret references

```
opw://<vault>/<item>/[<section>/]<field>[?attribute=<attribute> or ?ssh-format=<format>]
```

- **vault, item** — name (case-insensitive) or id. Use ids when names are ambiguous.
- **section, field** — label or id. Without a section, the primary section is searched first, then the others.
  Also: `username`, `password` (the sign-in fields), `notesPlain`, `title`, `website` / `url`.
- **attribute** — `value` (default), `otp` / `totp` (the current code), `type`, `id`, `label`,
  `public-key` / `fingerprint` (SSH keys).
- **ssh-format** — SSH private keys only: `openssh` or `pkcs8`, whatever format the key was saved in. Keys with a
  passphrase can't be converted.
- Percent-encode `/`, `?` and `%` inside names (`%2F`). In `inject` and `run`, `$VAR` and `${VAR}` come from the
  environment: `{{ opw://$APP_ENV/database/password }}`.

`opw item get <item> --format json` lists each field's `reference`.

```sh
opw read opw://Personal/GitHub/password
opw read "opw://Personal/GitHub/one-time password?attribute=otp"
opw read "opw://Work/Deploy key/private key?ssh-format=openssh" -o id_deploy
opw read opw://Engineering/Prod DB/Server/port
opw read opw://Personal/tls/certificate -o cert.pem      # a file field
echo 'password: {{ opw://Personal/db/password }}' | opw inject
```

## Creating and editing items

Every one of the 22 categories (`opw item template list`) and every field type can be created and edited.

**Assignments** — `[<section>.]<field>[[<type>]]=<value>`:

```sh
opw item create --category login --title GitHub --url https://github.com \
  username=alice 'one-time password[otp]=otpauth://totp/GitHub:alice?secret=…' \
  'Security.recovery codes[multiline]=…' --generate-password=random,24

opw item create --category database --title "Prod DB" --vault Engineering \
  server=db.internal port=5432 'database[text]=app' username=app --generate-password
opw item create --category ssh-key --title deploy --ssh-generate-key
opw item create --category secure-note --title "Office" 'notesPlain=Door code is in the safe'

opw item edit GitHub username=alice2 'Security.recovery codes[delete]' --tags Work,Dev
opw item edit GitHub --generate-password=memorable,5
```

- Fields of the category's template are matched by label (`username`, `password`, `expiry date`, …); other labels
  create new fields; a new section is created when needed.
- Types: `text`, `password` (concealed), `email`, `url`, `phone`, `date` (YYYY-MM-DD), `monthYear` (YYYY-MM or
  MM/YYYY), `otp` (otpauth URI or base32 secret), `address` ("street, city, state, zip, country"), `menu` (checked
  against the field's options), `multiline`, `sshKey`, `creditCardNumber`, `creditCardType`, `reference` (another
  item's name or id), `file` (a path to encrypt and attach), `delete`.
- `notesPlain=…` sets the notes. Escape `.`, `=`, `[`, `]` and `\` in names with a backslash: `'e\.g\. field=x'`.
- Passkeys can't be created, changed or deleted from the CLI.

> Values on the command line can end up in your shell history and in process listings. For secrets, prefer
> `--generate-password`, or a JSON template on stdin.

**JSON templates** — `opw item template get <category>` prints a template; fill it in and pass it to
`--template <file>` or `--template -` (stdin). The output of `opw item get --format json` works as a template too
(hidden values, attachments and passkeys are skipped).

```sh
opw item template get credit-card > card.json   # edit card.json…
opw item create --template card.json --vault Personal
printf '%s' '{"category":"api-credential","title":"Stripe","fields":[{"label":"credential","type":"concealed","value":"sk_live_…"}]}' \
  | opw item create --template -
```

**Item templates** are items saved in the apps as a starting point for others. They stay out of lists, searches and
credential pickers. `opw item list --templates` shows them, and `--template-item` starts from one; assignments and
flags come on top. Values you may not view in that vault are left empty.

```sh
opw item list --templates
opw item create --template-item "New server" --title web-3 --vault Engineering 'server=web-3.internal'
```

The JSON for `--template`:

```json
{
  "title": "", "category": "LOGIN", "vault": "", "favorite": false, "tags": [], "notes": "",
  "urls": [""],
  "fields": [
    { "section": null, "label": "username", "type": "text", "value": "", "purpose": "USERNAME" },
    { "section": null, "label": "password", "type": "concealed", "value": "", "purpose": "PASSWORD" },
    { "section": "Server", "label": "port", "type": "text", "value": "5432" }
  ]
}
```

(`sections: [{ "title": "Server", "fields": [ … ] }]` is accepted as well.) Login templates have
`"signInWith": []`: entries are `"google"`, `"google:me@gmail.com"` or `{ "provider": "google", "account": "…",
"item": "<provider account item name or id>" }`.

## Password recipes

Used by `--generate-password=<recipe>` and `opw generate --recipe <recipe>`; the same generator as the apps.

| Recipe | |
| --- | --- |
| `random,20` (default) | letters, digits and symbols |
| `letters,digits,32` | only the listed classes (letters always) |
| `random,16,no-symbols` | turn a class off (`no-digits` too) |
| `memorable,5` | five words, one capitalized |
| `memorable,4,space,lowercase` | separators: `hyphen`, `space`, `period`, `comma`, `underscore`, `separator=digits`, `separator=digits-symbols`; `syllables` for made-up words |
| `pin,6` | digits |

## Output, JSON and exit codes

Results go to **stdout**; prompts, progress, warnings and errors go to **stderr**. `--format json` (or
`OPENPASSWORD_FORMAT=json`) prints JSON for every command; errors are then `{"error":{"message":…,"hint":…}}` on stderr.
Item JSON contains `id`, `title`, `category`, `vault {id,name}`, `state`, `favorite`, `tags`, `urls`,
`sections`, `fields` (each with `id`, `section`, `label`, `type`, `value` — `null` for concealed values without
`--reveal` — `reference`, and `totp`, `address`, `file`, `ref`, `ssh`, `passkey` where they apply), `notes`,
`files` and `passkeys`.

| Exit code | Meaning |
| --- | --- |
| 0 | success |
| 1 | other error |
| 2 | usage: unknown command or flag, missing argument, invalid value, concealed field without `--reveal` |
| 3 | authentication: not signed in, session expired/ended, wrong password or two-factor code |
| 4 | not found (vault, item, field, file) or ambiguous name |
| 5 | the server can't be reached and the command needs it — nothing was saved |
| 6 | conflict or not allowed (view-only vault, policy, item changed elsewhere and couldn't be merged) |
| 130 | canceled at a prompt |
| *n* | `opw run`: the child's exit code (127: command not found) |

## Environment variables

| Variable | |
| --- | --- |
| `OPENPASSWORD_SESSION_<shorthand>` | Session secret printed by `opw signin` |
| `OPENPASSWORD_SERVICE_ACCOUNT_TOKEN` | Service account token (`opw_sa_…`) |
| `OPENPASSWORD_ACCOUNT` | Default account |
| `OPENPASSWORD_FORMAT` | `human` or `json` |
| `OPENPASSWORD_PASSWORD`, `OPENPASSWORD_MFA_CODE`, `OPENPASSWORD_SECRET_KEY`, `OPENPASSWORD_SETUP_CODE` | Non-interactive sign-in (prefer piping answers on stdin) |
| `OPENPASSWORD_IDLE_TIMEOUT` | Default `--idle-timeout` |
| `OPENPASSWORD_CONFIG_DIR` | Config directory (default `~/.config/opw`, `$XDG_CONFIG_HOME/opw`, `%APPDATA%\OpenPassword\cli`) |
| `OPENPASSWORD_KEYCHAIN=0` | Don't use the OS keychain |
| `OPENPASSWORD_SERVICE_ACCOUNT_CACHE=0` | Don't cache service account sessions |
| `OPENPASSWORD_TIMEOUT_MS` | How long to wait for the server's response headers (default 15000) |
| `OPENPASSWORD_MODEL`, `OPENPASSWORD_MODEL_URL` | Default `--model` and `--model-url` of `item change-password` |
| `GEMINI_API_KEY` (or `GOOGLE_API_KEY`), `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` | Keys for `item change-password --model`; a value can be an `opw://` reference |
| `OPENPASSWORD_BROWSER` | The browser `item change-password` starts |
| `OPENPASSWORD_INJECT_NO_WARNING=1` | `inject`: no warning about values that could change the output's structure |
| `OPENPASSWORD_SERVER` | Server for `provisioning google sync` and `scim-bridge` |
| `OPENPASSWORD_GOOGLE_KEY`, `OPENPASSWORD_SCIM_TOKEN` | `provisioning google sync`: the Google key and the SCIM token, each as a file, an `opw://` reference or the value itself |
| `OPENPASSWORD_GOOGLE_ADMIN` | Default `--admin` of `provisioning google sync` |
| `NO_COLOR` | No colors |

## Files on disk

All in the config directory (created 0700; files 0600, written atomically):

| File | Contents |
| --- | --- |
| `config.json` | Known accounts: server, email, user and account ids/names, shorthand, KDF salt and iterations, the encrypted keyset (as the server stores it); the Secret Key only when there's no OS keychain |
| `sessions/<user>.json` | The session: AES-GCM ciphertext under the session secret, plus the server token encrypted with the account key; timestamps |
| `offline/<user>.json` | Offline copy: ciphertext only, as on the server |
| `sa-cache/<hash>.json` | Service account session cache, encrypted with a key derived from the token |
| `plugins.d/<id>.json` | Your own shell plugin definitions (no secrets) |

Decrypted values only touch disk when you ask for it (`-o` files, `document get`). `item change-password` keeps no
browser profile here: its sandbox browser gets a new one in the system's temporary directory and deletes it
afterwards (unless you name one with `--browser-profile`).

## Building and testing

```sh
npm run build -w @openpassword/cli          # dist/opw.mjs (esbuild, Node 20+)
npm run build:bin -w @openpassword/cli      # dist/bin/opw-{darwin-arm64,darwin-x64,linux-x64,linux-arm64,windows-x64}[.exe] + SHA256SUMS
node apps/cli/scripts/build-binaries.mjs darwin-arm64     # just one target
npm run typecheck -w @openpassword/cli
npm test -w @openpassword/cli               # unit tests (node:test): argument parsing, references, inject, assignments, recipes, .env, masking, sessions, plugins
```

The binaries are built with `bun build --compile` (bun must be installed; it downloads each target's runtime the
first time) from the Node bundle, so both behave the same. Each is ~85–115 MB.

End-to-end test against a running server (it creates accounts, so use a test server). The server's data
directory is needed to read sign-up codes from its outbox:

```sh
cd apps/web && PORT=3410 OPENPASSWORD_DATA_DIR=/tmp/opw-test-data npm start &
node --experimental-strip-types --no-warnings apps/cli/test/e2e.ts \
  --server http://127.0.0.1:3410 --data /tmp/opw-test-data [--cli "node apps/cli/dist/opw.mjs" | --cli apps/cli/dist/bin/opw-darwin-arm64] [--keychain]
```

It drives the real CLI through a local proxy (stopping it simulates being offline) and covers sign-in with
two-factor, setup codes and recovery codes, every command group, every category and field type, passkeys,
"sign in with", shell plugins (with fake `gh`/`aws`/`psql`/`stripe` executables), `opw connect`, offline reads, idle
expiry, several accounts, service accounts and signing out. `--keychain` adds a step that uses the real
OS keychain and removes what it adds.

`apps/cli/test/admin.e2e.ts` (same `--server`, `--data`, `--cli`) covers `opw user`, `opw group` and your own
plugins. It checks what the CLI wrote by opening vaults as members do, and by running the web admin console's own
key code on the CLI's groups (and the CLI on the web's).

`apps/cli/test/environments.e2e.ts` (same `--server`, `--data`, `--cli`) covers environments: the commands, `run`,
mounting, pushing (with a fake `aws`), `opw connect` and the SDK's environments, share links and vault management,
`inject` warnings and item templates.

`apps/cli/test/provisioning.e2e.ts` (same `--server`, `--data`, `--cli`) runs `opw provisioning google sync` and
`opw scim-bridge` against the server and a fake Google directory (`test/google-mock.ts`). Unit tests:
`test/provisioning.test.ts`.

`apps/cli/test/signin.e2e.ts` (same `--server`, `--data`, `--cli`) covers `opw mcp serve --allow-sign-in`: it starts
Playwright's Chromium with remote debugging (`npx playwright install chromium`) and a mock website (one-step,
two-step with a one-time code, a sign-in that moves to another host), approves through both MCP eras, and checks
that nothing the server writes contains a password or code.

`apps/cli/test/changepw.e2e.ts` (same `--server`, `--data`, `--cli`) covers `opw item change-password` and the
`change_website_password` MCP tool with mock sites (`test/changepw-site.ts`: a well-known URL and a sign-in, a
settings page only a model finds, a site that refuses short passwords, a CAPTCHA and a second factor, a change
interrupted before it is confirmed) and a fake model behind an OpenAI-compatible endpoint; it checks the vault
against each site and that nothing secret reached the model. Unit tests: `test/changepw.test.ts`.

## The JavaScript SDK

`@openpassword/sdk` (`packages/sdk`) is the same functionality as a library — and the CLI uses its shared pieces (secret
references, item lookups, field assignments and templates, "sign in with", recipes, the session format), so both
resolve references and build items identically. See `packages/sdk/README.md`. A script can reuse the CLI's
session: `createClient({ cliSession: true })` after `eval $(opw signin)`.

## Security notes

- The password is only typed at a prompt (hidden), piped on stdin, or taken from `OPENPASSWORD_PASSWORD`; never an
  argument. Error messages never include secret values or references' resolved values.
- Everything the server gets is what the web app sends: SRP proofs, ciphertext, wrapped keys.
- Nothing that can decrypt your data is stored in plaintext: the session needs a secret that lives only in your
  shell (or keychain); the offline copy and caches are ciphertext.
- Items you `--reveal`, `read` or `inject` are printed or written in plaintext — that's the point; mind your
  terminal scrollback, CI logs and output file permissions.
- Field assignments on the command line are visible in shell history and process listings; use templates on stdin
  or `--generate-password` for secrets.
- `opw run` masking is a convenience, not a guarantee.
