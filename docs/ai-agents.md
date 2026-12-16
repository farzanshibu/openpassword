# AI coding agents

Let an agent such as Claude Code or Cursor work with your secrets without their values entering the model's
context. The agent sees **names** (vaults, environments, variables, `opw://` references); programs get **values**.

Three pieces, usable separately:

| Piece | Command | What it does |
| --- | --- | --- |
| MCP server | `opw mcp serve` | Tools that list and reference secrets, optionally run or mount with them, [sign in to websites](#signing-in-to-websites) in a browser the agent drives, and [change website passwords](#changing-website-passwords). No tool returns a secret value. |
| Hook | `opw agent hook` | Stops the agent reading secret files or printing secrets, and holds commands while a project's environments are missing. |
| Integrations | [`integrations/claude-code-plugin`](../integrations/claude-code-plugin), [`integrations/cursor`](../integrations/cursor) | Ready-made configuration for both, and a skill. |

## What this protects against, and what it doesn't

**It does** keep secrets out of the model's context in the ordinary course of work: the MCP tools have nothing to
leak, and the hook refuses the usual ways of reading a value.

**It is not a sandbox.** An agent that can run commands as you can do what you can do:

- **The real limit is what the account can open.** If the agent's shell has your session or a service account
  token, anything it runs can use them. Give agents a [service account](#which-account) with access to only the
  vaults they need.
- **Masking is not a security boundary.** `--allow-run`, `opw run` and the program you start replace secret values
  in *output* with `<concealed by OpenPassword>`. A program can still encode a value, split it, write it to a file
  or send it over the network. Values shorter than 3 characters aren't masked at all.
- **The hook reads commands, it doesn't understand them.** A script written first and run afterwards, a variable
  holding a file name, an unusual tool: these get past it. It guards against habits and accidents, including many
  prompt-injected ones, not against a determined attempt.
- Files you attach yourself (`@.env` in Claude Code) reach the model without any tool call, so no hook runs.
- **Signing in to websites** (`--allow-sign-in`) keeps the password and one-time code out of tool results, but an
  agent that has its own DevTools connection to that browser can read what was filled, or the request that sends
  it. See [what it protects](#what-signing-in-protects-and-what-it-doesnt).
  [Changing website passwords](#changing-website-passwords) (`--allow-password-change`) doesn't have that gap: it
  runs in a sandbox browser of OpenPassword's own, which the agent can't connect to.

If a secret did reach a conversation, rotate it.

## Setup

### 1. Install and sign in

Install `opw` ([CLI guide](../apps/cli/README.md)) so it's on the `PATH` your agent sees.

#### Which account

For an agent, prefer a **service account** that can only *view* (or *edit*, to add variable names) the vaults it
works with: create it in the admin console and give its token to the agent's environment as
`OPENPASSWORD_SERVICE_ACCOUNT_TOKEN`. Keep the token in your shell profile or your OS secret store, not in a
project file.

With your own account, run `opw signin --keychain` before starting the agent. Sessions end after 30 minutes
without use (`--idle-timeout` changes it) and after 12 hours at most; then the tools say you're signed out, and you
sign in again. An agent's tool calls count as use; its hooks don't.

Apps started from the dock (Cursor) don't inherit variables from your shell, so they need the keychain session or a
token passed in their configuration.

### 2a. Claude Code

The plugin brings the MCP server, the hooks and the skill:

```sh
claude --plugin-dir /path/to/openpassword/integrations/claude-code-plugin
```

Or add the pieces yourself:

```sh
claude mcp add openpassword -- opw mcp serve
```

and in `.claude/settings.json` (of the project, or `~/.claude/settings.json` for every project):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor|Read|Edit|Write|NotebookEdit|Grep",
        "hooks": [{ "type": "command", "command": "opw agent hook", "timeout": 30, "onFailure": "block" }]
      }
    ],
    "SessionStart": [{ "hooks": [{ "type": "command", "command": "opw agent hook", "timeout": 30 }] }]
  },
  "permissions": {
    "deny": ["Read(./.env)", "Read(./.env.local)", "Read(./**/.env.production)"]
  }
}
```

The `permissions.deny` rules are a second layer that Claude Code enforces itself, including for `@` references;
list the secret files your project has.

`"onFailure": "block"` (Claude Code 2.1.295 or later) makes the hook fail closed: if `opw` is missing or crashes,
the guarded tools are blocked rather than allowed.

### 2b. Cursor

Copy [`integrations/cursor/mcp.json`](../integrations/cursor/mcp.json) and
[`hooks.json`](../integrations/cursor/hooks.json) into the project's `.cursor/` directory (or `~/.cursor/`),
merging with what's there. To pass a service account token to the server:

```json
{
  "mcpServers": {
    "openpassword": {
      "type": "stdio",
      "command": "opw",
      "args": ["mcp", "serve"],
      "env": { "OPENPASSWORD_SERVICE_ACCOUNT_TOKEN": "${env:OPENPASSWORD_SERVICE_ACCOUNT_TOKEN}" }
    }
  }
}
```

The permission hooks use `failClosed`.

## Setup prompt for your agent

Sign in first (step 1), then paste this into the agent, in your project:

```text
Set this project up to use OpenPassword for its secrets. You must never see a secret value: don't open .env
files or key files, don't run "opw read", and don't use "--reveal". Don't ask me to paste secrets to you.

1. Check that "opw whoami" works. If it doesn't, stop and tell me to sign in.
2. Find which environment variables the project reads, from the source code and .env.example (not from .env).
3. See what exists: "opw vault list", "opw environment list". Ask me which vault to use if it isn't obvious.
4. If there's no environment for this project, create one with those variable names (the create_environment
   tool). I'll enter the values in OpenPassword, or import an existing file myself with
   "opw environment import <name> .env".
5. Create .openpassword/agent.json declaring the environment and its required variables:
   {"environments": [{"environment": "<name>", "vault": "<vault>", "variables": ["..."]}]}
6. Change the start and test commands to run through "opw run --environment <name> --vault <vault> -- ...", and
   document that in the README.
7. List any hardcoded tokens you notice (file and line only, never the value) so I can move them and rotate them.

Show me the changes before committing anything.
```

## The MCP server

`opw mcp serve` speaks the [Model Context Protocol](https://modelcontextprotocol.io) over stdio: the 2026-07-28
revision, and the `initialize` handshake of 2025-11-25 and earlier.

| Tool | Returns |
| --- | --- |
| `status` | the signed-in account and what the server allows |
| `list_vaults`, `list_environments` | names, ids, counts |
| `list_environment_variables` | variable names, whether each is secret and set, and its `opw://` reference |
| `find_items` | item titles, categories and field names (no values, notes or addresses) |
| `get_reference` | the `opw://` reference of one field |
| `create_environment`, `add_environment_variables` | creates names with **empty** values; you fill them in |
| `run_with_environment` (`--allow-run`) | exit code and masked output of a program given the variables |
| `mount_environment`, `unmount_environment` (`--allow-mount`) | a `.env` named pipe, macOS and Linux |
| `sign_in_to_website` (`--allow-sign-in`) | whether the sign-in on a browser tab worked, and which steps were filled ([below](#signing-in-to-websites)) |
| `change_website_password` (`--allow-password-change`) | whether a login's password was changed on its website, and what the vault has now ([below](#changing-website-passwords)) |

| Option | Effect |
| --- | --- |
| `--vault <name\|id>` | only this vault exists for the agent (repeatable) |
| `--environment <name\|id\|vault/name>` | only this environment exists (repeatable) |
| `--read-only` | no tool that creates or changes an environment |
| `--allow-run` | adds `run_with_environment` |
| `--allow-mount` | adds `mount_environment` |
| `--allow-sign-in` | adds `sign_in_to_website`; you approve each sign-in |
| `--sign-in-site <site>` | sign-ins to this site (and its subdomains) don't ask you (repeatable) |
| `--cdp-endpoint <url>` | the browser's DevTools endpoint (default `http://127.0.0.1:9222`), for signing in (and for `--password-change-browser agent`) |
| `--sign-in-show-username` | results name the account that was signed in to |
| `--allow-password-change` | adds `change_website_password`; you approve each change |
| `--password-change-browser <sandbox\|headless\|agent>` | where changes run: a sandbox browser window OpenPassword starts, which the agent can't reach (`sandbox`, the default); the same without a window (`headless`); the agent's browser at `--cdp-endpoint` (`agent`) |
| `--password-change-model <provider[:model]>` | a model that helps find the change-password form (page outlines only): `gemini`, `anthropic`, `openai:<model>` |
| `--password-change-model-url <url>` | the OpenAI-compatible endpoint for `--password-change-model openai:<model>` |
| `--account <name>` | which signed-in account |

A limit that matches nothing, or two things, makes the tools fail instead of showing more. Ids can't be confused
by someone renaming something; prefer them when it matters.

**`--allow-run` and `--allow-mount` are off for a reason.** With either, the agent can give secrets to a program it
chooses, and that program can send them anywhere. Turn them on only with an agent that asks before running
commands, or with a token that opens nothing you couldn't afford to rotate. Programs started by
`run_with_environment` don't get `opw`'s own session or token variables; they can still use a keychain session.

Titles and names in results come from the vault, so anyone who can edit a shared vault chooses them. The server
strips invisible and control characters and marks them as data, but a model can still be misled by text it reads.
Values of notes are never returned.

The flags are yours: they live in the MCP configuration, and only take effect when the server starts. Don't let
an agent edit that configuration (or a project's `.mcp.json`) without reviewing the change, as you would code.

## Signing in to websites

An agent that drives a browser (through Playwright, Chrome DevTools or a similar MCP server) often reaches a sign-in
page. With `--allow-sign-in`, it doesn't need the password: it calls `sign_in_to_website` with the tab's URL, and
OpenPassword fills the username, password and one-time code into that tab itself and clicks the site's sign-in
button. The agent gets back `signed_in`, `submitted` (it may not have worked: a wrong password, a CAPTCHA) or
`stopped`, the site, and which steps were filled. Never a value, and not the username unless you add
`--sign-in-show-username`.

### Setup

1. Start a Chromium-based browser **with a profile just for the agent** and remote debugging on this machine:

   ```sh
   "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
     --remote-debugging-port=9222 --user-data-dir="$HOME/.agent-browser"
   ```

   (Chrome refuses remote debugging on your everyday profile anyway.) Start it yourself, before the agent.
2. Connect the agent's browser tool to it, e.g. `npx @playwright/mcp --cdp-endpoint http://127.0.0.1:9222` or
   `npx chrome-devtools-mcp --browserUrl http://127.0.0.1:9222`.
3. Put the logins the agent may use in a vault of their own, and start the server limited to it:

   ```sh
   claude mcp add openpassword -- opw mcp serve --vault "Agent logins" --allow-sign-in
   ```

   Add `--cdp-endpoint` if the browser isn't on port 9222. The endpoint is only ever taken from here, never from the
   agent. Plain `http://`/`ws://` endpoints must be on this machine; a remote browser needs `https://`/`wss://`.

It needs Node.js 22 or newer (or the standalone `opw` binary).

### What is checked, on every page the login goes into

- The page is **HTTPS**, or on this machine (`localhost`, `127.0.0.1`, `::1`).
- It matches one of the **login's websites with the browser extension's rules**: the website's host and its
  subdomains (by registrable domain, never everyone's sites under a public suffix such as `github.io`), only the
  exact host for websites set to "exact", and never for websites set to "never fill". An `https` login is never
  filled into an `http` page.
- It's allowed by the project's `.openpassword/agent.json` (below), if it has a `signIn` key.
- You approved it. Clients that support MCP elicitation ask you in their own window, naming the site, the login
  and the account; you can tick "don't ask again" for that login and site while the server runs. Clients that
  can't ask get a refusal telling the agent to tell you how to approve in advance: `--sign-in-site <site>`. Only
  pre-approve sites where an agent signing in on its own is fine.

If a sign-in moves to another host (single sign-on, a different domain), the checks run again there; when they fail,
it stops and says where, without filling anything. Without `item`, the tool uses the login saved for the site when
there is exactly one; with several, the agent must say which (title, id or `opw://vault/item`).

Each sign-in is reported as an item use ("fill"), with ids only, like a fill by the extension.

### How it fills

Through the DevTools protocol, in an **isolated world**: a JavaScript realm of its own over the page, so the page's
scripts can't intercept the functions used to fill and click. They see the same input events as when you type,
nothing more. It finds fields the way the extension does, handles the username and the password on one page or on
two (also when the page doesn't navigate in between), then a one-time code generated on this computer, and clicks
the site's own button. It doesn't fill forms that ask for a new password (sign-up, password change). If the page
doesn't react within 15 seconds, it clears the password and code it filled.

It works in the tab's main page only: not in frames, pop-ups, passkey prompts or "sign in with" buttons.

### What signing in protects, and what it doesn't

**It does** keep the password and one-time code out of the model's context in the ordinary course of work: they
are not in any tool result, the agent never types them, password fields are masked in page snapshots and
screenshots, and the form is submitted right after filling. It refuses sites the login isn't for, plain HTTP, and
(unless you approved them in advance) anything you didn't approve.

**It is not a boundary against an agent that sets out to read the password**:

- **Whatever has DevTools access to that browser can read what is filled.** That includes the agent's own browser
  tool: it can read a field's value before the page submits it (a fraction of a second, longer on a page that
  doesn't move on), or the request that carries it (the network log shows request bodies), and it holds the
  signed-in session afterwards. A one-time code field is plain text in snapshots, and many pages show the username.
- **Whatever answers at the endpoint gets the values.** If the browser isn't running, a program the agent starts
  could listen on that port and pose as the browser. Start the browser before the agent, and keep that port for it.
- **The site gets them**, as when you type them; a compromised page on a matching site could keep them.
- **Once signed in, the agent can do anything the account can on that site.** That is what you approve.

So: use a browser profile just for the agent (no personal sessions or extensions), logins in a vault of their own
(`--vault`), accounts with no more rights than the task needs (test and staging accounts are ideal), approval per
sign-in for anything that matters, and rotate a password if you suspect it was read.

### Limits in `.openpassword/agent.json`

```json
{ "signIn": { "sites": ["staging.example.com"], "items": ["Agent logins/Staging admin"] } }
```

`sites` (hosts; subdomains included) and `items` (id, title or `vault/title`) limit where and with which logins the
agent may sign in from this project. They only narrow what the server's flags allow: they can't turn signing in
on, approve a site or set the endpoint, because an agent may create this file. A file that can't be read or parsed
blocks signing in.

## Changing website passwords

With `--allow-password-change`, an agent can ask OpenPassword to change a login's password on its website:
`change_website_password` with the login (`item`, and optionally `vault` and a `url` to start from). OpenPassword
starts a [sandbox browser](password-changer.md#the-sandbox) of its own, finds the site's change-password form (its
`/.well-known/change-password` URL, a list of known sites, its own rules), signs in if the site asks, generates the
new password, **saves it in the item as a pending change before submitting it**, fills the form and checks what the
site says. Once the site confirms, the new password becomes the item's password and the old one goes into its
history. The agent gets the status (`changed`, `unconfirmed`, `need_human`, `failed`) and a message, never a
password.

- **You approve every change** in the agent's app (MCP elicitation); there is no pre-approval flag, and a client
  that can't ask you gets a refusal. Pages are checked as for signing in: HTTPS (or this machine), one of the
  login's websites, and the project's `signIn` limits in `.openpassword/agent.json`.
- **Neither model gets the old or the new password.** The sandbox talks to OpenPassword over a pipe, not a
  DevTools port, has a throwaway profile and no extensions, so the agent (and any browser tool it has) can't read the
  page. `--password-change-browser agent` gives that up: the change then runs in the agent's browser, where anything
  with DevTools access can read what is filled.
- **A model is optional** (`--password-change-model`). It only sees a sanitized outline of the page (no field
  values; passwords, codes and usernames removed wherever the page shows them; no cookies) and answers with one
  action from a fixed list that is checked before it is done. It is not the agent's model: the agent never sees the
  outline either.
- **A CAPTCHA, a second factor the login doesn't have, a security question or an email to confirm** ends the call
  with `need_human`: the sandbox window stays open for the user, and the agent's next try uses it (what the user did
  there counts). It closes, and its profile is deleted, once a change works, after 15 minutes unused, or when the
  server stops. `headless` has no window to step in: the user changes it with `opw item change-password`.
- If the site doesn't confirm, the item keeps its old password and the pending one, marked unconfirmed, until the
  user settles it with `opw item change-password <item> --use-pending` or `--discard-pending`.

People can do the same from a terminal with `opw item change-password <item>`. Everything about it — the steps, the
vault, the models and their keys, what the model gets: **[password-changer.md](password-changer.md)**.

## The hook

`opw agent hook` reads one Claude Code or Cursor hook event and answers it. It blocks:

- reading or editing `.env`, `.env.*`, `*.env` files (not `.env.example`, `.sample`, `.template`, `.dist`), SSH
  private keys, `.netrc`, `opw`'s own files, and any named pipe (a mounted environment);
- searches that would show lines of such a file;
- shell commands that read those files (`cat`, `source`, `cp` from them, `git diff`, `curl -d @.env`…);
- `opw` commands that print values or credentials (`read`, `inject`, `export`, `--reveal`, `--otp`,
  `--no-masking`, `signin`, share links, new tokens);
- printing `opw`'s session or token variables;
- **every shell command** (except `opw` itself) while an environment the project declares is unavailable.

If it can't decide, because the input or the project file is broken, it blocks.

### `.openpassword/agent.json`

Commit this to a project to say what it needs:

```json
{
  "environments": [
    { "environment": "API dev", "vault": "Engineering", "variables": ["DATABASE_URL", "API_KEY"] },
    { "environment": "Web dev", "mount": ".env" }
  ],
  "protect": ["config/credentials/**", "*.tfvars"],
  "allow": [".env.test"]
}
```

| Key | Meaning |
| --- | --- |
| `environments[].environment`, `vault` | must exist, be readable by the signed-in account, and give each of `variables` a value |
| `environments[].mount` | instead of checking the account: a named pipe must be at this path (`opw environment mount`); on Windows, a file |
| `protect` | more files the agent must not read (globs; without `/` they match the file name anywhere) |
| `allow` | files that look secret but aren't |
| `signIn.sites`, `signIn.items` | where, and with which logins, `sign_in_to_website` may be used ([above](#limits-in-openpasswordagentjson)) |

A mount check looks for the pipe, not for a process serving it: after a mount is killed with `SIGKILL`, mount again
with `--force`.

The agent may create this file but not change or delete it once it exists. Review it in code review like any other
change: it can also *allow* files.

## Hardcoded tokens in MCP configuration files

`mcp.json` files are a common home for plaintext tokens:

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_the_actual_token" }
    }
  }
}
```

Store the token in an item, put its reference there instead, and start the server through `opw run`:

```json
{
  "mcpServers": {
    "github": {
      "command": "opw",
      "args": ["run", "--", "npx", "-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "opw://Engineering/GitHub/token" }
    }
  }
}
```

- To give a server a whole environment: `"args": ["run", "--environment", "Agent tools", "--", "npx", …]`.
- Rotate the old token: it has been in a plaintext file.
- `opw run` masks the token if the server echoes it back. It needs a session or service account token when the
  agent starts.
- The server also inherits `opw`'s variables. For a server you don't trust, drop the token on the way:
  `["run", "--", "env", "-u", "OPENPASSWORD_SERVICE_ACCOUNT_TOKEN", "npx", …]`.
