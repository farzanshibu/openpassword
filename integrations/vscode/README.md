# OpenPassword for VS Code

Work with `opw://` secret references in your code and config files. The extension drives your installed
[`opw`](../../apps/cli/README.md): it does no cryptography of its own and stores no credentials, sessions or values.

It isn't published to a marketplace. Build it from this repository.

## What it does

| | |
| --- | --- |
| **References** | Hover an `opw://vault/item/field` reference to see the vault, item, section, field and type — never the value. **Peek** shows the value in a dialog; **Copy** puts it on the clipboard and clears it after 90 seconds. Both are also above the line (CodeLens) and in the command palette. |
| **Insert Secret Reference…** | Pick a vault, item and field; the reference is inserted at the cursor, quoted if it needs to be. |
| **Save Selection as New Item…** | Saves the selected text as an API Credential or Password item and replaces it with its reference. |
| **Warnings** | Likely hardcoded secrets (well-known token formats, private keys, passwords in URLs, values assigned to names like `password` or `api_key`) are underlined, with a quick fix that saves and replaces them. A line containing `opw:ignore` is skipped. |
| **List Environments…** | Shows your [environments](../../docs/environments.md) and their variable names, and copies a reference to one. |
| **Open Terminal or Run Task with Environment…** | Starts a terminal, or one of the workspace's tasks, through `opw run --environment`. |

A replaced value is only useful to a program if something resolves the reference: run it with `opw run`, fill a
template with `opw inject`, or read it with `opw read`. See [secret references](../../apps/cli/README.md#secret-references).

## Install

You need `opw` ([install](../../apps/cli/README.md#install)) and, at the repository root, `npm ci`.

```sh
cd integrations/vscode
node build.mjs                               # → dist/extension.js
npx @vscode/vsce package --no-dependencies --allow-missing-repository --skip-license --no-rewrite-relative-links
code --install-extension openpassword-0.1.0.vsix
```

To try it without installing: `code --extensionDevelopmentPath="$PWD"`.

## Signing in

The extension uses the session `opw` already has:

- **OpenPassword: Sign In** opens a terminal running `opw signin --keychain`. `opw` asks for the password there; the
  extension never sees it. This needs an OS keychain (see
  [sessions](../../apps/cli/README.md#signing-in-and-sessions) for what it trades off).
- Or start VS Code from a shell where you ran `eval $(opw signin)`, or with
  `OPENPASSWORD_SERVICE_ACCOUNT_TOKEN` set.

Each lookup counts as using the session, so hovering and peeking restart its idle timeout.

## Settings

| Setting | |
| --- | --- |
| `openpassword.opwPath` | Absolute path of `opw` or `opw.mjs`. Empty: the `opw` on your `PATH`. **User settings only.** |
| `openpassword.account` | Passed as `--account`. **User settings only.** |
| `openpassword.clipboardClearSeconds` | Default 90; 0 never clears. |
| `openpassword.codeLens` | Peek and Copy above references. |
| `openpassword.secretWarnings` | Hardcoded-secret warnings. |

## Security

- **Untrusted workspaces** (Restricted Mode): references and likely secrets are highlighted, and `opw` is never run.
- **Which program runs** is decided by your user settings or `PATH`, never by the workspace. The search skips
  relative `PATH` entries and anything inside the open workspace, including links into it. `opw` is started
  without a shell, from your home directory.
- **Values** go to `opw` on stdin, never as arguments. The extension writes no log or output channel, and caches only
  item names, field names and references (30 seconds, in memory).
- **Peek** shows the value on screen: mind screen sharing. **Copy** puts it on the clipboard, where other programs
  and clipboard history tools can read it; only the current clipboard entry is cleared.
- **Terminals** with an environment run `opw run --no-masking` (masking needs pipes, which an interactive shell
  can't use), so output is shown as it is and everything started in that terminal has the variables. **Tasks** keep
  `opw run`'s masking. Anyone who can edit an environment's vault controls those variables; `opw run` refuses names
  such as `PATH` or `NODE_OPTIONS` that change how programs run.
- **Replacing a value doesn't unleak it.** It may remain in the undo stack, the editor's local history, backups and
  git history. Change a secret that was ever committed or shared.
- The warnings are pattern matching: they miss things, and they're not a substitute for scanning your repository.

## Limits

- References that use `$VAR` aren't resolved by the extension, and file fields can't be peeked or copied
  (`opw read <reference> -o <file>`).
- Outside quotes and `{{ }}`, a reference to a name with spaces is only recognised on `KEY=…` or `key: …` lines of
  `.env`, YAML, TOML and INI files; elsewhere it ends at the first space. Inserted references are quoted or encoded
  so this doesn't arise.
- On Windows, point `openpassword.opwPath` at `opw.exe` or `opw.mjs`, not a `.cmd` wrapper.
- With Remote SSH, containers or WSL the extension runs on the remote side, so `opw` must be installed and signed in
  there.

## Development

```sh
npm test                    # build, then unit tests and the built extension against a mocked VS Code API
node --experimental-strip-types --no-warnings test/opw.e2e.ts \
  --server http://127.0.0.1:3651 --data <that server's data dir>    # with the real opw and a running server
```

The end-to-end test needs a built CLI (`npm run build -w @openpassword/cli`, or `--cli <opw.mjs>`). The tests mock the
VS Code API; they don't start VS Code.

Type checking needs `@types/vscode@1.85`, which isn't a repository dependency: install it somewhere temporary and add
it to `typeRoots`.
