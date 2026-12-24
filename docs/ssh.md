# SSH keys

SSH Key items in your vaults can be used by `ssh`, `git` and other tools through the desktop app's **SSH agent**.
The private keys stay in the vault: nothing is written to `~/.ssh`.

- [Turn it on](#turn-it-on)
- [Which keys, in what order](#which-keys-in-what-order)
- [One key for one host](#one-key-for-one-host)
- [Servers](#servers)
- [Key files on this computer](#key-files-on-this-computer)
- [Approvals and the activity log](#approvals-and-the-activity-log)
- [Git commit signing](#git-commit-signing)
- [Windows and WSL](#windows-and-wsl)
- [Adding your public key to GitHub, GitLab…](#adding-your-public-key-to-a-code-host)

## Turn it on

*Desktop Settings → SSH Agent → Use the OpenPassword SSH agent*, then point ssh at the socket (Desktop Settings shows
both, with Copy buttons):

```sshconfig
# ~/.ssh/config
Host *
  IdentityAgent "~/.openpassword/agent.sock"
```

or, for one shell session, `export SSH_AUTH_SOCK="$HOME/.openpassword/agent.sock"`. On Windows the agent takes over
the pipe OpenSSH for Windows already uses (`\\.\pipe\openssh-ssh-agent`): stop the *OpenSSH Authentication Agent*
service first; there is nothing to configure.

Served: OpenSSH-format Ed25519, RSA and ECDSA keys, or PKCS#1/PKCS#8/SEC1 PEM. Keys with their own passphrase are
skipped (the vault already encrypts them), as are keys in vaults where you don't have *View and copy passwords*.

## Which keys, in what order

ssh offers the agent's keys one after another, and servers count each as a login attempt (OpenSSH allows 6). With many
keys you can get `Too many authentication failures` before the right one is tried. The agent's configuration file
limits which keys are offered and sets their order: `~/.openpassword/ssh-agent.json`.

*Desktop Settings → SSH Agent → Which keys, in what order → Create File* writes one listing your keys (with
`includeOthers` on, so keys you add later are still offered); edit it.

```json
{
  "keys": [
    { "item": "GitHub deploy key" },
    { "vault": "Work", "item": "Build server" },
    { "vault": "Personal" }
  ],
  "includeOthers": false
}
```

- Keys are offered in the order of the entries. A key named twice keeps its first place.
- `item` is an item's title (any case) or id; `vault` is a vault's name or id. An entry with only `vault` means all
  its keys, by title.
- `includeOthers: true` offers the keys no entry names too, after the listed ones. The default is `false`.
- No file: every key is offered.
- The file is read on every request, so changes apply at once. A key it leaves out can't sign either.

The file must be yours alone to change. **It is refused — and no key is offered — when it belongs to another user, when
its group or others can write to it or to its folder, when it isn't a regular file, or when it has a mistake** (not
JSON, an unknown setting, an empty entry). Desktop Settings says what's wrong. Offering every key instead would undo
the restriction you asked for. A symlink (dotfiles) is fine if the file it points to, and both folders, pass the same
checks. On Windows ownership and permissions aren't checked: the file relies on your user profile's access control.
macOS access control lists aren't checked either.

`vault` entries need a server whose web app sends vault names; with an older server the file is reported as unusable
(use `item` entries, or update the server).

## One key for one host

To use exactly one key for a host, give ssh the key's **public** half as `IdentityFile`: ssh then asks the agent for
the matching private key only. *Desktop Settings → SSH Agent → One key for one host* saves the public key to
`~/.openpassword/keys/`, and copies the entry for you to paste into `~/.ssh/config` (the app never edits that file):

```sshconfig
Host github.com
  IdentityAgent ~/.openpassword/agent.sock
  IdentityFile ~/.openpassword/keys/github-deploy-AbCdEf12.pub
  IdentitiesOnly yes
```

Two accounts on the same site — give each a host alias and clone with it (`git@github-work:org/repo.git`):

```sshconfig
Host github-work
  HostName github.com
  User git
  IdentityAgent ~/.openpassword/agent.sock
  IdentityFile ~/.openpassword/keys/github-work-AbCdEf12.pub
  IdentitiesOnly yes
```

`ssh_config` uses the first value it finds for each setting, so put these above `Host *`.

## Servers

Edit an SSH Key item and *add a server this key is for*: `git@github.com` becomes `ssh://git@github.com`, ports work too
(`ssh://deploy@build.example:2222`). `ssh://` addresses in other items' websites and URL fields count as well.
*Desktop Settings → SSH Servers* lists them all.

**Open** starts the server in Terminal or iTerm (macOS), `x-terminal-emulator` or another installed terminal (Linux), or a console
window (Windows, not tested). For another terminal choose *Another terminal* and enter its command, with `{ssh}` where
ssh and its arguments go: `wezterm start -- {ssh}`. It's run directly, not by a shell, so `$HOME`, `;` or `|` mean nothing
in it, and `{ssh}` can't be part of a quoted script.

**Give each server its own key** (off by default) writes `~/.openpassword/ssh-config`, with a block for each server of
an SSH key:

```sshconfig
Host github.com
  User git
  IdentityAgent ~/.openpassword/agent.sock
  IdentityFile ~/.openpassword/keys/github-deploy-AbCdEf12.pub
  IdentitiesOnly yes
```

so each server is offered only its own keys: no more `Too many authentication failures`. A server saved with different
user names gets a `Match` block per name. To use the file, put `Include ~/.openpassword/ssh-config` at the top of
`~/.ssh/config`; the app never changes that file by itself. *Add It for Me…* does it after asking, keeping a copy next to it
(`config.before-openpassword-…`), and leaves it alone when it's a link (dotfiles) or belongs to someone else.

Items in a shared vault can be edited by others, so:

- only ordinary addresses are accepted: letters, digits, `.`, `-` and `_` in names (not starting with `-`), IP addresses, a
  port. Anything else (options like `-oProxyCommand=…`, wildcards, `%` tokens, quotes, spaces, passwords, paths) is
  ignored;
- servers from shared vaults only go into the configuration file after you tick them, one by one. The tick is for
  that address with that key: when either changes, it's asked again;
- nothing connects by itself: *Open* takes your click, and signing in still needs the agent's approval.

## Key files on this computer

*Desktop Settings → SSH Keys on This Computer → Check Now* looks through `~/.ssh` for private keys and says which have no
passphrase, are weak (DSA, RSA under 2048 bits) or short (RSA under 3072), can be read by others, or are in your vaults
already. It reads only regular files of yours up to 64 KB, two folders deep, and doesn't follow links out of the folder. The
result stays in that window.

*Import into Vault* saves a key as an SSH Key item; only then does the vault page get its contents. The file stays where it
is: once signing in works through the agent, delete it yourself. Keys with a passphrase can't be imported, because the
agent couldn't use them.

## Approvals and the activity log

Every signature needs your OK, naming the program asking and what for: Touch ID on Macs that have it, else a dialog.
*Ask for approval* decides what is remembered. An approval is always for one key and ends when OpenPassword locks; *Remember approvals*
can end it after 1, 4 or 8 hours already.

- **Once per app** (default): it covers that program in that app.
- **Once for all apps**: it covers every program on this computer, so any program running as you can use the key without asking
  until OpenPassword locks.
- **Every time**: each signature asks.

On Windows the program can't be identified, so every request asks.

**Agent forwarding.** With `ssh -A`, whoever controls the server you're connected to can ask your agent too. *Once for all apps* doesn't
cover them: such a request says "asked by a server you're connected to" and is approved for that `ssh` alone, as with *Once per
app*. The same goes for programs that may pass on other computers' requests without saying so (OpenSSH before 8.9, `socat`, virtual machines,
containers). Forward the agent only to servers you trust, or use `ProxyJump` instead.

The program name comes from the system (`lsof`, `ss`), and it's only as trustworthy as the programs running as you:
malware running under your account can name itself `ssh`. The approval is the control — refuse requests you didn't
start.

**Activity** in Desktop Settings lists the signature requests: when, which program, which key (title and public
fingerprint), what for, and whether it was allowed, denied or failed. It's kept on this computer only
(`ssh-activity.json` in the app's data folder, readable by you only), holds the last 500 entries and no key material.
*Clear* empties it; turning Travel Mode on clears it too.

## Git commit signing

```sh
git config --global gpg.format ssh
git config --global user.signingkey "key::ssh-ed25519 AAAA…"
git config --global commit.gpgsign true
```

*Desktop Settings → SSH Agent → Keys → Copy Git signing setup* gives these commands for a key. Git runs
`ssh-keygen -Y sign`, which signs through `SSH_AUTH_SOCK` — export it (`IdentityAgent` in `~/.ssh/config` isn't read by
`ssh-keygen`).

## Windows and WSL

> **Not tested.** OpenPassword is developed on macOS and these Windows steps have not been run on Windows. The Linux
> side of the relay below was checked in a Linux container with a stand-in for `npiperelay.exe`; the Windows named
> pipe and both WSL methods as a whole were not.

WSL can't open a Windows named pipe by itself. First set up the agent on Windows (above): stop and disable the
*OpenSSH Authentication Agent* service, turn on the agent in OpenPassword, and check `ssh-add -L` in PowerShell. Then
use one of these in WSL.

### A. Use Windows' ssh from WSL (nothing to install)

WSL can run Windows programs, and Windows' OpenSSH already talks to the agent:

```sh
ssh.exe -T git@github.com
git config --global core.sshCommand ssh.exe      # fetch, pull and push use the agent
```

`ssh.exe` reads the **Windows** `%USERPROFILE%\.ssh\config` and `known_hosts`, not the ones in WSL. Commit signing
doesn't work this way (git hands `ssh-keygen.exe` paths inside WSL): use B for that.

### B. Relay the pipe to a socket in WSL

Everything in WSL (ssh, git, commit signing) then works as on Linux. Needs `socat` in WSL
(`sudo apt install socat`) and [`npiperelay.exe`](https://github.com/jstarks/npiperelay), a third-party program,
somewhere on the Windows `PATH` (so WSL can run it). Add to `~/.profile` or `~/.bashrc`:

```sh
# openpassword-wsl-relay
export SSH_AUTH_SOCK="$HOME/.ssh/openpassword-wsl.sock"
if ! pgrep -f "socat UNIX-LISTEN:$SSH_AUTH_SOCK" >/dev/null; then
  mkdir -p "$HOME/.ssh" && rm -f "$SSH_AUTH_SOCK"
  (umask 077; setsid socat "UNIX-LISTEN:$SSH_AUTH_SOCK,fork" 'EXEC:npiperelay.exe -ei -s //./pipe/openssh-ssh-agent,nofork' >/dev/null 2>&1 &)
fi
# end openpassword-wsl-relay
```

The socket is readable by your WSL user only. Any program running as that user can ask through it, as with any ssh
agent; OpenPassword still asks you to approve each signature (it sees "An app": it can't look into WSL).

## Adding your public key to a code host

The browser extension offers your SSH keys' **public** halves in the key box of the "add SSH key" and deploy key pages
of GitHub, GitLab, Bitbucket, Codeberg, Gitea.com, SourceHut and Azure DevOps. Click into the box, pick a key.
Self-hosted instances aren't included: copy the public key from the desktop app or the web vault instead. See the
[extension README](../apps/extension/README.md#ssh-public-keys).
