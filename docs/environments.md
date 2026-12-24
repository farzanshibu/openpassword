# Environments

An environment is a set of named variables for programs: what you would otherwise keep in a `.env` file and pass
around. It is an ordinary item (category **Environment**), so it is end-to-end encrypted, shared through its vault,
keeps its history, works offline and can be referenced as `opw://<vault>/<environment>/<NAME>`. The server only ever
sees ciphertext.

Each variable is either **secret** (the default: hidden until revealed, masked in `opw run` output) or plain.

```sh
opw environment import Production .env --vault Engineering   # create it from the file you have, then delete the file
opw run --environment Production -- npm start
```

`opw env` is short for `opw environment`. Environments are named by name (case-insensitive) or id; `--vault` settles a
name used in several vaults.

## Managing variables

```sh
opw environment list [--vault Engineering]
opw environment get Production                      # secret values hidden; --reveal shows them
opw environment create Staging --vault Engineering
opw environment rename Staging QA
opw environment delete QA                           # to Recently Deleted (--permanent, --archive)

opw environment set Production LOG_LEVEL=info --plain
opw environment set Production API_KEY              # asks, hidden
openssl rand -hex 32 | opw environment set Production SESSION_KEY
opw environment set Production PRIVATE_KEY < key.pem
opw environment unset Production OLD_TOKEN
```

A value written as `KEY=value` can end up in your shell history and is visible to other processes while the command
runs. For secrets give the name alone: the value comes from stdin (all of it, minus one final newline) or a hidden
prompt. `--plain` marks what you set as not secret, `--secret` turns that back; otherwise a variable stays as it was.

Names are letters, digits, `_`, `.` and `-`, not starting with a digit, `.` or `-`.

### One variable at a time

```sh
opw environment secret list Production                         # --reveal shows secret values
opw environment secret get Production API_KEY                  # prints the value; -n without a final newline
opw environment secret create Production API_KEY               # asks, hidden; fails if it exists
opw environment secret edit Production API_KEY                 # a new value, from stdin or a hidden prompt
opw environment secret edit Production API_KEY --name STRIPE_KEY
opw environment secret edit Production LOG_LEVEL --plain       # no longer secret (--secret: the other way)
opw environment secret delete Production STRIPE_KEY
```

With `--name`, `--plain` or `--secret` the value stays as it is; add `--value` to be asked for a new one as well.

`environment get`, `secret list` and `secret get` take `--format human|json|dotenv`. With `dotenv`, secret values that
aren't revealed become comments. Printing a whole environment with `--format dotenv --reveal` is an export: it needs
the same permission and policy as `opw environment export`.

### .env files

```sh
opw environment import Production .env              # adds and updates; --replace also removes what isn't in the file
cat .env | opw environment import Production -
opw environment export Production -o .env           # plaintext, mode 0600, never overwrites without --force
opw environment export Production --format json
```

The format:

```sh
# comment
KEY=value                      # unquoted: trimmed, " #…" starts a comment
export KEY=value               # "export " is ignored
KEY="a \"quoted\"\nvalue"      # double quotes: \n \r \t \" \\ escapes, may span lines
KEY='literal $value'           # single quotes: taken as written, may span lines
```

Nothing is expanded (`$HOME` stays `$HOME`). Exporting needs the vault's **Export items** permission, and the
account's export policy applies.

## Running a program

```sh
opw run --environment Production -- ./deploy.sh
opw run --environment Shared --environment Production --env-file .env.local -- npm start
```

Later ones win:

1. the environment `opw` was started in,
2. each `--environment`, in the order given,
3. each `--env-file`, in the order given — so a local file can override a shared environment.

Secret values printed by the program are replaced with `<concealed by OpenPassword>` (`--no-masking` to turn that off;
values under 3 characters aren't masked, and masking is best effort). `opw://` references in your shell's variables
and `.env` files are resolved as usual. Values that come **from an environment are used exactly as stored**:
otherwise anyone who can edit a shared environment could make your computer read secrets from your other vaults.

Whoever can edit a shared environment decides what your program receives. `opw run` therefore refuses variables
from an environment that change how programs run (`PATH`, `NODE_OPTIONS`, `LD_*`, `GIT_SSH_COMMAND`…); add
`--allow-unsafe-names` if you trust everyone who can edit it. The GitHub Action always refuses them.

## Mounting a .env file

For programs that insist on reading a `.env` file (macOS and Linux):

```sh
opw environment mount Development .env      # runs until Ctrl-C
```

`.env` is a **named pipe**, not a file: each time a program reads it, `opw` writes the current values into it, so the
plaintext is never on disk. It is created with mode 0600 and removed when `opw` stops (Ctrl-C, SIGTERM, hang-up, or
when the environment is deleted). Changes made elsewhere show up on the next read (`--cache-ttl`, default 1s, is how
often the server is asked; offline, the last copy is served). `opw` never replaces a regular file at that path; after a
`kill -9` a pipe is left behind, and `--force` replaces it.

What a pipe can't do:

- **One reader at a time.** Programs that open it at the very same moment share one copy: one gets all of it, the
  others get nothing. Reading it again afterwards works.
- Programs that check for a regular file, seek, or `mmap` it won't accept it, and editors may hang or replace it.
- File watchers don't see changes.
- Any process running as you can read it while it's mounted.

Use `opw run` where you can. On Windows, `opw run` is the way.

## Pushing to AWS Secrets Manager

```sh
opw environment push Production --to aws-secrets-manager --secret-id prod/app --region eu-west-1
```

This runs **your** `aws` command line tool with its usual configuration (`--profile`, `--region`), and sets the
secret's value to a JSON object of the environment's variables, replacing what was there. `--create` makes the secret
if it doesn't exist. Values are never put on a command line: they're handed to `aws` in a temporary file only you can
read (0600), removed as soon as it exits. It needs `secretsmanager:PutSecretValue` (and `CreateSecret` with
`--create`), the vault's **Export items** permission, and an account policy that allows exporting.

It is a one-way copy made when you run it; nothing keeps the two in step. After a push, AWS holds the values: its
access rules apply, not the vault's.

This has been tested against a stand-in for the `aws` command, not against AWS itself.

## From code and over HTTP

- [`@openpassword/sdk`](../packages/sdk/README.md#tpenvironments): `tp.environments.values("Production")` returns an
  object ready to merge into `process.env`; `create`, `rename`, `set`, `unset` and `delete` change environments.
- The native [Go](../integrations/go/README.md) and [Python](automation-python.md#native-sdk-openpassword) SDKs read,
  create, rename, change and delete them too.
- [`opw connect`](connect.md): `GET /v1/environments` and `GET /v1/environments/{name}`, read-only.
- CI: give a [service account](../apps/cli/README.md#service-accounts-ci-and-automation) access to the vault and use
  `opw run --environment …`.

## Access and security

- Who can read or change an environment is who can read or change items in its vault. Using secret values needs
  **View and copy passwords** (like any secret, this is enforced by the apps, see
  [vault permissions](vault-permissions.md)).
- **Whoever can edit an environment controls the programs you run with it**: variables such as `PATH`, `NODE_OPTIONS`
  or `LD_PRELOAD` change what gets executed. Share vaults that hold environments accordingly.
- A program you hand variables to can do anything with them, including writing them to disk or logs.
