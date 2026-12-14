# Service accounts

A service account is a non-human member for the command-line tool, the SDK and automation. It has its own key pair
and can open only the vaults (and groups) it has been given. Its **token** (`opw_sa_…`) holds the server address, the
account's address, Secret Key and password. The server never sees the token, so it can't show it again: a lost or
leaked token can only be replaced. Using a token is described in the [command-line README](../apps/cli/README.md);
CI setups in [ci-cd.md](ci-cd.md).

Manage them in the admin console under **Developer** (owners and administrators). The SCIM bridge's account lives
under **Integrations → SCIM provisioning**, and only owners can create, rotate or change it.

## Rotating a token

There are two ways, and they protect against different things. In both, the old token and every session made with it
stop working with the same request, including a sign-in that was already half way through.

| | From the admin console | By the token holder |
| --- | --- | --- |
| How | **Developer → Rotate token** | `opw service-account rotate` |
| New Secret Key and password | yes | yes |
| New key pair | **yes** | no |
| Who may | an owner or administrator with at least the account's access | whoever holds the current token |
| Expiry date | keep it, change it or remove it | unchanged |

### From the admin console

The server has no keys, and the administrator doesn't have the old token, so new keys are made in the
administrator's browser. Every vault key and group key the service account holds is then encrypted to the new public
key by someone who can open it: that administrator.

So rotation is refused, and nothing changes, when the service account has something the administrator doesn't:

- a vault the administrator can't open, or has fewer permissions in than the service account (otherwise the new token
  would hand them access they don't have);
- a group key the administrator doesn't hold.

Ask someone who has that access to rotate it, remove the access from the service account first, or ask whoever holds
the token to rotate it themselves. The server also refuses if the account's access changed while the request was
being prepared, so nothing is left behind.

### By the token holder

```sh
export OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_…
opw service-account rotate                                   # asks first, prints the new token once
opw service-account rotate --yes -o /run/secrets/opw --force # no questions; write it to a file (mode 0600)
```

The command proves it holds the current token, makes a new Secret Key and password and re-wraps the account's key
with them. The key pair stays, so vault access and everyone's record of the public key stay as they are. The expiry
date stays too: a leaked token can't be used to outlive it.

With `--out-file` the new token is written next to the target before the server is asked to switch, and moved into
place after. If the server stops answering at the wrong moment, the command finds out which token works before it
says anything; if it can't, it tells you to keep both.

### Which one after a leak

Use the admin console. Someone who had the token could have copied the account's private key; rotating your own
credentials keeps that key. Neither way can take back what was already read, and vault keys don't change on
rotation: change the secrets the account could read. Also look in the account's recent activity for share links or
items you don't expect.

## Expiry

A token can have an expiry date (30 days to a year from the console; the API takes any time up to ten years away).
Set it when creating or rotating the account, or change it in the account's details. From that moment requests with
existing sessions are refused and signing in answers `token_expired`, until someone rotates the token with a new date
or changes the date. The list marks accounts that expire within two weeks.

## Public key verification after a rotation

OpenPassword remembers the public keys it has wrapped keys to, and asks before using a different one
([account-security.md](account-security.md)).

- **Self-rotation** changes no keys. Nothing is asked, anywhere.
- **Console rotation** gives the account a new key pair. The browser that did the rotation remembers the new key.
  Every other browser and `opw` user asks to confirm it the next time they give that account access to something
  (`opw` in a script stops with `key_changed` until run with `--accept-changed-key`). This is deliberate: the server
  can't vouch for a new key. Compare the fingerprint shown in the account's details with whoever rotated it.
- The rotated account's own record of *other people's* keys can't be read with its new account key, so it starts
  again and trusts the current keys the first time it uses them. This matters for the SCIM bridge, which wraps group
  keys to people: after rotating it, restart it with the new token, and only rotate it when you trust the server.

## What a rotation removes

Anything that could let someone back in with the old details is removed along with the sessions: second factors,
recovery codes, emergency contacts and device records. Service accounts can't set these up, and can't be given an
administrator role. Share links the account created keep working until they expire; delete them from the item if you
need to.

## Usage

Select a service account to see its last sign-in and last request, active sessions, vaults, key fingerprint, recent
activity (sign-ins, changes, rotations, refused sign-ins with an expired token) and reported item usage.

Item usage lists what apps *report*. The `opw` tool and the SDK don't report which items they read, so for those the
list stays empty; reading happens on the client after a sync, which the server can't see.

## API

All under the signed-in session; changes need the `x-opw-client: 1` header.

| Request | |
| --- | --- |
| `GET /api/admin/service-accounts` | list (owners, administrators) |
| `POST /api/admin/service-accounts` | create; `expiresAt` (milliseconds, or `null`) is optional |
| `GET /api/admin/service-accounts/{id}` | details and usage |
| `PATCH /api/admin/service-accounts/{id}` | `{ "expiresAt": … }` |
| `POST /api/admin/service-accounts/{id}/rotate` | new verifier and keys, with every vault and group key wrapped to them |
| `DELETE /api/admin/service-accounts/{id}` | delete |
| `POST /api/me/service-account/rotate` | the service account itself, with an SRP proof of its current token |

Activity log actions: `service_account.create`, `.rotate`, `.rotate_self`, `.expiry`, `.delete`, and `signin.failed`
with `reason: "expired"`.

## Environments in the web app

Environment items ([environments.md](environments.md)) are how most automation gets its variables. In the web app:

- **Environments** in the sidebar (and in ⌘K) lists them; **New Environment** creates one.
- Secret values are hidden until revealed. Variable names are checked as you type, and a name used twice is marked
  (saving waits until it's fixed).
- **Import .env** takes a file or pasted text, in the editor or straight from the item. It can add and update, or
  also remove what isn't in the file. Parsing happens in the browser.
- **Copy as .env** needs *View and copy passwords* in the vault. **Download .env** also needs *Export items* and the
  account's export policy. The file is plain text. As with other vault permissions that only apps enforce, someone
  who can view the items holds the vault key ([vault-permissions.md](vault-permissions.md)).
- Item history shows earlier variables and restores them.

Tests: `npm run test:e2e:service-accounts -w @openpassword/web -- http://localhost:3000 path/to/data`.
