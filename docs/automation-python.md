# Automation: Python, Ansible and Pulumi

Three clients for [OpenPassword Connect](connect.md) (`opw connect serve`), all in [`integrations/`](../integrations).
None is published to PyPI, Galaxy or npm: use them from a checkout.

Python can also skip Connect: the native `openpassword` package (in the same `integrations/python` distribution, with
the `[sdk]` extra) signs in to the server itself and does the cryptography locally — see the Python section below.

**The Connect clients do no cryptography.** Connect signs in with a service account and decrypts on the machine it runs
on; the clients send and receive JSON over HTTP. So:

- the Connect host and the access token are as sensitive as the secrets they give access to;
- traffic to another machine must go through TLS. All three refuse plain HTTP to anything but loopback unless you set
  `OPENPASSWORD_CONNECT_ALLOW_HTTP=1` (for a private container network, say);
- redirects aren't followed, so the token can't be forwarded elsewhere.

## Setup

```sh
export OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_…
opw connect token create --name automation --vault Production            # --write to create or change items
opw connect serve
```

| Variable | Meaning |
| --- | --- |
| `OPENPASSWORD_CONNECT_URL` | Where Connect is. Default `http://127.0.0.1:8484`. |
| `OPENPASSWORD_CONNECT_TOKEN` | The `opwc_…` token, or an OIDC ID token that a Connect trust rule accepts. |
| `OPENPASSWORD_CONNECT_ALLOW_HTTP` | `1` to allow plain HTTP to another machine. |

Give each consumer its own token, limited to the vaults it needs and read-only unless it writes.

## Python

Two packages in one install, Python 3.10+, typed (`py.typed`):

- **`openpassword`**, the native SDK: talks to the OpenPassword server itself and decrypts on the machine it runs on,
  like the apps and the TypeScript SDK. No Connect in between, and unlike the rest of this page it does
  cryptography. Needs the `cryptography` package.
- **`openpassword_connect`**: the Connect client, standard library only.

```sh
pip install "./integrations/python[sdk]"    # both; without [sdk] only openpassword_connect works
```

### Native SDK (`openpassword`)

```python
from openpassword import Client, FieldInput, FileInput, NotFoundError

with Client.from_token() as opw:  # OPENPASSWORD_SERVICE_ACCOUNT_TOKEN, or Client.from_token("opw_sa_…")
    password = opw.resolve("opw://Production/db/password")
    values = opw.resolve_many({"DB": "opw://Production/db/password", "KEY": "opw://Production/api/credential"})
    config = opw.inject("url=postgres://app:{{ opw://Production/db/password }}@db/app")
    env = opw.get_environment("Web", vault="Production")     # env.values: {"DATABASE_URL": …}

    item = opw.get_item("db", vault="Production")
    item.value("username"), item.password, item.value("port", section="Server")

    new = opw.create_item(
        "Production", "payments", category="api-credential",
        fields=[FieldInput("credential", value, type="concealed"),
                FieldInput("cert", file=FileInput("cert.pem", pem_bytes))],
        tags=["ci"],
    )
    opw.update_item(new.id, fields=[FieldInput("credential", rotated)], remove_fields=["hostname"])
    opw.delete_item(new.id)          # to Recently Deleted; archive=True or permanent=True

    opw.create_environment("Worker", vault="Production", variables={"TOKEN": token, "LOG_LEVEL": {"value": "info", "secret": False}})
    opw.set_variables("Worker", {"TOKEN": rotated})      # the others stay; replace=True drops them
    opw.unset_variables("Worker", ["LOG_LEVEL"])
    opw.rename_environment("Worker", "Jobs")
    opw.delete_environment("Jobs")                       # to Recently Deleted; permanent=True
```

A person can sign in too: `Client.from_credentials("https://vault.example.com", email, secret_key, password,
two_factor=lambda: input("Code: "))`.

**How it works.** Signing in runs SRP-6a: the account password and Secret Key go through the apps' key derivation
(PBKDF2-SHA256 and HKDF, combined) and never leave the process; the server only checks a proof, and the client checks
the server's. The client then unlocks the account's keys, opens the vault keys wrapped to its public key (X-Wing, that
is X25519 + ML-KEM-768, with HKDF-SHA256 and AES-256-GCM), directly or through a group, and decrypts vaults and items
with AES-256-GCM. Saves are encrypted the same way before they're sent, so what it writes reads the same in the apps,
`opw` and the TypeScript SDK. The server only ever sees ciphertext ([security-whitepaper.md](security-whitepaper.md)).

Each call first fetches what changed since the last one (a delta sync); `cache_ttl=60` reuses the data for a minute.
A service account session that ends (expiry, sign-out) is renewed with the token; a person's isn't. `close()`, or
leaving the `with` block, signs out.

| Method | |
| --- | --- |
| `Client.from_token(token=None, *, cache_ttl=0, timeout=15, device_name=…, ssl_context=None)` | sign in with a service account token |
| `Client.from_credentials(server, email, secret_key, password, *, two_factor=None, …)` | sign in as a person |
| `resolve()`, `resolve_bytes()`, `resolve_many()`, `inject()` | `opw://` references, with the same rules and messages as `opw read` |
| `list_vaults()`, `get_vault()` | `vault.permissions` (bitmask), `vault.permission_names`, `vault.can("view_and_copy_passwords")` |
| `list_items(vault, *, categories, tags, favorite, search, include_archived, include_deleted, templates)` | summaries, no values; `templates=True` lists only item templates, which are left out otherwise |
| `get_item(item, vault=None)` | one decrypted item, by id, title or website host |
| `create_item()`, `update_item()`, `delete_item()`, `restore_item()` | the previous version goes into the item's history, as in the apps |
| `get_file(item, *, file_name=None)` | an attachment, checked against the digest the item holds |
| `list_environments()`, `get_environment()` | environments: variable names, or names and values |
| `create_environment()`, `rename_environment()`, `set_variables()`, `unset_variables()`, `delete_environment()` | new variables are secret unless given as `{"value": …, "secret": False}` |
| `sync(full=False)`, `close()` | |

Fields are found by label (ignoring case) or id. A new field without a type is plain text unless it's called
"password": pass `type="concealed"` for secrets. `item.to_dict()` gives the item exactly as stored, history and
passkeys included.

**Errors** are subclasses of `OpenPasswordError` with `code` (the TypeScript SDK's codes), `hint`, `status` and
`server_code`: `InvalidError` (also a `ValueError`), `NotFoundError`, `AmbiguousError` (use an id), `AuthError`,
`OfflineError`, `ForbiddenError` (vault permissions are checked before anything is sent) and `ConflictError`. A save
that meets a change made elsewhere is synced and applied again, twice at most.

**Security notes**

- Every request carries the session token. Whoever sees it can act as the client until the session ends, though not
  decrypt anything: use HTTPS. Plain HTTP isn't refused (nor is it by the TypeScript SDK); redirects aren't followed.
- Keys and decrypted items stay in the process's memory until `close()`. Python can't wipe memory, only drop
  references.
- ML-KEM-768 is pure Python, as `cryptography` has none yet. It's checked against the X-Wing draft's test vectors and
  against @noble/post-quantum, but isn't constant time. It only opens key wraps the account's own server delivers, and
  an X-Wing wrap stays secret as long as X25519 (OpenSSL, through `cryptography`) holds.

**Not in the native SDK** (use the TypeScript SDK or `opw`): creating, sharing or deleting vaults, share links,
generating passwords, "Sign in with …" fields, reusing an `opw signin` session, and item
usage reports.

### Connect client (`openpassword_connect`)

```python
from openpassword_connect import ConnectClient, FieldInput, NotFoundError

opw = ConnectClient()  # or ConnectClient("https://connect.internal", token, timeout=10)

password = opw.resolve("opw://Production/db/password")
values = opw.resolve_many({"DB": "opw://Production/db/password", "KEY": "opw://Production/api/credential"})
env = opw.get_environment("Web", vault="Production")   # env.values: {"DATABASE_URL": …}

item = opw.get_item("db", vault="Production")
item.value("username")

new = opw.create_item(
    "Production", "payments", category="api-credential",
    fields=[FieldInput("credential", value, type="concealed")], tags=["ci"],
)
opw.update_item(new.id, fields=[FieldInput("credential", rotated)])
opw.delete_item(new.id)          # to Recently Deleted
```

| Connect request | Method |
| --- | --- |
| `GET /v1/health` | `health()` (sends no token) |
| `GET` / `POST /v1/secrets` | `resolve()` / `resolve_many()` |
| `GET /v1/vaults[/{vault}]` | `list_vaults()`, `get_vault()` |
| `GET /v1/environments[/{name}]` | `list_environments()`, `get_environment()` |
| `GET /v1/items[/{item}]` | `list_items()`, `find_items()` (exact title), `get_item()` |
| `POST`, `PATCH`, `DELETE /v1/items` | `create_item()`, `update_item()`, `delete_item()` |

**Errors** are subclasses of `ConnectError` with `status` and `code`: `BadRequestError`, `AuthError`,
`ForbiddenError`, `NotFoundError`, `AmbiguousError` (use an id), `ConflictError`, `UnavailableError`. Input the client
refuses before sending (a bad URL, token, reference or field) raises `ValueError` or `TypeError`.

### Secrets in output

In both packages values are `SecretStr`, a `str` whose `repr` is redacted, and models leave values out of their
`repr`. The clients log nothing, and their exception messages never contain tokens, passwords or values. This stops
accidents, not intent: `print(password)`, `f"{password}"`, `logging.info("%s", password)`, `dataclasses.asdict(item)`,
`item.to_dict()` and string methods such as `password.strip()` all give the plain value.

### Tests of the native SDK

```sh
# unit tests of both packages, no server (the native SDK's need cryptography)
(cd integrations/python && PYTHONPATH=src python3 -m unittest discover -s tests)

# its known-answer fixtures (tests/fixtures), made by packages/core, packages/sdk and @noble/post-quantum
node --experimental-strip-types --no-warnings integrations/python/tests/make_fixtures.ts

# end to end on a throwaway server (mail going to its data directory, as in scripts/ci.sh): seeds an account
# with the TypeScript SDK, runs the Python test, then reads back what Python wrote with the TypeScript SDK and
# checks that none of it is in the server's data directory in plain text
node --experimental-strip-types --no-warnings integrations/python/tests/with_server.ts \
  --server http://127.0.0.1:3101 --data "$DATA" -- python3 integrations/python/tests/e2e_native.py
```

## Ansible

A collection, `openpassword.connect`, for ansible-core 2.16+.

```sh
export ANSIBLE_COLLECTIONS_PATH=/path/to/openpassword/integrations/ansible
# or: cd integrations/ansible/ansible_collections/openpassword/connect && ansible-galaxy collection build
```

Connection settings are the variables above; the lookups also take `url=`, `token=` and the Ansible variables
`openpassword_connect_url` / `openpassword_connect_token` (from Ansible Vault, say).

```yaml
- name: Configure the app
  ansible.builtin.template:
    src: app.env.j2
    dest: /etc/app.env
    mode: "0600"
  vars:
    db_password: "{{ lookup('openpassword.connect.secret', 'opw://Production/db/password') }}"
    web: "{{ lookup('openpassword.connect.environment', 'Web', vault='Production') }}"
  no_log: true

- name: Make sure the API credential exists
  openpassword.connect.item:
    vault: Production
    title: payments
    category: api-credential
    update_fields: on_create        # don't overwrite a value rotated by hand
    fields:
      - label: credential
        type: concealed
        value: "{{ generated_key }}"
  delegate_to: localhost
```

**`no_log`.** Lookups run on the controller and can't hide what a task later does with their result: put
`no_log: true` on every task that uses one (including `--diff` runs of `template` and `copy`). The module marks
`token`, `notes` and field values `no_log` itself and returns no values.

**The `item` module**

- `changed` only when something differs; `--check` changes nothing. `changed_attributes` names what differs.
- Only what you give is managed: other fields stay. `tags` and `urls` replace the lists. `state: absent` on a field
  removes it; on the item it moves it to Recently Deleted.
- Without `id`, the item is found by exact title (ignoring case) and must be unique in the vault. Archived items
  aren't listed by Connect, so a `present` task would create a second one.
- Give `type: concealed` for secret fields: a new field without a type is plain text unless it's labelled `password`.
- Address, file and reference fields and passkeys can't be managed.
- Needs a `--write` token, and Python 3.10+ where the module runs. Connect listens on loopback, so usually
  `delegate_to: localhost`.

Whoever can edit a shared environment picks its variable names, so don't hand a whole environment to a task's
`environment:` unless you trust them with that host.

## Pulumi

TypeScript/JavaScript helpers, not a provider.

```sh
cd integrations/pulumi && npm install && npm run build && npm pack
cd /path/to/your/stack && npm install /path/to/openpassword/integrations/pulumi/openpassword-pulumi-0.1.0.tgz
```

```ts
import * as pulumi from "@pulumi/pulumi";
import * as opw from "@openpassword/pulumi";

const password = opw.secret("opw://Production/db/password");          // Output<string>, secret
const many = opw.secrets({ KEY: "opw://Production/api/credential" }); // one request
const web = opw.environment("Web", { vault: "Production" });          // the whole record is secret

// the token from stack config instead of the environment
const token = new pulumi.Config().requireSecret("connectToken");
opw.secret("opw://Production/db/password", { url: "https://connect.internal", token });
```

Values are read on every `preview` and `up`, so Connect must be reachable from where Pulumi runs. A rotated secret
shows up as a change to the resources that use it.

### What ends up in state

- **The read itself: nothing.** These are functions, not resources. No code, reference, URL or token is stored for them.
- **Wherever you use a value, it is stored**: in resource inputs and outputs and in stack outputs. Because it is marked
  secret (and so is everything derived from it with `apply`, `all` or `interpolate`), it's encrypted with the stack's
  secrets provider and shown as `[secret]`. Anyone who has the state and can use that provider can read it
  (`pulumi stack output --show-secrets`).
- **Not covered:** `pulumi.unsecret`; what your `apply` callbacks print or write to files (they receive the plain
  value); and a provider that copies an input into another output without marking it (name it in
  `additionalSecretOutputs`).
- **The token** comes from the environment and isn't stored. From stack config it lives, encrypted, in
  `Pulumi.<stack>.yaml`.

## Limits of the Connect API

- No attachment download. A reference to a file field returns it decoded as text, so binary files come out damaged.
- Environments are read-only.
- Archived items aren't listed (`get_item` by id still returns them).

## Tests

The end-to-end tests need a running OpenPassword server (with mail going to its data directory, as in
`scripts/ci.sh`). `integrations/python/tests/with_connect.ts` creates a test account and data on it, starts
`opw connect serve` and runs a command against it.

```sh
# unit tests (no server)
(cd integrations/python && PYTHONPATH=src python3 -m unittest discover -s tests)

# end to end
with() { node --experimental-strip-types --no-warnings integrations/python/tests/with_connect.ts \
  --server http://127.0.0.1:3470 --data "$DATA" -- "$@"; }
with python3 integrations/python/tests/e2e.py
with python3 integrations/ansible/tests/run.py     # needs ansible-playbook
with node integrations/pulumi/tests/run.mjs        # npm install in a temp dir; end to end only with a pulumi CLI
```

The Pulumi test uses a local file backend (no Pulumi Cloud account) and checks the state for plaintext.
