# Automation: Python, Ansible and Pulumi

Three clients for [OpenPassword Connect](connect.md) (`opw connect serve`), all in [`integrations/`](../integrations).
None is published to PyPI, Galaxy or npm: use them from a checkout.

**The clients do no cryptography.** Connect signs in with a service account and decrypts on the machine it runs on; the
clients send and receive JSON over HTTP. So:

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

Python 3.10+, standard library only, typed (`py.typed`).

```sh
pip install ./integrations/python
```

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

**Secrets in output.** Values are `SecretStr`, a `str` whose `repr` is redacted, and models leave values out of their
`repr`. The client logs nothing, and its exception messages never contain the token or the values you sent. This stops
accidents, not intent: `print(password)`, `f"{password}"`, `logging.info("%s", password)`, `dataclasses.asdict(item)`
and string methods such as `password.strip()` all give the plain value.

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
