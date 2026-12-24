# Infrastructure: Go, Terraform / OpenTofu and Kubernetes

Three integrations on top of [OpenPassword Connect](connect.md) (`opw connect serve`), all in
[`integrations/`](../integrations), and a Go SDK that needs no Connect ([below](#without-connect-the-native-sdk)).
Python, Ansible and Pulumi are in [automation-python.md](automation-python.md). Nothing here is published to a
registry: build it from a checkout.

**The Connect clients do no cryptography.** Connect signs in with a service account, decrypts on the machine it runs
on and answers with plaintext JSON. So:

- the Connect host, its service account token and the access tokens are as sensitive as the secrets they open;
- traffic to another machine must go through TLS. The clients refuse plain HTTP to anything but loopback unless you
  allow it, for a private container network say (inside a cluster the operator allows it for `*.svc` addresses);
- redirects aren't followed, and proxy settings from the environment aren't used for plain HTTP.

Give each consumer its own access token, limited to the vaults it needs and read-only unless it writes:

```sh
export OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_…
opw connect token create --name terraform --vault Production     # --write to create or change items
opw connect serve
```

The Go client and the Terraform provider read these variables:

| Variable | Meaning |
| --- | --- |
| `OPENPASSWORD_CONNECT_URL` | Where Connect is. Default `http://127.0.0.1:8484`. |
| `OPENPASSWORD_CONNECT_TOKEN` | The `opwc_…` token, or an OIDC ID token that a [trust rule](connect.md#workload-identity-no-stored-token) accepts. |
| `OPENPASSWORD_CONNECT_ALLOW_HTTP` | `1` to allow plain HTTP to another machine. |

## Go

[`integrations/go`](../integrations/go): Go 1.24+, standard library only, two packages: the Connect client (the module
root, this section) and [`native`](#without-connect-the-native-sdk), which talks to the OpenPassword server itself.
The module isn't tagged as a version, so point your `go.mod` at the checkout:

```sh
go mod edit -require github.com/farzanshibu/openpassword/integrations/go@v0.0.0-00010101000000-000000000000
go mod edit -replace github.com/farzanshibu/openpassword/integrations/go=/path/to/openpassword/integrations/go
```

```go
import opw "github.com/farzanshibu/openpassword/integrations/go"

c, err := opw.FromEnv() // or opw.New(url, token, opw.WithHTTPClient(h), opw.WithPlainHTTP())
password, err := c.Secret(ctx, "opw://Production/db/password")
env, err := c.Environment(ctx, "Web", "Production") // env.Values["DATABASE_URL"]

item, err := c.CreateItem(ctx, opw.NewItem{
    Vault: "Production", Category: "api-credential", Title: "payments",
    Fields: []opw.FieldInput{{Label: "credential", Value: opw.String(value)}},
})
_, err = c.UpdateItem(ctx, item.ID, "", opw.ItemPatch{Fields: []opw.FieldInput{{Label: "credential", Value: opw.String(next)}}})
err = c.DeleteItem(ctx, item.ID, "") // to Recently Deleted
```

| Connect request | Method |
| --- | --- |
| `GET /v1/health` | `Health` (sends no token) |
| `GET /v1/secrets` | `Secret`, `SecretBytes` (`encoding=base64`, for files that aren't text) |
| `POST /v1/secrets` | `Secrets` |
| `GET /v1/vaults[/{vault}]` | `Vaults`, `Vault` |
| `GET /v1/environments[/{name}]` | `Environments`, `Environment` |
| `GET /v1/items[/{item}]` | `Items`, `Item` |
| `POST`, `PATCH`, `DELETE /v1/items` | `CreateItem`, `UpdateItem`, `DeleteItem` |

- Server errors are `*opw.Error` (`Status`, `Code`, `Message`); see `IsNotFound`, `IsUnauthorized`, `IsForbidden` and
  `IsConflict`. A name that matches several things has the code `ambiguous` and is not "not found".
- `Item` by id also returns an item in Recently Deleted: check `State`.
- `Field.Withheld` marks a concealed value the service account may not view (the vault permission "View and copy
  passwords"). It is different from an empty value.
- In `ItemPatch`, nil leaves a member alone and a pointer to an empty string or slice clears it. A `FieldInput` with
  `Type: opw.FieldTypeDelete` removes a field.

### Without Connect: the native SDK

`github.com/farzanshibu/openpassword/integrations/go/native` signs in to the OpenPassword server and does the
end-to-end encryption in the Go process, as the apps, `opw` and the TypeScript SDK do: SRP-6a sign-in, the account
password and Secret Key turned into keys (NFKD, PBKDF2-SHA256, HKDF), the account's X-Wing (X25519 + ML-KEM-768) key
unwrapping vault keys, AES-256-GCM for vaults, items and attachments. The server only sees ciphertext; the service
account token (or a person's password and Secret Key) and the decrypted data stay in the program's memory.

```go
import "github.com/farzanshibu/openpassword/integrations/go/native"

c, err := native.FromEnv(ctx) // OPENPASSWORD_SERVICE_ACCOUNT_TOKEN, or native.SignInWithToken(ctx, token)
defer c.Close(ctx)            // ends the session; also sends the last item usage reports
password, err := c.Secret(ctx, "opw://Production/db/password")
env, err := c.Environment(ctx, "Web", "Production")
item, err := c.CreateItem(ctx, native.NewItem{
    Vault: "Production", Category: "api-credential", Title: "payments",
    Fields: []native.FieldInput{{Label: "credential", Value: native.String(value)}},
})
item, err = c.UpdateItem(ctx, item.ID, "", native.ItemPatch{Fields: []native.FieldInput{{Label: "credential", Value: native.String(next)}}})
```

| | Connect client | `native` |
| --- | --- | --- |
| Sign-in | an `opwc_…` access token or an OIDC ID token | a service account token, or a person's credentials (`native.SignIn`, with an authenticator-app code callback) |
| Holds the service account's keys | no (Connect does) | yes |
| Network | Connect, TLS or loopback | the OpenPassword server; ciphertext, SRP values and metadata cross it, never plaintext |
| Per-consumer limits | access tokens (vaults, read-only) | the service account's own vault access |
| Reading | `Secret(s)`, `SecretBytes`, `Vaults`, `Items`, `Item`, `Environment(s)` | the same; `Item` is the decrypted item as the apps store it, history included |
| Writing | `CreateItem`, `UpdateItem`, `DeleteItem` | the same, plus `EditItem` (a function), `ArchiveItem`, `RestoreItem`, `DeleteItemPermanently`, file attachments, and environments (`CreateEnvironment`, `RenameEnvironment`, `SetVariables`, `UnsetVariables`, `DeleteEnvironment`) |

- Secret references, lookups by name and the vault permission *View and copy passwords* work as in `opw` and the
  TypeScript SDK (the README lists the small differences); errors carry the same codes (`native.IsNotFound`, `IsAmbiguous`, `IsForbidden`,
  `IsUnauthorized`, `IsConflict`, `IsOffline`).
- Each call syncs first (only what changed); `native.WithCacheTTL` reuses synced data for a while. A service
  account's session that ends is renewed by itself. Edits that meet a change made elsewhere are applied again on top
  of it, and the previous version goes into the item's history.
- Signing in costs a key derivation (650,000 PBKDF2 rounds for new accounts): keep one `Client` for the life of a
  program rather than one per request. A `Client` is safe for concurrent use.
- Not included: sharing vaults and share links, the password generator, "Sign in with …" methods on new items, and
  signing in with security keys, Duo or single sign-on.

The full API is in [integrations/go/README.md](../integrations/go/README.md).

## Terraform and OpenTofu

[`integrations/terraform-provider`](../integrations/terraform-provider), tested with Terraform 1.17 and OpenTofu 1.13.

> **Terraform state holds secrets in plain text.** Everything a data source reads, and every `value` of a resource,
> is written to the state and to saved plan files. `Sensitive` only hides it from the terminal. Encrypt the state
> backend and restrict who can read it (OpenTofu can also [encrypt state](https://opentofu.org/docs/language/state/encryption/)),
> or keep secrets out of it altogether with **ephemeral resources** and **`value_wo`** (below).

Install into a local [filesystem mirror](https://developer.hashicorp.com/terraform/cli/config/config-file#filesystem_mirror)
(change `darwin_arm64` to your platform):

```sh
mirror=$HOME/.terraform.d/plugins
go build -C integrations/terraform-provider \
  -o "$mirror/openpassword.local/openpassword/openpassword/0.1.0/darwin_arm64/terraform-provider-openpassword_v0.1.0" .
```

```hcl
terraform {
  required_providers {
    openpassword = { source = "openpassword.local/openpassword/openpassword", version = "0.1.0" }
  }
}

provider "openpassword" {
  # url, token and allow_http; by default from the environment variables above
}
```

The source address deliberately names no public registry, so `init` can't download someone else's provider by mistake.

### Reading

| Data source and ephemeral resource | Arguments | Gives |
| --- | --- | --- |
| `openpassword_secret` | `reference` | `value` |
| `openpassword_item` | `item` (name or id), `vault` | `id`, `title`, `category`, `vault_id`, `vault_name`, `tags`, `urls`, `notes`, `fields`, `values` |
| `openpassword_environment` | `name` (or id), `vault` | `id`, `vault_id`, `vault_name`, `variable_names`, `values` |

`values` of an item is keyed by `label`, or `section.label` outside the first section; empty fields are left out.

Prefer the ephemeral form (Terraform 1.10+, OpenTofu 1.11+): the values exist only while Terraform runs, and can go to
providers' configuration, write-only arguments and other ephemeral places.

```hcl
ephemeral "openpassword_environment" "prod" {
  name  = "Production"
  vault = "Eng"
}

provider "postgresql" {
  password = ephemeral.openpassword_environment.prod.values["PGPASSWORD"]
}
```

### `openpassword_item`

```hcl
resource "openpassword_item" "app" {
  vault    = "Production"          # name or id
  category = "api-credential"      # default "login"
  title    = "payments"
  tags     = ["terraform"]

  fields = [
    { label = "username", value = "svc" },
    { label = "credential", value_wo = ephemeral.random_password.api.result, value_wo_version = 1 },
    { section = "Extra", label = "signing key", type = "concealed", value_wo = var.signing_key, value_wo_version = 1 },
  ]
}
```

- `value` is stored in state. `value_wo` (Terraform 1.11+, OpenTofu 1.11+) never is; it is sent when the item is
  created and whenever `value_wo_version` changes. A value changed elsewhere isn't noticed for `value_wo` fields.
- Set `type = "concealed"` for a secret in a field of your own: it is plain text otherwise. Template fields of the
  category (such as `password` or `credential`) already have their type.
- Only what you declare is managed. Other fields, tags and notes that people add stay. Removing a field, `tags`,
  `urls` or `notes` from the configuration removes it from the item.
- Changes made elsewhere to declared values show up in the next plan and are put back.
- Changing `vault` or `category` replaces the item. If someone moves it to another vault, the next apply replaces it
  too (the moved item goes to Recently Deleted).
- Destroying moves the item to Recently Deleted. Import with the item id:
  `terraform import openpassword_item.app <id>`; the next apply writes the declared fields.
- The access token needs `--write`. Attachments, addresses, passkeys and links to other items can't be managed.

## Kubernetes

[`integrations/kubernetes`](../integrations/kubernetes) has an operator that copies environments, items or single
secrets into Kubernetes `Secret`s, and a Helm chart (Kubernetes 1.29+) that runs it together with Connect.

### What this exposes

A synced Secret is an ordinary Kubernetes Secret: base64, not encryption. Turn on
[encryption at rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/) for etcd and limit who reads
Secrets. Also:

- **Whoever can create an `OpenPasswordSecret` in a watched namespace can read everything the access tokens kept in
  that namespace allow.** Give each namespace its own token, limited to its vaults.
- The Connect pod holds the service account token and decrypts: whoever can exec into it, or read its Secret, has
  everything that service account can open. Run the chart in a namespace of its own that application teams can't use.
- Connect speaks plain HTTP. The chart's NetworkPolicy lets only the operator reach it (this needs a network plugin
  that enforces policies). Where the pod network isn't trusted, use a service mesh or a TLS proxy and set
  `operator.connectURL` and `operator.caSecret`.

### Install

Build the images and push them to a registry of yours (or load them into a local cluster):

```sh
docker build -f docker/cli.Dockerfile -t registry.example.com/openpassword-cli:0.1.0 .
docker build -f integrations/kubernetes/Dockerfile -t registry.example.com/openpassword-operator:0.1.0 integrations
```

```sh
kubectl create namespace openpassword
kubectl -n openpassword create secret generic opw-service-account --from-file=token=./service-account-token
helm install opw integrations/kubernetes/chart/openpassword -n openpassword \
  --set connect.image.repository=registry.example.com/openpassword-cli \
  --set operator.image.repository=registry.example.com/openpassword-operator \
  --set connect.serviceAccount.existingSecret=opw-service-account \
  --set 'operator.watchNamespaces={team-a,team-b}'
```

Add `--set connect.openPasswordServer=https://…` when the address inside the service account token doesn't work from
the cluster. Then make an access token per namespace, either in the Connect pod (the default: tokens are kept on a
small volume):

```sh
kubectl -n openpassword exec deploy/opw-openpassword-connect -- \
  node /usr/local/lib/opw/opw.mjs connect token create --name team-a --vault "Team A"
kubectl -n team-a create secret generic opw-connect-token --from-literal=token=opwc_…
```

or on your own machine, giving the chart the resulting `connect.json` (hashes only) as
`connect.tokens.existingSecret`.

The chart's [values](../integrations/kubernetes/chart/openpassword/values.yaml) say what else can be set. To use a
Connect server you run elsewhere: `connect.enabled=false` and `operator.connectURL=https://…`.

### `OpenPasswordSecret`

```yaml
apiVersion: openpassword.local/v1alpha1
kind: OpenPasswordSecret
metadata:
  name: app-env
  namespace: team-a
spec:
  tokenSecretRef: { name: opw-connect-token }  # key "token"; an opwc_ token, in this namespace
  refreshInterval: 1m                          # at least 10s
  environment: { name: Production, vault: Eng } # exactly one of environment, item, data
  # item: { name: Database, vault: Eng }        # fields become keys: "username", "Server.port", "notesPlain"
  # data:
  #   - { key: PGPASSWORD, ref: "opw://Eng/Database/password" }
  target:
    name: app-env              # default: the resource's name
    type: Opaque               # or kubernetes.io/tls, dockerconfigjson, basic-auth, ssh-auth
    deletionPolicy: Delete     # Retain keeps the Secret when the resource is deleted
    labels: {}
    annotations: {}
```

In item keys, characters a Secret key can't have become `_`. Two values that would get the same key are an error.
`kubectl get opws` shows the state; the `Ready` condition's reason is `Synced`, `SourceNotFound`, `Unauthorized`,
`Forbidden`, `TokenUnavailable`, `Conflict`, `InvalidSpec`, `WriteFailed` or `ConnectUnavailable`.

How it behaves:

- **Ownership.** With `Delete`, the resource owns the Secret and Kubernetes removes it with the resource. A Secret
  that exists and isn't the operator's is never touched (`Conflict`). A kept (`Retain`) Secret is taken up again by a
  new resource of the same name.
- **Failures keep the last values.** If Connect is down, the token is revoked or the source is deleted, the Secret
  stays as it was and `Ready` turns `False`. Taking access away therefore doesn't remove what was already copied:
  delete the Secret, and change the secrets.
- **Refresh, not watch.** Changes arrive within `refreshInterval` (plus `connect.cacheTTL`), and so does the repair of
  a Secret someone edited. Pods that read secrets as environment variables need a restart to see new values.
- **Rights.** The operator may get, create, update and delete Secrets, without list or watch, in the watched
  namespaces only (by default just its own). `operator.clusterWide=true` gives it that in every namespace.
- **Logs and status** name resources, vaults, items and keys, never values.
- One replica, no leader election. `helm upgrade` doesn't update the CRD (apply
  `chart/openpassword/crds/` yourself), and `helm uninstall` leaves it, the resources and the synced Secrets.

## Tests

Unit tests, per module (for `native`, these include known answers made by the TypeScript code, see
[integrations/go/README.md](../integrations/go/README.md#how-it-is-tested)):

```sh
for m in go terraform-provider kubernetes; do (cd integrations/$m && go vet ./... && go test ./...); done
helm lint integrations/kubernetes/chart/openpassword --set connect.serviceAccount.existingSecret=x
```

End to end, against a throwaway OpenPassword server (the one `scripts/ci.sh e2e` starts, say). The harness makes test
accounts and data on it and runs `opw connect serve`:

```sh
with_connect() {
  node --experimental-strip-types --no-warnings integrations/go/e2e/with-connect.ts \
    --server "$SERVER" --data "$SERVER_DATA_DIR" --tmp "$TMP" -- "$@"
}
with_connect go test -C integrations/go -count=1 ./...   # the Connect client and native, which also signs in as the owner
TF_BINARY=$(command -v tofu) with_connect go test -C integrations/terraform-provider -count=1 ./...
integrations/kubernetes/e2e/kind.sh "$SERVER" "$SERVER_DATA_DIR" "$TMP"   # docker, kind, kubectl, helm
```

Keep `TMPDIR` short for the Terraform test (the provider's Unix socket lives in it). `kind.sh` creates its own cluster
with its own kubeconfig and deletes it afterwards.
