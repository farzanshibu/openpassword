# OpenPassword for Go

Two packages, both standard library only (Go 1.24+), in the module `github.com/farzanshibu/openpassword/integrations/go`:

| Package | Talks to | Cryptography |
| --- | --- | --- |
| [`native`](native) | the OpenPassword server itself | in your process: sign-in, key derivation and decryption as the apps do it |
| [`openpassword`](.) (the module root) | an [OpenPassword Connect](../../docs/connect.md) server (`opw connect serve`) | none: Connect decrypts and answers with plaintext |

Use `native` when a Go program should read or write secrets without running Connect next to it. Use the Connect
client when many consumers share one Connect server, or when the program must not hold the service account's keys.
More on both, and on Terraform and Kubernetes, in [docs/infrastructure.md](../../docs/infrastructure.md).

The module isn't tagged, so point your `go.mod` at a checkout:

```sh
go mod edit -require github.com/farzanshibu/openpassword/integrations/go@v0.0.0-00010101000000-000000000000
go mod edit -replace github.com/farzanshibu/openpassword/integrations/go=/path/to/openpassword/integrations/go
```

## `native`: the server, end-to-end encrypted

```go
import "github.com/farzanshibu/openpassword/integrations/go/native"

c, err := native.FromEnv(ctx) // OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_…
// or native.SignInWithToken(ctx, token, opts...)
// or native.SignIn(ctx, native.Credentials{Server: "https://vault.example.com", Email: …, SecretKey: …, Password: …,
//        TwoFactor: func(ctx context.Context) (string, error) { return askForCode() }})
if err != nil {
	return err
}
defer c.Close(ctx)

password, err := c.Secret(ctx, "opw://Production/Database/password")
values, err := c.Secrets(ctx, map[string]string{"DB_USER": "opw://Production/Database/username", "DB_PASSWORD": "opw://Production/Database/password"})
env, err := c.Environment(ctx, "Web", "Production") // env.Values["DATABASE_URL"]

item, err := c.CreateItem(ctx, native.NewItem{
	Vault: "Production", Category: "api-credential", Title: "payments",
	Fields: []native.FieldInput{
		{Label: "credential", Value: native.String(apiKey)},
		{Section: "Extra", Label: "region", Value: native.String("eu-west-1")},
		{Label: "certificate", File: &native.FileInput{Name: "cert.pem", Data: pem}},
	},
})
item, err = c.UpdateItem(ctx, item.ID, "", native.ItemPatch{Fields: []native.FieldInput{{Label: "credential", Value: native.String(next)}}})
item, err = c.EditItem(ctx, "payments", "Production", func(it *native.Item) error {
	it.Notes = "rotated " + time.Now().Format(time.DateOnly)
	return nil
})
err = c.DeleteItem(ctx, item.ID, "") // to Recently Deleted
```

### Signing in

| Function | |
| --- | --- |
| `SignInWithToken(ctx, token, opts…)` | A service account token (`opw_sa_…`, admin console → Developer). The token holds the server address. When the session ends the client signs in again by itself. Service accounts can't use two-factor authentication. |
| `FromEnv(ctx, opts…)` | `SignInWithToken` with `OPENPASSWORD_SERVICE_ACCOUNT_TOKEN`. |
| `SignIn(ctx, Credentials, opts…)` | A person: server, email, Secret Key, account password, and `TwoFactor` for an authenticator-app code (or a two-factor recovery code) when the account has two-factor authentication. Security keys, Duo and single sign-on aren't supported. |

Options: `WithHTTPClient` (a copy is used; redirects are never followed), `WithDeviceName` (shown in Settings →
Devices, default "OpenPassword Go SDK"), `WithUserAgent`, `WithCacheTTL` (default 0: sync before every call; with a
TTL, data synced within it is reused). `OPENPASSWORD_TIMEOUT_MS` sets how long to wait for response headers (default
15 s), as for `opw`.

Signing in derives the keys from the password the way the apps do, PBKDF2 with the account's iteration count (650,000
for new accounts): expect a fraction of a second of CPU.

### Reading

| Method | |
| --- | --- |
| `Vaults(ctx)`, `Vault(ctx, nameOrID)` | Vaults this account can open, Personal first. `Vault.Can(native.PermViewAndCopyPasswords)` and the other `Perm…` values tell its permissions. |
| `Items(ctx, ItemFilter)` | Summaries without values, sorted by title. Filter by vault, categories (`"login"`, `"api-credential"`…), tags (nested ones included), favorite, search; archived and deleted items only when asked. Item templates are left out; `Templates: true` lists only those. |
| `Item(ctx, item, vault)` | The decrypted item, by id, title or website host (`"github.com"`); `vault` (name or id) may be empty. Looks in Recently Deleted too: check `State()`. Returns a copy. |
| `Secret(ctx, ref)`, `SecretBytes(ctx, ref)` | A secret reference (below). File fields: their content as text (UTF-8), or as bytes. |
| `Secrets(ctx, map)` | Several references after one sync; fails as a whole, the key in the error. |
| `Environments(ctx, vault)`, `Environment(ctx, name, vault)` | [Environments](../../docs/environments.md): variable names, or names and values. Values are used as stored; references in them aren't followed. |
| `Sync(ctx)` | Fetch changes now (delta sync). |

`Item` is the decrypted item as the apps store it: `Sections[].Fields[]` with `Type`, `Label`, `Value`, `Purpose`,
`Address`, `File`…, `Websites`, `Notes`, `Tags`, `History` (earlier versions as JSON) and helpers (`Username()`,
`Password()`, `FieldByLabel`, `FieldByPurpose`, `Fields()`, `PrimaryURL()`, `State()`). Timestamps are `native.Millis`
(milliseconds; `.Time()`). It holds every value of the item, passkeys' private keys included: don't log it.

Secret references are resolved exactly as by `opw read`, Connect and the TypeScript SDK:

```
opw://<vault>/<item>/[<section>/]<field>[?attribute=value|otp|totp|type|id|label|public-key|fingerprint or ?ssh-format=openssh|pkcs8]
```

Vaults and items by name (case-insensitive) or id; fields by label or id, the primary section first; also `username`,
`password`, `notesPlain`, `title`, `website`. Segments may be percent-encoded (`%2F` for a `/` in a name).
`?attribute=otp` gives the current one-time code; `public-key` and `fingerprint` work on SSH key fields, and
`?ssh-format=openssh` (or `pkcs8`) gives an SSH private key in that format. Concealed
values (passwords, one-time codes, SSH keys, card numbers) need the vault permission *View and copy passwords*.
`ParseRef` checks a reference without resolving it.

### Writing

| Method | |
| --- | --- |
| `CreateItem(ctx, NewItem)` | `Vault` (default: Personal, or the only vault that takes new items), `Category` (default login; the category's template fields come with it), `Title` (default: the first website's host), `Fields`, `URLs`, `Tags`, `Notes`, `Favorite`. |
| `UpdateItem(ctx, item, vault, ItemPatch)` | Nil members stay; a pointer to an empty string or slice clears. `RemoveFields` takes labels (`"Section.label"` works) or ids. |
| `EditItem(ctx, item, vault, fn)` | `fn` changes a copy of the item (not its id or vault). It may run again when the item changed elsewhere meanwhile. |
| `ArchiveItem`, `DeleteItem`, `RestoreItem` | Archive, Recently Deleted, and back. |
| `DeleteItemPermanently` | Deletes the item and its attachments for good. |
| `CreateEnvironment(ctx, NewEnvironment)` | `Name`, `Vault`, `Variables`, `Notes`, `Tags`. The name must be free in its vault. |
| `RenameEnvironment(ctx, name, vault, newName)` | |
| `SetVariables(ctx, name, vault, variables…)` | Adds and changes variables; the others stay. `ReplaceVariables` drops them. |
| `UnsetVariables(ctx, name, vault, names…)` | Fails when one of them isn't there. |
| `DeleteEnvironment`, `DeleteEnvironmentPermanently` | Recently Deleted, or for good. |

New variables are secret unless `VariableInput.Secret` points to `false`; existing ones stay as they were when it's
nil. Environments you may not read (*View and copy passwords*) can't be changed, as in the TypeScript SDK.

A `FieldInput` finds a field by label or id (in `Section` when given) and adds it when missing; a new section is
added too. `Type` is `text`, `concealed` (or `password`), `email`, `url`, `phone`, `date` (YYYY-MM-DD), `monthYear`,
`otp`, `address`, `menu`, `multiline`, `sshKey`, `creditCardNumber`, `creditCardType`, `reference` (`Value` names
another item), `file` (with `File`) or `native.FieldDelete`. A new field without a type is `text`, or `concealed`
when it's labelled "password". Values are checked as the apps check them (dates, months, email addresses, one-time
password secrets, menu options).

Edits keep the previous version in the item's history, as the apps do, and are saved against the version they
started from: when the item changed elsewhere in the meantime, the client syncs and applies the change again (twice
at most) before answering `CodeConflict`. Before saving, the client checks the vault permissions the server will
check (*Create items*, *Edit items*, *Archive items*, *Delete items*) so the error says which one is missing.

### Errors

Errors the package makes on purpose are `*native.Error` with a `Code`, the same as the TypeScript SDK's:
`invalid`, `not_found`, `ambiguous` (a name matches several vaults or items: use the id), `auth`, `offline`,
`forbidden`, `conflict`, `error`. Use `native.IsNotFound(err)`, `IsAmbiguous`, `IsForbidden`, `IsUnauthorized`,
`IsConflict`, `IsOffline`, or `native.ErrorCode(err)`. `Hint` says what to do when there's something useful to say;
`Status` and `ServerCode` come from the server. Errors never contain secret values.

### What it sends, and what it doesn't do

Only ciphertext, SRP values and metadata (ids, versions, states, times) cross the network, never a password,
Secret Key or plaintext. The session token does, though: over plain `http://` to another machine, anyone on the path
could act with the session (delete items, say) without being able to read them. Use `https://`, as for `opw`.

Like the apps and `opw`, the client reports which items it read (ids, the action and the kind of field, never names
or values) so they show in the account's usage reports, unless the account turned that off; reports are sent in the
background and on `Close`. `Close` also ends the server session; call it.

Not in this package: sharing vaults, share links, the password generator, documents as a separate API (attach and
read files through fields instead), "Sign in with …" methods on new items, and signing in with security keys, Duo or
single sign-on. Website hosts with international characters are compared as typed, not as punycode as browsers do,
and lists are sorted by an approximation of the apps' locale-aware order.

### How it is tested

- `native/testdata/vectors.json` holds known answers made by the TypeScript code itself
  (`node --experimental-strip-types --no-warnings integrations/go/native/gen/vectors.ts > integrations/go/native/testdata/vectors.json`):
  NFKD, `toLowerCase` and `trim` as JavaScript does them, base64, AES-GCM, X-Wing key generation, encapsulation and
  decapsulation, wrapped keys, key derivation with keysets, SRP, TOTP, SSH keys, website hosts, categories, and a
  whole account (a sync answer with vaults opened directly and through a group, items of every kind, attachments,
  references, lookups, history, a delta sync, and field edits). With Go 1.26, `crypto/mlkem/mlkemtest` fixes
  ML-KEM's randomness so encapsulations and wraps are compared byte for byte.
- `native/unicode_tables.go` is generated from Node.js (`gen/tables.ts`), so text is normalised as in the apps.
- `client_test.go` runs the client against a fake server that plays the server's side of SRP.
- End to end, `e2e/with-connect.ts` makes accounts, vaults and items on a throwaway server with the TypeScript CLI;
  the test reads them from Go, writes items that Connect and the CLI then read, and reads changes Connect made
  (`TestAgainstServer`, skipped without `OPW_E2E_SERVICE_ACCOUNT_TOKEN`):

```sh
node --experimental-strip-types --no-warnings integrations/go/e2e/with-connect.ts \
  --server http://127.0.0.1:3102 --data <server data dir> --tmp <scratch dir> -- go test -C integrations/go -count=1 ./...
```

## `openpassword`: the Connect client

```go
import opw "github.com/farzanshibu/openpassword/integrations/go"

c, err := opw.FromEnv() // OPENPASSWORD_CONNECT_URL, OPENPASSWORD_CONNECT_TOKEN
password, err := c.Secret(ctx, "opw://Production/db/password")
```

See the [Go section of docs/infrastructure.md](../../docs/infrastructure.md#go) for its methods and behaviour.
