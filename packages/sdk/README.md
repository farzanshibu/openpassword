# @openpassword/sdk — OpenPassword for JavaScript

A typed client for scripts and services: resolve `opw://` secret references, list vaults and items, create, change
and delete items, and store files. Everything is decrypted and encrypted in your process with `@openpassword/core` (the
same end-to-end encryption as the apps); the server only ever sees ciphertext.

```ts
import { createClient } from "@openpassword/sdk";

const tp = await createClient({ token: process.env.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN });
const dbPassword = await tp.secrets.resolve("opw://Production/Main DB/password");
await tp.close();
```

- [Install and build](#install-and-build)
- [Signing in](#signing-in)
- [API](#api)
- [Errors](#errors)
- [Security notes](#security-notes)
- [Tests](#tests)

## Install and build

Inside this monorepo, depend on `"@openpassword/sdk": "*"`. TypeScript resolves the types from the sources (`src/index.ts`);
at runtime `import "@openpassword/sdk"` loads `dist/index.js`:

```sh
npm run build -w @openpassword/sdk     # dist/index.js: one ES module for Node 20+, @openpassword/core bundled in
```

The package is private for now: the type declarations point at the TypeScript sources and `@openpassword/core`, so
publishing it outside the monorepo would need bundled `.d.ts` files as well.

## Signing in

```ts
// 1. A service account token (CI, servers). Created in the admin console: Developer → New service account.
const tp = await createClient({ token: "opw_sa_…" });       // or set OPENPASSWORD_SERVICE_ACCOUNT_TOKEN and pass nothing

// 2. A person's credentials (an interactive tool). twoFactor() is called when the account has two-factor auth.
const me = await createClient({
  credentials: { server: "https://vault.example.com", email, secretKey, password, twoFactor: () => askUser("Code: ") },
});

// 3. The session of the opw command-line tool (after `eval $(opw signin)` in this shell, or `opw signin --keychain`).
const cli = await createClient({ cliSession: true });       // { cliSession: { account: "work" } } to pick an account
```

| | Service account token | Credentials | `cliSession` |
| --- | --- | --- | --- |
| Sees | the vaults the service account was given | everything the person can open | the CLI account's vaults |
| Two-factor | — | `twoFactor` callback (code or recovery code) | already done by `opw signin` |
| Session expires | renewed automatically (the token stays in memory) | `auth` error: sign in again | when the CLI session does (idle timeout, 12 h) |
| `close()` | signs out | signs out | leaves the CLI session alone |

Options: `cacheTtlMs` (reuse synced data this long before the next delta sync; default 0 = sync before each
call), `timeoutMs` (wait this long for response headers, default 15 s), `deviceName` (shown in Settings →
Devices), `fetch`.

## API

### `tp.secrets`

```ts
await tp.secrets.resolve("opw://Production/Main DB/password");          // string (file fields: content as UTF-8)
await tp.secrets.resolveBytes("opw://Production/TLS/cert.pem");         // string | Uint8Array (files as bytes)
await tp.secrets.resolveAll({ DB_PASSWORD: "opw://Production/Main DB/password", API_KEY: "opw://Production/Stripe/credential" });
await tp.secrets.inject("postgres://app:{{ opw://Production/Main DB/password }}@db/app");
```

References are the same as the CLI's: `opw://<vault>/<item>/[<section>/]<field>[?attribute=otp|totp|type|id|label|public-key|fingerprint]`
(or `?ssh-format=openssh|pkcs8` for an SSH private key in that format),
names or ids, `$VAR` / `${VAR}` from the environment in `inject` (or the `env` you pass).

### `tp.vaults`

```ts
await tp.vaults.list();            // Vault[]: id, name, type, permission, …
await tp.vaults.get("Production"); // by name or id

// managing shared vaults (as `opw vault`): needs "Manage vault", or an account allowed to create vaults
const vault = await tp.vaults.create({ name: "Staging", description: "…", icon: "cloud", color: "#30a46c" });
await tp.vaults.update("Staging", { name: "QA", travelSafe: false });
await tp.vaults.grant("QA", { user: "alice@example.com", permission: "edit" });   // or { group: "Developers" }; view|edit|manage
await tp.vaults.access("QA");                                                    // { users, groups }
await tp.vaults.revoke("QA", { user: "alice@example.com" });
await tp.vaults.delete("QA");                                                    // and every item in it
```

`grant` encrypts the vault key to the recipient's public key and returns its `fingerprint`. As in the CLI, public keys
are remembered the first time they are seen (`create` does the same for the account's recovery key); one that changed
is refused (`forbidden`, `serverCode: "key_changed"`) unless you pass `acceptChangedKey: true` after comparing the
fingerprint. The memory is the CLI's (encrypted, in its config directory). Where the disk doesn't persist, such as CI,
pass `keyPins: { read, write }` to `createClient`, or every key counts as new each run.

### `tp.environments`

[Environments](../../docs/environments.md) are named variables for programs.

```ts
await tp.environments.list({ vault: "Production" });   // { id, name, vault, variables: [names] }[]
const env = await tp.environments.get("API");          // … plus notes, variables: [{ name, value, secret }], values
Object.assign(process.env, await tp.environments.values({ vault: "Production", environment: "API" }));

await tp.environments.create({ name: "Worker", vault: "Production", variables: { TOKEN: "…", LOG_LEVEL: { value: "info", secret: false } } });
await tp.environments.set("Worker", { TOKEN: "rotated" });           // others stay; { replace: true } drops them
await tp.environments.unset("Worker", ["LOG_LEVEL"]);
await tp.environments.rename("Worker", "Jobs");
await tp.environments.delete("Jobs");                                // to Recently Deleted; { permanent: true }
```

New variables are secret unless given `secret: false`. Values are used as stored: `opw://` references in them aren't
followed. `parseDotenv` and `formatDotenv` are exported for `.env` files.

### `tp.items`

```ts
await tp.items.list({ vault: "Production", categories: ["login", "api-credential"], tags: ["db"], favorite: true, search: "stripe", includeArchived: false, includeDeleted: false });
// → ItemSummary[]: { id, title, category, vault: { id, name }, state, favorite, tags, subtitle, urls, createdAt, updatedAt }

await tp.items.list({ templates: true });                         // only item templates; other lists leave them out

const item = await tp.items.get("Main DB");                       // the full, decrypted Item (core type)
await tp.items.get({ vault: "Production", item: "Main DB" });     // narrowed to a vault (ids work too)

await tp.items.create({
  vault: "Production",                     // default: your Personal vault, or the only vault you can edit
  category: "database",                    // any of the 22 categories (default login)
  title: "Main DB",
  fields: [
    { label: "server", value: "db.internal" },                     // template fields are matched by label
    { label: "password", type: "concealed", value: "…" },
    { section: "Extra", label: "replica", type: "url", value: "https://replica.internal" },
    { section: "TLS", label: "ca", type: "file", file: { name: "ca.pem", data: bytes } },   // encrypted attachment
  ],
  urls: ["https://db.internal"], tags: ["db"], notes: "…", favorite: false,
  signInWith: ["google:me@corp.com"],      // "Sign in with Google" (links your Google account item when it's clear)
  generatePassword: "random,32",           // or true; recipes as in the CLI: letters,digits,32 · memorable,5 · pin,6
});

await tp.items.update("Main DB", { fields: [{ label: "password", value: "rotated" }], removeFields: ["Extra.replica"], tags: ["db", "prod"] });
await tp.items.update("Main DB", (item) => ({ ...item, title: "Main database" }));    // or full control
await tp.items.delete("Main DB");                       // to Recently Deleted; { archive: true }; { permanent: true }
await tp.items.restore("Main DB");

// share links, as `opw item share`: end-to-end encrypted, the key is only in the URL; no files or passkeys
const link = await tp.items.share("Main DB", { expiresIn: "1d", viewOnce: true, emails: ["alice@example.com"] });
link.url;                                               // send this; the account's sharing policy applies
await tp.items.shares("Main DB");                       // active links, with view counts
await tp.items.unshare("Main DB", link.id);             // or "all"
```

Field types: `text`, `concealed` (or `password`), `email`, `url`, `phone`, `date` (YYYY-MM-DD), `monthYear`,
`otp`, `address` (`address: { street, city, state, zip, country }`), `menu`, `multiline`, `sshKey`,
`creditCardNumber`, `creditCardType`, `reference` (another item's name or id), `file`. Passkeys are kept but can't
be created or changed. `update` keeps the previous version in the item's history, like the apps; if the item
changed elsewhere meanwhile, the change is re-applied on top of the latest version (twice at most), so concurrent
writers don't lose each other's changes.

### `tp.documents`

```ts
await tp.documents.list({ vault: "Production", all: false });       // Document items (all: any item with files)
const doc = await tp.documents.get("Backup key");                    // { name, mime, size, data: Uint8Array }
await tp.documents.get("Web server", { fileName: "cert.pem" });      // an attachment of another item
await tp.documents.create({ vault: "Production", fileName: "backup.key", data: bytes, title: "Backup key", tags: ["backups"] });
await tp.documents.replace("Backup key", { fileName: "backup-2.key", data: newBytes });
```

Files are encrypted with the vault key before upload (max 50 MB).

### Other

```ts
tp.generatePassword("memorable,5");   // same generator as the apps
await tp.sync(true);                  // a full sync now (normally automatic)
tp.user; tp.account; tp.kind;         // who's signed in: "service" | "user"
await tp.close();
```

Helpers: `parseRef`, `fieldReference`, `findReferences`, `parseRecipe`, `parseCategory`, `parseSignInWith`,
`templateFor(category)` (an empty JSON template), `parseServiceToken`, and the `@openpassword/core` types (`Item`, `Vault`,
`Field`…).

## Errors

Every failure the SDK expects is a `OpenPasswordError` with a stable `code`:

| `code` | |
| --- | --- |
| `invalid` | bad input: a malformed reference, field or recipe |
| `not_found` | no such vault, item, field or file |
| `ambiguous` | a name matches several vaults or items — use the id (the message lists them) |
| `auth` | no or bad credentials, a rejected or expired session, a closed client |
| `offline` | the server can't be reached; nothing was saved |
| `forbidden` | a view-only vault, a vault outside your access, a policy |
| `conflict` | the item changed elsewhere and the change couldn't be applied again |
| `error` | anything else the server refused (`status` and `serverCode` say more) |

```ts
try {
  await tp.secrets.resolve(ref);
} catch (e) {
  if (e instanceof OpenPasswordError && e.code === "not_found") { /* … */ }
  throw e;
}
```

Messages never contain secret values.

## Item usage

When the account has **Report item usage** on, the client reports which items it read (`secrets.resolve`/`inject`,
`items.get`, `environments.get`/`values`, `documents.get`, `items.share`), so those reads show up in usage reports and
the [Events API](../../docs/events-api.md). Only item and vault ids, the action and the kind of field are sent, never
names or values. It's best effort: batched, sent in the background and dropped if it fails; `close()` waits for it for
under a second.

## Security notes

- Keys and decrypted items live only in memory for the client's lifetime; `close()` drops them (and signs out).
- A service account token *is* a credential (it contains the service account's Secret Key and password): keep it
  in a secret store, never in code or logs. It's needed in memory to renew the session.
- `cliSession` reads the CLI's encrypted session (it needs `OPENPASSWORD_SESSION_<shorthand>` from the environment or the
  OS keychain), honours its idle timeout, and counts as using it.
- What you resolve is plaintext in your process: don't log it.

## Tests

```sh
npm test -w @openpassword/sdk          # unit tests: errors, tokens, "sign in with", templates, environments, reusing a CLI session
node --experimental-strip-types --no-warnings packages/sdk/test/sdk.e2e.ts \
  --server http://127.0.0.1:3410 --data <server data dir> [--dist] [--cli apps/cli/dist/opw.mjs]
```

The end-to-end test runs against a real server (it creates accounts): a service account token (vault scoping,
items, secrets, documents and file fields, delete/restore, concurrent writers, transparent session renewal), a
person's credentials with two-factor, reusing a real `opw signin` session (`--cli`), and error codes. `--dist` runs it
against the built bundle.
