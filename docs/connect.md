# opw connect: a REST server for secrets automation

For programs that can make an HTTP request but can't run `opw` or use [`@openpassword/sdk`](../packages/sdk/README.md).
`opw connect serve` signs in with a service account, decrypts on the machine it runs on, and serves a small JSON API.
The OpenPassword server only ever sees ciphertext.

```sh
export OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_…                 # Admin console → Developer
opw connect token create --name deploy --vault Production  # prints opwc_… once (read-only)
opw connect serve                                          # http://127.0.0.1:8484
curl -H "Authorization: Bearer opwc_…" "http://127.0.0.1:8484/v1/secrets?ref=opw://Production/db/password"
```

## Docker Compose

```bash
# .env
CONNECT_SERVICE_ACCOUNT_TOKEN=opw_sa_…
```

```bash
docker compose --profile connect run --rm connect connect token create --name deploy --vault Production
docker compose --profile connect up -d     # http://127.0.0.1:8484 on the host (CONNECT_PORT)
```

Other containers in the same Compose project reach it at `http://connect:8484`.

## Access

Two things limit what a client can do, and both apply:

- the **service account**: the vaults it was given and its permissions on them (read only, read and write…);
- the **access token** the client sends (`Authorization: Bearer opwc_…`): every vault of the account, or those named
  with `--vault`; read-only unless `--write`; optionally expiring (`--expires-in 30d`).

`opw connect token list` and `opw connect token revoke <id|name>` manage tokens; revoking takes effect on the next
request.

## API

JSON in and out. `{vault}` and `{item}` are ids or names (URL-encoded).

| Request | Response |
| --- | --- |
| `GET /v1/health` | `{ status, offline }`. No token. |
| `GET /v1/secrets?ref=opw://vault/item/field` | `{ reference, value }` |
| `POST /v1/secrets` with `{ "references": { "NAME": "opw://…" } }` | `{ "values": { "NAME": "…" } }` |
| `GET /v1/vaults` | The vaults this token may use |
| `GET /v1/vaults/{vault}` | One vault |
| `GET /v1/items?vault=&category=&tag=&search=` | Item summaries (no values), of one vault or all allowed ones |
| `GET /v1/items/{item}?vault=` | The item, values included. `vault` settles names used in several vaults. |
| `POST /v1/items` | Create. Body: `{ "vault": "…", "category": "api-credential", "title": "…", "fields": [{ "label": "credential", "value": "…" }] }` (the shape of `opw item template get`). 201. |
| `PATCH /v1/items/{item}?vault=` | Change `title`, `tags`, `notes`, `favorite`, `urls`, `fields`. |
| `DELETE /v1/items/{item}?vault=` | Move to Recently Deleted. 204. |

Errors are `{ "error": { "code", "message" } }`: 400 (bad request or ambiguous), 401 (no, unknown, expired or
revoked token), 403 (outside the token's vaults, read-only token, or the account isn't allowed), 404, 409 (changed
meanwhile), 503 (the OpenPassword server can't be reached).

## Options

`opw connect serve`: `--port` (default 8484; 0 picks one; the address is the first line on stdout), `--host`,
`--allow-remote`, `--cache-ttl` (re-sync at most this often, default 10s), `--quiet`. `OPENPASSWORD_SERVER` overrides the
server address in the account token.

## Security

- Listens on 127.0.0.1. Any other address needs `--allow-remote`, and the traffic is then plain HTTP: put a TLS
  proxy in front, or keep it inside a private container network.
- Keys and decrypted items live in the process's memory. On disk: SHA-256 hashes of access tokens (`connect.json`,
  0600) and the service account session, encrypted with a key derived from the account token
  (`OPENPASSWORD_SERVICE_ACCOUNT_CACHE=0` turns that off).
- The request log (stderr) has method, path, status and time, never values or tokens.
- Whoever holds an access token can read what it allows: treat it like a password, name the vaults, and set an
  expiry.
