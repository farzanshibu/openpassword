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

A CI job or a service can also send the OIDC ID token its platform gives it instead of an `opwc_` token, so it has no
secret to store: see [Workload identity](#workload-identity-no-stored-token).

Ready-made clients built on this API: [Go, Terraform and Kubernetes](infrastructure.md), [Python, Ansible and Pulumi](automation-python.md).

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

## Workload identity (no stored token)

GitHub Actions, GitLab CI, Kubernetes and most cloud platforms can give a job or a pod a short-lived, signed **OIDC
ID token** that says what it is. A **trust rule** tells Connect which of those tokens to accept and what they may do.
The client then sends it like any access token: `Authorization: Bearer <ID token>`.

```sh
opw connect trust add --name deploy \
  --issuer https://token.actions.githubusercontent.com \
  --audience https://connect.example.com \
  --subject 'repo:acme/app:ref:refs/heads/main' \
  --vault Production                     # read-only; add --write to allow changes
opw connect trust list
opw connect trust remove deploy          # refused from the next request
```

**What this does and doesn't do.** It removes the stored secret from the *workload*. It doesn't remove it from
*Connect*: the OpenPassword server holds no keys, so it can't check an ID token and hand out decrypted secrets.
Connect does both, and to decrypt it has to sign in with a service account token, which you still keep (safely) where
Connect runs. Whoever controls that machine can read what the service account can. The OpenPassword server takes no
part in accepting ID tokens and never sees them.

### What a rule checks

A token is accepted only when **all** of these hold:

- `iss` equals `--issuer` exactly. Issuers and key URLs must be `https`.
- The signature verifies with the issuer's published keys (OpenID discovery: `<issuer>/.well-known/openid-configuration`
  → `jwks_uri`), using RS\*, PS\*, ES\* or EdDSA. `none` and HMAC (`HS*`) are never accepted, and keys named inside
  the token (`jwk`, `jku`) are ignored.
- `aud` contains one of the `--audience` values. Use a value of your own, such as this Connect server's URL, so a
  token made for another service can't be replayed here.
- `exp`, `iat` and `sub` are present, it hasn't expired, and it was issued no longer ago than `--max-token-age`
  (default 1h). 30 seconds of clock difference are tolerated.
- `sub` matches one of the `--subject` patterns, and every claim named with `--claim name=pattern` matches (repeat a
  name to allow several values; a claim holding a list matches if any entry does).

The first rule that accepts a token decides what it may do: the vaults (`--vault`, or `--all-vaults`, always
explicit), read-only unless `--write`. `--expires-in` ends the rule itself. As with access tokens, the service
account's own permissions apply too.

### Patterns

Without `*` a condition is compared exactly. `*` stands for any characters except `:`; at the very end of a pattern, for
anything. So that a pattern can't match everything by accident, `*` must come after something that narrows it: a `/`
(`repo:acme/*`) or three `:` (`system:serviceaccount:prod:*`). `*`, `repo:*` and `repo:*:ref:…` are refused.

`token.actions.githubusercontent.com` and `gitlab.com` sign tokens for **everyone** who uses them, so a rule for them
must say whose: a `--subject` starting with `repo:<owner>/` or `project_path:<group>/`, or an owner claim
(`repository_owner`, `repository_id`, …; `namespace_path`, `project_id`, …). For other issuers a `--subject` is required.

A broad subject trusts more than it looks: `repo:acme/app:*` includes workflows of pull requests from branches of that
repository. Name a branch or a protected environment for anything that matters, and check the `sub` your platform
actually sends.

### GitHub Actions

```yaml
permissions:
  id-token: write
steps:
  - run: |
      TOKEN=$(curl -sS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://connect.example.com" | jq -r .value)
      echo "::add-mask::$TOKEN"
      curl -sS -H "Authorization: Bearer $TOKEN" \
        "https://connect.example.com/v1/secrets?ref=opw://Production/db/password"
```

A job that uses an environment has `sub` = `repo:acme/app:environment:production`.

### GitLab CI

```yaml
deploy:
  id_tokens:
    OPW_ID_TOKEN:
      aud: https://connect.example.com
  script:
    - curl -sS -H "Authorization: Bearer $OPW_ID_TOKEN" "https://connect.example.com/v1/vaults"
```

```sh
opw connect trust add --name gitlab-deploy --issuer https://gitlab.com --audience https://connect.example.com \
  --subject 'project_path:acme/app:ref_type:branch:ref:main' --claim ref_protected=true --vault Production
```

### Kubernetes

Give the pod a token made for Connect:

```yaml
volumes:
  - name: opw-token
    projected:
      sources:
        - serviceAccountToken: { path: token, audience: https://connect.example.com, expirationSeconds: 3600 }
```

The cluster's issuer is in `kubectl get --raw /.well-known/openid-configuration`. Connect often can't reach it (or
needs the cluster CA: `NODE_EXTRA_CA_CERTS`); then give it the public keys as a file, and replace the file when the
cluster rotates them (it is read on every request):

```sh
kubectl get --raw /openid/v1/jwks > cluster-jwks.json
opw connect trust add --name api --issuer https://kubernetes.default.svc.cluster.local \
  --jwks-file cluster-jwks.json --audience https://connect.example.com \
  --subject system:serviceaccount:prod:api --vault Production
```

`--jwks-url` points at the keys directly when discovery isn't available. For a longer `expirationSeconds`, raise
`--max-token-age` to match.

## API

JSON in and out. `{vault}` and `{item}` are ids or names (URL-encoded).

| Request | Response |
| --- | --- |
| `GET /v1/health` | `{ status, offline }`. No token. |
| `GET /v1/secrets?ref=opw://vault/item/field` | `{ reference, value }` |
| `POST /v1/secrets` with `{ "references": { "NAME": "opw://…" } }` | `{ "values": { "NAME": "…" } }` |
| `GET /v1/vaults` | The vaults this token may use |
| `GET /v1/vaults/{vault}` | One vault |
| `GET /v1/environments?vault=` | [Environments](environments.md): `{ id, name, vault, updatedAt, variables: [names] }` (no values) |
| `GET /v1/environments/{name}?vault=` | One environment: `variables: [{ name, value, secret }]` and `values: { "NAME": "…" }`. Read-only, even for `--write` tokens. |
| `GET /v1/items?vault=&category=&tag=&search=` | Item summaries (no values), of one vault or all allowed ones |
| `GET /v1/items/{item}?vault=` | The item, values included. `vault` settles names used in several vaults. |
| `POST /v1/items` | Create. Body: `{ "vault": "…", "category": "api-credential", "title": "…", "fields": [{ "label": "credential", "value": "…" }] }` (the shape of `opw item template get`). 201. |
| `PATCH /v1/items/{item}?vault=` | Change `title`, `tags`, `notes`, `favorite`, `urls`, `fields`. |
| `DELETE /v1/items/{item}?vault=` | Move to Recently Deleted. 204. |

`GET /v1/secrets?ref=…&encoding=base64` returns any value as base64, for files that aren't text.

Without "View and copy passwords" on a vault, item responses leave out concealed values and one-time codes, and
secrets and environments are refused.

Errors are `{ "error": { "code", "message" } }`: 400 (bad request, or `binary`: a file that isn't text), 401 (no, unknown, expired or
revoked token, or an ID token no rule accepts), 403 (outside the token's vaults, read-only token, or the account isn't allowed), 404 (not found, or `ambiguous`: a name that matches several), 409 (changed
meanwhile), 503 (the OpenPassword server, or an ID token issuer's keys, can't be reached).

## Options

`opw connect serve`: `--port` (default 8484; 0 picks one; the address is the first line on stdout), `--host`,
`--allow-remote`, `--cache-ttl` (re-sync at most this often, default 10s), `--quiet`. `OPENPASSWORD_SERVER` overrides the
server address in the account token.

## Security

- Listens on 127.0.0.1. Any other address needs `--allow-remote`, and the traffic is then plain HTTP: put a TLS
  proxy in front, or keep it inside a private container network.
- Keys and decrypted items live in the process's memory. On disk: SHA-256 hashes of access tokens and the trust rules
  (`connect.json`, 0600: anyone who can write it can grant themselves access) and the service account session, encrypted with a key derived from the account token
  (`OPENPASSWORD_SERVICE_ACCOUNT_CACHE=0` turns that off).
- The request log (stderr) has method, path, status and time, never values or tokens; for ID tokens also the rule and
  the token's `sub`.
- An ID token is a bearer token too: whoever copies it can use it until it expires or passes `--max-token-age`. Keep
  it out of logs, and use TLS between the workload and Connect.
- Item usage reports (when the account has **Report item usage** on) name the service account Connect signed in with,
  not the workload that asked; match them with Connect's request log. Only item and vault ids are sent.
- Whoever holds an access token can read what it allows: treat it like a password, name the vaults, and set an
  expiry.
