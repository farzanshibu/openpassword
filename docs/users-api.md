# Users API

List, read, suspend and reactivate the people of an account from scripts, for example when an HR system says someone
has left. Simple REST, JSON responses, the same tokens as the [Events API](events-api.md).

The server holds no keys, so this API can't invite, confirm or delete people, change roles or grant vaults: those need
a signed-in person (the admin console, `opw user`) or [SCIM with the bridge](scim.md).

## Tokens

An owner or administrator creates them in **Admin console → Integrations → Events and Users API**:

| Scope | Allows |
| --- | --- |
| `users:read` | `GET /api/users`, `GET /api/users/{id}` |
| `users:write` | `POST /api/users/{id}/suspend`, `POST /api/users/{id}/reactivate` |

`users:write` doesn't include `users:read`. Expiry, revocation, hashed storage and the `opwev_…` format are as for the
Events API. A token acts with the authority of the person who created it: once that person is suspended, removed or no
longer an owner or administrator, its users scopes stop working (403 `creator_not_admin`). Create a new token.

Treat a `users:write` token like an administrator's password: it can lock everyone but owners out.

## Endpoints

```
Authorization: Bearer opwev_…

GET  /api/users                     { items, cursor, has_more }
GET  /api/users/{id}                one user
POST /api/users/{id}/suspend        the user, suspended; their sessions end at once
POST /api/users/{id}/reactivate     the user, back in the state they had
```

`GET /api/users` lists people in the order they joined. Query parameters: `email`, `state`, `role` (exact matches),
`limit` (1–1000, default 100) and `cursor` (from the previous page, while `has_more` is true). Service accounts, the
SCIM bridge account and invitations nobody has accepted yet aren't listed.

```json
{
  "uuid": "…", "email": "mia@example.com", "name": "Mia",
  "role": "owner | admin | member | guest",
  "state": "active | invited | suspended | recovery | recovery_pending",
  "authMethod": "password | sso", "mfaEnabled": true,
  "createdAt": "2026-12-14T10:00:00.000Z", "lastAuthAt": null,
  "managedBy": "scim | null", "externalId": null
}
```

`invited` means signed up and waiting for an administrator to confirm them.

```sh
TOKEN=opwev_…
ID=$(curl -s -H "Authorization: Bearer $TOKEN" "https://vault.example.com/api/users?email=mia@example.com" | jq -r '.items[0].uuid')
curl -s -X POST -H "Authorization: Bearer $TOKEN" "https://vault.example.com/api/users/$ID/suspend"
```

Suspending someone already suspended (or reactivating someone who isn't) succeeds and changes nothing.

## Rules

| Refused | Status and code |
| --- | --- |
| Suspending or reactivating an **owner** (use the admin console) | 403 `owner_protected` |
| Suspending the person who created the token | 409 `self` |
| Suspending the last active administrator | 409 `last_admin` |
| Someone whose account recovery is under way | 409 `recovery` |
| Reactivating someone your identity provider deactivated | 409 `scim_deactivated` |
| Missing scope | 403 `scope` |

Other errors: 401 (`unauthorized`, `token_revoked`, `token_expired`), 404 (no such person in this account), 429. The
body is `{ "error", "code" }`.

Limits: 600 requests a minute per token, of which 60 changes; 30 failed authentications a minute per address. A 429
carries `Retry-After`.

## Audit log

Each change is one entry (`member.suspend`, `member.reactivate`) in the activity log, the activity webhook and the
Events API's `auditevents`, with no actor and `aux_info: { "via": "users_api", "tokenId", "name", "email" }`.

## People managed by SCIM

`managedBy: "scim"` marks people your identity provider provisions. It remains the source of truth for them:

- **Suspending** them through this API works at once, as an emergency brake, but the identity provider's next update
  that says `active: true` reactivates them. To keep someone out, deactivate them in the identity provider.
- **Reactivating** someone the identity provider deactivated is refused (409 `scim_deactivated`): reactivate them there.
  (An owner or administrator can still do it in the admin console.) If they were already suspended when the identity
  provider deactivated them, that deactivation isn't recorded and doesn't block reactivation.
