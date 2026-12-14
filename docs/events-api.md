# Events API

Read-only access to an account's **sign-in attempts**, **item usage** and **audit events** (the activity log) for
SIEM tools — Splunk, Elastic, Microsoft Sentinel, Datadog… — paged with cursors.

## Tokens

An owner or administrator creates tokens in **Admin console → Integrations → Events and Users API**:

- **scopes**: any of `signinattempts`, `itemusages`, `auditevents` (a token can only read those streams; 403 `scope`),
  and `users:read`, `users:write` for the [Users API](users-api.md);
- **expiry**: 30, 90, 180 or 365 days, or never (`401 token_expired` afterwards);
- **revocable** at once (`401 token_revoked`); revoked tokens stay listed;
- shown **once**: the server stores only its SHA-256. Tokens look like `opwev_…` (43 base64url characters after the prefix);
- rate-limited to 600 requests a minute per token;
- creating and revoking are audit events (`events.token_create`, `events.token_revoke`).

API for administrators (session-authenticated): `GET /api/admin/events/tokens`, `POST /api/admin/events/tokens`
`{ name, scopes, expiresInDays | null }` → the token, `DELETE /api/admin/events/tokens/{id}`.

## Reading events

```
GET /api/events                       introspection: account, token (name, scopes, expiry), streams, retentionDays
GET /api/events/{stream}              one page, oldest first
Authorization: Bearer opwev_…
```

Query parameters for a stream:

| Parameter | Meaning |
| --- | --- |
| `cursor` | Continue after a previous page. Other parameters except `limit` are ignored. |
| `start_time`, `end_time` | A reset: ISO 8601 or milliseconds since the epoch. Default: every event kept, no end (so the cursor keeps following new events). |
| `limit` | 1–1000, default 100. |

Response:

```json
{ "items": [ … ], "cursor": "eyJzIjoi…", "has_more": true }
```

Keep calling with the returned `cursor` while `has_more` is true; then store the last cursor and poll with it later
— you'll get exactly the events recorded since, in order. Pages follow insertion order, so an event can't be skipped
or repeated. A cursor belongs to its stream (400 `invalid_cursor` otherwise).

### `signinattempts`

```json
{
  "uuid": "…", "timestamp": "2026-12-14T10:00:00.000Z",
  "category": "success | credentials_failed | mfa_failed",
  "type": "password | sso | failed",
  "target_user": { "uuid": "…", "name": "Mia", "email": "mia@example.com" },
  "client": { "ip_address": "203.0.113.5", "device": "Chrome on macOS" },
  "details": { … }
}
```

### `itemusages`

Reported by OpenPassword's apps, and by `opw`, `opw connect` and `@openpassword/sdk`, when someone (or a service
account) opens, reveals, copies, fills, shares, exports or prints an item
(policy **Report item usage**, on by default). Item titles and vault names are end-to-end encrypted, so events carry
ids only; administrators see titles of items they can open in Admin → Reports. Because the apps report it, a
modified app can leave events out.

```json
{
  "uuid": "…", "timestamp": "…",
  "action": "open | reveal | copy | fill | share | export | print",
  "field": "username | password | otp | card | other | null",
  "vault_uuid": "…", "item_uuid": "…",
  "user": { "uuid": "…", "name": "Mia", "email": "mia@example.com" },
  "client": { "app_name": "Chrome on macOS", "ip_address": "…" }
}
```

### `auditevents`

Every activity-log entry except sign-in attempts: people, vaults and access, items (create/update/move/archive/
trash/delete/import/share), groups, policies, recovery, devices, Travel Mode, SSO settings, attachments, tokens…

```json
{
  "uuid": "…", "timestamp": "…", "action": "vault.grant",
  "actor": { "uuid": "…", "name": "Olivia", "email": "olivia@example.com" },
  "object_type": "vault", "object_uuid": "…",
  "aux_info": { "userId": "…", "permission": "edit", "permissions": 2047 },
  "session": { "ip_address": "…" }
}
```

## Retention

Item-usage events are kept for `EVENTS_RETENTION_DAYS` (default 120). The activity log (sign-ins and audit events)
is kept as before.

## Example

```sh
TOKEN=opwev_…
curl -s -H "Authorization: Bearer $TOKEN" https://vault.example.com/api/events/auditevents?limit=500 > page.json
CURSOR=$(jq -r .cursor page.json)
# later, and from then on:
curl -s -H "Authorization: Bearer $TOKEN" "https://vault.example.com/api/events/auditevents?cursor=$CURSOR"
```
