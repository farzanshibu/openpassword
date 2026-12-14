# SCIM 2.0 provisioning

Your identity provider (Okta, Microsoft Entra ID, Google Workspace…) can invite people into OpenPassword, suspend or
remove them, and manage groups that give access to vaults.

## Why there's a bridge

OpenPassword is end-to-end encrypted: a person can use a shared vault only once someone who holds its key (or a group
key) wraps that key to the person's public key. **The server can't do that**, because it never holds keys. So
provisioning has two halves:

```
 IdP ──SCIM 2.0 (bearer token)──▶ OpenPassword server ◀──(work list, wrapped keys)── opw scim-bridge (holds group keys)
```

- The server takes SCIM requests: it creates invitations, suspends people, and records group memberships as
  *pending*. Removals take effect at once.
- The bridge, a small process you run, signs in like any client. Every 30 seconds it gives new SCIM groups their
  keys, confirms people who finished signing up, and wraps group keys for pending memberships.

People still choose their own account password and get their own Secret Key when they accept the invitation.

## Set it up

1. **Token.** Admin console → Integrations → SCIM provisioning → *New SCIM token* (owners and administrators).
   It's shown once. The base URL is `https://<your server>/scim/v2`.
2. **Bridge account.** In the same panel, *Create bridge account* (owners only). Copy its `opw_sa_…` token.
3. **Run the bridge** (below).
4. **Configure your identity provider** (below) and assign people and groups to it.
5. **Give the groups vault access.** Once the bridge has keyed a group (a few seconds), open the vault in Admin →
   Vaults and share it with the group.

### Run the bridge

With Docker Compose, next to the server:

```bash
# .env
SCIM_BRIDGE_TOKEN=opw_sa_…
```

```bash
docker compose --profile scim up -d
```

Or on another machine, with the CLI:

```bash
OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_… opw scim-bridge            # --interval 30 (minimum 10), --port 8485
OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_… opw scim-bridge --once     # one pass, e.g. from cron
```

`--server <url>` (or `OPENPASSWORD_SERVER`) reaches the server at a different address than the one in the token. The bridge
serves `GET /health` (503 until a pass succeeds, or when none has for a while) and `GET /metrics` (Prometheus:
`opw_scim_bridge_*`) on 127.0.0.1, and logs one JSON object per line to stderr (ids only, no names or addresses).
It keeps keys in memory only; a restart signs in again. Run one bridge per account.

### Okta

1. Applications → Browse App Catalog → **SCIM 2.0 Test App (OAuth Bearer Token)** (or your own app integration with
   SCIM provisioning turned on under General).
2. Provisioning → Configure API Integration: base URL `https://<server>/scim/v2`, and paste the SCIM token as the
   OAuth bearer token. *Test API Credentials*.
3. Set the application username format to **Email** (`userName` must be the person's email address).
4. Provisioning → To App: enable *Create Users*, *Update User Attributes* and *Deactivate Users*.
5. Assign people, then use *Push Groups* for the groups that should give vault access.

### Microsoft Entra ID

1. Enterprise applications → New application → *Create your own application* (non-gallery).
2. Provisioning → Automatic: Tenant URL `https://<server>/scim/v2`, Secret Token = the SCIM token. *Test
   Connection*.
3. Attribute mappings: `userName` must be the email address. If your user principal names aren't mailboxes, map
   `userName` from `mail`.
4. To make Entra guests OpenPassword guests, map `userType` to `userType`.
5. Assign users and groups, then start provisioning. Entra runs on its own schedule (about every 40 minutes).

### Google Workspace

Google can provision to a custom SAML app only through its **custom SCIM profiles** feature, which was in limited
beta when this was written ([Google's help page](https://knowledge.workspace.google.com/admin/users/advanced/automated-user-provisioning-with-custom-scim-profiles));
this guide hasn't been tested against it. If your app's page has an *Autoprovisioning* option: add a custom SAML app
(it's used only for provisioning; OpenPassword's single sign-on is OpenID Connect), turn it on for the people to
provision, and give Autoprovisioning the base URL and SCIM token, mapping `userName` to the primary email. Check
whether your profile sends groups; without them, manage groups in OpenPassword. If the option isn't there, Google
Workspace can't provision into OpenPassword directly.

## Behaviour

`Authorization: Bearer opwscim_…`. Tokens are stored hashed, belong to one account, can expire and be revoked (at
once), and are limited to 600 requests a minute.

| Endpoint | Behaviour |
| --- | --- |
| `GET /scim/v2/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | Patch supported; filters `attribute eq "value"` (`userName`, `externalId`, `displayName`, `id`); no bulk, sort or ETags. |
| `GET /scim/health` | 200 when the token works. |
| `POST /scim/v2/Users` | Creates an invitation and emails it. `userName` must be the email address. The id stays the same when the person signs up. Someone who already has an account: 409 `uniqueness`. An invitation an administrator already sent (member or guest) is taken over. |
| `GET /scim/v2/Users[/{id}]` | People, and invitations made or taken over by SCIM. `active` is false when suspended. |
| `PUT`/`PATCH /scim/v2/Users/{id}` | `active: false` suspends and ends sessions (also before sign-up or confirmation); `true` puts them back where they were. Name and `externalId` change; the email address can't. |
| `DELETE /scim/v2/Users/{id}` | An invitation is revoked. A person is **suspended** (and stays visible with `active: false`), or removed with their Personal vault if you choose *Delete* in the settings. |
| `POST /scim/v2/Groups` | Creates a group without keys. The name must not be used by any other group. |
| `GET`/`PUT`/`PATCH`/`DELETE /scim/v2/Groups/{id}` | Members who need the group key are pending until the bridge wraps it; they're listed as members right away. Removals are immediate. |

Only groups created through SCIM are visible to SCIM, so a token can't add anyone to your other groups, and built-in
groups can't be touched. Service accounts are invisible.

**Owners** can't be suspended, reactivated or removed through SCIM.

**Guests** (one vault, no groups): people whose SCIM `userType` equals the *Guest user type* setting (default
`Guest`), or who are added to the *Guest group* before they sign up, are invited as guests. Adding a guest to any
other group is refused. The bridge confirms guests without giving them anything; an administrator shares their one
vault. The guest group itself never gets keys.

Every change is an activity-log entry (`scim.*`), also in the [Events API](events-api.md).

## Security

- The bridge holds the keys of every SCIM group, so it can decrypt every vault those groups open. Run it on
  infrastructure you trust as much as your identity provider, and give SCIM groups only the vaults they need. Don't
  share other groups' keys with it.
- The bridge account can do nothing else. The server lets it confirm only people who signed up from a SCIM
  invitation, give them only the keys of SCIM groups the identity provider put them in, give a new SCIM group keys
  (held by itself, owners and administrators), and hand out missing keys to those groups' members. It can't read
  items or people, change roles, policies, recovery, single sign-on or vault access.
- A stolen SCIM token can't read anything. It can invite addresses (and the bridge would confirm whoever controls
  them, into the SCIM groups the token puts them in), and suspend or remove people other than owners. Treat it like an
  administrator credential: revoke it in the panel if in doubt.
- Deleting a person is irreversible, so suspending is the default.
- If the bridge can't reach the server over an untrusted network, use `https://`. (In the Compose file it talks to
  `web:3000` inside the private network.)

## Limits

- **Team Members and "Everyone" vaults:** the bridge gives out SCIM group keys only. A provisioned person is listed
  in Team Members but doesn't get its key, so give access through SCIM groups, or have an owner share the Team
  Members key from Admin → Groups.
- Existing groups can't be handed to the identity provider; SCIM creates its own.
- A replacement bridge doesn't hold the keys of existing groups: use *Share group keys* in the panel.
- No bulk operations, `/Me`, password sync (there is no server-side password) or vault provisioning.
- Removing someone from a group deletes their wrapped key; the group key isn't rotated (the same as removing them
  in the admin console).
