# Vault permissions, guests, collections and related items

_OpenPassword's vault model. Code: `packages/core/src/permissions.ts`, `apps/web/src/server/vaults.ts`._

## The twelve permissions

Each grant — to a person or to a group — is a bitmask of these permissions. A person's **effective permissions**
in a vault are the union of their own grant and the grants of every group they're in (and hold the key of).

| Bit | Permission | What it allows | Enforced by | How exactly |
| ---: | --- | --- | --- | --- |
| 1 | `view_items` — View items | See the vault and its items; fill them with the extension | **Encryption** | Only people/groups with a grant receive the vault key. Without it nobody can decrypt the items — not even the server. Every other permission requires it. |
| 2 | `create_items` — Create items | New items and attachments; move or copy items *into* the vault | **Server** | `PUT /api/items/{id}` for a new id, and uploads, are refused. |
| 4 | `edit_items` — Edit items | Change existing items (fields, attachments, favorites, tags) | **Server** | `PUT /api/items/{id}` with the same state is refused. Requires View and copy passwords (editing shows every field). |
| 8 | `archive_items` — Archive items | Move items to and from the Archive | **Server** | A save that changes the state between active and archived is refused. Requires Edit items: the archive flag is inside the encrypted item, so the server can't tell an archive from an edit. |
| 16 | `delete_items` — Delete items | Recently Deleted, restore, delete for good, move *out* of the vault, attachment clean-up | **Server** | Saves to/from `trashed`, `DELETE /api/items/{id}`, moving to another vault and `POST /api/files/reconcile` are refused. Requires Edit items. |
| 32 | `view_and_copy_passwords` — View and copy passwords | Reveal and copy concealed fields (passwords, card numbers, SSH keys, one-time passwords) | **Apps only** | Apps hide them and won't copy them; the extension can still fill them. Anyone with View items holds the vault key, so a modified app could read them. |
| 64 | `view_item_history` — View item history | Earlier versions, password history, restoring a version | **Apps only** | History is stored inside each encrypted item. |
| 128 | `import_items` — Import items | Import files into the vault | **Server** (for declared imports) | Saves marked `import: true` (apps mark every imported item) are refused. Someone with Create items can still add items one at a time. Requires Create items. |
| 256 | `export_items` — Export items | Include the vault in exports | **Apps only** | Apps leave the vault out of exports. The account's export policy also applies. |
| 512 | `copy_and_share_items` — Copy and share items | Share links, duplicate, copy to another vault | **Apps only**, share links **server** | `POST /api/shares` needs Copy and share items **and** View and copy passwords. Duplicating/copying is refused by apps. |
| 1024 | `print_items` — Print items | Print items | **Apps only** | Apps don't offer printing. |
| 2048 | `manage_vault` — Manage vault | Rename, icon, Travel Mode setting, delete the vault, choose who has access with which permissions | **Server** | `PATCH/DELETE /api/vaults/{id}` and the access routes are refused. Manage vault doesn't imply editing items. |

Requirements are added automatically (`normalizePermissions`): granting Archive items also grants Edit items, View
and copy passwords and View items. Turning a permission off in the UI also turns off what depends on it
(`togglePermission`). History, Export, Copy and share and Print require View and copy passwords and View item
history.

**Presets** (`PERMISSION_PRESETS`):

| Preset | Bitmask | Permissions |
| --- | ---: | --- |
| Fill only | 1 | View items |
| View | 97 | View items, View and copy passwords, View item history |
| View & Edit | 2047 | Everything but Manage vault |
| Manage | 4095 | All twelve |

**Migration (schema v5).** Grants made before granular permissions are converted: `view` → View (97), `edit` →
View & Edit (2047), `manage` → Manage (4095). The `permission` column stays, holding the closest of the earlier
levels (`legacyPermission`: `manage` with Manage vault, `edit` with any item-changing permission, else `view`), and a
row written without `permissions` (by older code) is read from it. The API sends both `permission` (for older apps)
and `permissions`.

**Last manager.** A vault keeps at least one person with Manage vault: removing or downgrading the last one is
refused with 409 `last_manager`.

### What the server checks, by request

| Request | Needs (in the vault) |
| --- | --- |
| `GET /api/sync`, `GET /api/files/{id}` | View items (anything else: the vault isn't there / 404) |
| `PUT /api/items/{id}` new item | Create items (+ Import items with `import: true`; + Archive/Delete items if not created active) |
| `PUT /api/items/{id}` same state | Edit items |
| active ↔ archived | Edit items + Archive items |
| to/from trashed, `DELETE /api/items/{id}` | Edit items + Delete items |
| other `vaultId` | Delete items in the old vault, Create items in the new one |
| `POST /api/files` | Create items or Edit items |
| `DELETE /api/files/{id}` | Edit items |
| `POST /api/files/reconcile` | Delete items |
| `POST /api/shares` | Copy and share items + View and copy passwords (and not a guest, and the sharing policy) |
| `PATCH`/`DELETE /api/vaults/{id}`, `PUT`/`DELETE /api/vaults/{id}/access`, `…/groups` | Manage vault (leaving a vault yourself needs nothing) |

A 403 carries `permission` (the missing permission's name) in its JSON body.

Saves are conditional: `PUT /api/items/{id}` sends `baseVersion` (0 for a new item), and the server answers 409
`conflict` with its `current` record when the item changed since, or 410 `deleted` when it was deleted permanently.
Apps that keep changes made offline replay them this way and check permissions before queueing them; the server
checks again when they arrive (see [Offline changes](security-whitepaper.md#offline-changes)).

## What every app must check

The server enforces the server permissions whatever app is used; the rest is up to the apps. Every client gets
`permissions` (bitmask) on each vault in `GET /api/sync` (`VaultRecord.permissions`; missing from servers older than
schema v5 — then use `fromLegacyPermission(permission)`). Use `vaultCan(vault, name)` from `@openpassword/core`.

**All apps (web, extension, desktop, mobile, CLI/SDK):**

1. *View and copy passwords* — without it: don't reveal or copy concealed fields (`isConcealedField`: concealed,
   one-time password, SSH key, card number, or a field with purpose PASSWORD), don't show one-time password codes,
   don't offer Large Type. **Filling is allowed** (that's the point of "Fill only").
2. *View item history* — without it: hide the history and password history; don't offer restoring a version.
3. *Export items* — leave items of vaults without it out of every export.
4. *Copy and share items* — without it: no Share, Duplicate or "Copy to vault".
5. *Print items* — without it: no Print.
6. Grey out actions the server would refuse, using `permissionsForSave(prev, next)` / `missingPermission(vaults, …)`
   (create, edit, archive, delete, move) and `vaultCan(v, "manage_vault")` for vault settings and access.
7. Offer only vaults with *Create items* as targets for new items, saves and moves; *Import items* for imports.
8. Send `fileIds: itemFileIds(item)` with every `PUT /api/items/{id}` and `itemId` with uploads, so attachments
   are deleted with their item. Mark imported items with `import: true`.
9. Don't treat `permission !== "view"` as "can change anything": with custom permissions the server may still refuse.
10. Guests (`user.role === "guest"`): no Personal vault (don't assume one; `personalVault()` falls back to a vault
    with Create items), no sharing, no admin console, no "new vault".
11. Report item usage when `policies.itemUsageReporting` is on: `POST /api/items/usage` with `{ itemId, vaultId,
    action: open|reveal|copy|fill|share|export|print, field?: username|password|otp|card|other }` — ids and kinds
    only, never values or titles; batch them (≤ 200 per request).

**Per app — status:**

| App | Status |
| --- | --- |
| Web app (`apps/web`) | Done: all of the above (`lib/vault-model.ts`: `can`, `useCan`, `canShareLinks`; field view, item list/detail menus, keyboard shortcuts, move/copy, history, import/export targets, print, share, editor vault picker). Offline, item changes are checked with `permissionsForSave` against the last synced permissions before they're queued; a later refusal by the server is reported and the change dropped. |
| CLI (`apps/cli`) | Done: saves checked with `permissionsForSave` (create/edit/archive/delete/move), `item create`/`document create` need Create items, `item move` needs Create items in the destination and Delete items (move) or Copy and share items (`--copy`) in the source, `import` needs Import items and marks saves as imports, `item get --reveal` needs View and copy passwords, `vault list --format json` shows `permissions`, saves send `fileIds`. |
| SDK (`packages/sdk`) | Done: the same save checks; `items.create` needs Create items; `read`/secret references to concealed values or `?attribute=otp` need View and copy passwords (`forbidden`); saves send `fileIds`. |
| Browser extension (`apps/extension`) | Done (Chrome, Firefox, Safari builds). Saves need Edit items (updates) / Create items (new logins, cards, addresses, passkeys, sign-in methods — first vault with Create items, Personal first); in vaults without View and copy passwords the background strips concealed values before the popup sees them (no reveal/copy; filling allowed); no share/duplicate (the extension has neither); `fill`/`open`/`copy`/`reveal` usage reported in batches; `fileIds` sent on saves; guests handled (no Personal vault assumed). See apps/extension/README.md. |
| Desktop (`apps/desktop`) | Done. Uses the web app's UI, so items 1–8 come with it. Quick Access (copy/type refused for concealed fields in Fill-only vaults; Fill and username copy allowed), the macOS AutoFill index (fill-only logins marked `fillOnly`, never shown), Save new login / AutoFill passkeys (Create items; Edit items to add to an existing login) and the SSH agent (no keys from vaults without View and copy passwords) follow the rules; Quick Access reports `copy`/`fill`. See apps/desktop/README.md "Vault permissions, Travel Mode, usage reports". |
| Mobile (`apps/mobile`) | Done: `vaultCan` checks for editing and creating items |

## Guests

A **guest** (`role = "guest"`, invited as such from Admin → Invitations) is limited to **one shared vault**:

- no Personal vault (sign-up doesn't create one) and not in the built-in Team Members group (so no Everyone vault);
- the server refuses a second vault (409 `guest_single_vault`), Manage vault (400 `guest_manage`), adding them to a
  group (400 `guest_group`), creating vaults, share links, and changing a guest's role to member or a member's to
  guest (409 `guest_role`: invite again instead);
- `GET /api/members` returns only themselves, `GET /api/groups` nothing, and the access lists of their vault are
  refused (403): guests can't see other people or vaults;
- the admin console (like for members) is closed to them;
- admins confirm a guest without vaults, then give them their vault from Admin → People (or the vault's People tab);
  Admin → People has a Guests filter and the dashboard counts them (`counts.guests`).

## Collections

A **collection** is a person's own grouping of vaults (e.g. "Work"), shown as a switcher at the top of the sidebar.
It filters the vault list and items; it never changes access. Stored in `collections` (one row per collection) as
`{ name, icon, color, vaultIds, includeNewVaults, excludedVaultIds, order }` **encrypted with the person's account key**
(AAD `collection:<id>`), so the server learns neither names nor vaults. Synced in every `GET /api/sync` response
(`collections`), written with `PUT /api/collections/{id}` (`baseVersion`, 409 on conflict) and `DELETE`. With
*Include new vaults*, vaults the person gets later join automatically (`excludedVaultIds` lists the exceptions).
The selected collection is a per-device setting.

## Related items

Items link to each other with **reference fields** (the field type "Sign in with" uses) marked `related: true`, in a
"Related Items" section of the linking item (`addRelatedItem`, `removeRelatedItem`). They're end-to-end encrypted with
that item. Apps show links in **both directions** (`relatedLinks`): the linked item lists the items that link to it,
including "Sign in with" links. A link to an item in a vault someone can't open shows "Item not available".
`signInMethods` ignores related links. Linking needs Edit items in the linking item's vault.

## Attachments

Attachments are linked to the items that use them (`file_refs`): apps send `itemId` with an upload and `fileIds`
(current version + history) with each save. The server then deletes an attachment when the last item using it is
deleted for good or purged from Recently Deleted (copies of an item share attachments), and all of a vault's
attachments with the vault. A clean-up runs at startup and hourly: attachments of vaults that no longer exist,
linked attachments no item uses (after an hour), links to items never saved (after a day), and encrypted files on
disk without a row (after an hour). Attachments uploaded by older apps that never linked them are removed by
`POST /api/files/reconcile`, which the web app runs once a day per vault where the person has Delete items (and
from Settings → Account → Clean Up): it lists every live item of the vault with its attachments, as of its last
sync (409 `stale`/`incomplete` otherwise), and the server deletes the vault's unused attachments older than a day.
Migration v5 removed the rows of attachments whose vault no longer exists; their files go at the next clean-up.
Settings → Account shows storage used against `ATTACHMENT_QUOTA_MB` and per vault (`GET /api/files`).
