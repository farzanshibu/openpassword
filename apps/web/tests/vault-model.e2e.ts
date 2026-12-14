/**
 * End-to-end test of the vault model against a running server: the 12 vault permissions (what the server
 * refuses), single-vault guests, collections, related items, the attachment lifecycle (deletion with items and
 * vaults, garbage collection, quota) and the Events API (cursors, token scopes, expiry, revocation) with item usage.
 *
 *   node --experimental-strip-types --no-warnings tests/vault-model.e2e.ts http://localhost:3000 path/to/.data
 *
 * Start the server with ATTACHMENT_QUOTA_MB=3 to also test the storage quota (skipped otherwise).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  ALL_PERMISSIONS,
  ApiClient,
  ApiError,
  KeyRing,
  PERM,
  addRelatedItem,
  applySync,
  createAccountMaterial,
  decryptCollections,
  encryptCollection,
  encryptFile,
  encryptItem,
  emptyCollection,
  generateSecretKey,
  importPublicKey,
  itemFileIds,
  newId,
  newItem,
  newVaultRecord,
  normalizePermissions,
  presetMask,
  relatedLinks,
  wrapVaultKey,
  type EventPage,
  type Item,
  type ItemState,
  type UnlockedKeyset,
} from "../../../packages/core/src/index.ts";

const BASE = process.argv[2] ?? "http://localhost:3000";
const DATA = process.argv[3] ?? path.join(process.cwd(), ".data");
const run = Date.now().toString(36);
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};
const db = () => new DatabaseSync(path.join(DATA, "openpassword.db"), { timeout: 5000 });
function sql(q: string, ...p: (string | number | null)[]) {
  const d = db();
  try {
    return d.prepare(q).run(...p);
  } finally {
    d.close();
  }
}
function row(q: string, ...p: (string | number | null)[]) {
  const d = db();
  try {
    return d.prepare(q).get(...p);
  } finally {
    d.close();
  }
}

function lastMail(to: string): string {
  const dir = path.join(DATA, "outbox");
  const files = fs.readdirSync(dir).filter((f) => f.includes(to.replace(/[^a-z0-9@.]/gi, "_"))).sort();
  return fs.readFileSync(path.join(dir, files[files.length - 1]), "utf8");
}

const PERSONAL = { name: "Personal", description: "", icon: "personal" as const, color: "#4f7cff" };

async function signup(email: string, opts: { type?: "individual" | "business"; inviteToken?: string } = {}) {
  const api = new ApiClient({ baseUrl: BASE });
  let emailToken: string | undefined;
  if (!opts.inviteToken && (await api.signupConfig()).emailVerification) {
    const { verificationId } = await api.signupEmail(email);
    emailToken = (await api.signupEmailVerify(verificationId, lastMail(email).match(/^\d{6}$/m)![0])).emailToken;
  }
  const secretKey = generateSecretKey();
  const password = "a long enough passphrase 42";
  const m = await createAccountMaterial(email, password, secretKey);
  const personal = await newVaultRecord(PERSONAL, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: opts.inviteToken ? undefined : { name: `Model ${run}`, type: opts.type ?? "business" },
    inviteToken: opts.inviteToken,
    user: { name: email.split("@")[0], email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "vault-model e2e",
    emailToken,
  });
  api.token = s.token;
  return { api, email, keys: m.keys, id: s.user.id, personalVaultId: personal.record.id, session: s };
}
type Person = Awaited<ReturnType<typeof signup>>;

async function open(p: { api: ApiClient; keys: UnlockedKeyset }) {
  const ring = new KeyRing(p.keys);
  const r = await p.api.sync();
  return { ring, raw: r, ...(await applySync(ring, r, {}, true)) };
}

const forbidden = (perm?: string) => (e: unknown) => e instanceof ApiError && e.status === 403 && (!perm || (e.data as { permission?: string })?.permission === perm);
const status = (n: number, code?: string) => (e: unknown) => e instanceof ApiError && e.status === n && (!code || e.code === code);

async function save(api: ApiClient, key: CryptoKey, item: Item, opts: { baseVersion?: number; import?: boolean } = {}) {
  const e = await encryptItem(key, item);
  return api.putItem(item.id, { vaultId: item.vaultId, ...e, baseVersion: opts.baseVersion ?? item.version, fileIds: itemFileIds(item), ...(opts.import ? { import: true } : {}) });
}
const withState = (it: Item, s: ItemState): Item => ({ ...it, archivedAt: s === "archived" ? Date.now() : null, trashedAt: s === "trashed" ? Date.now() : null });

// ───────────────────────────── setup ─────────────────────────────

console.log(`OpenPassword vault model e2e against ${BASE}`);
const owner = await signup(`owner-${run}@example.com`);
const inviteAndJoin = async (who: string, role: "member" | "guest") => {
  const inv = await owner.api.invite({ email: `${who}-${run}@example.com`, role });
  const p = await signup(`${who}-${run}@example.com`, { inviteToken: inv.token });
  await owner.api.confirmMember(p.id, []);
  return p;
};
const mia = await inviteAndJoin("mia", "member");
const vault = await newVaultRecord({ name: "Ops", description: "", icon: "code", color: "#8e4ec6" }, "shared", owner.keys.publicKey);
await owner.api.createVault(vault.record);
const other = await newVaultRecord({ name: "Other", description: "", icon: "home", color: "#30a46c" }, "shared", owner.keys.publicKey);
await owner.api.createVault(other.record);
const miaPub = await importPublicKey((await owner.api.adminMembers()).find((m) => m.id === mia.id)!.publicKey!);
const grantMia = async (vaultRec: typeof vault, permissions: number) =>
  owner.api.grantVault(vaultRec.record.id, { userId: mia.id, permissions, encVaultKey: await wrapVaultKey(vaultRec.key, miaPub) });

// an item the owner made, that Mia will try to change
const base = newItem("LOGIN", vault.record.id, owner.id);
base.title = "Router admin";
let baseRec = await save(owner.api, vault.key, base, { baseVersion: 0 });

await step("grants: legacy levels map to presets; bitmasks are normalized; invalid ones refused", async () => {
  await owner.api.grantVault(vault.record.id, { userId: mia.id, permission: "view", encVaultKey: await wrapVaultKey(vault.key, miaPub) });
  let a = (await owner.api.vaultAccess(vault.record.id)).find((x) => x.userId === mia.id)!;
  assert.equal(a.permissions, presetMask("view"));
  assert.equal(a.permission, "view");
  await grantMia(vault, PERM.ARCHIVE_ITEMS);
  a = (await owner.api.vaultAccess(vault.record.id)).find((x) => x.userId === mia.id)!;
  assert.equal(a.permissions, PERM.ARCHIVE_ITEMS | PERM.EDIT_ITEMS | PERM.VIEW_AND_COPY_PASSWORDS | PERM.VIEW_ITEMS, "requirements added");
  assert.equal(a.permission, "edit");
  for (const bad of [0, -1, ALL_PERMISSIONS + 1, 1.5]) {
    await assert.rejects(owner.api.grantVault(vault.record.id, { userId: mia.id, permissions: bad, encVaultKey: await wrapVaultKey(vault.key, miaPub) }), status(400), `permissions ${bad}`);
  }
  const o = await open(mia);
  const v = o.vaults.find((x) => x.id === vault.record.id)!;
  assert.equal(v.permissions, a.permissions, "sync carries the bitmask");
  assert.equal(o.raw.vaults.find((x) => x.id === vault.record.id)!.permission, "edit", "…and the closest earlier level for older apps");
});

await step("View items only: the server refuses every change; reading and downloading still work", async () => {
  await grantMia(vault, PERM.VIEW_ITEMS);
  const o = await open(mia);
  const key = o.ring.vaultKeys.get(vault.record.id)!;
  const it = o.items[base.id];
  assert.equal(it.title, "Router admin", "can decrypt (View items is the vault key)");
  await assert.rejects(save(mia.api, key, newItem("SECURE_NOTE", vault.record.id)), forbidden("create_items"));
  await assert.rejects(save(mia.api, key, { ...it, title: "x" }), forbidden("edit_items"));
  await assert.rejects(save(mia.api, key, withState(it, "archived")), forbidden());
  await assert.rejects(save(mia.api, key, withState(it, "trashed")), forbidden());
  await assert.rejects(mia.api.deleteItem(base.id), forbidden());
  await assert.rejects(mia.api.uploadFile(vault.record.id, await encryptFile(key, new Uint8Array(100) as Uint8Array<ArrayBuffer>)), forbidden("edit_items"));
  await assert.rejects(mia.api.updateVault(vault.record.id, { travelSafe: true }), forbidden("manage_vault"));
  await assert.rejects(mia.api.createShare({ id: newId() + "share1", vaultId: vault.record.id, itemId: base.id, enc: { iv: "a", ct: "b" }, expiresAt: Date.now() + 3600e3, oneTime: false, emails: [] }), forbidden());
  await assert.rejects(mia.api.reconcileFiles({ vaultId: vault.record.id, syncedAt: Date.now(), refs: {} }), forbidden("delete_items"));
  // the owner's attachment can still be downloaded
  const f = await owner.api.uploadFile(vault.record.id, await encryptFile(vault.key, new Uint8Array(64) as Uint8Array<ArrayBuffer>), base.id);
  assert.ok((await mia.api.downloadFile(f.id)).length > 0);
  await owner.api.deleteFile(f.id);
});

await step("Create items (+ Import items): new items and uploads only; imports need Import items", async () => {
  await grantMia(vault, PERM.CREATE_ITEMS);
  let o = await open(mia);
  let key = o.ring.vaultKeys.get(vault.record.id)!;
  const mine = newItem("SECURE_NOTE", vault.record.id, mia.id);
  const up = await mia.api.uploadFile(vault.record.id, await encryptFile(key, new Uint8Array(200) as Uint8Array<ArrayBuffer>), mine.id);
  const rec = await save(mia.api, key, mine, { baseVersion: 0 });
  assert.equal(rec.version, 1);
  await assert.rejects(save(mia.api, key, { ...mine, title: "changed", version: rec.version }), forbidden("edit_items"), "can't edit even own items");
  await assert.rejects(save(mia.api, key, newItem("SECURE_NOTE", vault.record.id), { baseVersion: 0, import: true }), forbidden("import_items"));
  await assert.rejects(save(mia.api, key, withState(newItem("SECURE_NOTE", vault.record.id), "archived"), { baseVersion: 0 }), forbidden("archive_items"), "can't create straight into the Archive");
  await grantMia(vault, PERM.IMPORT_ITEMS);
  o = await open(mia);
  key = o.ring.vaultKeys.get(vault.record.id)!;
  assert.equal((await save(mia.api, key, newItem("SECURE_NOTE", vault.record.id), { baseVersion: 0, import: true })).version, 1);
  const log = await owner.api.activity({ action: "item.import" });
  assert.ok(log.some((l) => l.userId === mia.id), "imports are logged as item.import");
  await owner.api.deleteFile(up.id);
});

await step("Edit items: changes, but no archiving, deleting or moving", async () => {
  await grantMia(vault, PERM.EDIT_ITEMS);
  const o = await open(mia);
  const key = o.ring.vaultKeys.get(vault.record.id)!;
  const it = o.items[base.id];
  baseRec = await save(mia.api, key, { ...it, title: "Router admin (edited)" });
  assert.equal(baseRec.version, it.version + 1);
  const cur = { ...it, title: "Router admin (edited)", version: baseRec.version };
  await assert.rejects(save(mia.api, key, withState(cur, "archived")), forbidden("archive_items"));
  await assert.rejects(save(mia.api, key, withState(cur, "trashed")), forbidden("delete_items"));
  await assert.rejects(mia.api.deleteItem(base.id), forbidden("delete_items"));
  await assert.rejects(save(mia.api, key, newItem("LOGIN", vault.record.id), { baseVersion: 0 }), forbidden("create_items"));
});

await step("Archive items: to the Archive and back; Delete items: trash, restore, delete for good, move out", async () => {
  await grantMia(vault, PERM.ARCHIVE_ITEMS);
  let o = await open(mia);
  let key = o.ring.vaultKeys.get(vault.record.id)!;
  let it = o.items[base.id];
  let r = await save(mia.api, key, withState(it, "archived"));
  assert.equal(r.state, "archived");
  r = await save(mia.api, key, { ...withState(it, "active"), version: r.version });
  assert.equal(r.state, "active");
  await assert.rejects(save(mia.api, key, { ...withState(it, "trashed"), version: r.version }), forbidden("delete_items"));

  await grantMia(vault, PERM.DELETE_ITEMS);
  o = await open(mia);
  key = o.ring.vaultKeys.get(vault.record.id)!;
  it = o.items[base.id];
  r = await save(mia.api, key, withState(it, "trashed"));
  assert.equal(r.state, "trashed");
  r = await save(mia.api, key, { ...withState(it, "active"), version: r.version });
  assert.equal(r.state, "active");
  // moving out needs Delete items here and Create items in the destination
  await grantMia(other, PERM.VIEW_ITEMS);
  o = await open(mia);
  const otherKey = o.ring.vaultKeys.get(other.record.id)!;
  const moved = { ...o.items[base.id], vaultId: other.record.id };
  const enc = await encryptItem(otherKey, moved);
  await assert.rejects(mia.api.putItem(base.id, { vaultId: other.record.id, ...enc, baseVersion: o.items[base.id].version }), forbidden("create_items"));
  await grantMia(other, PERM.CREATE_ITEMS);
  r = await mia.api.putItem(base.id, { vaultId: other.record.id, ...enc, baseVersion: o.items[base.id].version });
  assert.equal(r.vaultId, other.record.id);
  // and for good
  const doomed = newItem("SECURE_NOTE", vault.record.id, owner.id);
  await save(owner.api, vault.key, doomed, { baseVersion: 0 });
  await mia.api.deleteItem(doomed.id);
  assert.ok((await mia.api.sync(Date.now() - 60_000)).items.find((x) => x.id === doomed.id)?.deleted);
});

await step("Copy and share items + View and copy passwords: share links (server-checked)", async () => {
  await grantMia(vault, presetMask("view")); // passwords + history, no sharing
  const it = newItem("LOGIN", vault.record.id, owner.id);
  await save(owner.api, vault.key, it, { baseVersion: 0 });
  const share = () => mia.api.createShare({ id: newId() + "share2", vaultId: vault.record.id, itemId: it.id, enc: { iv: "a", ct: "b" }, expiresAt: Date.now() + 3600e3, oneTime: false, emails: [] });
  await assert.rejects(share(), forbidden("copy_and_share_items"));
  await grantMia(vault, PERM.COPY_AND_SHARE_ITEMS);
  assert.ok((await share()).id);
});

await step("Manage vault: settings and access; a vault keeps at least one manager; permissions add up across groups", async () => {
  await grantMia(vault, PERM.MANAGE_VAULT);
  await mia.api.updateVault(vault.record.id, { travelSafe: true });
  const a = (await mia.api.vaultAccess(vault.record.id)).find((x) => x.userId === mia.id)!;
  assert.equal(a.permissions, PERM.MANAGE_VAULT | PERM.VIEW_ITEMS, "managing doesn't imply editing");
  await assert.rejects(save(mia.api, (await open(mia)).ring.vaultKeys.get(vault.record.id)!, newItem("LOGIN", vault.record.id), { baseVersion: 0 }), forbidden("create_items"));
  // Mia (manager) downgrades the owner, then can't downgrade herself: she'd be the last manager
  const ownerPub = await importPublicKey((await owner.api.adminMembers()).find((m) => m.id === owner.id)!.publicKey!);
  await mia.api.grantVault(vault.record.id, { userId: owner.id, permissions: presetMask("edit"), encVaultKey: await wrapVaultKey(vault.key, ownerPub) });
  await assert.rejects(mia.api.grantVault(vault.record.id, { userId: mia.id, permissions: PERM.VIEW_ITEMS, encVaultKey: await wrapVaultKey(vault.key, miaPub) }), status(409, "last_manager"));
  await assert.rejects(mia.api.revokeVault(vault.record.id, mia.id), status(409, "last_manager"));
  await mia.api.grantVault(vault.record.id, { userId: owner.id, permissions: ALL_PERMISSIONS, encVaultKey: await wrapVaultKey(vault.key, ownerPub) });
  // group grant + direct grant = union
  await grantMia(vault, PERM.VIEW_ITEMS);
  const { createSharedKeypair, groupAad } = await import("../../../packages/core/src/index.ts");
  const gid = newId();
  const g = await createSharedKeypair(groupAad(gid));
  await owner.api.createGroup({ id: gid, name: `Writers ${run}`, description: "", publicKey: g.publicKeyJwk, encPrivateKey: g.encPrivateKey, keys: [{ userId: owner.id, encGroupKey: await wrapVaultKey(g.holderKey, owner.keys.publicKey) }] });
  await owner.api.updateGroup(gid, { memberIds: [mia.id], keys: [{ userId: mia.id, encGroupKey: await wrapVaultKey(g.holderKey, miaPub) }] });
  await owner.api.grantVaultGroup(vault.record.id, { groupId: gid, permissions: PERM.CREATE_ITEMS, encVaultKey: await wrapVaultKey(vault.key, g.publicKey) });
  const v = (await open(mia)).vaults.find((x) => x.id === vault.record.id)!;
  assert.equal(v.permissions, normalizePermissions(PERM.CREATE_ITEMS), "direct View items ∪ group Create items");
  const groups = await owner.api.vaultGroupAccess(vault.record.id);
  assert.equal(groups.find((x) => x.groupId === gid)?.permissions, normalizePermissions(PERM.CREATE_ITEMS));
  await owner.api.revokeVaultGroup(vault.record.id, gid);
});

// ───────────────────────────── guests ─────────────────────────────

let guest: Person;
await step("guests: no Personal vault, one vault, no groups, can't see people or vaults, can't share", async () => {
  const inv = await owner.api.invite({ email: `gus-${run}@example.com`, role: "guest" });
  guest = await signup(`gus-${run}@example.com`, { inviteToken: inv.token });
  assert.equal(guest.session.user.role, "guest");
  assert.equal((await guest.api.sync()).vaults.length, 0, "no Personal vault");
  const gInfo = (await owner.api.adminMembers()).find((m) => m.id === guest.id)!;
  const gPub = await importPublicKey(gInfo.publicKey!);
  const team = (await owner.api.groups()).find((x) => x.name === "Team Members")!;
  await assert.rejects(owner.api.confirmMember(guest.id, [], [{ groupId: team.id, encGroupKey: "x" }]), status(400, "guest_single_vault"));
  await owner.api.confirmMember(guest.id, []);
  await owner.api.grantVault(vault.record.id, { userId: guest.id, permissions: presetMask("view"), encVaultKey: await wrapVaultKey(vault.key, gPub) });
  await assert.rejects(owner.api.grantVault(other.record.id, { userId: guest.id, permissions: presetMask("view"), encVaultKey: await wrapVaultKey(other.key, gPub) }), status(409, "guest_single_vault"));
  await assert.rejects(owner.api.grantVault(vault.record.id, { userId: guest.id, permissions: ALL_PERMISSIONS, encVaultKey: await wrapVaultKey(vault.key, gPub) }), status(400, "guest_manage"));
  const o = await open(guest);
  assert.deepEqual(o.vaults.map((v) => v.id), [vault.record.id]);
  assert.deepEqual((await guest.api.members()).map((m) => m.id), [guest.id], "sees only themselves");
  assert.deepEqual(await guest.api.shareableGroups(), []);
  await assert.rejects(guest.api.vaultAccess(vault.record.id), status(403, "guest"));
  await assert.rejects(guest.api.vaultGroupAccess(vault.record.id), status(403, "guest"));
  const nv = await newVaultRecord(PERSONAL, "shared", guest.keys.publicKey);
  await assert.rejects(guest.api.createVault(nv.record), status(403, "guest"));
  await assert.rejects(guest.api.createShare({ id: newId() + "share3", vaultId: vault.record.id, itemId: base.id, enc: { iv: "a", ct: "b" }, expiresAt: Date.now() + 3600e3, oneTime: false, emails: [] }), status(403, "guest"));
  await assert.rejects(guest.api.adminOverview(), status(403));
  const gid = newId();
  const { createSharedKeypair, groupAad } = await import("../../../packages/core/src/index.ts");
  const g = await createSharedKeypair(groupAad(gid));
  await owner.api.createGroup({ id: gid, name: `Guests? ${run}`, description: "", publicKey: g.publicKeyJwk, encPrivateKey: g.encPrivateKey, keys: [{ userId: owner.id, encGroupKey: await wrapVaultKey(g.holderKey, owner.keys.publicKey) }] });
  await assert.rejects(owner.api.updateGroup(gid, { memberIds: [guest.id], keys: [{ userId: guest.id, encGroupKey: await wrapVaultKey(g.holderKey, gPub) }] }), status(400, "guest_group"));
  await assert.rejects(owner.api.updateMember(guest.id, { role: "member" }), status(409, "guest_role"));
  await assert.rejects(owner.api.updateMember(mia.id, { role: "guest" }), status(409, "guest_role"));
  assert.equal((await owner.api.adminOverview()).counts.guests, 1);
});

// ───────────────────────────── collections ─────────────────────────────

await step("collections: encrypted with the account key, synced, private, optimistic concurrency", async () => {
  const id = newId();
  const c = { ...emptyCollection("Work"), id, vaultIds: [vault.record.id] };
  const rec = await mia.api.putCollection(id, { enc: await encryptCollection(mia.keys.symKey, c), baseVersion: 0 });
  assert.equal(rec.version, 1);
  const s = await mia.api.sync();
  const list = await decryptCollections(mia.keys.symKey, s.collections ?? []);
  assert.deepEqual(list.map((x) => [x.id, x.name, x.vaultIds]), [[id, "Work", [vault.record.id]]]);
  assert.deepEqual((await mia.api.sync(Date.now())).collections?.map((x) => x.id), [id], "also in delta syncs");
  const raw = JSON.stringify(s.collections);
  assert.ok(!raw.includes("Work") && !raw.includes(vault.record.id), "the server sees neither the name nor the vaults");
  await assert.rejects(mia.api.putCollection(id, { enc: await encryptCollection(mia.keys.symKey, c), baseVersion: 0 }), status(409, "conflict"));
  assert.equal((await mia.api.putCollection(id, { enc: await encryptCollection(mia.keys.symKey, { ...c, name: "Work 2" }), baseVersion: 1 })).version, 2);
  assert.deepEqual(await owner.api.collections(), [], "nobody else sees it");
  await assert.rejects(owner.api.putCollection(id, { enc: await encryptCollection(owner.keys.symKey, c), baseVersion: 2 }), status(404));
  await owner.api.deleteCollection(id); // no effect: not theirs
  assert.equal((await mia.api.collections()).length, 1);
  await mia.api.deleteCollection(id);
  assert.equal((await mia.api.collections()).length, 0);
});

// ───────────────────────────── related items ─────────────────────────────

await step("related items: stored encrypted in the linking item; both directions visible to someone who can open both", async () => {
  const server = newItem("SERVER", vault.record.id, owner.id);
  server.title = "db-1";
  const dbLogin = addRelatedItem(newItem("DATABASE", vault.record.id, owner.id), server.id);
  dbLogin.title = "postgres";
  await save(owner.api, vault.key, server, { baseVersion: 0 });
  await save(owner.api, vault.key, dbLogin, { baseVersion: 0 });
  const o = await open(guest);
  assert.deepEqual(relatedLinks(o.items[server.id], o.items), [{ itemId: dbLogin.id, direction: "from" }]);
  assert.deepEqual(relatedLinks(o.items[dbLogin.id], o.items), [{ itemId: server.id, direction: "to" }]);
});

// ───────────────────────────── attachments ─────────────────────────────

const used = async () => (await owner.api.storage()).used;
const gone = (id: string) => assert.rejects(owner.api.downloadFile(id), status(404), `attachment ${id} deleted`);

await step("attachments: deleted with their item for good, kept while a copy uses them, deleted with their vault", async () => {
  const before = await used();
  const a = newItem("DOCUMENT", vault.record.id, owner.id);
  const up = await owner.api.uploadFile(vault.record.id, await encryptFile(vault.key, new Uint8Array(4000) as Uint8Array<ArrayBuffer>), a.id);
  const withFile = (it: Item, fileId: string): Item => ({ ...it, sections: [{ ...it.sections[0], fields: [{ id: newId(), type: "file", label: "file", value: "x", file: { fileId, name: "x", size: 4000, mime: "x", sha256: "" } }] }] });
  const A = withFile(a, up.id);
  await save(owner.api, vault.key, A, { baseVersion: 0 });
  const B = withFile(newItem("DOCUMENT", vault.record.id, owner.id), up.id); // a duplicate sharing the attachment
  await save(owner.api, vault.key, B, { baseVersion: 0 });
  assert.ok((await used()) > before);
  const details = await owner.api.storageDetails();
  assert.ok(details.byVault.some((v) => v.vaultId === vault.record.id && v.count >= 1), "per-vault usage");
  await owner.api.deleteItem(A.id);
  assert.ok((await owner.api.downloadFile(up.id)).length > 0, "the copy still uses it");
  await owner.api.deleteItem(B.id);
  await gone(up.id);
  assert.equal(await used(), before, "storage freed");
  // a whole vault
  const w = await newVaultRecord({ name: "Temp", description: "", icon: "vault", color: "#000000" }, "shared", owner.keys.publicKey);
  await owner.api.createVault(w.record);
  const f = await owner.api.uploadFile(w.record.id, await encryptFile(w.key, new Uint8Array(3000) as Uint8Array<ArrayBuffer>));
  await owner.api.deleteVault(w.record.id);
  assert.equal(row("SELECT 1 FROM files WHERE id = ?", f.id), undefined);
  await gone(f.id);
  assert.equal(await used(), before);
});

await step("attachments: purged with items from Recently Deleted; old unlinked ones removed by a reconcile (fresh, complete view only)", async () => {
  const before = await used();
  const t = newItem("DOCUMENT", vault.record.id, owner.id);
  const up = await owner.api.uploadFile(vault.record.id, await encryptFile(vault.key, new Uint8Array(2000) as Uint8Array<ArrayBuffer>), t.id);
  await save(owner.api, vault.key, { ...withState(t, "trashed"), sections: [{ ...t.sections[0], fields: [{ id: newId(), type: "file", label: "f", value: "f", file: { fileId: up.id, name: "f", size: 1, mime: "x", sha256: "" } }] }] }, { baseVersion: 0 });
  // 31 days in Recently Deleted
  sql("UPDATE items SET trashed_at = ? WHERE id = ?", Date.now() - 31 * 864e5, t.id);
  await owner.api.sync();
  await gone(up.id);
  // An attachment an older app uploaded without telling the server which item uses it, two days ago
  const legacy = await owner.api.uploadFile(vault.record.id, await encryptFile(vault.key, new Uint8Array(1500) as Uint8Array<ArrayBuffer>));
  sql("UPDATE files SET created_at = ? WHERE id = ?", Date.now() - 2 * 864e5, legacy.id);
  const o = await open(owner);
  const refs: Record<string, string[]> = {};
  for (const it of Object.values(o.items)) if (it.vaultId === vault.record.id) refs[it.id] = itemFileIds(it);
  await assert.rejects(owner.api.reconcileFiles({ vaultId: vault.record.id, syncedAt: o.serverTime - 3600e3, refs }), status(409, "stale"));
  const partial = Object.fromEntries(Object.entries(refs).slice(1));
  await assert.rejects(owner.api.reconcileFiles({ vaultId: vault.record.id, syncedAt: o.serverTime, refs: partial }), status(409, "incomplete"));
  // a fresh upload nobody uses yet survives (an item may still be being edited)
  const fresh = await owner.api.uploadFile(vault.record.id, await encryptFile(vault.key, new Uint8Array(500) as Uint8Array<ArrayBuffer>));
  const r = await owner.api.reconcileFiles({ vaultId: vault.record.id, syncedAt: o.serverTime, refs });
  assert.equal(r.deleted, 1);
  await gone(legacy.id);
  assert.ok((await owner.api.downloadFile(fresh.id)).length > 0);
  await owner.api.deleteFile(fresh.id);
  assert.equal(await used(), before);
});

await step("storage quota: uploads over the limit get 413 quota_exceeded with the usage (when the server runs with a small ATTACHMENT_QUOTA_MB)", async () => {
  const s = await owner.api.storage();
  if (s.limit === null || s.limit > 5 * 1024 * 1024) {
    console.log("    (skipped: start the server with ATTACHMENT_QUOTA_MB=3)");
    return;
  }
  const big = new Uint8Array(s.limit - s.used + 1024) as Uint8Array<ArrayBuffer>;
  await assert.rejects(owner.api.uploadFile(vault.record.id, await encryptFile(vault.key, big)), (e: unknown) => e instanceof ApiError && e.status === 413 && e.code === "quota_exceeded" && !!(e.data as { storage?: unknown }).storage);
});

// ───────────────────────────── Events API ─────────────────────────────

await step("item usage: apps report ids and actions; ignored for items the person can't open, or when the policy is off", async () => {
  const r = await mia.api.reportItemUsage([
    { itemId: base.id, vaultId: other.record.id, action: "open" },
    { itemId: base.id, vaultId: other.record.id, action: "copy", field: "password" },
    { itemId: base.id, vaultId: owner.personalVaultId, action: "open" }, // not hers
    { itemId: "bogus", vaultId: other.record.id, action: "open" },
  ]);
  assert.equal(r.accepted, 2);
  await owner.api.updatePolicies({ itemUsageReporting: false });
  assert.equal((await mia.api.reportItemUsage([{ itemId: base.id, vaultId: other.record.id, action: "open" }])).accepted, 0);
  await owner.api.updatePolicies({ itemUsageReporting: true });
  const rep = await owner.api.reports();
  assert.equal(rep.itemUsage?.byAction.copy, 1);
  assert.equal(rep.itemUsage?.topItems[0].itemId, base.id);
});

await step("Events API: scoped tokens, cursors without gaps or repeats, polling, expiry, revocation", async () => {
  await assert.rejects(mia.api.createEventToken({ name: "x", scopes: ["auditevents"], expiresInDays: 1 }), status(403));
  await assert.rejects(owner.api.createEventToken({ name: "x", scopes: ["bogus" as never], expiresInDays: 1 }), status(400));
  const t = await owner.api.createEventToken({ name: "SIEM", scopes: ["auditevents", "signinattempts"], expiresInDays: 30 });
  assert.match(t.token, /^opwev_/);
  assert.ok(!(await owner.api.eventTokens()).some((x) => "token" in x), "the token is shown once");
  const siem = new ApiClient({ baseUrl: BASE, token: t.token });
  const intro = await siem.eventsIntrospect();
  assert.deepEqual(intro.streams, ["signinattempts", "auditevents"]);
  assert.equal(intro.account.uuid, owner.session.account.id);
  await assert.rejects(siem.events("itemusages"), status(403, "scope"));
  await assert.rejects(new ApiClient({ baseUrl: BASE, token: owner.api.token! }).events("auditevents"), status(401), "a session token isn't an events token");
  // page through every audit event, 7 at a time
  const seen: string[] = [];
  let page: EventPage<{ uuid: string; timestamp: string; action: string }> = await siem.events("auditevents", { limit: 7 });
  let pages = 1;
  seen.push(...page.items.map((e) => e.uuid));
  while (page.has_more) {
    page = await siem.events("auditevents", { cursor: page.cursor, limit: 7 });
    seen.push(...page.items.map((e) => e.uuid));
    pages++;
  }
  assert.ok(pages > 2, "several pages");
  assert.equal(new Set(seen).size, seen.length, "no repeats");
  const total = (await owner.api.activity({ limit: 200 })).filter((a) => a.action !== "signin" && a.action !== "signin.failed").length;
  assert.equal(seen.length, total, "every audit event (and no sign-ins)");
  // polling: nothing new, then one new event
  const last = page.cursor;
  assert.deepEqual((await siem.events("auditevents", { cursor: last })).items, []);
  await owner.api.updateVault(vault.record.id, { travelSafe: false });
  const next = await siem.events<{ action: string; object_uuid: string }>("auditevents", { cursor: last });
  assert.deepEqual(next.items.map((e) => [e.action, e.object_uuid]), [["vault.travel_safe", vault.record.id]]);
  // sign-in attempts and a reset with a start time
  const signins = await siem.events<{ category: string; target_user: { email: string } }>("signinattempts", { limit: 1000 });
  assert.ok(signins.items.some((e) => e.category === "success" && e.target_user.email === mia.email));
  assert.equal((await siem.events("auditevents", { startTime: Date.now() + 60_000 })).items.length, 0);
  await assert.rejects(siem.events("signinattempts", { cursor: last }), status(400, "invalid_cursor"), "cursors belong to one stream");
  await assert.rejects(siem.events("auditevents", { cursor: "garbage" }), status(400, "invalid_cursor"));
  // item usage with its own token: ids only
  const u = await owner.api.createEventToken({ name: "usage", scopes: ["itemusages"], expiresInDays: null });
  const usage = await new ApiClient({ baseUrl: BASE, token: u.token }).events<{ item_uuid: string; action: string; user: { email: string } }>("itemusages");
  assert.deepEqual(usage.items.map((e) => [e.item_uuid, e.action, e.user.email]), [[base.id, "open", mia.email], [base.id, "copy", mia.email]]);
  assert.ok(!JSON.stringify(usage).includes("Router"), "no titles");
  // expiry and revocation
  sql("UPDATE event_tokens SET expires_at = ? WHERE id = ?", Date.now() - 1000, u.id);
  await assert.rejects(new ApiClient({ baseUrl: BASE, token: u.token }).events("itemusages"), status(401, "token_expired"));
  await owner.api.revokeEventToken(t.id);
  await assert.rejects(siem.events("auditevents"), status(401, "token_revoked"));
  assert.ok((await owner.api.eventTokens()).find((x) => x.id === t.id)?.revokedAt, "listed as revoked");
  const log = await owner.api.activity({ action: "events." });
  assert.deepEqual(new Set(log.map((l) => l.action)), new Set(["events.token_create", "events.token_revoke"]));
});

console.log(`\n${passed} passed`);
