import assert from "node:assert/strict";
import { test } from "node:test";
import { generateSecretKey, type EncBlob } from "./crypto.ts";
import { newItem } from "./items.ts";
import { OFFLINE_COPY_VERSION, OfflinePasswordError, mergeSyncRecords, syncChangesRecords, unlockOfflineCopy, type OfflineCopy, type OfflineRecords } from "./offline.ts";
import { createAccountMaterial, encryptItem, newVaultRecord } from "./session.ts";
import type { ItemRecord, SyncResponse, VaultRecord } from "./types.ts";

const blob = { iv: "", ct: "" } as unknown as EncBlob;
const vault = (id: string): VaultRecord => ({
  id,
  type: "personal",
  encAttrs: blob,
  encVaultKey: "",
  permission: "manage",
  memberCount: 1,
  createdAt: 1,
  updatedAt: 1,
  travelSafe: false,
  recoveryWrapped: false,
});
const item = (id: string, vaultId: string, version: number, deleted = false): ItemRecord => ({ id, vaultId, enc: blob, state: "active", version, updatedAt: version, deleted });
const sync = (vaults: VaultRecord[], items: ItemRecord[], serverTime = 10): SyncResponse => ({ serverTime, vaults, items, travelMode: false, recoveryPublicKey: null });

test("offline records: delta syncs merge, tombstones and lost vaults drop items", () => {
  const v1 = vault("v1");
  const v2 = vault("v2");
  const prev: OfflineRecords = { serverTime: 5, vaults: [v1, v2], items: [item("a", "v1", 1), item("b", "v1", 1), item("c", "v2", 3)], travelMode: false };

  // a updated, b deleted, d added; v2 no longer listed (access removed or hidden by Travel Mode)
  const next = mergeSyncRecords(prev, sync([v1], [item("a", "v1", 2), item("b", "v1", 2, true), item("d", "v1", 1)]), false);
  assert.equal(next.serverTime, 10);
  assert.deepEqual(next.items.map((i) => `${i.id}@${i.version}`).sort(), ["a@2", "d@1"]);
  assert.deepEqual(next.vaults.map((v) => v.id), ["v1"]);

  // an older record never replaces a newer one
  const stale = mergeSyncRecords(next, sync([v1], [item("a", "v1", 1)]), false);
  assert.equal(stale.items.find((i) => i.id === "a")!.version, 2);

  // full sync replaces everything
  const full = mergeSyncRecords(next, sync([v1], [item("z", "v1", 1)]), true);
  assert.deepEqual(full.items.map((i) => i.id), ["z"]);

  assert.equal(syncChangesRecords(next, sync([v1], []), false), false, "an empty delta with the same vaults changes nothing");
  assert.equal(syncChangesRecords(next, sync([v1, v2], []), false), true, "a new vault does");
  assert.equal(syncChangesRecords(next, sync([v1], [item("a", "v1", 3)]), false), true, "a changed item does");
});

test("offline copy unlocks with the password + Secret Key and rejects a wrong password", async () => {
  const email = "offline@example.com";
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, "correct horse battery staple", secretKey);
  const v = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const it = { ...newItem("LOGIN", v.record.id), title: "Bank" };
  const e = await encryptItem(v.key, it);
  const copy: OfflineCopy = {
    version: OFFLINE_COPY_VERSION,
    userId: "u1",
    email,
    kdf: { salt: m.salt, iterations: m.iterations },
    keyset: m.keyset,
    user: {} as OfflineCopy["user"],
    account: {} as OfflineCopy["account"],
    policies: null,
    savedAt: Date.now(),
    serverTime: 10,
    travelMode: false,
    vaults: [{ ...vault(v.record.id), encAttrs: v.record.encAttrs, encVaultKey: v.record.encVaultKey }],
    items: [{ id: it.id, vaultId: v.record.id, enc: e.enc, state: e.state, version: 1, updatedAt: 1, deleted: false }],
  };

  const r = await unlockOfflineCopy(copy, "correct horse battery staple", secretKey);
  assert.equal(r.state.vaults[0].name, "Personal");
  assert.equal(r.state.items[it.id].title, "Bank");

  await assert.rejects(unlockOfflineCopy(copy, "correct horse battery stapler", secretKey), OfflinePasswordError);
  await assert.rejects(unlockOfflineCopy(copy, "correct horse battery staple", generateSecretKey()), OfflinePasswordError);
});

test("setup codes round-trip and reject bad input", async () => {
  const { encodeSetupCode, parseSetupCode } = await import("./setup-code.ts");
  const secretKey = generateSecretKey();
  const code = encodeSetupCode({ server: "https://vault.example.com/some/path", email: " Me@Example.com", secretKey });
  assert.match(code, /^openpassword:\/\/setup\?v=1&/);
  assert.deepEqual(parseSetupCode(code), { server: "https://vault.example.com", email: "me@example.com", secretKey });
  assert.equal(parseSetupCode(encodeSetupCode({ server: "http://localhost:3000", email: "a@b.co", secretKey }))?.server, "http://localhost:3000");
  assert.throws(() => encodeSetupCode({ server: "http://vault.example.com", email: "a@b.co", secretKey }), /server/, "plain http only for localhost");
  assert.equal(parseSetupCode(code.replace(/key=[^&]+/, "key=K2-NOPE")), null);
  assert.equal(parseSetupCode("https://vault.example.com"), null);
  assert.equal(parseSetupCode("not a code"), null);
});

test("collections stay in the offline copy, and a change to one is written", () => {
  const rec = (version: number) => ({ id: "c1", enc: { iv: "i", ct: `v${version}` }, version, updatedAt: version }) as never;
  const sync = (collections?: never[]): SyncResponse => ({ serverTime: 1, vaults: [], items: [], travelMode: false, recoveryPublicKey: null, ...(collections ? { collections } : {}) });
  const first = mergeSyncRecords(null, sync([rec(1)]), true);
  assert.deepEqual(first.collections, [rec(1)]);
  assert.equal(syncChangesRecords(first, sync([rec(1)]), false), false);
  assert.equal(syncChangesRecords(first, sync([rec(2)]), false), true);
  assert.equal(syncChangesRecords(first, sync([]), false), true);
  assert.deepEqual(mergeSyncRecords(first, sync([]), false).collections, []);
  // a server that doesn't send them
  assert.equal(syncChangesRecords(first, sync(), false), false);
  assert.deepEqual(mergeSyncRecords(first, sync(), false).collections, [rec(1)]);
});
