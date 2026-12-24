import assert from "node:assert/strict";
import { test } from "node:test";
import { accountKey, lockAfter, migrate, pickHolder, readRegistry, saveOrder, shortestLock } from "./accounts.ts";

test("a single-account install becomes the first account, still signed in", () => {
  const config = { serverUrl: "https://vault.example.com", email: "a@example.com", secretKey: "K2-…", userId: "u1" };
  const m = migrate({ config, offline: { version: 1 }, offlineSyncedAt: 5, prefs: { vaultId: "v" }, settings: { inlineMenu: true } }, { sess: { token: "t" }, icons: {} }, "one")!;
  assert.deepEqual(m.registry, { v: 1, ids: ["one"], active: "one" });
  assert.deepEqual(m.local, {
    [accountKey("one", "config")]: config,
    [accountKey("one", "offline")]: { version: 1 },
    [accountKey("one", "offlineSyncedAt")]: 5,
    [accountKey("one", "prefs")]: { vaultId: "v" },
  });
  assert.deepEqual(m.session, { [accountKey("one", "sess")]: { token: "t" } });
});

test("a signed-out install keeps only the server address; a new one has nothing to move", () => {
  const m = migrate({ config: { serverUrl: "https://vault.example.com", email: null } }, {}, "x")!;
  assert.deepEqual(m.registry.ids, []);
  assert.equal(m.signInServer, "https://vault.example.com");
  assert.deepEqual(m.local, {});
  assert.equal(migrate({}, {}, "x"), null);
});

test("the registry survives odd values", () => {
  assert.equal(readRegistry(undefined), null);
  assert.equal(readRegistry({ ids: "no" }), null);
  assert.deepEqual(readRegistry({ v: 1, ids: ["a", "a", 3, "b"], active: "gone" }), { v: 1, ids: ["a", "b"], active: null });
});

test("an item two accounts share is reached through the one that may do more; another server never takes it over", () => {
  const rules = { server: (a: { s: string; r: number }) => a.s, rights: (a: { s: string; r: number }) => a.r };
  const viewer = { s: "one", r: 1 };
  const editor = { s: "one", r: 3 };
  const stranger = { s: "two", r: 9 };
  assert.equal(pickHolder([viewer, editor], rules), editor);
  assert.equal(pickHolder([viewer, stranger], rules), viewer);
  assert.equal(pickHolder([viewer, { ...viewer }], rules), viewer);
  assert.equal(pickHolder([], rules), null);
});

test("saving order: the chosen account first, then as added; an unknown choice changes nothing", () => {
  const list = [{ id: "a" }, { id: "b" }, { id: "c" }];
  assert.deepEqual(saveOrder(list, "b").map((x) => x.id), ["b", "a", "c"]);
  assert.deepEqual(saveOrder(list, "").map((x) => x.id), ["a", "b", "c"]);
});

test("each account's policy caps only its own auto-lock", () => {
  assert.equal(lockAfter(10, null), 10);
  assert.equal(lockAfter(10, 5), 5);
  assert.equal(lockAfter(0, 15), 15);
  assert.equal(lockAfter(0, null), 0);
  assert.equal(shortestLock([0, 30, 5]), 5);
  assert.equal(shortestLock([0]), null);
});
