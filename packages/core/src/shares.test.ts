import assert from "node:assert/strict";
import { test } from "node:test";
import { SHARE_HISTORY_LIMIT, addShare, endShares, shareStatus } from "./shares.ts";
import type { ShareMeta } from "./types.ts";

const link = (id: string, o: Partial<ShareMeta> = {}): ShareMeta => ({ id, createdAt: 1, expiresAt: 1000, oneTime: false, key: `secret-${id}`, emails: [], v: 2, ...o });

test("a new link keeps the earlier ones, expired too, up to a limit", () => {
  let list: ShareMeta[] | undefined;
  for (let i = 0; i < SHARE_HISTORY_LIMIT + 5; i++) list = addShare(list, link(String(i), { expiresAt: i }));
  assert.equal(list!.length, SHARE_HISTORY_LIMIT);
  assert.equal(list![0].id, String(SHARE_HISTORY_LIMIT + 4));
  assert.equal(addShare(list, link("7")).filter((s) => s.id === "7").length, 1);
});

test("deleted links stay listed, without their secret, and count as ended everywhere", () => {
  const out = endShares([link("a", { expiresAt: 9000 }), link("b")], ["a"], 500);
  assert.deepEqual([out[0].key, out[0].expiresAt, out[1].key], ["", 500, "secret-b"]);
  assert.equal(endShares([link("a", { expiresAt: 100 })], ["a"], 500)[0].expiresAt, 100);
  assert.deepEqual(endShares(undefined, ["a"]), []);
});

test("what became of a link", () => {
  assert.equal(shareStatus(link("a"), undefined, 500), "active");
  assert.equal(shareStatus(link("a"), undefined, 1000), "expired");
  assert.equal(shareStatus(link("a", { oneTime: true }), { id: "a", views: 1, revoked: false }, 500), "used");
  assert.equal(shareStatus(link("a"), { id: "a", views: 3, revoked: false }, 500), "active");
  assert.equal(shareStatus(link("a"), { id: "a", views: 0, revoked: true }, 500), "deleted");
  assert.equal(shareStatus(link("a", { key: "" }), undefined, 500), "deleted");
});
