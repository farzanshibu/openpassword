import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "./api.ts";
import { generateAesKey } from "./crypto.ts";
import { itemFileIds } from "./events.ts";
import { newItem, newWebsite, withHistory } from "./items.ts";
import {
  canonicalJson,
  copyIdFor,
  dropEntry,
  mergeItemData,
  queueChange,
  replayOutbox,
  sameItemData,
  settleEntry,
  type OutboxChange,
  type OutboxEntry,
  type OutboxIO,
  type OutboxPut,
  type ReplayOutcome,
} from "./outbox.ts";
import { decryptItem, encryptItem } from "./session.ts";
import type { Item, ItemRecord } from "./types.ts";

const V = "vault1";

/** PUT /api/items/{id} as the server does it: conditional on baseVersion, 410 for deleted items, 404 for unknown vaults. */
class FakeServer {
  items = new Map<string, ItemRecord>();
  deleted = new Set<string>();
  vaults = new Set([V]);
  puts: string[] = [];
  /** answer with this error instead (e.g. a refusal or the network failing) */
  failWith: (id: string, body: OutboxPut) => Error | null = () => null;
  /** save, then lose the answer (the request timed out after the server committed it) */
  loseAnswer: (id: string) => boolean = () => false;
  private clock = 1000;

  async put(id: string, body: OutboxPut): Promise<ItemRecord> {
    this.puts.push(id);
    const f = this.failWith(id, body);
    if (f) throw f;
    if (this.deleted.has(id)) throw new ApiError(410, "deleted", "This item was permanently deleted");
    const existing = this.items.get(id);
    if (!this.vaults.has(body.vaultId)) throw new ApiError(404, "not_found", "Vault not found");
    if (existing && existing.version !== body.baseVersion) throw new ApiError(409, "conflict", "This item was changed on another device", { current: existing });
    const rec: ItemRecord = { id, vaultId: body.vaultId, enc: body.enc, state: body.state, version: (existing?.version ?? 0) + 1, updatedAt: ++this.clock, deleted: false };
    this.items.set(id, rec);
    if (this.loseAnswer(id)) throw new TypeError("fetch failed");
    return rec;
  }
}

async function setup() {
  const key = await generateAesKey();
  const server = new FakeServer();
  const io: OutboxIO = {
    put: (id, b) => server.put(id, b),
    open: (rec) => decryptItem(key, rec),
    seal: (item) => encryptItem(key, item),
    copyTitle: (title) => `${title} (conflicted copy)`,
  };
  /** saves an item on the server directly (another device), returning it with its new version */
  const remoteSave = async (item: Item): Promise<Item> => {
    const rec = await server.put(item.id, { vaultId: item.vaultId, ...(await encryptItem(key, item)), baseVersion: item.version, fileIds: itemFileIds(item) });
    return { ...item, version: rec.version };
  };
  /** what this device queues for `item` (changed from `base`, the server's copy; null for a new item) */
  const change = async (item: Item, base: Item | null): Promise<OutboxChange> => {
    const e = await encryptItem(key, item);
    const b = base ? await encryptItem(key, base) : null;
    return { itemId: item.id, vaultId: item.vaultId, enc: e.enc, state: e.state, trashedAt: e.trashedAt, fileIds: itemFileIds(item), baseVersion: base?.version ?? 0, base: b && base ? { vaultId: base.vaultId, state: b.state, enc: b.enc } : null };
  };
  const serverItem = async (id: string) => {
    const rec = server.items.get(id);
    return rec ? decryptItem(key, rec) : null;
  };
  /** replays, applying outcomes to `queue` like the app does; returns the outcomes and what's left */
  const replay = async (queue: OutboxEntry[]) => {
    const outcomes: ReplayOutcome[] = [];
    let q = queue;
    const { stopped } = await replayOutbox(q, io, (o) => {
      outcomes.push(o);
      if (o.kind === "saved" || o.kind === "merged" || (o.kind === "copied" && o.record)) q = settleEntry(q, o.entry, o.record!);
      else q = dropEntry(q, o.entry);
    });
    return { outcomes, queue: q, stopped };
  };
  return { key, server, io, remoteSave, change, serverItem, replay };
}

const login = (title: string, password = "hunter2"): Item => {
  const it = newItem("LOGIN", V, "u1");
  it.title = title;
  it.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value = password;
  it.sections[0].fields.find((f) => f.purpose === "USERNAME")!.value = "me@example.com";
  return it;
};
const setPassword = (it: Item, value: string): Item => ({ ...it, sections: it.sections.map((s, i) => (i ? s : { ...s, fields: s.fields.map((f) => (f.purpose === "PASSWORD" ? { ...f, value } : f)) })) });
const setUsername = (it: Item, value: string): Item => ({ ...it, sections: it.sections.map((s, i) => (i ? s : { ...s, fields: s.fields.map((f) => (f.purpose === "USERNAME" ? { ...f, value } : f)) })) });
const password = (it: Item | null) => it?.sections[0].fields.find((f) => f.purpose === "PASSWORD")?.value;
const username = (it: Item | null) => it?.sections[0].fields.find((f) => f.purpose === "USERNAME")?.value;

test("queue: changes to one item fold into one entry that keeps its place, base version and base", async () => {
  const { change } = await setup();
  const a = { ...login("A"), version: 3 };
  const b = { ...login("B"), version: 1 };
  let q = queueChange([], await change({ ...a, title: "A1" }, a), 10);
  q = queueChange(q, await change({ ...b, favorite: true }, b), 20);
  const first = q[0];
  // a second change to A: same place, same base, newer snapshot
  q = queueChange(q, await change({ ...a, title: "A2" }, { ...a, title: "A1", version: 99 }), 30);
  assert.deepEqual(q.map((e) => e.itemId), [a.id, b.id]);
  assert.equal(q[0].baseVersion, 3, "still based on the server's version");
  assert.deepEqual(q[0].base, first.base);
  assert.equal(q[0].queuedAt, 10);
  assert.equal(q[0].seq, 2);
  assert.notDeepEqual(q[0].enc, first.enc);

  // the replay of seq 1 finished while seq 2 was queued: seq 2 stays, now based on what was saved
  const saved = { vaultId: V, state: "active" as const, enc: first.enc, version: 4 };
  const rebased = settleEntry(q, first, saved);
  assert.equal(rebased.length, 2);
  assert.equal(rebased[0].baseVersion, 4);
  assert.deepEqual(rebased[0].base, { vaultId: V, state: "active", enc: first.enc });
  // settling the latest snapshot removes the entry
  assert.deepEqual(settleEntry(q, q[0], saved).map((e) => e.itemId), [b.id]);
  // dropping only drops the snapshot that was sent
  assert.equal(dropEntry(q, first).length, 2);
  assert.equal(dropEntry(q, q[1]).length, 1);
});

test("canonical comparison: null, undefined, empty lists and key order don't matter", () => {
  assert.equal(canonicalJson({ b: 1, a: [1, { y: null, x: 2 }], c: undefined, d: [] }), canonicalJson({ a: [1, { x: 2 }], b: 1 }));
  const it = login("Same");
  assert.ok(sameItemData(it, { ...JSON.parse(JSON.stringify(it)), archivedAt: null, shares: [], version: 7 }));
  assert.ok(!sameItemData(it, { ...it, title: "Other" }));
  assert.ok(sameItemData({ ...it, favorite: undefined as unknown as boolean }, { ...it, favorite: false }));
});

test("merge: places merge by id, like websites", () => {
  const place = (id: string, name: string, lat = 1) => ({ id, name, lat, lng: 2 });
  const base = { ...newItem("LOGIN", V, "u1"), locations: [place("home", "Home"), place("work", "Work")] };
  const local = { ...base, locations: [place("home", "Home", 5), place("work", "Work"), place("gym", "Gym")] };
  const remote = { ...base, locations: [place("home", "Home"), place("shop", "Shop")] };
  const both = mergeItemData(base, local, remote);
  assert.deepEqual(both.conflicts, []);
  assert.deepEqual(both.item.locations?.map((l) => [l.id, l.lat]), [["home", 5], ["shop", 1], ["gym", 1]]);
  // the same place moved on both devices
  assert.deepEqual(mergeItemData(base, local, { ...base, locations: [place("home", "Home", 7), place("work", "Work")] }).conflicts, ["locations"]);
  // the first place added on one side only
  assert.equal(mergeItemData({ ...base, locations: undefined }, { ...base, locations: [place("a", "A")] }, { ...base, locations: undefined }).item.locations?.length, 1);
});

test("merge: changes to different fields, websites, tags and flags are all kept", () => {
  const base = { ...login("GitHub"), tags: ["dev", "work"] };
  const local = { ...setPassword(base, "offline-password"), tags: ["dev", "work", "2fa"], favorite: true, updatedAt: base.updatedAt + 10 };
  const remote = { ...setUsername(base, "octocat"), tags: ["dev"], websites: [newWebsite("https://github.com")], notes: "from the phone", updatedAt: base.updatedAt + 5 };
  const m = mergeItemData(base, local, remote);
  assert.deepEqual(m.conflicts, []);
  const merged = { ...m.item, id: base.id, vaultId: V, version: 2 } as Item;
  assert.equal(password(merged), "offline-password");
  assert.equal(username(merged), "octocat");
  assert.equal(merged.notes, "from the phone");
  assert.equal(merged.websites[0].url, "https://github.com");
  assert.deepEqual(merged.tags, ["dev", "2fa"], "work removed there, 2fa added here");
  assert.equal(merged.favorite, true);
  assert.equal(merged.updatedAt, local.updatedAt, "the newer change's time");
});

test("merge: the same field changed on both sides is a conflict; a field deleted on one side and changed on the other too", () => {
  const base = login("Bank", "one");
  assert.deepEqual(mergeItemData(base, setPassword(base, "two"), setPassword(base, "three")).conflicts, ["sections"]);
  assert.deepEqual(mergeItemData(base, { ...base, title: "Bank A" }, { ...base, title: "Bank B" }).conflicts, ["title"]);
  // the same change on both sides is no conflict
  assert.deepEqual(mergeItemData(base, setPassword(base, "two"), setPassword(base, "two")).conflicts, []);
  // deleted there, edited here
  const noPassword = { ...base, sections: base.sections.map((s, i) => (i ? s : { ...s, fields: s.fields.filter((f) => f.purpose !== "PASSWORD") })) };
  assert.deepEqual(mergeItemData(base, setPassword(base, "two"), noPassword).conflicts, ["sections"]);
  // deleted there, untouched here: stays deleted
  const m = mergeItemData(base, { ...base, title: "Renamed" }, noPassword);
  assert.deepEqual(m.conflicts, []);
  assert.equal(password({ ...m.item, id: "", vaultId: "", version: 0 }), undefined);
});

test("merge: archive/Recently Deleted is one flag; when both changed it differently the other device's choice is kept", () => {
  const base = login("Old");
  // archived here, edited there: both kept
  let m = mergeItemData(base, { ...base, archivedAt: 5 }, { ...base, notes: "x" });
  assert.deepEqual([m.conflicts, m.overridden, m.item.archivedAt, m.item.notes], [[], [], 5, "x"]);
  // moved to Recently Deleted here, archived there: theirs kept
  m = mergeItemData(base, { ...base, trashedAt: 7 }, { ...base, archivedAt: 6 });
  assert.deepEqual([m.conflicts, m.overridden, m.item.trashedAt, m.item.archivedAt], [[], ["state"], null, 6]);
  // restored here from Recently Deleted that was emptied of it there? (same state on both sides) — no override
  const trashed = { ...base, trashedAt: 3 };
  m = mergeItemData(trashed, { ...trashed, trashedAt: null }, { ...trashed, trashedAt: null, notes: "y" });
  assert.deepEqual([m.overridden, m.item.trashedAt], [[], null]);
});

test("merge: history from both sides is kept, newest first; field order follows the side that reordered", () => {
  const base = login("H", "p0");
  const local = withHistory(base, setPassword(base, "p1"), "u1");
  const remoteEdit = { ...withHistory(base, { ...base, notes: "n" }, "u2"), updatedAt: base.updatedAt + 1 };
  remoteEdit.history[0] = { ...remoteEdit.history[0], savedAt: base.updatedAt - 1, savedBy: "u2" };
  const m = mergeItemData(base, local, remoteEdit);
  assert.deepEqual(m.conflicts, []);
  assert.equal(m.item.history.length, 2);
  assert.ok(m.item.history[0].savedAt >= m.item.history[1].savedAt);

  const fields = base.sections[0].fields;
  const reordered = { ...base, sections: [{ ...base.sections[0], fields: [...fields].reverse() }, ...base.sections.slice(1)] };
  const withNotes = { ...base, notes: "z" };
  const r = mergeItemData(base, reordered, withNotes);
  assert.deepEqual(r.item.sections[0].fields.map((f) => f.id), [...fields].reverse().map((f) => f.id));
});

test("replay: saves in order, merges what doesn't overlap, keeps both versions of what does", async () => {
  const { server, change, remoteSave, serverItem, replay } = await setup();
  // on the server before going offline
  const a = await remoteSave(login("Merges", "a0"));
  const b = await remoteSave(login("Conflicts", "b0"));
  // offline here: new item, password changes to a and b
  const n = login("Made offline");
  let q: OutboxEntry[] = [];
  q = queueChange(q, await change(n, null), 1);
  q = queueChange(q, await change(setPassword(a, "a-offline"), a), 2);
  q = queueChange(q, await change(setPassword(b, "b-offline"), b), 3);
  // meanwhile, on another device
  await remoteSave(setUsername(a, "renamed-there"));
  await remoteSave(setPassword(b, "b-there"));

  const r = await replay(q);
  assert.equal(r.stopped, null);
  assert.deepEqual(r.outcomes.map((o) => o.kind), ["saved", "merged", "copied"]);
  assert.deepEqual(r.queue, []);
  assert.equal((await serverItem(n.id))?.title, "Made offline");

  const merged = await serverItem(a.id);
  assert.equal(password(merged), "a-offline");
  assert.equal(username(merged), "renamed-there");
  assert.equal(merged?.title, "Merges");

  // b: the other device's version stays; this device's is a new item
  assert.equal(password(await serverItem(b.id)), "b-there");
  const copied = r.outcomes[2] as Extract<ReplayOutcome, { kind: "copied" }>;
  assert.equal(copied.copy.title, "Conflicts (conflicted copy)");
  assert.notEqual(copied.copy.id, b.id);
  assert.equal(password(await serverItem(copied.copy.id)), "b-offline");
  assert.equal(password(copied.item), "b-there");
  assert.equal(server.items.size, 4);
});

test("replay: interrupted and run again, nothing is saved twice", async () => {
  const { server, change, remoteSave, serverItem, replay } = await setup();
  const b = await remoteSave(login("Conflicts", "b0"));
  const n = login("Made offline");
  const q = queueChange(queueChange([], await change(n, null), 1), await change(setPassword(b, "mine"), b), 2);
  await remoteSave(setPassword(b, "theirs"));

  // 1. the new item reaches the server but its answer is lost (timeout): the replay stops there
  const copyId = await copyIdFor(q[1]);
  server.loseAnswer = (id) => id === n.id;
  const first = await replay(q);
  assert.ok(first.stopped instanceof TypeError);
  assert.equal(first.queue.length, 2, "both still queued");
  assert.equal(server.items.size, 2, "but the new item was saved");

  // 2. again: the server already has the new item (same contents) → done; the conflicted copy's answer is lost
  server.loseAnswer = (id) => id === copyId;
  const second = await replay(first.queue);
  assert.ok(second.stopped instanceof TypeError);
  assert.deepEqual(second.outcomes.map((o) => o.kind), ["saved"]);
  assert.equal(second.queue.length, 1);
  assert.equal(server.items.size, 3, "the copy was saved");

  // 3. again: the copy is already there → done, no second copy
  server.loseAnswer = () => false;
  const third = await replay(second.queue);
  assert.equal(third.stopped, null);
  assert.deepEqual(third.outcomes.map((o) => o.kind), ["copied"]);
  assert.deepEqual(third.queue, []);
  assert.equal(server.items.size, 3, "no second copy, no duplicate item");
  assert.equal((await serverItem(n.id))?.version, 1);
  assert.equal(password(await serverItem(copyId)), "mine");
  assert.equal(password(await serverItem(b.id)), "theirs");
});

test("replay: items deleted elsewhere come back as new items, unless the change was deleting them", async () => {
  const { server, change, remoteSave, serverItem, replay } = await setup();
  const a = await remoteSave(login("Edited here", "a0"));
  const b = await remoteSave(login("Trashed here"));
  const q = queueChange(queueChange([], await change(setPassword(a, "a1"), a), 1), await change({ ...b, trashedAt: 5 }, b), 2);
  server.deleted.add(a.id).add(b.id);
  server.items.delete(a.id);
  server.items.delete(b.id);
  const r = await replay(q);
  assert.deepEqual(r.outcomes.map((o) => o.kind), ["recreated", "dropped"]);
  const copy = (r.outcomes[0] as Extract<ReplayOutcome, { kind: "recreated" }>).copy;
  assert.equal(copy.title, "Edited here");
  assert.equal(password(await serverItem(copy.id)), "a1");
  assert.deepEqual(r.queue, []);
});

test("replay: refusals are dropped and the rest goes on; network and server errors stop and keep the rest", async () => {
  const { server, change, remoteSave, serverItem, replay } = await setup();
  const a = await remoteSave(login("A"));
  const b = await remoteSave(login("B"));
  const gone = { ...login("In a vault I lost"), vaultId: "lost-vault" };
  let q = queueChange([], await change({ ...a, title: "A refused" }, a), 1);
  q = queueChange(q, await change(gone, null), 2);
  q = queueChange(q, await change({ ...b, title: "B saved" }, b), 3);
  server.failWith = (id) => (id === a.id ? new ApiError(403, "forbidden", "You don't have permission to do that in this vault (needs “Edit items”).") : null);
  const r = await replay(q);
  assert.deepEqual(r.outcomes.map((o) => o.kind), ["refused", "refused", "saved"]);
  assert.equal((r.outcomes[0] as Extract<ReplayOutcome, { kind: "refused" }>).local?.title, "A refused");
  assert.equal((await serverItem(a.id))?.title, "A");
  assert.equal((await serverItem(b.id))?.title, "B saved");
  assert.deepEqual(r.queue, []);

  // server busy / network down: stop at the first entry, keep everything
  const c = await remoteSave(login("C"));
  let q2 = queueChange([], await change({ ...c, title: "C1" }, c), 1);
  q2 = queueChange(q2, await change(login("D"), null), 2);
  for (const err of [new ApiError(503, "unavailable", "busy"), new ApiError(401, "unauthorized", "Sign in required"), new TypeError("fetch failed"), new ApiError(429, "rate_limited", "slow down")]) {
    server.failWith = () => err;
    const s = await replay(q2);
    assert.equal(s.stopped, err);
    assert.deepEqual(s.outcomes, []);
    assert.equal(s.queue.length, 2);
  }
  server.failWith = () => null;
  assert.deepEqual((await replay(q2)).outcomes.map((o) => o.kind), ["saved", "saved"]);
});

test("replay: a change this device can't open any more (vault key gone) is refused without being sent", async () => {
  const { server, change } = await setup();
  const q = queueChange([], await change(login("A"), null), 1);
  const other = await generateAesKey();
  const outcomes: ReplayOutcome[] = [];
  const r = await replayOutbox(q, { put: (id, b) => server.put(id, b), open: (rec) => decryptItem(other, rec), seal: (i) => encryptItem(other, i), copyTitle: (x) => x }, (o) => void outcomes.push(o));
  assert.equal(r.stopped, null);
  assert.deepEqual(outcomes.map((o) => [o.kind, (o as Extract<ReplayOutcome, { kind: "refused" }>).local]), [["refused", null]]);
  assert.deepEqual(server.puts, []);
});
