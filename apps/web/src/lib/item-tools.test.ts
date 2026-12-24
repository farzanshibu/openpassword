import assert from "node:assert/strict";
import { test } from "node:test";
import { newItem, newLocation, newWebsite, type Item } from "@openpassword/core";
import { copiesOf, onlyIn } from "./duplicates.ts";
import { addUse, keepUses, readUses, recentIds, sortByUse, type ItemUses } from "./item-use.ts";
import { mapUrl, parsePlace } from "./places.ts";

test("uses: counted, most recent first, forgotten with the item, limited", () => {
  let u: ItemUses = {};
  u = addUse(u, "a", 1);
  u = addUse(u, "b", 2);
  u = addUse(u, "a", 3);
  assert.deepEqual(u, { a: { n: 2, at: 3 }, b: { n: 1, at: 2 } });
  assert.deepEqual(recentIds(u), ["a", "b"]);
  assert.deepEqual(keepUses(u, (id) => id === "b"), { b: { n: 1, at: 2 } });
  assert.equal(keepUses(u, () => true), u);
  for (let i = 0; i < 1100; i++) u = addUse(u, `x${i}`, 10 + i);
  assert.equal(Object.keys(u).length, 1000);
  assert.equal(u.a, undefined);
  assert.deepEqual(readUses({ a: { n: 1, at: 2 }, b: null, c: { n: "x", at: 1 }, d: 4 }), { a: { n: 1, at: 2 } });
  assert.deepEqual(readUses("nonsense"), {});
});

test("uses: sorting", () => {
  const items = ["c", "a", "b", "z", "y"].map((id) => ({ id, title: id }));
  const uses = { a: { n: 5, at: 1 }, b: { n: 1, at: 9 }, c: { n: 5, at: 2 } };
  const ids = (r: ReturnType<typeof sortByUse>) => [r.used, r.unused].map((l) => (l as { id: string }[]).map((i) => i.id).join(""));
  assert.deepEqual(ids(sortByUse(items, uses, "recent", "desc")), ["bca", "yz"]);
  assert.deepEqual(ids(sortByUse(items, uses, "frequent", "desc")), ["cab", "yz"]);
  assert.deepEqual(ids(sortByUse(items, uses, "frequent", "asc")), ["bac", "yz"]);
});

const login = (url: string, edit: (i: Item) => void = () => {}) => {
  const i = newItem("LOGIN", "v");
  i.websites = [newWebsite(url)];
  for (const f of i.sections[0].fields) f.value = f.purpose === "USERNAME" ? "Me" : "pw-1";
  edit(i);
  return i;
};

test("duplicates: the copies of a login, and what only they have", () => {
  const kept = login("https://shop.example");
  const same = login("https://www.shop.example/", (i) => (i.websites[0].url = "https://shop.example/"));
  const more = login("https://shop.example", (i) => {
    i.notes = "gate code 12";
    i.tags = ["x"];
    i.locations = [newLocation("Home", { lat: 1, lng: 2 })];
    i.sections[0].fields.push({ id: "o", type: "otp", label: "one-time password", value: "JBSWY3DPEHPK3PXP" });
  });
  const trashed = login("https://shop.example", (i) => (i.trashedAt = 1));
  const other = login("https://shop.example", (i) => (i.sections[0].fields[1].value = "pw-2"));
  assert.deepEqual(copiesOf(kept, [kept, same, more, trashed, other]).map((i) => i.id), [same.id, more.id]);
  assert.deepEqual(onlyIn(same, kept), []);
  assert.deepEqual(onlyIn(more, kept), [{ kind: "field", label: "one-time password" }, { kind: "notes" }, { kind: "tags" }, { kind: "locations" }]);
  assert.deepEqual(onlyIn(kept, more), []);
});

test("places: coordinates and map links", () => {
  const eiffel = { lat: 48.8584, lng: 2.2945 };
  for (const s of [
    "48.8584, 2.2945",
    "https://www.openstreetmap.org/#map=17/48.8584/2.2945",
    mapUrl(eiffel),
    "https://www.google.com/maps/place/Eiffel/@48.1,2.1,17z/data=!3m1!4b1!4m6!3d48.8584!4d2.2945",
    "https://www.google.com/maps/@48.8584,2.2945,17z",
    "https://maps.apple.com/?ll=48.8584,2.2945&q=x",
    "geo:48.8584,2.2945",
  ])
    assert.deepEqual(parsePlace(s), eiffel, s);
  for (const s of ["", "Paris", "https://maps.app.goo.gl/abc", "https://www.openstreetmap.org/#map=17/98.8584/2.2945"]) assert.equal(parsePlace(s), null, s);
});
