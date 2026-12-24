import assert from "node:assert/strict";
import { test } from "node:test";
import { PERM, PICKER_ORDER, getPassword, newItem, presetMask, withHistory, type Item } from "@openpassword/core";
import { applyDraft, categoriesByUse, cleanItem, isDirty, restoreHidden, sameContents, templateDraft, variableProblems, vaultChoices, type ItemDraft } from "./itemdraft.ts";
import { HIDDEN_VALUE } from "./messages.ts";
import { isCard, isIdentity } from "./formitems.ts";
import { publicKeyOf } from "./sshpublic.ts";
import { popupItem, saveVaultOf } from "./vaultrules.ts";

function stored(): Item {
  const i = newItem("LOGIN", "v", "u");
  i.title = "Example";
  i.version = 3;
  i.sections[0].fields[0].value = "me";
  i.sections[0].fields[1].value = "hunter2-very-secret";
  i.sections[0].fields.push(
    { id: "otp", type: "otp", label: "one-time password", value: "JBSWY3DPEHPK3PXP" },
    { id: "pk", type: "passkey", label: "passkey", value: "", passkey: { credentialId: "c", rpId: "example.com", rpName: "", userHandle: "", userName: "me", userDisplayName: "", privateKeyJwk: { kty: "EC", d: "private" }, publicKeyCose: "", signCount: 0, createdAt: 1 } },
  );
  i.locations = [{ id: "l", name: "Home", lat: 1, lng: 2 }];
  i.shares = [{ id: "s", createdAt: 1, expiresAt: 2, oneTime: false, key: "k", emails: [] }];
  i.ignoredAlerts = ["weak"];
  return i;
}
const all = (i: Pick<Item, "sections">) => i.sections.flatMap((s) => s.fields);

test("hidden values are never overwritten by their placeholder", () => {
  const was = stored();
  const mine = popupItem(was, false);
  assert.equal(getPassword(mine), HIDDEN_VALUE);
  mine.title = "Renamed";
  mine.sections[0].fields[0].value = "someone";
  const next = applyDraft(was, mine);
  assert.equal(next.title, "Renamed");
  assert.equal(all(next)[0].value, "someone");
  assert.equal(getPassword(next), "hunter2-very-secret");
  assert.equal(all(next).find((f) => f.id === "otp")!.value, "JBSWY3DPEHPK3PXP");
  assert.ok(!JSON.stringify(next).includes(HIDDEN_VALUE));
});

test("a hidden value can be replaced by typing a new one, but not turned into plain text", () => {
  const was = stored();
  const mine = popupItem(was, false);
  mine.sections[0].fields[1] = { ...mine.sections[0].fields[1], value: "typed over" };
  assert.equal(getPassword(applyDraft(was, mine)), "typed over");
  const trick = popupItem(was, false);
  trick.sections[0].fields[1] = { ...trick.sections[0].fields[1], type: "text", purpose: undefined };
  const f = all(applyDraft(was, trick))[1];
  assert.deepEqual([f.type, f.purpose, f.value], ["concealed", "PASSWORD", "hunter2-very-secret"]);
});

test("a placeholder with nothing stored behind it is left empty", () => {
  const mine = popupItem(stored(), false);
  for (const f of all({ sections: restoreHidden(mine.sections, null) })) assert.ok(f.value !== HIDDEN_VALUE && !f.passkey);
});

test("passkeys keep their private key, and can be removed but not forged", () => {
  const was = stored();
  const mine = popupItem(was, true);
  assert.deepEqual(all(mine).find((f) => f.id === "pk")!.passkey!.privateKeyJwk, {});
  assert.equal(all(applyDraft(was, mine)).find((f) => f.id === "pk")!.passkey!.privateKeyJwk.d, "private");
  mine.sections[0].fields = mine.sections[0].fields.filter((f) => f.id !== "pk").concat({ ...was.sections[0].fields.at(-1)!, id: "other" });
  assert.equal(all(applyDraft(was, mine)).some((f) => f.type === "passkey"), false);
});

test("what the editor doesn't show stays: history, share links, places, dismissed alerts", () => {
  const was = withHistory(stored(), { ...stored(), title: "Later" }, "u");
  const mine = popupItem(was, true);
  mine.notes = "new";
  const next = withHistory(was, applyDraft(was, mine), "u");
  assert.equal(next.history.length, 2);
  assert.equal(next.history[0].snapshot.title, "Later");
  assert.equal(next.history[0].snapshot.notes, "");
  assert.deepEqual([next.locations, next.shares, next.ignoredAlerts, next.version, next.vaultId], [was.locations, was.shares, was.ignoredAlerts, was.version, was.vaultId]);
});

test("saving without a change is noticed", () => {
  const was = stored();
  const mine = popupItem(was, false);
  assert.ok(sameContents(cleanItem(was), applyDraft(was, mine)));
  const d: ItemDraft = { mode: "edit", item: mine, initial: structuredClone(mine), vaultId: "v" };
  assert.equal(isDirty(d), false);
  assert.equal(isDirty({ ...d, vaultId: "w" }), true);
  assert.equal(isDirty({ ...d, item: { ...mine, tags: ["a"] } }), true);
});

test("cleaning: a title, whole addresses, no leftovers", () => {
  const i = newItem("LOGIN", "v");
  i.websites = [{ ...i.websites[0], url: " www.shop.example/login " }, { ...i.websites[0], id: "b", url: "  " }];
  i.sections.push({ id: "e", title: " ", fields: [] }, { id: "t", title: "Kept", fields: [] });
  const c = cleanItem(i);
  assert.deepEqual([c.title, c.websites.map((w) => w.url), c.sections.length], ["shop.example", ["https://www.shop.example/login"], 2]);
  assert.equal(cleanItem(newItem("SECURE_NOTE", "v")).title, "Untitled Secure Note");
});

test("environment variables: bad names are named, blank rows dropped", () => {
  const i = newItem("ENVIRONMENT", "v");
  i.sections[0].fields = [["a", " API_KEY ", "1"], ["b", "", ""], ["c", "", "x"], ["d", "1BAD", "x"], ["e", "API_KEY", "2"]].map(([id, label, value]) => ({ id, type: "concealed" as const, label, value }));
  assert.deepEqual([...variableProblems(i)], [["c", "missing"], ["d", "invalid"], ["e", "duplicate"]]);
  assert.deepEqual(cleanItem(i).sections[0].fields.map((f) => f.label), ["API_KEY", "", "1BAD", "API_KEY"]);
});

test("categories used most come first", () => {
  assert.deepEqual(categoriesByUse([]), PICKER_ORDER);
  const order = categoriesByUse([{ category: "SERVER" }, { category: "PASSPORT" }, { category: "SERVER" }]);
  assert.deepEqual(order.slice(0, 3), ["SERVER", "PASSPORT", "LOGIN"]);
  assert.equal(order.length, PICKER_ORDER.length);
});

test("vaults to save in: Create items there, and to move away also Delete items here", () => {
  const v = (id: string, permissions: number) => ({ id, permissions });
  const vaults = [v("mine", presetMask("manage")), v("view", presetMask("view")), v("fill", presetMask("view_hidden")), v("edit", presetMask("edit")), v("add", PERM.VIEW_ITEMS | PERM.CREATE_ITEMS)];
  const ids = (mode: "new" | "edit", vaultId: string) => vaultChoices(vaults, { mode, initial: { ...stored(), vaultId } }).map((x) => x.id);
  assert.deepEqual(ids("new", "mine"), ["mine", "edit", "add"]);
  assert.deepEqual(ids("edit", "edit"), ["mine", "edit", "add"]);
  assert.deepEqual(ids("edit", "view"), ["view"]);
  const noDelete = [...vaults, v("partial", PERM.VIEW_ITEMS | PERM.VIEW_AND_COPY_PASSWORDS | PERM.EDIT_ITEMS)];
  assert.deepEqual(vaultChoices(noDelete, { mode: "edit", initial: { ...stored(), vaultId: "partial" } }).map((x) => x.id), ["partial"]);
});

test("the default vault for new items is used while it can take them", () => {
  const vaults = [{ id: "p", type: "personal" as const, permissions: presetMask("manage") }, { id: "s", type: "shared" as const, permissions: presetMask("edit") }, { id: "r", type: "shared" as const, permissions: presetMask("view") }];
  assert.equal(saveVaultOf(vaults, "s")?.id, "s");
  for (const other of ["r", "gone", "", null, undefined]) assert.equal(saveVaultOf(vaults, other)?.id, "p", String(other));
});

test("templates: not filled, a new item starts from one, and editing one keeps it a template", async () => {
  const tpl: Item = { ...stored(), template: true };
  for (const category of ["CREDIT_CARD", "IDENTITY"] as const) {
    const i = newItem(category, "v");
    assert.equal(isCard(i) || isIdentity(i), true);
    assert.equal(isCard({ ...i, template: true }) || isIdentity({ ...i, template: true }), false);
  }
  assert.equal(await publicKeyOf({ ...newItem("SSH_KEY", "v"), template: true }), null);

  const d = templateDraft(tpl, { id: "w", accountId: "a" });
  assert.equal(d.mode === "new" && d.vaultId === "w" && d.accountId === "a" && !isDirty(d), true);
  assert.equal(d.item.template, undefined);
  assert.notEqual(d.item.id, tpl.id);
  assert.equal(getPassword(d.item), "hunter2-very-secret");
  assert.equal(all(d.item).some((f) => f.type === "passkey"), false, "a passkey belongs to one item");
  assert.equal(getPassword(templateDraft(popupItem(tpl, false), { id: "w" }).item), "", "a placeholder is never copied");

  assert.equal(popupItem(tpl, true).template, true);
  assert.equal(applyDraft(tpl, { ...popupItem(tpl, true), title: "Renamed" }).template, true);
});
