import assert from "node:assert/strict";
import { test } from "node:test";
import { addRelatedItem, activeTemplates, allFields, analyzeWatchtower, fieldByPurpose, isTemplate, itemFromTemplate, makeTemplate, newId, newItem, newWebsite, type Item } from "./index.ts";

function filled(): Item {
  const i = newItem("LOGIN", "v1", "me");
  i.title = "Client server";
  i.notes = "the door code is 1234";
  i.tags = ["Work"];
  i.favorite = true;
  i.websites = [{ ...newWebsite("https://admin.example"), label: "panel", autofill: "exact" }];
  for (const f of i.sections[0].fields) f.value = "secret-value";
  i.sections.push({
    id: "s2",
    title: "Access",
    fields: [
      { id: "a", type: "text", label: "customer number", value: "secret-value" },
      { id: "b", type: "otp", label: "one-time password", value: "secret-value" },
      { id: "c", type: "menu", label: "plan", value: "secret-value", options: ["a", "b"] },
      { id: "d", type: "address", label: "office", value: "", address: { street: "secret-value", city: "", state: "", zip: "", country: "" } },
      { id: "e", type: "reference", label: "sign in with", value: "", ref: "secret-value", signIn: { provider: "google", account: "secret-value" } },
      { id: "f", type: "file", label: "contract", value: "", file: { fileId: "secret-value", name: "x", size: 1, mime: "x", sha256: "" } },
      { id: "g", type: "date", label: "expires", value: "secret-value", alertDays: 60 },
    ],
  });
  i.locations = [{ id: "l", name: "secret-value", lat: 1, lng: 2 }];
  i.history = [{ savedAt: 1, snapshot: { ...i, history: [] } as never }];
  return addRelatedItem(i, "secret-value");
}

test("a template keeps the layout and nothing that was typed in", () => {
  const item = filled();
  const before = JSON.stringify(item);
  const tpl = makeTemplate(item, "Server", "me");
  assert.equal(JSON.stringify(item), before);
  assert.ok(isTemplate(tpl) && !isTemplate(item));
  assert.doesNotMatch(JSON.stringify(tpl), /secret-value|1234/);
  assert.deepEqual([tpl.title, tpl.category, tpl.vaultId, tpl.version, tpl.favorite, tpl.notes, tpl.tags, tpl.history], ["Server", "LOGIN", "v1", 0, false, "", ["Work"], []]);
  assert.ok(!tpl.sections.some((s) => s.title === "Related Items"));
  assert.deepEqual(tpl.sections.find((s) => s.title === "Access")!.fields.map((f) => f.label), ["customer number", "one-time password", "plan", "office", "sign in with", "expires"]);
  assert.ok(fieldByPurpose(tpl, "PASSWORD") && fieldByPurpose(tpl, "USERNAME"));
  const [w] = tpl.websites;
  assert.deepEqual([w.url, w.label, w.autofill], ["https://admin.example", "panel", "exact"]);
  const f = allFields(tpl);
  assert.deepEqual(f.find((x) => x.label === "plan")!.options, ["a", "b"]);
  assert.equal(f.find((x) => x.label === "expires")!.alertDays, 60);
  assert.deepEqual(f.find((x) => x.label === "sign in with")!.signIn, { provider: "google" });
  const ids = new Set([item.id, ...allFields(item).map((x) => x.id), ...item.websites.map((x) => x.id)]);
  for (const id of [tpl.id, ...f.map((x) => x.id), w.id]) assert.ok(!ids.has(id));
});

test("a new item from a template starts with what the template has, without a title", () => {
  const tpl = makeTemplate(filled(), "Server");
  tpl.notes = "Ask for the plan";
  tpl.sections[1].fields[0].value = "C-";
  tpl.sections[0].fields.push({ id: newId(), type: "sshKey", label: "key", value: "PRIVATE" }, { id: newId(), type: "passkey", label: "passkey", value: "x" });
  tpl.history = [{ savedAt: 1, snapshot: {} as never }];
  const item = itemFromTemplate(tpl, "v2", "me");
  assert.deepEqual([item.title, item.vaultId, item.version, item.notes, item.tags, item.history, item.createdBy], ["", "v2", 0, "Ask for the plan", ["Work"], [], "me"]);
  assert.ok(!("template" in item));
  assert.equal(item.sections[1].fields[0].value, "C-");
  assert.doesNotMatch(JSON.stringify(item), /PRIVATE|"passkey"/);
  assert.notEqual(item.sections[1].fields[0].id, tpl.sections[1].fields[0].id);
  item.tags.push("x");
  item.sections[1].fields[0].value = "changed";
  assert.deepEqual([tpl.tags, tpl.sections[1].fields[0].value], [["Work"], "C-"]);
  assert.equal(itemFromTemplate({ ...tpl, websites: [] }, "v2").websites.length, 1, "a login has a row for its website");
});

test("templates are listed by title and left out of Watchtower", () => {
  const a = makeTemplate(filled(), "B");
  const b = makeTemplate(filled(), "A");
  assert.deepEqual(activeTemplates([a, filled(), b, { ...b, id: "t", trashedAt: 1 }]).map((i) => i.title), ["A", "B"]);
  fieldByPurpose(a, "PASSWORD")!.value = "123456";
  const report = analyzeWatchtower([a, { ...a, id: "copy" }], { strengthOf: () => 0 } as never);
  assert.ok(Object.values(report.alerts).every((l) => !l.length));
});
