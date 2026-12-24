import assert from "node:assert/strict";
import { test } from "node:test";
import { duplicateItem, newItem, shortcutProblem, shortcutsClash, snippetFields, snippetHasText, snippetsOf, withSnippets, workingSnippets } from "./index.ts";

test("shortcuts start with a sign and are easy to tell from ordinary typing", () => {
  for (const ok of [";sig", "/addr", ";;iban2", "\\x1", "#a-b"]) assert.equal(shortcutProblem(ok), null, ok);
  for (const bad of ["", ";s", "sig", "1st", ";a b", ";é1", ";;;", ";".padEnd(33, "a"), ";a\n"]) assert.ok(shortcutProblem(bad), bad);
  assert.ok(shortcutsClash(";sig", ";sig2"), "the shorter one goes off first");
  assert.ok(shortcutsClash(";;sig", ";sig"));
  assert.ok(!shortcutsClash(";sig", ";addr"));
});

test("stored in the item, in a section of its own; everything else stays as it is", () => {
  const item = newItem("SECURE_NOTE", "v1", "me");
  item.notes = "Kind regards";
  item.sections[0].fields.push({ id: "f1", type: "concealed", label: "iban", value: "DE00" });
  const saved = withSnippets(item, [{ shortcut: ";sig", fieldId: null }, { shortcut: ";iban", fieldId: "f1" }]);
  assert.deepEqual(saved.sections[1], {
    id: "snippet",
    title: "Text snippet",
    fields: [
      { id: "snippet-shortcut", type: "text", label: "shortcut", value: ";sig" },
      { id: "snippet-shortcut-f1", type: "text", label: "shortcut", value: ";iban" },
    ],
  });
  assert.deepEqual(snippetsOf(JSON.parse(JSON.stringify(saved))), [{ shortcut: ";sig", fieldId: null }, { shortcut: ";iban", fieldId: "f1" }]);
  assert.deepEqual(snippetFields(saved).map((f) => f.id).includes("f1"), true);
  assert.ok(!snippetFields(saved).some((f) => f.id.startsWith("snippet-")));
  assert.ok(snippetHasText(saved, { shortcut: ";iban", fieldId: "f1" }));
  assert.ok(!snippetHasText(saved, { shortcut: ";gone", fieldId: "f2" }));
  assert.deepEqual(withSnippets(saved, []).sections, item.sections, "none left: the section goes");
  // something another app put into the section
  saved.sections[1].fields.push({ id: "x", type: "text", label: "comment", value: "hi" });
  assert.deepEqual(withSnippets(saved, []).sections[1].fields.map((f) => f.id), ["x"]);
  assert.deepEqual(snippetsOf(duplicateItem(saved)), [], "a copy doesn't compete for the shortcut");
  // the main section is never taken for it
  assert.deepEqual(snippetsOf({ sections: [saved.sections[1]] }), []);
});

test("clashing shortcuts don't work, and shared ones never beat mine", () => {
  const s = (shortcut: string, shared = false) => ({ shortcut, fieldId: null, shared });
  assert.deepEqual(workingSnippets([s(";sig"), s(";addr")]), [true, true]);
  assert.deepEqual(workingSnippets([s(";sig"), s(";sig")]), [false, false]);
  assert.deepEqual(workingSnippets([s(";sig"), s(";sig", true), s(";signature", true)]), [true, false, false]);
  assert.deepEqual(workingSnippets([s(";x1", true), s(";x1", true), s(";y1", true)]), [false, false, true]);
  assert.deepEqual(workingSnippets([s("sig"), s(";ok")]), [false, true], "an invalid one written by something else");
});
