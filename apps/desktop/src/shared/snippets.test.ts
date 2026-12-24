import assert from "node:assert/strict";
import { test } from "node:test";
import { expandSnippet, isBundleId, readHelperLine, readSnippetApps, readSnippets } from "./snippets.ts";

const fill = { date: "24 Dec 2026", time: "15:14", clipboard: "from {date}" };

test("placeholders are filled in once, and only in text that isn't concealed", () => {
  assert.equal(expandSnippet("On {date} at {time}: {clipboard}, {other}", false, fill), "On 24 Dec 2026 at 15:14: from {date}, {other}");
  assert.equal(expandSnippet("pa{date}ss", true, fill), "pa{date}ss");
  assert.equal(expandSnippet("$& $1 {clipboard}", false, { ...fill, clipboard: "$& $1" }), "$& $1 $& $1");
});

test("nothing in the text presses keys: line ends and tabs stay, other control characters go", () => {
  assert.equal(expandSnippet("a\r\nb\rc\u2028d\te\u001b[A\u0008\u007f", false, fill), "a\nb\nc\nd\te[A");
  assert.equal(expandSnippet("x".repeat(30_000), false, fill).length, 20_000);
});

test("what the page and the helper send is checked", () => {
  const ok = { itemId: "i", fieldId: null, shortcut: ";sig", title: "Signature", label: "notes", vault: "Personal" };
  assert.deepEqual(readSnippets([ok, null, 3, { ...ok, itemId: 1 }, { ...ok, fieldId: undefined }]), [ok]);
  assert.equal(readSnippets([{ ...ok, shortcut: "the" }])[0].problem, "clash", "a word is never watched for");
  assert.equal(readSnippets([{ ...ok, problem: "shared" }])[0].problem, "shared");
  assert.deepEqual(readSnippets("x"), []);
  assert.deepEqual(readHelperLine('{"op":"match","id":4,"shortcut":";sig"}'), { op: "match", id: 4, shortcut: ";sig" });
  for (const bad of ["", "x", "null", '{"op":"typed","text":"secret"}', '{"op":"match","id":"4","shortcut":";sig"}']) assert.equal(readHelperLine(bad), null, bad);
});

test("excluded apps are bundle identifiers", () => {
  assert.ok(isBundleId("com.apple.Terminal"));
  for (const bad of ["", "a b", "../x", "com.x\n"]) assert.ok(!isBundleId(bad), bad);
  assert.deepEqual(readSnippetApps([{ id: "com.apple.Terminal", name: "Terminal" }, { id: "com.apple.Terminal" }, { id: "a b" }, null]), [{ id: "com.apple.Terminal", name: "com.apple.Terminal" }]);
});
