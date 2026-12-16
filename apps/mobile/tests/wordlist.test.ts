/**
 * The iOS AutoFill extension's passphrase list (targets/autofill/wordlist.txt, scripts/gen-wordlist.mjs) is the app
 * generator's list from packages/core.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { WORDLIST } from "@openpassword/core/wordlist";

test("targets/autofill/wordlist.txt matches packages/core wordlist.ts (re-run scripts/gen-wordlist.mjs)", () => {
  const text = readFileSync(new URL("../targets/autofill/wordlist.txt", import.meta.url), "utf8");
  const words = text.split("\n").filter((l) => l && !l.startsWith("//"));
  assert.deepEqual(words, [...WORDLIST]);
  assert.ok(words.every((w) => /^[a-z]+$/.test(w)), "lowercase a–z only (the Swift passphrase rules rely on it)");
});
