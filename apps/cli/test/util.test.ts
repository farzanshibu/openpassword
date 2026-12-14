import assert from "node:assert/strict";
import { test } from "node:test";
import { generatePassword } from "@openpassword/core";
import { parseCategory, categorySlug } from "../src/categories.ts";
import { formatDuration, parseDuration } from "../src/duration.ts";
import { parseEnvFile } from "../src/envfile.ts";
import { toCliError } from "../src/errors.ts";
import { MASK, Masker } from "../src/mask.ts";
import { describeRecipe, parseRecipe } from "../src/recipe.ts";

const usage = (e: unknown) => toCliError(e)?.exitCode === 2;

test("recipes", () => {
  assert.deepEqual(parseRecipe(""), parseRecipe(undefined));
  assert.equal(parseRecipe("").length, 20);
  const a = parseRecipe("letters,digits,32");
  assert.deepEqual([a.mode, a.length, a.digits, a.symbols], ["random", 32, true, false]);
  assert.match(generatePassword(a), /^[A-Za-z0-9]{32}$/);
  const b = parseRecipe("random,16,no-symbols");
  assert.deepEqual([b.length, b.digits, b.symbols], [16, true, false]);
  const m = parseRecipe("memorable,5,space,lowercase");
  assert.deepEqual([m.mode, m.words, m.separator, m.capitalize], ["memorable", 5, "space", false]);
  assert.equal(generatePassword(m).split(" ").length, 5);
  assert.equal(parseRecipe("words,4,separator=digits-symbols").separator, "digitsSymbols");
  assert.equal(parseRecipe("memorable,digits").separator, "digits");
  assert.equal(parseRecipe("memorable,syllables").fullWords, false);
  const p = parseRecipe("pin");
  assert.deepEqual([p.mode, p.length], ["pin", 6]);
  assert.match(generatePassword(parseRecipe("pin,9")), /^\d{9}$/);
  for (const bad of ["random,7", "random,101", "memorable,2", "pin,13", "bogus", "separator=nope"]) assert.throws(() => parseRecipe(bad), usage, bad);
  assert.equal(describeRecipe(parseRecipe("letters,digits,32")), "letters,digits,32");
  assert.deepEqual(parseRecipe(describeRecipe(m)), m);
});

test("durations", () => {
  assert.equal(parseDuration("30s"), 30_000);
  assert.equal(parseDuration("10m"), 600_000);
  assert.equal(parseDuration("1h30m"), 5_400_000);
  assert.equal(parseDuration("2 hours"), 7_200_000);
  assert.equal(parseDuration("7d"), 7 * 86_400_000);
  assert.equal(parseDuration("15"), 900_000, "bare numbers are minutes");
  assert.equal(parseDuration("3", "h"), 3 * 3_600_000);
  assert.equal(parseDuration("45mins"), 45 * 60_000);
  for (const bad of ["", "abc", "10x", "-5m", "0s"]) assert.throws(() => parseDuration(bad), usage, bad);
  assert.equal(formatDuration(90 * 60_000), "90m");
  assert.equal(formatDuration(86_400_000), "1d");
});

test("categories by name, plural, slug or id", () => {
  assert.equal(parseCategory("login"), "LOGIN");
  assert.equal(parseCategory("Secure Note"), "SECURE_NOTE");
  assert.equal(parseCategory("secure-note"), "SECURE_NOTE");
  assert.equal(parseCategory("API Credentials"), "API_CREDENTIAL");
  assert.equal(parseCategory("ssh_key"), "SSH_KEY");
  assert.equal(parseCategory("wifi"), "WIRELESS_ROUTER");
  assert.equal(categorySlug("SOCIAL_SECURITY_NUMBER"), "social-security-number");
  assert.throws(() => parseCategory("spaceship"), usage);
});

test(".env files", () => {
  const env = parseEnvFile(
    [
      "# comment",
      "",
      "A=1",
      "export B = two words  ",
      'C="quoted # not a comment\\nnext"',
      "D='single $literal'  # trailing comment",
      "E=value # comment",
      "F=",
      'G="multi',
      'line"',
      "H=opw://Vault/Item/field",
      "I.dotted-name=x",
    ].join("\n"),
  );
  assert.deepEqual(env, { A: "1", B: "two words", C: "quoted # not a comment\nnext", D: "single $literal", E: "value", F: "", G: "multi\nline", H: "opw://Vault/Item/field", "I.dotted-name": "x" });
  assert.deepEqual(parseEnvFile("\uFEFFX=1\r\nY=2\r\n"), { X: "1", Y: "2" });
  assert.throws(() => parseEnvFile("NOT A LINE"), usage);
  assert.throws(() => parseEnvFile('X="unterminated'), usage);
  assert.throws(() => parseEnvFile('X="a" b'), usage);
});

test("masker: whole secrets, secrets split across chunks, multi-line secrets, short values", async () => {
  let out = "";
  const m = new Masker(["s3cret-value", "ab", "line-one-long\nline-two-long"], (s) => (out += s), 20);
  m.push("start s3cr");
  m.push("et-value end; ab stays; ");
  m.push(Buffer.from("line-one-long printed alone\n"));
  m.flush();
  assert.equal(out, `start ${MASK} end; ab stays; ${MASK} printed alone\n`);
  // something that only looks like the start of a secret is released after a short idle time
  let out2 = "";
  const m2 = new Masker(["s3cret-value"], (s) => (out2 += s), 20);
  m2.push("prompt> s3c");
  assert.equal(out2, "prompt> ");
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(out2, "prompt> s3c");
  m2.flush();
  // UTF-8 split across chunks
  let out3 = "";
  const m3 = new Masker(["pässwörd"], (s) => (out3 += s));
  const bytes = Buffer.from("x pässwörd y");
  m3.push(bytes.subarray(0, 4));
  m3.push(bytes.subarray(4));
  m3.flush();
  assert.equal(out3, `x ${MASK} y`);
});
