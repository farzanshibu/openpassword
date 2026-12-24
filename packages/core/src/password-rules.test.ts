import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_GENERATOR } from "./generator.ts";
import { allowedCharacters, generateForRules, lengthsForRules, parsePasswordRules, satisfiesRules, withFieldLengths } from "./password-rules.ts";

const rules = (s: string) => parsePasswordRules(s)!;
const count = (n: number, fn: () => void) => {
  for (let i = 0; i < n; i++) fn();
};

test("parses every property and class", () => {
  const r = rules("minlength: 8; maxlength: 16; required: lower; required: upper, digit; allowed: [-_.]; max-consecutive: 2;");
  assert.deepEqual({ ...r, required: r.required.length }, { required: 2, allowed: "-._", minLength: 8, maxLength: 16, maxConsecutive: 2 });
  assert.equal(allowedCharacters(r).length, 26 + 26 + 10 + 3);
  assert.equal(allowedCharacters(rules("allowed: ascii-printable")).length, 95);
  assert.equal(allowedCharacters(rules("minlength: 9")).length, 95, "no classes: everything printable");
  assert.ok(allowedCharacters(rules("required: special")).includes("]"));
});

test("separators and a closing bracket inside a custom class", () => {
  assert.equal(allowedCharacters(rules("required: [];,:-]; maxlength: 20")), ",-:;]");
  assert.equal(rules("required: [];,:-]; maxlength: 20").maxLength, 20);
  assert.equal(allowedCharacters(rules("allowed: [ab]]")), "]ab");
});

test("the strictest of repeated properties counts; what isn't understood is ignored", () => {
  assert.deepEqual(rules("maxlength: 20; maxlength: 12; minlength: 6; minlength: 8; max-consecutive: 3; max-consecutive: 2"), { required: [], allowed: "", maxLength: 12, minLength: 8, maxConsecutive: 2 });
  for (const s of [null, undefined, "", "nonsense", "required: toString, wat", "maxlength: many", "maxlength: 0", "x".repeat(3000)]) assert.equal(parsePasswordRules(s), null, String(s).slice(0, 20));
});

test("satisfiesRules checks each part", () => {
  const r = rules("minlength: 4; maxlength: 6; required: lower; required: digit; max-consecutive: 2");
  assert.ok(satisfiesRules("ab12", r));
  for (const bad of ["ab1", "abcde12", "abcd", "1234", "aB12", "aaa1"]) assert.ok(!satisfiesRules(bad, r), bad);
});

test("a field's own lengths narrow the rules, unless they contradict them", () => {
  assert.equal(withFieldLengths(null, { minLength: -1, maxLength: -1 }), null);
  assert.equal(withFieldLengths(null, { maxLength: 1 }), null, "one box per character");
  assert.deepEqual(withFieldLengths(null, { minLength: 8, maxLength: 12 }), { required: [], allowed: "", minLength: 8, maxLength: 12 });
  assert.equal(withFieldLengths(rules("maxlength: 20"), { maxLength: 16 })!.maxLength, 16);
  assert.equal(withFieldLengths(rules("minlength: 12"), { maxLength: 8 })!.maxLength, undefined);
});

test("generated passwords satisfy the rules, whatever the recipe", () => {
  const cases = ["minlength: 8; maxlength: 8; max-consecutive: 1; required: digit", "required: lower; required: upper; required: digit; required: [*]; maxlength: 4", "allowed: digit; maxlength: 6", "required: [ ]; required: lower", "minlength: 40; required: upper", "required: [ab]; maxlength: 6; max-consecutive: 1", "allowed: ascii-printable"];
  for (const s of cases)
    for (const o of [DEFAULT_GENERATOR, { ...DEFAULT_GENERATOR, digits: false, symbols: false }, { ...DEFAULT_GENERATOR, mode: "memorable" as const }, { ...DEFAULT_GENERATOR, mode: "pin" as const, length: 6 }])
      count(20, () => {
        const pw = generateForRules(rules(s), o);
        assert.ok(pw && satisfiesRules(pw, rules(s)), `${s}: ${pw}`);
      });
});

test("rules nothing can satisfy give null, not a bad password", () => {
  assert.equal(generateForRules(rules("minlength: 8; required: [a]; max-consecutive: 2")), null);
  assert.equal(generateForRules(rules("maxlength: 1; required: digit; required: upper")), null);
});

test("the recipe is kept where the site allows it", () => {
  const plain = { ...DEFAULT_GENERATOR, length: 24, digits: false, symbols: false };
  count(20, () => assert.match(generateForRules(rules("allowed: ascii-printable"), plain)!, /^[A-Za-z]{24}$/));
  count(20, () => assert.match(generateForRules(rules("required: digit; allowed: upper, lower; maxlength: 14"), plain)!, /^(?=.*\d)[A-Za-z0-9]{14}$/));
  assert.match(generateForRules(rules("allowed: ascii-printable"), { ...DEFAULT_GENERATOR, mode: "memorable" })!, /^\w+(-\w+){3}$/);
  assert.deepEqual(lengthsForRules(rules("maxlength: 10")), { min: 8, max: 10 });
  assert.deepEqual(lengthsForRules(null), { min: 8, max: 64 });
});

test("every character comes up about equally often", () => {
  const seen = new Map<string, number>();
  count(2000, () => {
    for (const c of generateForRules(rules("allowed: [abcdefghijkmn]; minlength: 20; maxlength: 20"))!) seen.set(c, (seen.get(c) ?? 0) + 1);
  });
  const mean = 40_000 / 13;
  assert.equal(seen.size, 13);
  // 13 cells, 40,000 draws: a fair picker stays within 10 % of the mean (over 5 standard deviations)
  for (const [c, n] of seen) assert.ok(Math.abs(n - mean) < mean * 0.1, `${c}: ${n}`);
});
