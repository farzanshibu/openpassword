import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_GENERATOR, generateForRules, parsePasswordRules, satisfiesRules } from "@openpassword/core";
import { PASSWORD_QUIRKS } from "./password-quirks-data.ts";
import { quirkFor, rulesForSite } from "./passwordquirks.ts";

test("every site in Apple's list: its rules are understood, and passwords for them satisfy them", () => {
  const sites = Object.entries(PASSWORD_QUIRKS);
  assert.ok(sites.length > 400);
  for (const [site, text] of sites) {
    const rules = parsePasswordRules(text);
    assert.ok(rules, site);
    // nothing in the list is skipped over: as many required sets, lengths… as it states
    for (const [name, got] of [["minlength", rules.minLength], ["maxlength", rules.maxLength], ["max-consecutive", rules.maxConsecutive]] as const) assert.equal(got !== undefined, text.includes(name), `${site}: ${name}`);
    assert.equal(rules.required.length > 0, text.includes("required:"), `${site}: required`);
    for (const o of [DEFAULT_GENERATOR, { ...DEFAULT_GENERATOR, length: 8, digits: false, symbols: false }, { ...DEFAULT_GENERATOR, length: 64 }, { ...DEFAULT_GENERATOR, mode: "memorable" as const }])
      for (let i = 0; i < 5; i++) {
        const pw = generateForRules(rules, o);
        assert.ok(pw && satisfiesRules(pw, rules), `${site}: ${text} → ${pw}`);
      }
  }
});

test("a site's rules also cover its subdomains, not its neighbours", () => {
  assert.equal(quirkFor("https://www.walmart.com/account"), PASSWORD_QUIRKS["walmart.com"]);
  assert.equal(quirkFor("https://walmart.com"), PASSWORD_QUIRKS["walmart.com"]);
  // a listed subdomain doesn't speak for its parent or siblings
  assert.ok(PASSWORD_QUIRKS["id.westfield.com"]);
  assert.equal(quirkFor("https://westfield.com"), null);
  for (const u of ["https://notwalmart.com", "https://walmart.com.evil.example", "https://constructor", "about:blank", ""]) assert.equal(quirkFor(u), null, u);
});

test("the list comes before the page's own attribute, and the field's lengths narrow either", () => {
  assert.equal(rulesForSite("https://163.com", { passwordRules: "maxlength: 40" })!.maxLength, 16);
  assert.equal(rulesForSite("https://shop.example", { passwordRules: "maxlength: 14; required: digit" })!.maxLength, 14);
  assert.equal(rulesForSite("https://shop.example", { passwordRules: "maxlength: 14", maxLength: 10 })!.maxLength, 10);
  assert.equal(rulesForSite("https://shop.example", { maxLength: -1, minLength: -1 }), null);
});
