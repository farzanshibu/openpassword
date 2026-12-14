import assert from "node:assert/strict";
import { test } from "node:test";
import { newItem, newWebsite, type Item } from "@openpassword/core";
import { itemMatch, matchingLogins, websiteMatch } from "./match.ts";
import { PSL_RULE_COUNT, PSL_VERSION } from "./psl-data.ts";
import { isPublicSuffix, publicSuffix, registrableDomain, rpIdAllowed } from "./psl.ts";
import { sameSite } from "./social.ts";

test("the bundled list is the full PSL (ICANN + private) and not ancient", () => {
  assert.ok(PSL_RULE_COUNT > 9000, `${PSL_RULE_COUNT} rules`);
  const date = new Date(PSL_VERSION.slice(0, 10));
  const days = (Date.now() - date.getTime()) / 864e5;
  if (days > 180) console.warn(`  ⚠ the Public Suffix List is ${Math.round(days)} days old: run node scripts/update-psl.mjs`);
  assert.ok(days < 730, "regenerate src/shared/psl-data.ts (node scripts/update-psl.mjs)");
});

test("ICANN, private, wildcard and exception rules", () => {
  assert.equal(publicSuffix("a.b.example.co.uk"), "co.uk");
  assert.equal(registrableDomain("a.b.example.co.uk"), "example.co.uk");
  // private section: shared hosting
  assert.equal(publicSuffix("alice.github.io"), "github.io");
  assert.equal(registrableDomain("alice.github.io"), "alice.github.io");
  assert.equal(registrableDomain("www.alice.github.io"), "alice.github.io");
  assert.equal(registrableDomain("bucket.s3.dualstack.us-east-1.amazonaws.com"), "bucket.s3.dualstack.us-east-1.amazonaws.com");
  assert.ok(isPublicSuffix("s3.dualstack.us-east-1.amazonaws.com"));
  // *.ck and !www.ck
  assert.equal(publicSuffix("foo.bar.ck"), "bar.ck");
  assert.equal(registrableDomain("foo.bar.ck"), "foo.bar.ck");
  assert.equal(publicSuffix("www.ck"), "ck");
  assert.equal(registrableDomain("www.ck"), "www.ck");
  assert.ok(isPublicSuffix("bar.ck"));
  // IDN rules are matched in punycode (what URL hostnames are): 公司.cn
  assert.equal(new URL("https://example.公司.cn").hostname, "example.xn--55qx5d.cn");
  assert.equal(registrableDomain("shop.example.xn--55qx5d.cn"), "example.xn--55qx5d.cn");
  // unknown TLD: the default "*" rule
  assert.equal(registrableDomain("a.b.example.unknowntld"), "example.unknowntld");
  // not suffixes
  for (const h of ["localhost", "127.0.0.1", "example.com", "app.localhost"]) assert.equal(isPublicSuffix(h), false, h);
  assert.ok(isPublicSuffix("github.io") && isPublicSuffix("co.uk") && isPublicSuffix("com"));
});

const site = (url: string) => ({ ...newWebsite(url), autofill: "default" as const });
function login(...urls: string[]): Item {
  const i = newItem("LOGIN", "v1");
  i.title = urls[0];
  i.websites = urls.map(site);
  return i;
}

test("logins never match across unrelated sites on shared hosts", () => {
  const p = (u: string) => new URL(u);
  // alice's and bob's pages on a shared host are different sites
  assert.equal(websiteMatch(site("https://alice.github.io"), p("https://bob.github.io")), 0);
  assert.equal(websiteMatch(site("https://alice.github.io"), p("https://alice.github.io/blog")), 2);
  // a website saved as the shared suffix itself doesn't cover everyone under it
  assert.equal(websiteMatch(site("https://github.io"), p("https://alice.github.io")), 0);
  assert.equal(websiteMatch(site("https://github.io"), p("https://github.io")), 2);
  assert.equal(websiteMatch(site("co.uk"), p("https://bank.co.uk")), 0);
  assert.equal(websiteMatch(site("https://bar.ck"), p("https://foo.bar.ck")), 0, "*.ck: bar.ck is a suffix");
  // ordinary subdomains still work
  assert.equal(websiteMatch(site("https://example.co.uk"), p("https://login.example.co.uk")), 1);
  assert.equal(itemMatch(login("https://my-bucket.s3.dualstack.us-east-1.amazonaws.com"), "https://other.s3.dualstack.us-east-1.amazonaws.com"), 0);
  assert.deepEqual(matchingLogins([login("https://alice.github.io"), login("https://bob.github.io")], "https://bob.github.io/x").map((i) => i.title), ["https://bob.github.io"]);
});

test("save prompts / sign-in flows only continue on the same site (eTLD+1 with the full list)", () => {
  assert.ok(sameSite("https://login.example.co.uk/a", "https://www.example.co.uk/b"));
  assert.ok(!sameSite("https://alice.github.io/", "https://bob.github.io/"));
  assert.ok(!sameSite("https://a.herokuapp.com/", "https://evil.example.com/"));
});

test("passkey RP IDs: the page's host or a parent domain, never a public suffix", () => {
  assert.ok(rpIdAllowed("example.com", "https://login.example.com"));
  assert.ok(rpIdAllowed("login.example.com", "https://login.example.com"));
  assert.ok(rpIdAllowed("alice.github.io", "https://alice.github.io"));
  assert.ok(!rpIdAllowed("github.io", "https://alice.github.io"), "shared host");
  assert.ok(!rpIdAllowed("co.uk", "https://bank.co.uk"));
  assert.ok(!rpIdAllowed("s3.dualstack.us-east-1.amazonaws.com", "https://b.s3.dualstack.us-east-1.amazonaws.com"));
  assert.ok(!rpIdAllowed("other.com", "https://example.com"));
  assert.ok(!rpIdAllowed("ample.com", "https://example.com"), "not a label boundary");
  assert.ok(rpIdAllowed("localhost", "http://localhost:5585"));
});
