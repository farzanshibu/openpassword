/**
 * Save requests from the autofill integrations (src/lib/save-request.ts): what an iOS 26.2 save becomes, and when the
 * app adds it without asking again.
 *   node --experimental-strip-types --no-warnings --import ./tests/resolve-core.mjs --test tests/*.test.ts
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { getPassword, getUsername, newItem, newWebsite, type Item } from "@openpassword/core";
import { classifySave, draftFor, sameSite, siteFor, urlFor, type SaveRequest } from "../src/lib/save-request.ts";
import { buildIndex, parseIosAppLink } from "../src/lib/autofill-index.ts";

const login = (url: string, user: string, password: string): Item => {
  const it = newItem("LOGIN", "v1");
  it.title = url;
  it.sections[0].fields.find((f) => f.purpose === "USERNAME")!.value = user;
  it.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value = password;
  it.websites = [newWebsite(url)];
  return it;
};

const ios = (r: Partial<SaveRequest>): SaveRequest => ({ type: "save", kind: "login", source: "ios-extension", ...r });

test("same site: host, www, registrable domain, never across a public suffix; apps by package / App ID", () => {
  const r = ios({ webDomain: "login.example.co.uk" });
  assert.equal(sameSite("https://example.co.uk", r), true);
  assert.equal(sameSite("https://www.example.co.uk/login", r), true);
  assert.equal(sameSite("https://other.co.uk", r), false);
  assert.equal(sameSite("https://alice.github.io", ios({ webDomain: "bob.github.io" })), false);
  assert.equal(sameSite("androidapp://uk.co.example", r), false);
  const app = ios({ iosApp: "ABCDE12345.com.example.app" });
  assert.equal(sameSite("iosapp://ABCDE12345.com.example.app", app), true);
  assert.equal(sameSite("https://example.app", app), false);
  const pkg: SaveRequest = { type: "save", kind: "login", source: "android-autofill", packageName: "com.example" };
  assert.equal(sameSite("androidapp://com.example#sha256=AB:CD", pkg), true);
});

test("iOS saves: duplicates are dropped, confirmed new logins are added, changes and unconfirmed ones ask", () => {
  const items = [login("https://example.com", "mia@example.com", "old-pw"), login("https://shop.test", "", "shop-pw")];
  // the vault has it already (case-insensitive user name), confirmed or not
  assert.equal(classifySave(ios({ webDomain: "www.example.com", username: "Mia@Example.com", password: "old-pw" }), items), "duplicate");
  assert.equal(classifySave(ios({ webDomain: "shop.test", username: "", password: "shop-pw", confirmed: true }), items), "duplicate");
  // a password change for an account the vault knows: ask (the Save screen offers "update")
  assert.equal(classifySave(ios({ webDomain: "example.com", username: "mia@example.com", password: "new-pw", confirmed: true }), items), "ask");
  // a login without a user name on that site could be the same account: ask
  assert.equal(classifySave(ios({ webDomain: "shop.test", username: "sam", password: "x", confirmed: true }), items), "ask");
  // no user name in the request but logins exist for the site: ask
  assert.equal(classifySave(ios({ webDomain: "example.com", password: "another", confirmed: true }), items), "ask");
  // a second account on the same site, confirmed: new
  assert.equal(classifySave(ios({ webDomain: "example.com", username: "sam@example.com", password: "pw2", confirmed: true }), items), "new");
  // a new site, confirmed: new; not confirmed (a generated password whose form never reported a submit): ask
  assert.equal(classifySave(ios({ webDomain: "new.test", username: "u", password: "p", confirmed: true }), items), "new");
  assert.equal(classifySave(ios({ webDomain: "new.test", username: "u", password: "p", generated: true }), items), "ask");
  // archived logins don't count; cards / identities always ask
  const archived = login("https://gone.test", "u", "p");
  archived.archivedAt = 1;
  assert.equal(classifySave(ios({ webDomain: "gone.test", username: "u", password: "p", confirmed: true }), [archived]), "new");
  assert.equal(classifySave({ type: "save", kind: "card", source: "ios-extension", confirmed: true }, items), "ask");
});

test("an iOS app without a website becomes an iosapp:// login that the index (and QuickType) know", () => {
  const r = ios({ iosApp: "ABCDE12345.com.example.app", title: "Example", username: "u", password: "p", confirmed: true });
  assert.equal(urlFor(r), "iosapp://ABCDE12345.com.example.app");
  assert.equal(siteFor(r), "Example");
  const it = draftFor(r, "v1");
  assert.equal(it.title, "Example");
  assert.equal(getUsername(it), "u");
  assert.equal(getPassword(it), "p");
  assert.deepEqual(it.websites.map((w) => w.url), ["iosapp://ABCDE12345.com.example.app"]);
  assert.equal(parseIosAppLink("iosapp://ABCDE12345.com.example.app/"), "ABCDE12345.com.example.app");
  assert.equal(parseIosAppLink("https://example.com"), null);
  const { meta } = buildIndex([it], { id: "a", name: "n", email: "e" });
  assert.deepEqual(meta.entries[0].iosApps, ["ABCDE12345.com.example.app"]);
  assert.deepEqual(meta.entries[0].urls, [], "not a website");
  assert.equal(classifySave(r, [it]), "duplicate");
  // websites keep http when the page was http
  assert.equal(urlFor(ios({ webDomain: "intranet.test", webScheme: "http" })), "http://intranet.test");
  assert.equal(draftFor(ios({ webDomain: "www.example.com" }), "v1").title, "example.com");
});
