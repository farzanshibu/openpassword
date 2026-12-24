import assert from "node:assert/strict";
import { test } from "node:test";
import { newItem, newWebsite, type AutofillBehavior, type Item } from "@openpassword/core";
import { itemMatch, matchingLogins, registrableDomain, websiteFor, websiteMatch, fitsWebsites, passkeyOrder } from "./match.ts";

const site = (url: string, autofill: AutofillBehavior = "default") => ({ ...newWebsite(url), autofill });
const page = (u: string) => new URL(u);
function login(title: string, ...urls: string[]): Item {
  const i = newItem("LOGIN", "v1");
  i.title = title;
  i.websites = urls.map((u) => site(u));
  return i;
}

test("default autofill matches the host and its subdomains, ignoring www.", () => {
  assert.equal(websiteMatch(site("https://example.com"), page("https://example.com/login")), 2);
  assert.equal(websiteMatch(site("https://www.example.com"), page("https://example.com")), 2);
  assert.equal(websiteMatch(site("example.com"), page("https://login.example.com")), 1);
  assert.equal(websiteMatch(site("https://example.com"), page("https://notexample.com")), 0);
  assert.equal(websiteMatch(site("https://login.example.com"), page("https://example.com")), 0, "parent domain isn't a subdomain");
  assert.equal(websiteMatch(site("https://example.com"), page("https://example.com.evil.net")), 0);
});

test("templates never match a page", () => {
  const tpl: Item = { ...login("Work login", "https://example.com"), template: true };
  assert.equal(itemMatch(tpl, "https://example.com"), 0);
  assert.deepEqual(matchingLogins([tpl], "https://example.com"), []);
});

test("exact requires the same host and port; never never matches", () => {
  assert.equal(websiteMatch(site("https://example.com", "exact"), page("https://example.com/x")), 2);
  assert.equal(websiteMatch(site("https://example.com", "exact"), page("https://login.example.com")), 0);
  assert.equal(websiteMatch(site("https://example.com:8443", "exact"), page("https://example.com")), 0);
  assert.equal(websiteMatch(site("https://example.com", "never"), page("https://example.com")), 0);
});

test("logins saved for https are not offered on plain http (except local hosts)", () => {
  assert.equal(websiteMatch(site("https://example.com"), page("http://example.com")), 0);
  assert.equal(websiteMatch(site("example.com"), page("http://example.com")), 0, "scheme-less URLs mean https");
  assert.equal(websiteMatch(site("http://example.com"), page("https://example.com")), 2, "upgrade is fine");
  assert.equal(websiteMatch(site("https://localhost:3000"), page("http://localhost:3000")), 2);
  assert.equal(websiteMatch(site("http://localhost:5555"), page("http://localhost:5555/login.html")), 2);
  assert.equal(websiteMatch(site("https://example.com"), page("ftp://example.com")), 0);
});

test("archived/trashed items don't match; best matches first", () => {
  const a = login("sub", "https://example.com");
  const b = login("exact", "https://login.example.com");
  const t = login("trashed", "https://login.example.com");
  t.trashedAt = Date.now();
  assert.equal(itemMatch(t, "https://login.example.com"), 0);
  assert.deepEqual(matchingLogins([a, b, t], "https://login.example.com").map((i) => i.title), ["exact", "sub"]);
  assert.deepEqual(matchingLogins([a, b], "https://login.example.com", { [a.id]: Date.now() }).map((i) => i.title), ["exact", "sub"], "host quality beats recency");
});

test("registrable domain (eTLD+1)", () => {
  assert.equal(registrableDomain("login.example.com"), "example.com");
  assert.equal(registrableDomain("example.com"), "example.com");
  assert.equal(registrableDomain("a.b.example.co.uk"), "example.co.uk");
  assert.equal(registrableDomain("me.github.io"), "me.github.io");
  assert.equal(registrableDomain("localhost"), "localhost");
  assert.equal(registrableDomain("127.0.0.1"), "127.0.0.1");
});

test("a new login on a port of its own fills on that host and port only", () => {
  assert.equal(websiteFor("https://example.com").autofill, "default");
  const nas = websiteFor("https://nas.example.com:5001");
  assert.equal(nas.autofill, "exact");
  assert.equal(websiteMatch(nas, page("https://nas.example.com:5001/x")), 2);
  assert.equal(websiteMatch(nas, page("https://nas.example.com:8443/")), 0);
});

test("passkeys to choose from: favourites first, then the ones used last", () => {
  const mk = (title: string, favorite: boolean, updatedAt: number) => ({ item: { ...login(title, "https://example.com"), favorite, updatedAt } });
  const [a, b, c, d] = [mk("old", false, 1), mk("used", false, 2), mk("favourite", true, 1), mk("new", false, 3)];
  assert.deepEqual(passkeyOrder([a, b, c, d], { [b.item.id]: 5 }).map((x) => x.item.title), ["favourite", "used", "new", "old"]);
});

test("a QR code is only scanned from the item's own website", () => {
  const i = login("Shop", "https://www.shop.example/login");
  assert.ok(fitsWebsites(i, "https://account.shop.example/2fa"));
  assert.ok(!fitsWebsites(i, "https://other.example/2fa"));
  assert.ok(!fitsWebsites(i, "chrome://settings"));
  assert.ok(!fitsWebsites(login("Me", "https://me.github.io"), "https://you.github.io/"), "a shared host's other sites");
  assert.ok(fitsWebsites({ websites: [] }, "https://anything.example/"));
  assert.ok(fitsWebsites({ websites: [{ ...i.websites[0], url: "" }] }, "https://anything.example/"));
});
