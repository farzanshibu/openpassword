/** Links that open the app at a screen (src/lib/links.ts). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeCodeLink, parseLink } from "../src/lib/links.ts";

const SECRET = "JBSWY3DPEHPK3PXP";

test("screens: search, new item, generator, item", () => {
  assert.deepEqual(parseLink("openpassword://search?q=my%20bank"), { type: "search", query: "my bank" });
  assert.deepEqual(parseLink("openpassword://search"), { type: "search", query: "" });
  assert.deepEqual(parseLink("openpassword://new?category=SECURE_NOTE"), { type: "new", category: "SECURE_NOTE" });
  assert.deepEqual(parseLink("openpassword://new?category=constructor"), { type: "new", category: "LOGIN" });
  assert.deepEqual(parseLink("openpassword://generator"), { type: "generator" });
  assert.deepEqual(parseLink("openpassword://item?id=i1&account=a1"), { type: "item", id: "i1", account: "a1" });
  assert.equal(parseLink("openpassword://item"), null);
});

test("the router keeps what isn't ours", () => {
  for (const url of ["openpassword://setup?v=1&server=x&email=y&key=z", "openpassword://", "/", "exp+openpassword://expo-development-client/?url=http%3A%2F%2Flocalhost%3A8081", "https://example.com/item?id=1", ""]) assert.equal(parseLink(url), null, url);
});

test("one-time password links, in every scheme the app is registered for", () => {
  const link = `otpauth://totp/Acme:alice?secret=${SECRET}&issuer=Acme`;
  assert.deepEqual(parseLink(link), { type: "code", otp: link });
  assert.deepEqual(parseLink(link.replace("otpauth:", "otpauth-apple:")), { type: "code", otp: link });
  assert.deepEqual(parseLink(link.replace("otpauth:", "apple-otpauth:")), { type: "code", otp: link });
  assert.deepEqual(parseLink(`steam://${SECRET}`), { type: "code", otp: `steam://${SECRET}` });
});

test("links this app can't use say so instead of saving something wrong", () => {
  for (const url of [`otpauth://hotp/Acme?secret=${SECRET}&counter=1`, "otpauth://totp/Acme", "otpauth://totp/Acme?secret=1!", "steam://openurl/https://example.com", "steam://run/440", "steam://open/friends"]) assert.deepEqual(parseLink(url), { type: "badCode" }, url);
  assert.equal(normalizeCodeLink("https://example.com"), null);
});
