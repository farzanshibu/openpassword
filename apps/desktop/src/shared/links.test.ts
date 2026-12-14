import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeSetupCode, generateSecretKey } from "@openpassword/core";
import { decideNavigation, findDeepLink, isOpenableWebsite, isSsoStart, originOf, setupCodeFromText, signInUrl } from "./links.ts";

const ORIGIN = "https://vault.example.com";

test("the app window stays on the configured origin", () => {
  assert.equal(decideNavigation(`${ORIGIN}/app#/item/x`, ORIGIN), "allow");
  assert.equal(decideNavigation("https://vault.example.com:8443/app", ORIGIN), "external");
  assert.equal(decideNavigation("https://evil.example/", ORIGIN), "external");
  assert.equal(decideNavigation("http://example.com/", ORIGIN), "external");
  assert.equal(decideNavigation("mailto:a@b.c", ORIGIN), "external");
  assert.equal(decideNavigation("https://user:pw@evil.example/", ORIGIN), "block");
  for (const u of ["file:///etc/passwd", "javascript:alert(1)", "data:text/html,x", "openpassword://setup?v=1", "smb://host/share", "not a url"]) assert.equal(decideNavigation(u, ORIGIN), "block", u);
  assert.equal(decideNavigation(`${ORIGIN}/app`, null), "external");
});

test("origins and SSO start", () => {
  assert.equal(originOf("https://a.example/x?y#z"), "https://a.example");
  assert.equal(originOf("file:///x"), null);
  assert.ok(isSsoStart(`${ORIGIN}/api/auth/sso/start?email=a%40b.c`, ORIGIN));
  assert.ok(!isSsoStart("https://other.example/api/auth/sso/start", ORIGIN));
});

test("setup codes: deep links, pasted text, and the sign-in URL keeps secrets in the fragment", () => {
  const secretKey = generateSecretKey();
  const code = encodeSetupCode({ server: ORIGIN, email: "Me@Example.com", secretKey });
  assert.equal(findDeepLink(["/Applications/OpenPassword.app", "--hidden", code]), code);
  assert.equal(findDeepLink(["a", "b"]), null);
  const parsed = setupCodeFromText(`  <${code}>\n`);
  assert.ok(parsed);
  assert.equal(parsed.email, "me@example.com");
  assert.equal(setupCodeFromText("openpassword://setup?v=1&server=http%3A%2F%2Fevil.example&email=a%40b.co&key=" + secretKey), null, "plain http only for localhost");
  const url = new URL(signInUrl(parsed));
  assert.equal(url.origin, ORIGIN);
  assert.equal(url.pathname, "/signin");
  assert.ok(!url.search.includes("K2"), "no Secret Key in the query string");
  assert.ok(!url.search.includes("example.com"), "no email in the query string");
  assert.ok(decodeURIComponent(url.hash).includes(parsed.secretKey));
});

test("Quick Access only opens web pages", () => {
  assert.ok(isOpenableWebsite("https://acme.test/login"));
  assert.ok(!isOpenableWebsite("javascript:alert(1)"));
  assert.ok(!isOpenableWebsite("file:///Applications"));
  assert.ok(!isOpenableWebsite("https://u:p@acme.test"));
});
