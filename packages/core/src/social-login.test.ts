import assert from "node:assert/strict";
import { test } from "node:test";
import { iconDomain, newItem, newWebsite } from "./items.ts";
import { addSignInMethod, findProviderAccountItem, hasSignInMethod, providerFromAuthUrl, providerFromHints, signInMethods } from "./social-login.ts";

test("social login: providers from sign-in pages", () => {
  const cases: [string, string | null][] = [
    ["https://accounts.google.com/o/oauth2/v2/auth?client_id=x&redirect_uri=https://site.example/cb", "google"],
    ["https://accounts.google.com/signin/oauth/id?authuser=0", "google"],
    ["https://appleid.apple.com/auth/authorize?client_id=com.x", "apple"],
    ["https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x", "microsoft"],
    ["https://login.live.com/oauth20_authorize.srf?client_id=x", "microsoft"],
    ["https://www.facebook.com/v19.0/dialog/oauth?client_id=x", "facebook"],
    ["https://github.com/login/oauth/authorize?client_id=x", "github"],
    ["https://x.com/i/oauth2/authorize?client_id=x", "x"],
    ["https://api.twitter.com/oauth/authenticate?oauth_token=x", "x"],
    ["https://www.linkedin.com/oauth/v2/authorization?client_id=x", "linkedin"],
    ["https://discord.com/oauth2/authorize?client_id=x", "discord"],
    ["https://github.com/settings/profile", null],
    ["https://mail.google.com/mail/u/0/", null],
    ["http://accounts.google.com/o/oauth2/auth", null],
    ["not a url", null],
  ];
  for (const [url, id] of cases) assert.equal(providerFromAuthUrl(url)?.id ?? null, id, url);
});

test("social login: providers from button hints", () => {
  assert.equal(providerFromHints({ text: "Continue with Google" })?.id, "google");
  assert.equal(providerFromHints({ text: "Sign in with Apple" })?.id, "apple");
  assert.equal(providerFromHints({ text: "Log in with Facebook" })?.id, "facebook");
  assert.equal(providerFromHints({ ariaLabel: "Sign up using GitHub" })?.id, "github");
  assert.equal(providerFromHints({ text: "Continue with X" })?.id, "x");
  assert.equal(providerFromHints({ text: "Google" })?.id, "google");
  assert.equal(providerFromHints({ className: "btn social-login google" })?.id, "google");
  assert.equal(providerFromHints({ dataProvider: "microsoft" })?.id, "microsoft");
  assert.equal(providerFromHints({ frameSrc: "https://accounts.google.com/gsi/button?theme=outline" })?.id, "google");
  assert.equal(providerFromHints({ href: "https://github.com/login/oauth/authorize?client_id=1" })?.id, "github");
  assert.equal(providerFromHints({ text: "Read our Google privacy notes and terms of service for this product" }), null);
  assert.equal(providerFromHints({ text: "Sign in" }), null);
  assert.equal(providerFromHints({ className: "box xl flex" }), null, "x inside class names never counts");
});

test("social login: saving and finding sign-in methods on items", () => {
  const site = { ...newItem("LOGIN", "v1"), title: "Figma", websites: [newWebsite("https://figma.com")] };
  const google = { ...newItem("LOGIN", "v1"), title: "Google", websites: [newWebsite("https://accounts.google.com")] };
  google.sections = google.sections.map((s) => ({ ...s, fields: s.fields.map((f) => (f.purpose === "USERNAME" ? { ...f, value: "Me@Gmail.com" } : f)) }));
  const withGoogle = addSignInMethod(site, "google", "me@gmail.com", google.id);
  assert.equal(signInMethods(withGoogle).length, 1);
  assert.deepEqual(
    signInMethods(withGoogle).map((m) => [m.provider.name, m.account, m.ref]),
    [["Google", "me@gmail.com", google.id]],
  );
  assert.equal(addSignInMethod(withGoogle, "google", "ME@gmail.com"), withGoogle, "same provider + account isn't added twice");
  assert.ok(hasSignInMethod(withGoogle, "google"));
  assert.ok(!hasSignInMethod(withGoogle, "apple"));
  assert.equal(signInMethods(addSignInMethod(withGoogle, "apple")).length, 2);
  assert.equal(findProviderAccountItem([site, google], "google", "me@gmail.com")?.id, google.id);
  assert.equal(findProviderAccountItem([site, google], "google")?.id, google.id, "a single candidate is unambiguous");
  assert.equal(findProviderAccountItem([site, google], "google", "other@gmail.com"), null);
  // an older link-only "Sign in with" field still reads as a Google sign-in
  const legacy = { ...site, sections: [{ id: "s", title: "", fields: [{ id: "f", type: "reference" as const, label: "sign in with", value: "", ref: google.id }] }] };
  assert.equal(signInMethods(legacy, { [google.id]: google })[0].provider.id, "google");
});

test("icon domains", () => {
  assert.equal(iconDomain("https://www.Figma.com/login"), "figma.com");
  assert.equal(iconDomain("accounts.google.com"), "accounts.google.com");
  for (const bad of ["http://localhost:3000", "https://192.168.1.10", "https://printer.local", "ssh://host.example", "androidapp://com.x", "", "https://[::1]/"]) assert.equal(iconDomain(bad), null, bad);
});
