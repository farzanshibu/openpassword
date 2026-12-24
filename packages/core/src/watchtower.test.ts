import assert from "node:assert/strict";
import { test } from "node:test";
import { newItem } from "./items.ts";
import { addSignInMethod } from "./social-login.ts";
import { estimateBits, strengthFromBits } from "./strength.ts";
import type { Item } from "./types.ts";
import { analyzeWatchtower, isSocialOnlyLogin } from "./watchtower.ts";

const strengthOf = (pw: string) => strengthFromBits(estimateBits(pw));

function login(title: string, url: string, password: string, username = "me@example.com"): Item {
  const it = newItem("LOGIN", "v1");
  it.id = title.toLowerCase();
  it.title = title;
  it.websites[0].url = url;
  for (const f of it.sections[0].fields) {
    if (f.purpose === "USERNAME") f.value = username;
    if (f.purpose === "PASSWORD") f.value = password;
  }
  return it;
}

test("watchtower: social-only logins aren't flagged for passwords or two-factor", () => {
  const google = login("Google", "https://accounts.google.com", "Gx7#pL2!vQ9@wE4$zR1-long-enough", "me@gmail.com");
  // signs in with Google only: no password field value at all
  const figma = addSignInMethod(login("Figma", "https://www.figma.com", "", ""), "google", "me@gmail.com", google.id);
  // an older "sign in with" link (ref only, no signIn data) still counts once the provider item is known
  const notion = login("Notion", "https://www.notion.so", "", "");
  notion.sections[0].fields.push({ id: "r1", type: "reference", label: "sign in with", value: "Google", ref: google.id });
  const weak1 = login("Reddit", "https://www.reddit.com", "hunter2");
  const weak2 = login("Dropbox", "https://www.dropbox.com", "hunter2");

  const items = [google, figma, notion, weak1, weak2];
  const byId = Object.fromEntries(items.map((i) => [i.id, i]));
  assert.equal(isSocialOnlyLogin(figma), true);
  assert.equal(isSocialOnlyLogin(notion, byId), true);
  assert.equal(isSocialOnlyLogin(notion), false, "a bare ref needs the items to tell what it is");
  assert.equal(isSocialOnlyLogin(google), false);

  const r = analyzeWatchtower(items, { strengthOf });
  const ids = (k: keyof typeof r.alerts) => r.alerts[k].map((i) => i.id).sort();
  assert.deepEqual(ids("weak"), ["dropbox", "reddit"]);
  assert.deepEqual(ids("reused"), ["dropbox", "reddit"]);
  assert.ok(!ids("twoFactor").includes("figma"), "figma.com supports 2FA, but the sign-in happens at Google");
  assert.ok(!ids("twoFactor").includes("notion"));
  assert.ok(ids("twoFactor").includes("google"), "the provider account itself is still checked");
  assert.equal(r.passwordCount, 3);
  assert.equal(r.socialLoginCount, 2);
});

test("watchtower: a social login that also keeps a password is checked like any login", () => {
  const both = addSignInMethod(login("GitLab", "https://gitlab.com", "hunter2"), "github", "me@example.com");
  assert.equal(isSocialOnlyLogin(both), false);
  const r = analyzeWatchtower([both], { strengthOf });
  assert.deepEqual(r.alerts.weak.map((i) => i.id), ["gitlab"]);
  assert.deepEqual(r.alerts.twoFactor.map((i) => i.id), ["gitlab"]);
  assert.equal(r.socialLoginCount, 0);
});

test("watchtower: the same website, username and password twice is a duplicate; a reused password alone isn't", () => {
  const pw = "Gx7#pL2!vQ9@wE4$zR1-long-enough";
  const a = login("A", "https://www.shop.example/login", pw);
  const b = login("B", "shop.example", pw, "ME@example.com");
  const c = login("C", "https://shop.example", pw, "other@example.com");
  const d = login("D", "https://bank.example", pw);
  const ids = (items: Item[]) => analyzeWatchtower(items, { strengthOf }).alerts.duplicate.map((i) => i.id).sort();
  assert.deepEqual(ids([a, b, c, d]), ["a", "b"]);
  assert.deepEqual(ids([{ ...a, ignoredAlerts: ["duplicate"] }, b]), ["b"]);
  assert.deepEqual(ids([{ ...a, trashedAt: 1 }, b]), []);
});
