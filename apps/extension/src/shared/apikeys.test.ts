import assert from "node:assert/strict";
import { test } from "node:test";
import { ONCE_RE, apiVendor, expiryIn, isKeyOf, keysShown, maskKey, type Shown } from "./apikeys.ts";

// made up here, and put together at run time so secret scanners don't take them for real ones
const abc = (n: number) => "a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVwXyZ".repeat(8).slice(0, n);
const hex = (n: number) => "0123456789abcdef".repeat(8).slice(0, n);
const KEYS: [url: string, vendor: string, key: string][] = [
  ["https://github.com/settings/tokens", "github", `ghp_${abc(36)}`],
  ["https://github.com/settings/personal-access-tokens/12", "github", `github_pat_${abc(22)}_${abc(59)}`],
  ["https://gitlab.com/-/user_settings/personal_access_tokens", "gitlab", `glpat-${abc(20)}`],
  ["https://platform.openai.com/settings/organization/api-keys", "openai", `sk-proj-${abc(60)}T3BlbkFJ${abc(60)}`],
  ["https://console.anthropic.com/settings/keys", "anthropic", `sk-ant-api03-${abc(93)}AA`],
  ["https://platform.claude.com/settings/keys", "anthropic", `sk-ant-api03-${abc(93)}AA`],
  ["https://dashboard.stripe.com/apikeys", "stripe", `sk_live_${abc(99)}`],
  ["https://www.npmjs.com/settings/me/tokens/new", "npm", `npm_${abc(36)}`],
  ["https://api.slack.com/apps/A123/oauth", "slack", `xoxb-1234567890-1234567890123-${abc(24)}`],
  ["https://console.cloud.google.com/apis/credentials?project=x", "google", `AIza${abc(35)}`],
  ["https://cloud.digitalocean.com/account/api/tokens", "digitalocean", `dop_v1_${hex(64)}`],
  ["https://huggingface.co/settings/tokens", "huggingface", `hf_${abc(34)}`],
];
const shown = (text: string, more: Partial<Shown> = {}): Shown => ({ text, in: "code", copy: true, around: "", ...more });

test("each vendor's new key is recognised on its own page", () => {
  for (const [url, id, key] of KEYS) {
    const v = apiVendor(url);
    assert.equal(v?.id, id, url);
    assert.deepEqual(keysShown(v!, [shown(` ${key}\n`)], ""), [{ vendor: id, key }], url);
  }
});

test("nothing on other sites, look-alikes, plain http, other pages of the vendor, or another vendor's key", () => {
  for (const u of ["https://github.com.evil.example/settings/tokens", "https://evil-github.com/settings/tokens", "http://github.com/settings/tokens", "https://github.com:8443/settings/tokens", "https://github.com/me/repo/issues/1", "https://me.github.io/settings/tokens", "https://gist.github.com/me/1", "https://docs.stripe.com/keys", "https://claude.ai/chat/1", "https://chatgpt.com/", "https://mail.google.com/mail/", "https://www.amazon.com/iam/", "https://example.com/"]) assert.equal(apiVendor(u), null, u);
  assert.deepEqual(keysShown(apiVendor("https://github.com/settings/tokens")!, [shown(KEYS[6][2])], ""), []);
});

test("only a key shown in full, on its own, set out to be copied", () => {
  const v = apiVendor("https://github.com/settings/tokens")!;
  const key = KEYS[0][2];
  const n = (s: Shown, page = "") => keysShown(v, [s], page).length;
  assert.equal(n(shown(key, { copy: false })), 0, "code without a sign that it's new");
  assert.equal(n(shown(key, { copy: false }), "Make sure to copy your personal access token now. You won’t be able to see it again!"), 1);
  assert.equal(n(shown(key, { copy: false, in: "text" }), "Make sure to copy it now"), 0, "plain text needs a Copy button");
  assert.equal(n(shown(key, { copy: false, in: "readonly" })), 1);
  assert.equal(n(shown(`${key.slice(0, 8)}••••••••${key.slice(-4)}`)), 0, "masked");
  assert.equal(n(shown(`${key.slice(0, 8)}...${key.slice(-4)}`)), 0, "shortened");
  assert.equal(n(shown(`curl -H "Authorization: Bearer ${key}"`)), 0, "part of an example");
  assert.equal(n(shown(`ghp_${"x".repeat(36)}`)), 0, "a placeholder");
});

test("AWS: the secret only counts with its access key id, and only when it's clear which text it is", () => {
  const v = apiVendor("https://us-east-1.console.aws.amazon.com/iam/home?region=us-east-1#/users/details/me/create-access-key")!;
  assert.equal(v.id, "aws");
  const id = `AKIA${"ABCDEFGH23456777"}`;
  const secret = `${abc(20)}/+${abc(18)}`;
  assert.deepEqual(keysShown(v, [shown(id), shown(secret)], ""), [{ vendor: "aws", key: secret, username: id }]);
  assert.deepEqual(keysShown(v, [shown(secret)], ""), []);
  assert.deepEqual(keysShown(v, [shown(id), shown(secret), shown(secret.replace("a1", "b2"))], ""), []);
  assert.equal(isKeyOf(v, hex(40)), false, "a commit hash isn't one");
});

test("texts that say a key is shown once", () => {
  for (const s of [
    "Make sure to copy your personal access token now. You won’t be able to see it again!",
    "Please save your secret key in a safe place since you won't be able to view it again.",
    "This is the only time that the secret access key can be viewed or downloaded.",
    "Your token will only be shown once",
    "Copy this key now, it will not be shown again",
  ])
    assert.match(s, ONCE_RE);
  assert.doesNotMatch("Your API keys are listed below", ONCE_RE);
});

test("the expiry date, when there's one clear date in the future", () => {
  const now = new Date("2026-11-02T10:00:00Z");
  assert.equal(expiryIn("Expires on Fri, Jan 1 2027.", now), "2027-01-01");
  assert.equal(expiryIn("Expires: 2027-03-04", now), "2027-03-04");
  assert.equal(expiryIn("Expiration date 4 March 2027", now), "2027-03-04");
  assert.equal(expiryIn("The token expires January 23, 2027", now), "2027-01-23");
  assert.equal(expiryIn("Expired on Jan 1 2026", now), null);
  assert.equal(expiryIn("Expires on Feb 31 2027", now), null);
  assert.equal(expiryIn("Created Jan 1 2027", now), null);
  assert.equal(expiryIn("Expires on Jan 1 2027. Expires on Jan 2 2027.", now), null, "two of them");
  assert.equal(expiryIn("Never expires", now), null);
  const v = apiVendor("https://github.com/settings/tokens")!;
  assert.equal(keysShown(v, [shown(KEYS[0][2], { around: "Expires on Fri, Jan 1 2027." })], "", now)[0].expires, "2027-01-01");
});

test("masked for the prompt", () => {
  assert.equal(maskKey(`ghp_${abc(32)}wxyz`), "ghp_••••wxyz");
  assert.equal(maskKey(`sk_live_${abc(32)}wxyz`), "sk_live_••••wxyz");
  assert.equal(maskKey(`${abc(36)}wxyz`), "••••wxyz");
});
