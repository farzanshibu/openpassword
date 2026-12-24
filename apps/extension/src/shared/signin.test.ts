import assert from "node:assert/strict";
import { test } from "node:test";
import { NOT_OTP_RE, hasSecretKey, pickSubmit, relatedOriginListed, signInStep } from "./signin.ts";
import { registrableDomain } from "./psl.ts";

const b = (...labels: string[]) => labels.map((l) => ({ label: l.replace(/^\*/, ""), submit: l.startsWith("*") }));
const pick = (...labels: string[]) => labels[pickSubmit(b(...labels))]?.replace(/^\*/, "") ?? null;

test("the button that signs in, not another way in", () => {
  assert.equal(pick("Sign in with Google", "*Sign in"), "Sign in");
  assert.equal(pick("*Sign in with a passkey", "Log in"), "Log in");
  assert.equal(pick("*Send me a login link", "Log in with password"), "Log in with password");
  assert.equal(pick("Verify you're human", "*Continue"), "Continue");
  assert.equal(pick("Log in another way", "*Verify"), "Verify");
  assert.equal(pick("*Sign up / Log in"), "Sign up / Log in");
  assert.equal(pick("Show", "*Go"), "Go");
  for (const l of ["Anmelden", "Abschicken", "Se connecter", "Iniciar sesión", "Accedi", "Nastavi", "ログイン", "登录", "로그인"]) assert.equal(pick("x", l), l);
  assert.equal(pick("*Sign up", "*Create account", "*Forgot password?"), null);
  assert.equal(pick("*Verify you are not a robot"), null);
  assert.equal(pick(), null);
});

test("a lone email field: sign-in step or something else", () => {
  const step = (form: string, buttons: string, path = "/", autocomplete = "") => signInStep({ form, buttons, path, autocomplete });
  assert.equal(step("newsletter-form", "Subscribe"), "no");
  assert.equal(step("footer", "Get the daily digest"), "no");
  assert.equal(step("newsletter", "Join", "/login"), "no", "a newsletter in a login page's footer");
  assert.equal(step("guest-checkout", "Continue"), "no");
  assert.equal(step("signin-form", "Next"), "yes");
  assert.equal(step("", "Continue", "/login"), "yes");
  assert.equal(step("", "Continue"), "maybe");
  assert.equal(step("newsletter", "Go", "/", "username webauthn"), "yes");
});

test("codes that aren't one-time codes", () => {
  for (const s of ["promo_code", "zip-code", "postal_code", "gift_card_code", "country_code", "area_code", "captcha_code", "card security code", "sort_code"]) assert.ok(NOT_OTP_RE.test(s), s);
  for (const s of ["code", "otp", "verification_code", "security-code", "auth_code", "sms_code", "twoFactorCode"]) assert.ok(!NOT_OTP_RE.test(s), s);
});

test("Secret Keys in pasted text", () => {
  assert.ok(hasSecretKey("K2-7KXQ9P-M4TRWZ-H8N3C-5VJ2D-QXB6F-9LTE4"));
  assert.ok(hasSecretKey("key: k2-7kxq9p-m4trwz-h8n3c-5vj2d-qxb6f-9lte4 "));
  assert.ok(!hasSecretKey("K2-7KXQ9P"));
  assert.ok(!hasSecretKey("correct horse battery staple"));
});

test("related origins: listed ones only, five site names at most", () => {
  const ok = (l: unknown, o: string) => relatedOriginListed(l, o, registrableDomain);
  assert.ok(ok(["https://shop.example", "https://login.shop.example"], "https://login.shop.example"));
  assert.ok(!ok(["https://shop.example"], "https://evil.example"));
  assert.ok(!ok(["http://shop.example"], "http://shop.example"));
  assert.ok(!ok("https://shop.example", "https://shop.example"));
  const six = ["a", "b", "c", "d", "e", "f"].map((n) => `https://${n}.com`);
  assert.ok(ok(six, "https://e.com"));
  assert.ok(!ok(six, "https://f.com"));
  assert.ok(ok([...six, "https://a.org"], "https://a.org"), "a name already counted");
});
