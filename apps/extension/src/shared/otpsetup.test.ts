import assert from "node:assert/strict";
import { test } from "node:test";
import { SETUP_HINT, otpauthIn, setupKeyIn } from "./otpsetup.ts";

test("otpauth links: found in text, trailing punctuation dropped, bad ones ignored", () => {
  const uri = "otpauth://totp/Example:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
  assert.equal(otpauthIn(`Or open this link: ${uri}.`), uri);
  assert.equal(otpauthIn(`(${uri})`), uri);
  assert.equal(otpauthIn("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"), null);
  assert.equal(otpauthIn("otpauth://totp/x?nosecret=1"), null);
  assert.equal(otpauthIn("no link here"), null);
});

test("setup keys: grouped or plain base32 of 16+ characters", () => {
  assert.equal(setupKeyIn("JBSW Y3DP EHPK 3PXP"), "JBSWY3DPEHPK3PXP");
  assert.equal(setupKeyIn("  jbswy3dpehpk3pxp  "), "JBSWY3DPEHPK3PXP");
  assert.equal(setupKeyIn("JBSWY3DP-EHPK3PXP-JBSWY3DP-EHPK3PXP"), "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
  assert.equal(setupKeyIn("JBSWY3DPEHPK"), null); // too short
  assert.equal(setupKeyIn("JBSWY3DPEHPK3PX1"), null); // 1 isn't base32
  assert.equal(setupKeyIn("Use the key JBSWY3DPEHPK3PXP to set up"), null); // must be the whole text
  assert.equal(setupKeyIn("not a key at all, just words"), null);
});

test("setup hints", () => {
  assert.ok(SETUP_HINT.test("Scan the QR code with your authenticator app"));
  assert.ok(SETUP_HINT.test("Can't scan? Enter this setup key"));
  assert.ok(!SETUP_HINT.test("Welcome back! Your orders are below."));
});
