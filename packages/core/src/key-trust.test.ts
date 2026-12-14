import assert from "node:assert/strict";
import { test } from "node:test";
import { createSharedKeypair, generateAesKey } from "./crypto.ts";
import { KeyChangedError, KeyTrust, pinSubject, publicKeyFingerprint } from "./key-trust.ts";

test("pins: first use is remembered, a changed key needs confirmation, storage is encrypted", async () => {
  let stored: string | null = null;
  const storage = { read: () => stored, write: (v: string) => void (stored = v) };
  const symKey = await generateAesKey();
  const trust = new KeyTrust(storage, symKey, "me");
  const first = (await createSharedKeypair("a")).publicKeyJwk;
  const second = (await createSharedKeypair("b")).publicKeyJwk;
  const subject = pinSubject.user("bob");
  assert.match(await publicKeyFingerprint(first), /^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);
  assert.notEqual(await publicKeyFingerprint(first), await publicKeyFingerprint(second));

  assert.equal((await trust.status(subject, first)).state, "new");
  const never = async () => assert.fail("no confirmation needed");
  await trust.require(subject, "Bob", first, never);
  await trust.require(subject, "Bob", first, never);
  await trust.set(subject, first, true);
  assert.deepEqual([(await trust.status(subject, first)).state, (await trust.status(subject, first)).verified], ["same", true]);
  assert.ok(!stored!.includes("bob") && !stored!.includes("user:"), "encrypted");

  const changed = await trust.status(subject, second);
  assert.equal(changed.state, "changed");
  assert.equal(changed.previous!.verified, true);
  await assert.rejects(trust.require(subject, "Bob", second, async () => false), KeyChangedError);
  assert.equal((await trust.status(subject, second)).state, "changed", "refusing keeps the old pin");
  await trust.require(subject, "Bob", second, async (c) => c.name === "Bob");
  assert.deepEqual([(await trust.status(subject, second)).state, (await trust.status(subject, second)).verified], ["same", false], "a new key starts unverified");

  // a new device (or another account key) knows nothing
  assert.equal((await new KeyTrust(storage, await generateAesKey(), "me").status(subject, second)).state, "new");
  assert.equal((await new KeyTrust(storage, symKey, "someone-else").status(subject, second)).state, "new");
});
