import assert from "node:assert/strict";
import { test } from "node:test";
import { ACTIVITY_LIMIT, addActivity, sanitizeActivity, type SshActivity } from "./ssh-activity.ts";

const entry = (at: number): SshActivity => ({ at, client: "ssh", app: "Terminal", key: "GitHub", fingerprint: "SHA256:x", purpose: "sign in to an SSH server", result: "allowed" });

test("the log keeps the newest entries and only the fields it knows", () => {
  let log: SshActivity[] = [];
  for (let i = 0; i < ACTIVITY_LIMIT + 5; i++) log = addActivity(log, entry(i));
  assert.equal(log.length, ACTIVITY_LIMIT);
  assert.equal(log[0].at, 5);
  const [e] = sanitizeActivity([{ ...entry(1), privateKey: "-----BEGIN", key: "k".repeat(1000) }]);
  assert.ok(!("privateKey" in e));
  assert.equal(e.key.length, 300);
  assert.deepEqual(sanitizeActivity([null, 1, { at: "x" }, { at: 1, result: "maybe" }]), []);
  assert.deepEqual(sanitizeActivity("nope"), []);
});
