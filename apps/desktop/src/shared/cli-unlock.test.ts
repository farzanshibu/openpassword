import assert from "node:assert/strict";
import { test } from "node:test";
import { Grants, Throttle, parseCliRequest } from "./cli-unlock.ts";

test("only well-formed requests are understood", () => {
  const ok = { v: 1, op: "unlock", server: "https://v.example", userId: "u1", email: "a@b.c" };
  assert.deepEqual(parseCliRequest(JSON.stringify(ok)), { op: "unlock", server: "https://v.example", userId: "u1", email: "a@b.c" });
  assert.deepEqual(parseCliRequest('{"v":1,"op":"grant","id":"abc"}'), { op: "grant", id: "abc" });
  for (const bad of [
    "", "null", "[]", "{}", JSON.stringify({ ...ok, v: 2 }), JSON.stringify({ ...ok, userId: "a b" }), JSON.stringify({ ...ok, email: "a@b.c\nApproved" }),
    JSON.stringify({ ...ok, server: "x".repeat(5000) }), '{"v":1,"op":"grant"}', '{"v":1,"op":"export"}',
  ])
    assert.equal(parseCliRequest(bad), null, bad.slice(0, 80));
});

test("grants are forgotten when revoked or cleared, and there's a limit", () => {
  const g = new Grants(2);
  const a = g.create();
  const b = g.create();
  assert.equal(g.get(a.id), a.secret);
  assert.notEqual(a.secret, b.secret);
  const c = g.create();
  assert.equal(g.get(a.id), null, "oldest dropped");
  g.revoke(b.id);
  assert.equal(g.get(b.id), null);
  g.clear();
  assert.equal(g.get(c.id), null);
  assert.equal(g.size, 0);
});

test("denying backs off", () => {
  const t = new Throttle();
  assert.equal(t.blocked(0), false);
  t.denied(1000);
  assert.equal(t.blocked(30_000), true);
  assert.equal(t.blocked(31_001), false);
  t.denied(32_000);
  t.denied(63_000);
  assert.equal(t.blocked(63_000 + 9 * 60_000), true, "three denials: ten minutes");
  assert.equal(t.blocked(63_000 + 10 * 60_000 + 1), false);
  t.approved();
  assert.equal(t.blocked(64_000), false);
});
