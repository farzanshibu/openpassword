import assert from "node:assert/strict";
import { test } from "node:test";
import { lsofPeerPids, lsofSocketAddress, ssPeerPid, ssPeerPids } from "./unix-peer.ts";

// captured from iproute2 6.1 (a socket path with a space)
const SS = `u_str ESTAB 0      0                        * 4033674            * 4033675 users:(("node",pid=8674,fd=31))
u_str ESTAB 0      0                        * 4033668            * 4033669 users:(("ssh-keygen",pid=8681,fd=21),("sh",pid=8680,fd=21))
u_str ESTAB 0      0      /tmp/peer test.sock 4033669            * 4033668 users:(("openpassword",pid=8674,fd=22))
u_str LISTEN 0     511    /tmp/peer test.sock 4033600            * 0       users:(("openpassword",pid=8674,fd=20))
`;

test("the client is the other end of our descriptor, not the line with the socket path", () => {
  assert.equal(ssPeerPid(SS, 8674, 22), 8681);
  assert.equal(ssPeerPid(SS, 8674, 31), null, "its other end isn't listed");
  assert.equal(ssPeerPid(SS, 1, 22), null);
  assert.equal(ssPeerPid("", 8674, 22), null);
});

test("every holder of the other end is reported (a forked client shares its socket)", () => {
  const out = [
    'u_str ESTAB 0 0 /tmp/a.sock 100 * 200 users:(("openpassword",pid=10,fd=22))',
    'u_str ESTAB 0 0 * 200 * 100 users:(("opw",pid=42,fd=3),("sleep",pid=43,fd=3))',
  ].join("\n");
  assert.deepEqual(ssPeerPids(out, 10, 22), [42, 43]);
  assert.deepEqual(ssPeerPids(out, 10, 23), []);
});

test("lsof: our socket's address, then who is connected to it", () => {
  assert.equal(lsofSocketAddress("p10\nf7\nd0x1111\nf22\nd0xabc\n", 22), "0xabc");
  assert.equal(lsofSocketAddress("p10\nf7\nd0x1111\n", 22), null);
  const all = ["p10", "f22", "n/tmp/a.sock", "p42", "f3", "n->0xabc", "p43", "f4", "n->0xabcd", "p44", "f9", "n->0xabc", "p44", "n->0xabc"].join("\n");
  assert.deepEqual(lsofPeerPids(all, "0xabc", 10), [42, 44]);
});
