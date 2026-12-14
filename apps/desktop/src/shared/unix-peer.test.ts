import assert from "node:assert/strict";
import { test } from "node:test";
import { ssPeerPid } from "./unix-peer.ts";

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
