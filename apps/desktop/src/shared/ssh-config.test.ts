import assert from "node:assert/strict";
import { test } from "node:test";
import { hostConfigSnippet, isHostPattern, publicKeyFileName } from "./ssh-config.ts";

test("a Host block for one key", () => {
  assert.equal(
    hostConfigSnippet({ host: "github.com", identityFile: "~/.openpassword/keys/gh.pub", socket: "~/.openpassword/agent.sock" }),
    "Host github.com\n  IdentityAgent ~/.openpassword/agent.sock\n  IdentityFile ~/.openpassword/keys/gh.pub\n  IdentitiesOnly yes\n",
  );
  assert.match(hostConfigSnippet({ host: "*.example.com", identityFile: "/a b/k.pub", socket: null }), /^Host \*\.example\.com\n  IdentityFile "\/a b\/k\.pub"\n/);
});

test("hosts can't smuggle in other settings", () => {
  for (const ok of ["github.com", "10.0.0.1", "::1", "*.corp", "build-??"]) assert.ok(isHostPattern(ok), ok);
  for (const bad of ["", "a b", "x\nProxyCommand sh", "a;b", "$(x)", '"']) {
    assert.equal(isHostPattern(bad), false, bad);
    assert.throws(() => hostConfigSnippet({ host: bad, identityFile: "k", socket: null }));
  }
});

test("public key file names are safe and unique per key", () => {
  assert.equal(publicKeyFileName("GitHub (Ed25519)", "SHA256:ab+/cdefgh123"), "github-ed25519-abcdefgh.pub");
  assert.equal(publicKeyFileName("../../etc", "SHA256:zzzzzzzzzz"), "etc-zzzzzzzz.pub");
  assert.equal(publicKeyFileName("鍵", "SHA256:q"), "key-q.pub");
});
