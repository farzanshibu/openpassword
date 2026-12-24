import { test } from "node:test";
import assert from "node:assert/strict";
import { isPublicSuffix, publicSuffix, registrableDomain } from "../src/lib/psl.ts";

test("Public Suffix List: ICANN, private domains, wildcards, exceptions", () => {
  assert.equal(registrableDomain("login.example.co.uk"), "example.co.uk");
  assert.equal(registrableDomain("www.example.com"), "example.com");
  assert.equal(registrableDomain("alice.github.io"), "alice.github.io"); // private section
  assert.equal(isPublicSuffix("github.io"), true);
  assert.equal(registrableDomain("github.io"), null);
  assert.equal(isPublicSuffix("co.uk"), true);
  assert.equal(publicSuffix("a.b.foo.ck"), "foo.ck"); // *.ck
  assert.equal(registrableDomain("www.ck"), "www.ck"); // !www.ck
  assert.equal(publicSuffix("www.ck"), "ck");
  assert.equal(isPublicSuffix("s3.dualstack.us-east-1.amazonaws.com"), true);
  assert.equal(registrableDomain("bucket.s3.dualstack.us-east-1.amazonaws.com"), "bucket.s3.dualstack.us-east-1.amazonaws.com");
  assert.equal(registrableDomain("xn--fiqs8s.example.xn--fiqs8s"), "example.xn--fiqs8s"); // IDN (punycode)
  assert.equal(registrableDomain("localhost"), "localhost");
  assert.equal(registrableDomain("127.0.0.1"), "127.0.0.1");
  assert.equal(registrableDomain("unknowntld"), null);
  assert.equal(registrableDomain("a.unknowntld"), "a.unknowntld");
});

test("hosts shared by unrelated customers are separate sites", () => {
  assert.equal(registrableDomain("login.a.us.auth0.com"), "a.us.auth0.com");
  assert.equal(registrableDomain("app.westus.cloudapp.azure.com"), "app.westus.cloudapp.azure.com");
  assert.equal(registrableDomain("portal.azure.com"), "azure.com");
});
