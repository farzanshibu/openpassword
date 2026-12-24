import assert from "node:assert/strict";
import { test } from "node:test";
import { mayAnswerAuth, type AuthRequest } from "./basicauth.ts";

const req = (o: Partial<AuthRequest> = {}): AuthRequest => ({ url: "https://nas.example.com/admin?x=1", isProxy: false, scheme: "basic", tabId: 3, type: "main_frame", ...o });

test("a page over https, or on this computer, may be offered a login", () => {
  assert.equal(mayAnswerAuth(req()), "https://nas.example.com");
  assert.equal(mayAnswerAuth(req({ scheme: "Digest", initiator: "https://elsewhere.example" })), "https://nas.example.com");
  assert.equal(mayAnswerAuth(req({ url: "http://localhost:8080/" })), "http://localhost:8080");
  assert.equal(mayAnswerAuth(req({ url: "http://127.0.0.1:8080/" })), "http://127.0.0.1:8080");
});

test("never proxies, plain http, requests without a tab, or other schemes", () => {
  assert.equal(mayAnswerAuth(req({ isProxy: true })), null);
  assert.equal(mayAnswerAuth(req({ url: "http://nas.example.com/" })), null);
  assert.equal(mayAnswerAuth(req({ url: "http://localhost.example.com/" })), null);
  assert.equal(mayAnswerAuth(req({ tabId: -1 })), null);
  assert.equal(mayAnswerAuth(req({ scheme: "negotiate" })), null);
  assert.equal(mayAnswerAuth(req({ url: "ftp://nas.example.com/" })), null);
});

test("what a page loads is only for that page's own origin", () => {
  assert.equal(mayAnswerAuth(req({ type: "image", initiator: "https://evil.example" })), null);
  assert.equal(mayAnswerAuth(req({ type: "sub_frame", initiator: "https://evil.example" })), null);
  assert.equal(mayAnswerAuth(req({ type: "xmlhttprequest", initiator: "https://nas.example.com" })), "https://nas.example.com");
  assert.equal(mayAnswerAuth(req({ type: "xmlhttprequest", originUrl: "https://nas.example.com/page" })), "https://nas.example.com");
  assert.equal(mayAnswerAuth(req({ type: "xmlhttprequest" })), null);
});
