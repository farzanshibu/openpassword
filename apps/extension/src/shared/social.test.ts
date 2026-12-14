import assert from "node:assert/strict";
import { test } from "node:test";
import { cleanAccount, flowOutcome, type SocialFlow } from "./social.ts";

const flow = (p: Partial<SocialFlow> = {}): SocialFlow => ({
  tabId: 1,
  siteUrl: "https://www.figma.com/login",
  startUrl: "https://www.figma.com/login",
  provider: "google",
  startedAt: Date.now(),
  viaClick: true,
  authSeen: false,
  ...p,
});

test("sign-in flow: provider visited, back on the site without login UI → prompt", () => {
  assert.equal(flowOutcome(flow({ authSeen: true }), "https://www.figma.com/files", false), "prompt");
  assert.equal(flowOutcome(flow({ authSeen: true }), "https://app.figma.com/", false), "prompt", "same registrable domain");
  assert.equal(flowOutcome(flow({ authSeen: true }), "https://www.figma.com/login", true), "wait", "still on a login page (cancelled?)");
  assert.equal(flowOutcome(flow({ authSeen: true }), "https://accounts.google.com/o/oauth2/v2/auth", false), "wait", "still at the provider");
  assert.equal(flowOutcome(flow({ authSeen: true }), "https://evil.example/", false), "wait", "another site");
});

test("sign-in flow: a click alone counts only once the site moved on to another page", () => {
  assert.equal(flowOutcome(flow(), "https://www.figma.com/login", false), "wait");
  assert.equal(flowOutcome(flow(), "https://www.figma.com/files", false), "prompt");
  assert.equal(flowOutcome(flow({ viaClick: false }), "https://www.figma.com/files", false), "wait");
});

test("sign-in flow: forgotten after 10 minutes", () => {
  assert.equal(flowOutcome(flow({ authSeen: true, startedAt: Date.now() - 11 * 60_000 }), "https://www.figma.com/files", false), "drop");
});

test("accounts read from provider pages must look like email addresses", () => {
  assert.equal(cleanAccount(" alice@gmail.com "), "alice@gmail.com");
  for (const bad of ["", "alice", "<script>@x.com", "a b@c.com", 42, null, "x".repeat(70) + "@a.com"]) assert.equal(cleanAccount(bad), undefined, String(bad));
});
