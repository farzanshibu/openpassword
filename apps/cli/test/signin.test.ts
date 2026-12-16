/** sign_in_to_website: its policy, the project's limits, approval in both protocol eras, and finding the tab. */
import assert from "node:assert/strict";
import { test } from "node:test";
import { newItem, newWebsite, type AutofillBehavior, type Item, type Vault } from "../../../packages/core/src/index.ts";
import type { Invocation } from "../src/args.ts";
import { signInSettings } from "../src/commands/mcp.ts";
import { parseProject } from "../src/mcp/hook/project.ts";
import { canElicitForm, McpServer, type Elicit, type ElicitRequest, type RpcResponse, type Tool } from "../src/mcp/protocol.ts";
import { findTab } from "../src/mcp/signin/flow.ts";
import { PAGE_SCRIPT } from "../src/mcp/signin/page.ts";
import { approvalSite, checkEndpoint, checkSite, itemListed, itemProblem, pageProblem, preApproved, projectProblem, siteMatches } from "../src/mcp/signin/policy.ts";
import { signInTool } from "../src/mcp/signin/tool.ts";
import type { Ctx } from "../src/session.ts";

function login(title: string, sites: [string, AutofillBehavior?][], o: { username?: string; password?: string; vaultId?: string } = {}): Item {
  const i = newItem("LOGIN", o.vaultId ?? "v1");
  i.title = title;
  i.websites = sites.map(([url, autofill]) => ({ ...newWebsite(url), autofill: autofill ?? "default" }));
  for (const f of i.sections[0].fields) {
    if (f.purpose === "USERNAME") f.value = o.username ?? "alice@example.com";
    if (f.purpose === "PASSWORD") f.value = o.password ?? "s3cret-password-value";
  }
  return i;
}

test("pages: HTTPS, or plain http on this machine only", () => {
  for (const ok of ["https://example.com/login", "http://localhost:3000/", "http://app.localhost/", "http://127.0.0.1:8080/x", "http://[::1]:8080/"]) assert.equal(pageProblem(ok), null, ok);
  assert.match(pageProblem("http://example.com/login")!, /isn't using HTTPS/);
  assert.match(pageProblem("http://192.168.1.10/")!, /isn't using HTTPS/);
  for (const bad of ["javascript:alert(1)", "file:///etc/passwd", "data:text/html,x", "not a url", "chrome://settings"]) assert.match(pageProblem(bad)!, /isn't a web page/, bad);
});

test("the DevTools endpoint: plain only on this machine, no credentials", () => {
  for (const ok of ["http://127.0.0.1:9222", "http://localhost:9222/", "ws://127.0.0.1:9222/devtools/browser/abc", "https://browser.example.com", "wss://browser.example.com/x"]) assert.ok(checkEndpoint(ok), ok);
  assert.throws(() => checkEndpoint("http://browser.example.com:9222"), /isn't on this machine/);
  assert.throws(() => checkEndpoint("ws://10.0.0.2:9222"), /isn't on this machine/);
  assert.throws(() => checkEndpoint("ftp://127.0.0.1"), /isn't a DevTools endpoint/);
  assert.throws(() => checkEndpoint("http://u:p@127.0.0.1:9222"), /user name or password/);
});

test("sites: a host and its subdomains, never a public suffix's neighbours", () => {
  for (const ok of ["example.com", "https://login.example.com", "localhost:3000", "http://localhost"]) assert.equal(checkSite(ok), ok);
  for (const bad of ["example.com/login", "https://example.com/?x=1", "", "https://u@example.com"]) assert.throws(() => checkSite(bad), /isn't a site/, bad);
  assert.ok(siteMatches("example.com", "https://example.com/login"));
  assert.ok(siteMatches("example.com", "https://www.example.com/"));
  assert.ok(siteMatches("example.com", "https://login.example.com/"));
  assert.ok(!siteMatches("example.com", "https://evilexample.com/"));
  assert.ok(!siteMatches("example.com", "https://example.com.evil.net/"));
  assert.ok(!siteMatches("login.example.com", "https://example.com/"));
  assert.ok(!siteMatches("github.io", "https://alice.github.io/"), "a public suffix covers nobody's site");
  assert.ok(!siteMatches("example.com", "http://example.com/"), "https site, http page");
  assert.ok(siteMatches("localhost", "http://localhost:3000/"));
  assert.equal(approvalSite("https://a.b.example.co.uk/x"), "example.co.uk");
  assert.equal(approvalSite("https://alice.github.io/"), "alice.github.io");
  assert.equal(approvalSite("http://localhost:3000/"), "localhost");
  assert.equal(approvalSite("http://127.0.0.1:3000/"), "127.0.0.1");
  const s = { endpoint: "", approvedSites: ["example.com"], showUsername: false };
  assert.ok(preApproved(s, "https://login.example.com/"));
  assert.ok(!preApproved(s, "https://example.org/"));
});

test("items: the extension's matching rules decide where a login goes", () => {
  const item = login("Example", [["https://example.com"]]);
  assert.equal(itemProblem(item, "https://example.com/login"), null);
  assert.equal(itemProblem(item, "https://www.example.com/login"), null);
  assert.equal(itemProblem(item, "https://accounts.example.com/"), null);
  assert.match(itemProblem(item, "https://example.org/")!, /isn't saved for example\.org/);
  assert.match(itemProblem(item, "http://example.com/")!, /isn't saved/, "never an https login on an http page");
  const exact = login("Exact", [["https://login.example.com", "exact"]]);
  assert.equal(itemProblem(exact, "https://login.example.com/x"), null);
  assert.match(itemProblem(exact, "https://other.login.example.com/")!, /isn't saved/);
  const never = login("Never", [["https://example.com", "never"]]);
  assert.match(itemProblem(never, "https://example.com/")!, /set to never fill/);
  assert.match(itemProblem({ ...item, trashedAt: 1 }, "https://example.com/")!, /archived or deleted/);
  assert.match(itemProblem({ ...item, archivedAt: 1 }, "https://example.com/")!, /archived or deleted/);
  const note = { ...newItem("SECURE_NOTE", "v1"), websites: item.websites };
  assert.match(itemProblem(note, "https://example.com/")!, /isn't a login/);
  const local = login("Local", [["http://localhost:3000"]]);
  assert.equal(itemProblem(local, "http://localhost:4000/"), null, "ports are ignored, as in the extension");
});

test("agent.json signIn: parsed strictly, and it only narrows", () => {
  const p = parseProject(JSON.stringify({ signIn: { sites: ["example.com"], items: ["Eng/GitHub"] } }), "/p");
  assert.deepEqual(p.signIn, { sites: ["example.com"], items: ["Eng/GitHub"] });
  assert.equal(parseProject("{}", "/p").signIn, undefined);
  assert.throws(() => parseProject(JSON.stringify({ signIn: { site: ["x"] } }), "/p"), /unknown key "site" in signIn/);
  assert.throws(() => parseProject(JSON.stringify({ signIn: { sites: "x" } }), "/p"), /must be a list of strings/);
  assert.throws(() => parseProject(JSON.stringify({ signIn: true }), "/p"), /must be an object/);

  const item = { ...login("GitHub", [["https://github.com"]]), id: "item-1" };
  assert.ok(itemListed(["item-1"], item, "Eng"));
  assert.ok(itemListed(["eng/github"], item, "Eng"));
  assert.ok(itemListed(["GitHub"], item, "Eng"));
  assert.ok(!itemListed(["Ops/GitHub"], item, "Eng"));
  assert.equal(projectProblem(undefined, item, "Eng", "https://github.com/"), null);
  assert.equal(projectProblem({ sites: [], items: [] }, item, "Eng", "https://github.com/"), null);
  assert.equal(projectProblem({ sites: ["github.com"], items: ["Eng/GitHub"] }, item, "Eng", "https://github.com/login"), null);
  assert.match(projectProblem({ sites: ["gitlab.com"], items: [] }, item, "Eng", "https://github.com/")!, /signIn\.sites/);
  assert.match(projectProblem({ sites: [], items: ["Other"] }, item, "Eng", "https://github.com/")!, /signIn\.items/);
});

test("flags: --allow-sign-in turns it on; its options need it and are checked", () => {
  const inv = (flags: Record<string, unknown>) => ({ flags }) as unknown as Invocation;
  assert.equal(signInSettings(inv({})), null);
  assert.deepEqual(signInSettings(inv({ "allow-sign-in": true })), { endpoint: "http://127.0.0.1:9222", approvedSites: [], showUsername: false });
  assert.deepEqual(signInSettings(inv({ "allow-sign-in": true, "sign-in-site": ["example.com"], "cdp-endpoint": "http://localhost:9333", "sign-in-show-username": true })), {
    endpoint: "http://localhost:9333",
    approvedSites: ["example.com"],
    showUsername: true,
  });
  assert.throws(() => signInSettings(inv({ "sign-in-site": ["example.com"] })), /need --allow-sign-in/);
  assert.throws(() => signInSettings(inv({ "cdp-endpoint": "http://127.0.0.1:9222" })), /need --allow-sign-in/);
  assert.throws(() => signInSettings(inv({ "allow-sign-in": true, "cdp-endpoint": "http://10.1.1.1:9222" })), /isn't on this machine/);
  assert.throws(() => signInSettings(inv({ "allow-sign-in": true, "sign-in-site": ["example.com/login"] })), /isn't a site/);
});

test("finding the tab: same URL, same page, or the only tab of that origin", () => {
  const t = (targetId: string, url: string, type = "page") => ({ targetId, url, type });
  const tabs = [t("a", "https://example.com/login?next=/x"), t("b", "https://example.com/account"), t("c", "https://other.org/"), t("w", "https://other.org/", "service_worker")];
  assert.equal(findTab(tabs, "https://example.com/login?next=/x").targetId, "a");
  assert.equal(findTab(tabs, "https://example.com/login").targetId, "a");
  assert.equal(findTab(tabs, "https://other.org/signin").targetId, "c");
  assert.throws(() => findTab(tabs, "https://example.com/elsewhere"), /2 tabs are open on example\.com/);
  assert.throws(() => findTab(tabs, "https://nowhere.net/"), /No browser tab is open/);
  assert.equal(findTab([t("x", "https://a.com/"), t("y", "https://a.com/")], "https://a.com/").targetId, "x", "identical tabs are interchangeable");
});

test("the page script is one standalone function", () => {
  assert.match(PAGE_SCRIPT, /^async function pageScript\(/);
  assert.doesNotThrow(() => new Function(`return ${PAGE_SCRIPT}`));
  // nothing it returns is a value: only these keys
  for (const key of PAGE_SCRIPT.matchAll(/return \{ ([a-z]+)/g)) assert.ok(["origin", "ok", "cleared"].includes(key[1]), key[1]);
});

// ───────────────────────────── approval through the protocol ─────────────────────────────

const meta = (caps: Record<string, unknown>) => ({ "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": caps });
const asking: Tool = {
  name: "ask",
  title: "Ask",
  description: "d",
  inputSchema: { type: "object", additionalProperties: false, properties: { x: { type: "string" } } },
  run: async (_args, { elicit }) => {
    if (!elicit) return { asked: false };
    const r = await elicit("ok", { message: "Allow?", requestedSchema: { type: "object", properties: { remember: { type: "boolean" } } } });
    return { asked: true, action: r.action, content: r.content ?? null };
  },
};

test("elicitation: who can be asked", () => {
  assert.ok(canElicitForm({ elicitation: {} }));
  assert.ok(canElicitForm({ elicitation: { form: {}, url: {} } }));
  assert.ok(!canElicitForm({ elicitation: { url: {} } }));
  assert.ok(!canElicitForm({}));
  assert.ok(!canElicitForm(null));
});

/** a question the server sent a legacy client */
type Sent = { id: string; method: string; params: { mode?: string; message: string } };
const structured = (r: RpcResponse | null) => r!.result!.structuredContent as Record<string, unknown>;

test("elicitation, legacy clients: a request to the client, its answer, and cancellation", async () => {
  const s = new McpServer({ name: "s", version: "1", instructions: "i", tools: [asking] });
  const sent: Sent[] = [];
  s.attach((m) => sent.push(m as Sent));
  await s.handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: { elicitation: {} } } });
  const call = s.handle({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "ask", arguments: {} } });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(sent.length, 1);
  assert.deepEqual([sent[0].method, sent[0].params.mode, sent[0].params.message, typeof sent[0].id], ["elicitation/create", "form", "Allow?", "string"]);
  assert.equal(await s.handle({ jsonrpc: "2.0", id: sent[0].id, result: { action: "accept", content: { remember: true } } }), null);
  assert.deepEqual(structured(await call), { asked: true, action: "accept", content: { remember: true } });

  // a broken answer, or an error, is a cancel
  const call2 = s.handle({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "ask", arguments: {} } });
  await new Promise((r) => setTimeout(r, 10));
  await s.handle({ jsonrpc: "2.0", id: sent[1].id, error: { code: -1, message: "no" } });
  assert.equal(structured(await call2).action, "cancel");

  // a client that can't ask, or a 2025-06-18 one (no "mode")
  const mute = new McpServer({ name: "s", version: "1", instructions: "i", tools: [asking] });
  mute.attach(() => {});
  await mute.handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {} } });
  assert.equal(structured(await mute.handle({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "ask", arguments: {} } })).asked, false);
  const old = new McpServer({ name: "s", version: "1", instructions: "i", tools: [asking] });
  const oldSent: Sent[] = [];
  old.attach((m) => oldSent.push(m as Sent));
  await old.handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: { elicitation: {} } } });
  void old.handle({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "ask", arguments: {} } });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(oldSent[0].params.mode, undefined);
  old.abortAll();
});

test("elicitation, 2026-07-28: input_required, and an answer counts only with its own requestState, once", async () => {
  const s = new McpServer({ name: "s", version: "1", instructions: "i", tools: [asking] });
  const call = async (extra: Record<string, unknown> = {}, args: Record<string, unknown> = { x: "1" }, caps: Record<string, unknown> = { elicitation: { form: {} } }) =>
    (await s.handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { _meta: meta(caps), name: "ask", arguments: args, ...extra } }))!.result!;
  const first = await call();
  assert.equal(first.resultType, "input_required");
  const req = (first.inputRequests as Record<string, Omit<Sent, "id">>).ok;
  assert.deepEqual([req.method, req.params.mode, req.params.message], ["elicitation/create", "form", "Allow?"]);
  const state = first.requestState as string;
  assert.ok(state.length >= 32);
  const answer = { inputResponses: { ok: { action: "decline" } } };
  assert.equal((await call({ ...answer, requestState: "forged" })).resultType, "input_required");
  assert.equal((await call({ ...answer, requestState: state }, { x: "2" })).resultType, "input_required", "other arguments");
  assert.equal((await call({ ...answer, requestState: state })).resultType, "input_required", "used up by the try above");
  const again = (await call()).requestState as string;
  assert.equal((await call({ inputResponses: { ok: { action: "maybe" } }, requestState: again })).resultType, "input_required", "a broken answer");
  const third = (await call()).requestState as string;
  const done = await call({ ...answer, requestState: third });
  assert.deepEqual([done.resultType, (done.structuredContent as { action: string }).action], ["complete", "decline"]);
  assert.deepEqual((await call({}, { x: "1" }, {})).structuredContent, { asked: false }, "a client without elicitation");
});

// ───────────────────────────── the tool, up to the browser ─────────────────────────────

test("the tool refuses before touching the browser, and asks before connecting", async () => {
  const vault = { id: "v1", name: "Eng" } as Vault;
  const github = login("GitHub", [["https://github.com"]]);
  const gh2 = login("GitHub (bot)", [["https://github.com"]], { username: "bot" });
  const never = login("Bank", [["https://bank.example", "never"]]);
  const data = { vaults: [vault], items: Object.fromEntries([github, gh2, never].map((i) => [i.id, i])) };
  const used: string[] = [];
  const ctx = { used: (i: Item, a: string, f: string) => used.push(`${a}:${f}:${i.id}`) } as unknown as Ctx;
  // nothing listens on port 9 of this machine
  const tool = signInTool({ load: async () => ({ ctx, data }), settings: { endpoint: "http://127.0.0.1:9", approvedSites: ["github.com"], showUsername: false }, cwd: "/" });
  const run = (args: Record<string, unknown>, elicit: Elicit | null = null) => tool.run(args, { signal: new AbortController().signal, elicit });
  await assert.rejects(run({ tab_url: "http://github.com/login" }), /isn't using HTTPS/);
  await assert.rejects(run({ tab_url: "https://github.com/login" }), /2 logins are saved for github\.com/);
  await assert.rejects(run({ tab_url: "https://bank.example/", item: "Bank" }), /set to never fill/);
  await assert.rejects(run({ tab_url: "https://gitlab.com/", item: "GitHub" }), /isn't saved for gitlab\.com/);
  await assert.rejects(run({ tab_url: "https://github.com/login", item: "opw://Eng" }), /isn't an item reference/);
  // pre-approved: straight to the browser, which isn't there
  await assert.rejects(run({ tab_url: "https://github.com/login", item: "opw://Eng/GitHub/password" }), /No browser answers at http:\/\/127\.0\.0\.1:9/);

  const other = signInTool({ load: async () => ({ ctx, data }), settings: { endpoint: "http://127.0.0.1:9", approvedSites: [], showUsername: false }, cwd: "/" });
  const ask = (args: Record<string, unknown>, elicit: Elicit | null) => other.run(args, { signal: new AbortController().signal, elicit });
  await assert.rejects(ask({ tab_url: "https://github.com/login", item: "GitHub" }, null), (e: Error & { hint?: string }) => /needs the user's approval/.test(e.message) && /--sign-in-site github\.com/.test(e.hint ?? ""));
  const questions: ElicitRequest[] = [];
  await assert.rejects(
    ask({ tab_url: "https://github.com/login", item: "GitHub" }, async (_k, q) => (questions.push(q), { action: "decline" as const })),
    /didn't allow signing in to github\.com/,
  );
  assert.match(questions[0].message, /sign in to github\.com as alice@example\.com[\s\S]*"GitHub" \(vault Eng\)/);
  assert.ok(!JSON.stringify(questions).includes("s3cret-password-value"));
  await assert.rejects(ask({ tab_url: "https://github.com/login", item: "GitHub" }, async () => ({ action: "accept" as const, content: { remember: true } })), /No browser answers/);
  // remembered: not asked again
  await assert.rejects(ask({ tab_url: "https://github.com/login", item: "GitHub" }, async () => assert.fail("asked again")), /No browser answers/);
  assert.deepEqual(used, [], "nothing was filled, nothing reported");
});
