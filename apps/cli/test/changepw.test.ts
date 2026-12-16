/**
 * The password changer, without a browser: the outline sanitizer (nothing secret reaches a model), the answers a
 * model may give and how they're checked, the rules, the providers' requests, the vault's pending-change state
 * machine, and the MCP tool's refusals. The browser part is in changepw.e2e.ts.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { newItem, newWebsite, passwordHistory, getPassword, DEFAULT_GENERATOR, type Item, type Vault } from "../../../packages/core/src/index.ts";
import type { Invocation } from "../src/args.ts";
import { actionProblem, parseAction, InvalidAnswer, type RunState } from "../src/changepw/actions.ts";
import { browserArgs, browserCandidates, findBrowser, SandboxBrowser, sandboxBase, type LaunchedBrowser, type LaunchOptions } from "../src/changepw/browser.ts";
import { assertNoSecrets, modelView, redact, sanitizePath, SecretLeakError } from "../src/changepw/outline.ts";
import { CHANGE_PAGE_SCRIPT, type Outline, type OutlineAction, type OutlineControl } from "../src/changepw/page.ts";
import { PENDING_SECTION, PendingChange, pendingOf, withChangedPassword, withoutPending, type ItemStore } from "../src/changepw/pending.ts";
import { buildPrompt } from "../src/changepw/prompt.ts";
import { answerText, buildRequest, checkBaseUrl, FakeProvider, makeProvider, parseModelSpec, type Fetch, type ModelSpec } from "../src/changepw/providers.ts";
import { assignRoles, changeForm, constraintsFrom, humanNeeded, knownSite, navigationCandidates, nextRecipe, startPages, verdict } from "../src/changepw/rules.ts";
import { changePolicy, changeProblem, firstRecipe, modelKey } from "../src/changepw/setup.ts";
import { changePasswordTool } from "../src/changepw/tool.ts";
import { modelSpecOf } from "../src/commands/change-password.ts";
import { passwordChangeSettings, signInSettings } from "../src/commands/mcp.ts";
import type { Elicit } from "../src/mcp/protocol.ts";
import type { Ctx } from "../src/session.ts";

// ───────────────────────────── page fixtures ─────────────────────────────

let n = 0;
const ctl = (o: Partial<OutlineControl> = {}): OutlineControl => ({
  id: `e${++n}`,
  tag: "input",
  type: "password",
  label: "",
  name: "",
  htmlId: "",
  autocomplete: "",
  placeholder: "",
  form: "f1",
  required: false,
  filled: false,
  invalid: false,
  hint: "",
  maxLength: -1,
  inputMode: "",
  ...o,
});
const btn = (text: string, o: Partial<OutlineAction> = {}): OutlineAction => ({ id: `e${++n}`, kind: "button", text, href: null, form: "f1", submit: false, disabled: false, ...o });
const link = (text: string, href: string): OutlineAction => ({ id: `e${++n}`, kind: "link", text, href, form: null, submit: false, disabled: false });
const page = (o: Partial<Outline> = {}): Outline => ({
  url: "https://example.com/settings/password",
  origin: "https://example.com",
  ready: true,
  status: 200,
  title: "Settings",
  headings: [],
  messages: [],
  texts: [],
  controls: [],
  actions: [],
  captcha: false,
  frames: [],
  ...o,
});

const PASSWORD = "Tr0ub4dor&3-current";
const NEW = "n3w-Gener4ted-Passw0rd!";
const USER = "alice.smith@example.com";
const OTP = "492817";
const secrets = { values: [PASSWORD, NEW, OTP, USER] };

// ───────────────────────────── what a model sees ─────────────────────────────

test("the outline a model sees has no values, secrets, emails, codes, queries or tokens", () => {
  const o = page({
    url: `https://example.com/reset/9f8e7d6c5b4a39281706f5e4d3c2b1a0/confirm?token=abc&email=${encodeURIComponent(USER)}#frag`,
    title: `Account of ${USER}`,
    headings: ["Change password", `Signed in as alice.smith`],
    messages: [`Your code is ${OTP}`, `The password ${PASSWORD} is too weak`, `We sent a link to bob@other.org`],
    texts: [`Your new password will be ${NEW.toUpperCase()}`, "Call 0044123456789 for help"],
    controls: [
      ctl({ label: "Current password", autocomplete: "current-password", filled: true }),
      ctl({ label: "Email", type: "email", tag: "input", placeholder: USER, filled: true }),
    ],
    actions: [btn("Save"), link("Security", "https://example.com/settings/security?session=xyz"), link("Help", "https://help.other.org/a/b?q=1"), link("Reset", "https://example.com/u/alice.smith/abcdef1234567890xyz")],
  });
  const v = modelView(o, { sameSite: (u) => new URL(u).hostname === "example.com", secrets });
  const json = JSON.stringify(v);
  for (const s of [PASSWORD, NEW, OTP, USER, "alice.smith", "bob@other.org", "0044123456789", "token=", "session=", "xyz", "9f8e7d6c5b4a"]) assert.ok(!json.toLowerCase().includes(s.toLowerCase()), `leaked ${s}: ${json}`);
  assert.equal(v.path, "/reset/:id/confirm");
  assert.deepEqual(v.links.map((l) => l.path ?? `ext:${l.external}`), ["/settings/security", "ext:help.other.org", "/u/[hidden]/:id"]);
  assert.match(v.messages[0], /Your code is \[hidden\]/);
  assert.match(v.messages[2], /\[email\]/);
  assert.ok(v.fields.every((f) => !("value" in f)), "no value key");
  assert.deepEqual(v.fields.map((f) => f.filled), [true, true]);
  // with the username allowed, only the username shows
  const allowed = modelView(o, { sameSite: () => true, secrets: { values: [PASSWORD, NEW, OTP] } });
  assert.match(JSON.stringify(allowed.headings), /alice\.smith/);
  assert.ok(!JSON.stringify(allowed).includes(PASSWORD));
});

test("the last check refuses a request with a secret in any common form", () => {
  for (const form of [NEW, JSON.stringify(NEW).slice(1, -1), encodeURIComponent(NEW), Buffer.from(NEW).toString("base64"), USER.toUpperCase()]) {
    assert.throws(() => assertNoSecrets(`{"x":"${form}"}`, secrets), SecretLeakError);
  }
  assert.doesNotThrow(() => assertNoSecrets(JSON.stringify(buildPrompt(modelView(page(), { sameSite: () => true, secrets }), { site: "example.com", history: [], newPasswordFilled: false, submitted: false, refused: 0, hasOtp: false })), secrets));
  try {
    assertNoSecrets(NEW, secrets);
  } catch (e) {
    assert.ok(!(e as Error).message.includes(NEW), "the error doesn't repeat it");
  }
  assert.equal(redact("short ab", { values: ["ab"] }), "short ab", "secrets under 3 characters aren't searched for");
  assert.equal(sanitizePath("not a url", secrets), "/");
});

test("the page script is one standalone function that never returns a value", () => {
  assert.match(CHANGE_PAGE_SCRIPT, /^async function changePageScript\(/);
  assert.doesNotThrow(() => new Function(`return ${CHANGE_PAGE_SCRIPT}`));
  // the only reads of .value: whether a field has one, and an <input type=submit>'s label
  const reads = [...CHANGE_PAGE_SCRIPT.matchAll(/\b\w+\.value\b/g)].map((m) => m[0]);
  // (f.value: what the fill request brought, being written)
  assert.ok(reads.every((r) => ["el.value", "input.value", "f.value"].includes(r)), reads.join(","));
  assert.ok(/!!el\.value/.test(CHANGE_PAGE_SCRIPT));
});

// ───────────────────────────── a model's answers ─────────────────────────────

test("answers: one JSON object from the fixed vocabulary, or a reason to tell the model", () => {
  assert.deepEqual(parseAction('{"action":"click","id":"e7"}'), { action: "click", id: "e7" });
  assert.deepEqual(parseAction('```json\n{"action":"fill","id":"e3","value":"NEW_PASSWORD"}\n```'), { action: "fill", id: "e3", value: "NEW_PASSWORD" });
  assert.deepEqual(parseAction('Sure! {"action":"navigate","id":"e12"} is next.'), { action: "navigate", id: "e12" });
  assert.deepEqual(parseAction('{"action":"done","result":"success","reason":"says changed"}'), { action: "done", result: "success", reason: "says changed" });
  assert.deepEqual(parseAction('{"action":"new_password_rejected","reason":"too short","min_length":30,"symbols":false}'), { action: "new_password_rejected", reason: "too short", constraints: { minLength: 30, symbols: false } });
  assert.deepEqual(parseAction('{"action":"need_human"}'), { action: "need_human", reason: "the page needs the user" });
  for (const [bad, why] of [
    ["no json here", /no JSON object/],
    ['["click"]', /one JSON object/],
    ['{"action":"type","id":"e1"}', /must be one of/],
    ['{"action":"click","id":"#submit"}', /element id/],
    ['{"action":"click","id":"e1","value":"x"}', /isn't part of a click/],
    ['{"action":"fill","id":"e1","value":"hunter2"}', /must be one of USERNAME/],
    ['{"action":"fill","id":"e1","value":"NEW_PASSWORD","text":"x"}', /isn't part of/],
    ['{"action":"done","result":"maybe"}', /success" or "failure/],
    ['{"action":"new_password_rejected","min_length":2}', /whole number/],
    ['{"action":"new_password_rejected","symbols":"no"}', /true or false/],
  ] as const) {
    assert.throws(() => parseAction(bad), (e: Error) => e instanceof InvalidAnswer && why.test(e.message), bad);
  }
});

test("answers are checked against the page: right kind of element, same site, nothing destructive, in order", () => {
  const o = page({
    controls: [ctl({ label: "Current password" }), ctl({ type: "text", label: "Display name" }), ctl({ type: "email", label: "Email" }), ctl({ type: "text", label: "Verification code", autocomplete: "one-time-code" })],
    actions: [btn("Save", { submit: true }), btn("Delete account"), btn("Sign out"), link("Security", "https://example.com/security"), link("Partner", "https://evil.example.net/")],
  });
  const v = modelView(o, { sameSite: (u) => new URL(u).hostname === "example.com", secrets });
  const [pw, name, email, code] = v.fields.map((f) => f.id);
  const [save, del, signout] = v.buttons.map((b) => b.id);
  const [sec, ext] = v.links.map((l) => l.id);
  const s: RunState = { newFilled: false, submitted: false, hasUsername: true, hasOtp: false };
  assert.equal(actionProblem({ action: "fill", id: pw, value: "NEW_PASSWORD" }, v, s), null);
  assert.match(actionProblem({ action: "fill", id: name, value: "NEW_PASSWORD" }, v, s)!, /only goes into a password field/);
  assert.match(actionProblem({ action: "fill", id: name, value: "USERNAME" }, v, s)!, /doesn't look like a username/);
  assert.equal(actionProblem({ action: "fill", id: email, value: "USERNAME" }, v, s), null);
  assert.match(actionProblem({ action: "fill", id: email, value: "USERNAME" }, v, { ...s, hasUsername: false })!, /no username/);
  assert.match(actionProblem({ action: "fill", id: code, value: "OTP" }, v, s)!, /no one-time password/);
  assert.equal(actionProblem({ action: "fill", id: code, value: "OTP" }, v, { ...s, hasOtp: true }), null);
  assert.match(actionProblem({ action: "fill", id: "e99999", value: "OTP" }, v, s)!, /no element/);
  assert.equal(actionProblem({ action: "click", id: save }, v, s), null);
  assert.match(actionProblem({ action: "click", id: del }, v, s)!, /isn't something a password change may click/);
  assert.match(actionProblem({ action: "click", id: signout }, v, s)!, /isn't something/);
  assert.match(actionProblem({ action: "click", id: pw }, v, s)!, /fill it instead/);
  assert.equal(actionProblem({ action: "navigate", id: sec }, v, s), null);
  assert.match(actionProblem({ action: "navigate", id: ext }, v, s)!, /another site \(evil\.example\.net\)/);
  assert.match(actionProblem({ action: "navigate", id: save }, v, s)!, /isn't a link/);
  assert.match(actionProblem({ action: "done", result: "success", reason: "" }, v, s)!, /hasn't been submitted/);
  assert.equal(actionProblem({ action: "done", result: "success", reason: "" }, v, { ...s, submitted: true }), null);
  assert.match(actionProblem({ action: "new_password_rejected", reason: "", constraints: {} }, v, s)!, /no new password was submitted/);
  assert.equal(actionProblem({ action: "need_human", reason: "x" }, v, s), null);
});

// ───────────────────────────── rules ─────────────────────────────

test("rules: which password field is which", () => {
  assert.deepEqual(assignRoles(["current", "new", "confirm"]), ["current", "new", "confirm"]);
  assert.deepEqual(assignRoles([null, null, null]), ["current", "new", "confirm"]);
  assert.deepEqual(assignRoles(["new", "new"]), ["new", "confirm"]);
  assert.deepEqual(assignRoles([null, "confirm"]), ["new", "confirm"]);
  assert.deepEqual(assignRoles(["current", null]), ["current", "new"]);
  assert.deepEqual(assignRoles([null, "new"]), ["current", "new"]);
  assert.deepEqual(assignRoles(["new", null]), ["new", "confirm"]);
  assert.equal(assignRoles(["confirm", null, null, null]), null);

  const std = page({
    controls: [
      ctl({ label: "Username", type: "text", autocomplete: "username" }),
      ctl({ label: "Current password", autocomplete: "current-password" }),
      ctl({ label: "New password", autocomplete: "new-password" }),
      ctl({ label: "Confirm new password", autocomplete: "new-password" }),
    ],
    actions: [btn("Show password"), btn("Cancel"), btn("Change password", { submit: true })],
  });
  const f = changeForm(std);
  assert.ok(f && typeof f === "object");
  assert.deepEqual([f.current, f.new, f.confirm, f.submit], [std.controls[1].id, std.controls[2].id, std.controls[3].id, std.actions[2].id]);

  const login = page({ controls: [ctl({ type: "email", autocomplete: "username" }), ctl({ autocomplete: "current-password" })], actions: [btn("Sign in", { submit: true })] });
  assert.equal(changeForm(login), null, "a sign-in form isn't a change form");
  assert.equal(changeForm(page({ controls: [ctl({ label: "Key 1" }), ctl({ label: "Key 2" })] })), "ambiguous");
  const localized = changeForm(page({ controls: [ctl({ label: "Aktuelles Passwort" }), ctl({ label: "Neues Passwort" }), ctl({ label: "Passwort wiederholen" })], actions: [btn("Speichern")] }));
  assert.ok(localized && typeof localized === "object" && localized.current && localized.confirm && localized.submit);
  const withOtp = changeForm(page({ controls: [ctl({ autocomplete: "new-password" }), ctl({ autocomplete: "new-password" }), ctl({ type: "text", label: "Authentication code", inputMode: "numeric" })], actions: [btn("Update")] }));
  assert.ok(withOtp && typeof withOtp === "object" && withOtp.otp && !withOtp.current);
});

test("rules: what the page says after submitting", () => {
  const hint = ctl({ autocomplete: "new-password", hint: "Use at least 8 characters, with a number." });
  // a success message wins over a hint about password rules the page always shows
  assert.deepEqual(verdict(page({ messages: ["Your password has been changed."], controls: [hint] })), { kind: "success" });
  assert.equal(verdict(page({ controls: [hint] })), null, "a hint on a field that isn't marked invalid says nothing");
  const policy = verdict(page({ messages: ["Password must be at least 30 characters long."] }));
  assert.deepEqual(policy, { kind: "policy", text: "Password must be at least 30 characters long.", constraints: { minLength: 30 } });
  const onField = verdict(page({ controls: [{ ...hint, invalid: true, hint: "Too short: use 12 or more characters, no special characters." }] }));
  assert.equal(onField?.kind, "policy");
  assert.deepEqual(onField && "constraints" in onField ? onField.constraints : null, { minLength: 12, symbols: false });
  assert.equal(verdict(page({ messages: ["Current password is incorrect."] }))?.kind, "current_wrong");
  assert.equal(verdict(page({ messages: ["Passwords don't match"] }))?.kind, "mismatch");
  assert.equal(verdict(page({ headings: ["Password updated"] }))?.kind, "success");
  assert.equal(verdict(page({ messages: ["Something went wrong, try again"] }))?.kind, "error");
  assert.equal(verdict(page({ headings: ["Settings"] })), null);
});

test("rules: what a refusal says about the next password", () => {
  assert.deepEqual(constraintsFrom("Use between 8 and 16 characters"), { minLength: 8, maxLength: 16 });
  assert.deepEqual(constraintsFrom("Must contain a number and a special character"), { symbols: true, digits: true });
  assert.deepEqual(constraintsFrom("Password is too short"), { minLength: 0 });
  assert.deepEqual(constraintsFrom("Symbols are not allowed; at most 20 characters"), { maxLength: 20, symbols: false });
  const base = { ...DEFAULT_GENERATOR, length: 24 };
  assert.equal(nextRecipe(base, { minLength: 30 }, 2).length, 32);
  assert.equal(nextRecipe(base, { minLength: 0 }, 2).length, 32);
  assert.deepEqual([nextRecipe(base, { maxLength: 16, symbols: false }, 2).length, nextRecipe(base, { maxLength: 16, symbols: false }, 2).symbols], [16, false]);
  assert.deepEqual([nextRecipe(base, {}, 2).symbols, nextRecipe(base, {}, 3).length], [false, 16], "a refusal that doesn't say why");
  assert.equal(nextRecipe({ ...DEFAULT_GENERATOR, mode: "memorable" }, { minLength: 10 }, 2).mode, "random");
});

test("rules: where to start, links that lead there, and what needs a person", () => {
  assert.deepEqual(startPages(["https://github.com/login", "https://example.com"], "https://github.com/settings"), [
    "https://github.com/settings",
    "https://github.com/settings/security",
    "https://github.com/.well-known/change-password",
    "https://github.com/",
    "https://example.com/.well-known/change-password",
    "https://example.com/",
  ]);
  assert.equal(knownSite("https://gist.github.com/")?.changeUrl, "https://github.com/settings/security");
  assert.equal(knownSite("https://example.com/"), null);
  const o = page({ actions: [link("Blog", "https://example.com/blog"), link("Account settings", "https://example.com/account"), link("Change password", "https://example.com/account/pw"), link("Delete account", "https://example.com/delete"), link("Help", "https://example.com/security-help")] });
  assert.deepEqual(navigationCandidates(o).map((c) => c.action.text), ["Change password", "Account settings", "Help"]);
  assert.match(humanNeeded(page({ captcha: true }), { hasOtp: true })!, /CAPTCHA/);
  assert.equal(humanNeeded(page({ captcha: true }), { hasOtp: true, ignoreCaptcha: true }), null);
  assert.match(humanNeeded(page({ headings: ["Answer your security question"] }), { hasOtp: true })!, /security question/);
  assert.match(humanNeeded(page({ messages: ["Check your email for a confirmation link"] }), { hasOtp: true })!, /email/);
  const otpPage = page({ controls: [ctl({ type: "text", autocomplete: "one-time-code" })] });
  assert.match(humanNeeded(otpPage, { hasOtp: false })!, /one-time code/);
  assert.equal(humanNeeded(otpPage, { hasOtp: true }), null);
  assert.equal(humanNeeded(page({ texts: ["Security keys: add a key"] }), { hasOtp: false }), null, "only headings and messages count");
});

// ───────────────────────────── providers ─────────────────────────────

test("models: specs, defaults and endpoints", () => {
  assert.deepEqual(parseModelSpec("gemini"), { provider: "gemini", model: "gemini-3.5-flash-lite" });
  assert.deepEqual(parseModelSpec("claude"), { provider: "anthropic", model: "claude-haiku-5-5" });
  assert.deepEqual(parseModelSpec("gemini:gemini-3.8-flash"), { provider: "gemini", model: "gemini-3.8-flash" });
  assert.deepEqual(parseModelSpec("ollama:llama3.2:3b"), { provider: "openai", model: "llama3.2:3b", baseUrl: "http://127.0.0.1:11434/v1" });
  assert.deepEqual(parseModelSpec("openai:qwen", "https://llm.example.com/v1/"), { provider: "openai", model: "qwen", baseUrl: "https://llm.example.com/v1" });
  assert.throws(() => parseModelSpec("openai"), /Name the model/);
  assert.throws(() => parseModelSpec("gpt"), /isn't a model/);
  assert.throws(() => parseModelSpec("gemini:bad model"), /isn't a model name/);
  assert.throws(() => parseModelSpec("gemini", "http://127.0.0.1/v1"), /for OpenAI-compatible/);
  assert.throws(() => checkBaseUrl("http://llm.lan:8080/v1"), /must use https/);
  assert.throws(() => checkBaseUrl("https://u:p@llm.example.com"), /user name or password/);
  assert.equal(checkBaseUrl("http://localhost:1234/v1"), "http://localhost:1234/v1");
  assert.equal(modelSpecOf(undefined, undefined), null);
  assert.equal(modelSpecOf("none", undefined), null);
  assert.throws(() => modelSpecOf(undefined, "http://127.0.0.1:1/v1"), /needs --model/);
});

test("models: the request each provider gets (keys in headers, never in the URL)", () => {
  const prompt = { system: "SYS", user: '{"page":1}' };
  const g = buildRequest({ provider: "gemini", model: "gemini-3.5-flash-lite" }, prompt, "G-KEY");
  assert.equal(g.url, "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent");
  assert.equal(g.headers["x-goog-api-key"], "G-KEY");
  assert.deepEqual(JSON.parse(g.body), {
    systemInstruction: { parts: [{ text: "SYS" }] },
    contents: [{ role: "user", parts: [{ text: '{"page":1}' }] }],
    generationConfig: { responseMimeType: "application/json", maxOutputTokens: 2048 },
  });
  const a = buildRequest({ provider: "anthropic", model: "claude-haiku-5-5" }, prompt, "A-KEY");
  assert.equal(a.url, "https://api.anthropic.com/v1/messages");
  assert.deepEqual([a.headers["x-api-key"], a.headers["anthropic-version"]], ["A-KEY", "2023-06-01"]);
  assert.deepEqual(JSON.parse(a.body), { model: "claude-haiku-5-5", max_tokens: 1024, system: "SYS", messages: [{ role: "user", content: '{"page":1}' }] });
  const o = buildRequest({ provider: "openai", model: "llama3.2", baseUrl: "http://127.0.0.1:11434/v1" }, prompt, null);
  assert.equal(o.url, "http://127.0.0.1:11434/v1/chat/completions");
  assert.equal(o.headers.authorization, undefined);
  assert.deepEqual(JSON.parse(o.body), { model: "llama3.2", messages: [{ role: "system", content: "SYS" }, { role: "user", content: '{"page":1}' }], stream: false });
  assert.equal(buildRequest({ provider: "openai", model: "m", baseUrl: "https://x.example/v1" }, prompt, "O-KEY").headers.authorization, "Bearer O-KEY");
  for (const r of [g, a, o]) assert.ok(!r.url.includes("KEY"));

  assert.equal(answerText({ provider: "gemini", model: "m" }, { candidates: [{ content: { parts: [{ text: '{"a":' }, { text: "1}" }] } }] }), '{"a":1}');
  assert.equal(answerText({ provider: "anthropic", model: "m" }, { content: [{ type: "thinking", thinking: "…" }, { type: "text", text: "{}" }] }), "{}");
  assert.equal(answerText({ provider: "openai", model: "m" }, { choices: [{ message: { content: "{}" } }] }), "{}");
  assert.throws(() => answerText({ provider: "openai", model: "m" }, { choices: [] }), /no answer/);
});

test("models: fetch, errors without keys, keys from the environment or the vault, and the fake", async () => {
  const seen: { url: string; init: RequestInit }[] = [];
  const reply = (status: number, body: unknown): Fetch => (async (url: string | URL | Request, init?: RequestInit) => {
    seen.push({ url: String(url), init: init! });
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  }) as Fetch;
  const spec: ModelSpec = { provider: "anthropic", model: "claude-haiku-5-5" };
  const p = makeProvider(spec, "sk-ant-secret", reply(200, { content: [{ type: "text", text: '{"action":"need_human"}' }] }));
  assert.equal(p.label, "anthropic:claude-haiku-5-5");
  assert.equal(await p.ask({ system: "s", user: "u" }, new AbortController().signal), '{"action":"need_human"}');
  assert.equal(seen[0].init.redirect, "error");
  const refused = makeProvider(spec, "sk-ant-secret", reply(401, { error: { message: "invalid x-api-key sk-ant-secret" } }));
  await assert.rejects(refused.ask({ system: "s", user: "u" }, new AbortController().signal), (e: Error) => /HTTP 401: the API key was refused/.test(e.message) && !e.message.includes("sk-ant"));
  const bad = makeProvider({ provider: "openai", model: "m", baseUrl: "http://127.0.0.1:1/v1" }, null, reply(404, { error: { message: "model 'm' not found, key=abc" } }));
  await assert.rejects(bad.ask({ system: "s", user: "u" }, new AbortController().signal), (e: Error) => /HTTP 404: model 'm' not found, key=…/.test(e.message));
  assert.throws(() => makeProvider({ provider: "gemini", model: "x" }, null), /Set GEMINI_API_KEY/);

  assert.equal(await modelKey({ provider: "gemini", model: "x" }, { GOOGLE_API_KEY: " g " }), "g");
  assert.equal(await modelKey({ provider: "gemini", model: "x" }, {}), null);
  assert.equal(await modelKey({ provider: "anthropic", model: "x" }, { ANTHROPIC_API_KEY: "opw://AI/Claude/credential" }, async (ref) => `resolved ${ref}`), "resolved opw://AI/Claude/credential");
  await assert.rejects(modelKey({ provider: "anthropic", model: "x" }, { ANTHROPIC_API_KEY: "opw://AI/Claude/credential" }), /can't be read here/);

  const fake = new FakeProvider((prompt, i) => ({ action: "click", id: `e${i}` }));
  assert.equal(await fake.ask({ system: "s", user: "u1" }), '{"action":"click","id":"e1"}');
  assert.equal(fake.prompts.length, 1);
});

// ───────────────────────────── the vault ─────────────────────────────

function login(o: { password?: string; urls?: string[]; vaultId?: string } = {}): Item {
  const i = newItem("LOGIN", o.vaultId ?? "v1", "u1");
  i.title = "Example";
  i.websites = (o.urls ?? ["https://example.com"]).map((u) => newWebsite(u));
  for (const f of i.sections[0].fields) {
    if (f.purpose === "USERNAME") f.value = USER;
    if (f.purpose === "PASSWORD") f.value = o.password ?? PASSWORD;
  }
  i.updatedAt = 1000;
  return i;
}

/** an item store like Ctx.updateItem, in memory, keeping every version saved */
function memoryStore(item: Item) {
  const versions: Item[] = [item];
  const store: ItemStore = { update: async (m) => (versions.push(m(structuredClone(versions.at(-1)!))), versions.at(-1)!) };
  return { store, versions, now: () => versions.at(-1)! };
}

test("vault: pending first, then the new password with the old one in history", async () => {
  const { store, versions, now } = memoryStore(login());
  const p = new PendingChange(store, { site: "example.com", userId: "u1", item: "item-1", startedAt: Date.UTC(2026, 11, 16, 10) });
  await p.save(NEW, DEFAULT_GENERATOR);
  assert.equal(getPassword(now()), PASSWORD, "the item keeps its password while the change is pending");
  assert.equal(now().history.length, 0, "saving the pending change adds no history entry");
  const pend = pendingOf(now())!;
  assert.equal(pend.password, NEW);
  assert.match(pend.status, /^unconfirmed: OpenPassword started changing the password on example\.com.*Started 2026-12-16T10:00:00Z.*--use-pending/);
  assert.equal(now().sections.at(-1)!.title, PENDING_SECTION);
  assert.equal(now().sections.at(-1)!.fields[0].type, "concealed");
  p.markSubmitted();
  await p.confirm();
  const done = now();
  assert.equal(getPassword(done), NEW);
  assert.equal(pendingOf(done), null);
  assert.ok(!done.sections.some((s) => s.title === PENDING_SECTION));
  assert.deepEqual(passwordHistory(done).map((h) => h.value), [PASSWORD]);
  assert.equal(pendingOf(done.history[0].snapshot), null, "the history entry is the item as it was, without the pending change");
  assert.equal(p.phase, "changed");
  assert.equal(versions.length, 3);
});

test("vault: a failure before submitting leaves the item as it was; after, the pending change stays unconfirmed", async () => {
  const a = memoryStore(login());
  const before = structuredClone(a.now());
  const p = new PendingChange(a.store, { site: "example.com", item: "i" });
  await p.save(NEW, DEFAULT_GENERATOR);
  assert.equal(await p.fail("couldn't find the form"), "dropped");
  assert.deepEqual(a.now().sections, before.sections);
  assert.equal(getPassword(a.now()), PASSWORD);

  const b = memoryStore(login());
  const q = new PendingChange(b.store, { site: "example.com", item: "i" });
  await q.save("first-try-short", DEFAULT_GENERATOR);
  q.markSubmitted();
  // the site refused it: another one, and the first stays recorded until it's settled
  await q.save(NEW, { ...DEFAULT_GENERATOR, length: 32 });
  assert.deepEqual(pendingOf(b.now()), { password: NEW, earlier: ["first-try-short"], status: pendingOf(b.now())!.status, recipe: { ...DEFAULT_GENERATOR, length: 32 } });
  // interrupted before the second was submitted: the one the site may have is the first
  assert.equal(await q.fail("the change was interrupted"), "unconfirmed");
  assert.deepEqual([pendingOf(b.now())!.password, pendingOf(b.now())!.earlier], ["first-try-short", []]);
  assert.match(pendingOf(b.now())!.status, /^unconfirmed: the change was interrupted\./);
  assert.equal(getPassword(b.now()), PASSWORD);

  const c = memoryStore(login());
  const r = new PendingChange(c.store, { site: "example.com", item: "i" });
  await r.save("try-1", DEFAULT_GENERATOR);
  r.markSubmitted();
  await r.save("try-2", DEFAULT_GENERATOR);
  r.markSubmitted();
  assert.deepEqual(r.secrets, ["try-1", "try-2", "try-2"]);
  await r.fail("the site didn't say");
  assert.deepEqual([pendingOf(c.now())!.password, pendingOf(c.now())!.earlier], ["try-2", ["try-1"]]);
  await assert.rejects(new PendingChange(c.store, { site: "x", item: "i" }).confirm(), /Nothing was submitted/);
  assert.equal(await new PendingChange(c.store, { site: "x", item: "i" }).fail("x"), "idle");
});

test("vault: settling an unconfirmed change by hand, and what can't be changed", async () => {
  const { store, now } = memoryStore(login());
  const p = new PendingChange(store, { site: "example.com", item: "i" });
  await p.save(NEW, DEFAULT_GENERATOR);
  p.markSubmitted();
  await p.fail("interrupted");
  const vault = { id: "v1", name: "Private", permission: "manage" } as Vault;
  assert.match(changeProblem(now(), vault)!, /still unconfirmed/);
  const used = withChangedPassword(now(), pendingOf(now())!.password, "u1", pendingOf(now())!.recipe);
  assert.deepEqual([getPassword(used), pendingOf(used), passwordHistory(used)[0].value], [NEW, null, PASSWORD]);
  const discarded = withoutPending(now());
  assert.deepEqual([getPassword(discarded), pendingOf(discarded)], [PASSWORD, null]);

  assert.equal(changeProblem(login(), vault), null);
  assert.match(changeProblem(login(), { ...vault, permission: "view" } as Vault)!, /can't edit items/);
  assert.match(changeProblem(login({ password: "" }), vault)!, /no password/);
  assert.match(changeProblem(login({ urls: ["http://example.com"] }), vault)!, /no website/);
  assert.match(changeProblem({ ...login(), archivedAt: 1 }, vault)!, /archived/);
  assert.match(changeProblem({ ...newItem("SECURE_NOTE", "v1") }, vault)!, /isn't a login/);
  const check = changePolicy(login());
  assert.equal(check("https://www.example.com/account"), null);
  assert.match(check("https://example.org/")!, /isn't one of this login's websites/);
  assert.match(check("http://example.com/")!, /HTTPS/);
  assert.equal(firstRecipe(login()).length, 24);
});

// ───────────────────────────── the browser, the flags, the MCP tool ─────────────────────────────

test("the browser: found where it's installed or where Playwright put it, started on a pipe", () => {
  const pw = "/Users/a/Library/Caches/ms-playwright";
  const want = `${pw}/chromium-1259/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing`;
  const o = { env: {}, platform: "darwin" as const, home: "/Users/a", exists: (p: string) => p === want, list: (d: string) => (d === pw ? ["chromium-1100", "chromium-1259", "ffmpeg-1"] : []) };
  assert.ok(browserCandidates(o)[0].startsWith("/Applications/Google Chrome.app"));
  assert.equal(findBrowser(o), want);
  assert.equal(findBrowser({ ...o, env: { OPENPASSWORD_BROWSER: "/opt/chrome" } }), "/opt/chrome");
  assert.equal(findBrowser({ ...o, exists: () => false }), null);
  const args = browserArgs("/tmp/profile", false, "darwin");
  assert.ok(args.includes("--remote-debugging-pipe"));
  assert.ok(!args.some((a) => a.startsWith("--remote-debugging-port")), "no port anyone could attach to");
  assert.ok(args.includes("--user-data-dir=/tmp/profile"));
  assert.ok(browserArgs("/p", true, "linux").includes("--headless=new"));
  // a sandbox: Chromium's own sandbox on, nothing else running in it, nothing left outside the profile
  for (const platform of ["darwin", "linux", "win32"] as const) {
    const a = browserArgs("/p", platform === "linux", platform);
    assert.ok(!a.some((x) => /^--(no-sandbox|disable-setuid-sandbox|remote-debugging-port|remote-debugging-address|load-extension)/.test(x)), platform);
    for (const want of ["--disable-extensions", "--disable-breakpad", "--deny-permission-prompts", "--disable-sync"]) assert.ok(a.includes(want), `${platform}: ${want}`);
    assert.ok(a.some((x) => x.startsWith("--disk-cache-dir=/p")), "the cache in the profile");
  }
  // Playwright's Chromium on Linux arm64 has a folder of its own
  const lpw = "/home/a/.cache/ms-playwright";
  const arm = `${lpw}/chromium-1259/chrome-linux-arm64/chrome`;
  assert.equal(findBrowser({ env: { PATH: "/usr/bin" }, platform: "linux", home: "/home/a", exists: (p) => p === arm, list: (d) => (d === lpw ? ["chromium-1259"] : []) }), arm);
  // Chromium on Linux stops at startup when $TMPDIR/org.chromium.Chromium.XXXXXX/SingletonSocket is too long for a socket
  assert.equal(sandboxBase("/tmp", "linux"), "/tmp");
  const long = "/home/runner/work/_temp/opw-ci.AbCdEf/changepw/changepw-mxq5wlt5-5u78/mcp-tmp";
  assert.equal(sandboxBase(long, "linux"), "/tmp");
  assert.ok(`${sandboxBase(long, "linux")}/opw-sandbox-XXXXXX/org.chromium.Chromium.XXXXXX/SingletonSocket`.length < 107);
  assert.equal(sandboxBase(long, "darwin"), long, "macOS keeps its per-user temporary directory");
  assert.equal(sandboxBase("C:\\Users\\a\\AppData\\Local\\Temp\\a-long-folder-name-here", "win32"), "C:\\Users\\a\\AppData\\Local\\Temp\\a-long-folder-name-here");
});

test("the sandbox browser of opw mcp serve: started when needed, closed after a change that worked, kept for the person otherwise", async () => {
  const launched: { o: LaunchOptions; closed: boolean }[] = [];
  const launch = async (o: LaunchOptions): Promise<LaunchedBrowser> => {
    const rec = { o, closed: false };
    launched.push(rec);
    const cdp = { get isClosed() {
      return rec.closed;
    } } as unknown as LaunchedBrowser["cdp"];
    return { cdp, profileDir: "/tmp/x", throwaway: true, get exited() {
      return rec.closed;
    }, close: async () => void (rec.closed = true) };
  };
  const none = new SandboxBrowser({ executable: () => null, headless: false, launch });
  await assert.rejects(none.cdp(), /No Chrome, Chromium, Edge or Brave was found[\s\S]*OPENPASSWORD_BROWSER/);

  const sb = new SandboxBrowser({ executable: () => "/opt/chrome", headless: true, launch, idleMs: 20 });
  assert.equal(sb.running, false, "nothing is started before a change");
  const first = await sb.cdp();
  assert.equal(launched.length, 1);
  assert.equal(launched[0].o.profileDir, undefined, "a throwaway profile");
  assert.equal(launched[0].o.headless, true);
  assert.equal(await sb.cdp(), first, "the same browser while it runs");
  await sb.release(false);
  assert.ok(launched[0].closed, "closed once a change worked");
  assert.equal(sb.running, false);

  await sb.cdp();
  assert.equal(launched.length, 2, "a new one for the next change");
  await sb.release(true);
  assert.ok(!launched[1].closed, "kept for the person (a CAPTCHA, a code)");
  await sb.cdp();
  assert.equal(launched.length, 2, "and used again by the next try");
  await sb.release(true);
  await new Promise((r) => setTimeout(r, 60));
  assert.ok(launched[1].closed, "closed when nobody used it for a while");

  await sb.cdp();
  launched[2].closed = true; // the person closed the window
  await sb.cdp();
  assert.equal(launched.length, 4, "started again when it was closed");
  await sb.close();
  assert.ok(launched[3].closed, "closed with the server");
});

test("mcp serve flags: --allow-password-change and its options", () => {
  const inv = (flags: Record<string, unknown>) => ({ flags }) as unknown as Invocation;
  assert.equal(passwordChangeSettings(inv({})), null);
  // a sandbox browser of its own by default: no endpoint the agent could share
  assert.deepEqual(passwordChangeSettings(inv({ "allow-password-change": true })), { browser: "sandbox", endpoint: null, model: null });
  assert.deepEqual(passwordChangeSettings(inv({ "allow-password-change": true, "password-change-browser": "headless", "password-change-model": "gemini" })), {
    browser: "headless",
    endpoint: null,
    model: { provider: "gemini", model: "gemini-3.5-flash-lite" },
  });
  assert.deepEqual(passwordChangeSettings(inv({ "allow-password-change": true, "password-change-browser": "agent" })), { browser: "agent", endpoint: "http://127.0.0.1:9222", model: null });
  assert.deepEqual(passwordChangeSettings(inv({ "allow-password-change": true, "password-change-browser": "agent", "cdp-endpoint": "http://127.0.0.1:9333" })), { browser: "agent", endpoint: "http://127.0.0.1:9333", model: null });
  // with sign-in, --cdp-endpoint is the sign-in tool's; password changes stay in the sandbox
  assert.deepEqual(passwordChangeSettings(inv({ "allow-password-change": true, "allow-sign-in": true, "cdp-endpoint": "http://127.0.0.1:9333" })), { browser: "sandbox", endpoint: null, model: null });
  assert.throws(() => passwordChangeSettings(inv({ "allow-password-change": true, "cdp-endpoint": "http://127.0.0.1:9333" })), /--cdp-endpoint is for --allow-sign-in, or for --password-change-browser agent/);
  assert.throws(() => passwordChangeSettings(inv({ "allow-password-change": true, "password-change-browser": "mine" })), /sandbox \(default\), headless or agent/);
  assert.throws(() => passwordChangeSettings(inv({ "password-change-browser": "agent" })), /need --allow-password-change/);
  assert.throws(() => passwordChangeSettings(inv({ "password-change-model": "gemini" })), /need --allow-password-change/);
  assert.throws(() => passwordChangeSettings(inv({ "allow-password-change": true, "password-change-model-url": "http://127.0.0.1:1/v1" })), /needs --password-change-model/);
  assert.throws(() => passwordChangeSettings(inv({ "allow-password-change": true, "password-change-browser": "agent", "cdp-endpoint": "http://10.0.0.1:9222" })), /isn't on this machine/);
  // --cdp-endpoint passes signInSettings with either tool
  assert.equal(signInSettings(inv({ "allow-password-change": true, "cdp-endpoint": "http://127.0.0.1:9333" })), null);
  assert.throws(() => signInSettings(inv({ "cdp-endpoint": "http://127.0.0.1:9333" })), /need --allow-sign-in/);
});

test("the MCP tool refuses before touching the browser, and always asks", async () => {
  const vault = { id: "v1", name: "Agent logins", permission: "manage" } as Vault;
  const item = { ...login(), id: "item-1" };
  const pendingItem = { ...withoutPending(login()), id: "item-2", title: "Pending" };
  pendingItem.sections = [...pendingItem.sections, { id: "s", title: PENDING_SECTION, fields: [{ id: "f", type: "concealed", label: "pending new password", value: NEW }] }];
  const data = { vaults: [vault], items: { [item.id]: item, [pendingItem.id]: pendingItem } };
  const ctx = { used: () => {}, requireOnline: () => {}, user: { id: "u1" } } as unknown as Ctx;
  const tool = changePasswordTool({ load: async () => ({ ctx, data }), settings: { browser: "agent", endpoint: "http://127.0.0.1:9", model: null }, cwd: "/" });
  const run = (args: Record<string, unknown>, elicit: Elicit | null) => tool.run(args, { signal: new AbortController().signal, elicit });
  await assert.rejects(run({ item: "Example" }, null), (e: Error & { hint?: string }) => /needs the user's approval/.test(e.message) && /opw item change-password item-1/.test(e.hint ?? ""));
  await assert.rejects(run({ item: "Pending" }, null), /still unconfirmed/);
  await assert.rejects(run({ item: "Example", url: "https://evil.example.net/" }, null), /isn't one of this login's websites/);
  const asked: string[] = [];
  await assert.rejects(run({ item: "opw://Agent logins/Example" }, async (_k, q) => (asked.push(q.message), { action: "decline" as const })), /didn't allow changing the password on example\.com/);
  assert.match(asked[0], /change the password of "Example" \(vault Agent logins\) on example\.com/);
  assert.ok(!asked[0].includes(PASSWORD) && !asked[0].includes(USER));
  // approved: on to the browser, which isn't there
  await assert.rejects(run({ item: "Example" }, async () => ({ action: "accept" as const })), /No browser answers at http:\/\/127\.0\.0\.1:9/);

  // the default: a sandbox browser of its own, never the agent's; the person is told so
  const launches: LaunchOptions[] = [];
  const sandbox = new SandboxBrowser({ executable: () => "/opt/none", headless: false, launch: async (o) => (launches.push(o), Promise.reject(new (await import("../src/mcp/signin/cdp.ts")).CdpError("The browser at /opt/none didn't start."))) });
  const own = changePasswordTool({ load: async () => ({ ctx, data }), settings: { browser: "sandbox", endpoint: null, model: null }, cwd: "/", sandbox });
  assert.match(own.description, /sandbox browser of its own, which you can't reach/);
  const said: string[] = [];
  await assert.rejects(own.run({ item: "Example" }, { signal: new AbortController().signal, elicit: async (_k, q) => (said.push(q.message), { action: "accept" as const }) }), /The browser at \/opt\/none didn't start/);
  assert.match(said[0], /in a browser window OpenPassword opens for it, which the agent can't reach/);
  assert.equal(launches.length, 1);
  assert.equal(launches[0].profileDir, undefined, "a throwaway profile");
  await own.close?.();
});
