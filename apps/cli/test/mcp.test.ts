import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { newItem, setEnvironmentVariables, type Item, type Vault } from "../../../packages/core/src/index.ts";
import { clean, exposed, safeReference } from "../src/mcp/exposure.ts";
import { selfCommand } from "../src/mcp/mount.ts";
import { McpServer, serveStdio, validate, type JsonSchema, type Tool } from "../src/mcp/protocol.ts";
import { childEnv, maskVariants, runMasked } from "../src/mcp/run.ts";

const schema: JsonSchema = { type: "object", additionalProperties: false, required: ["a"], properties: { a: { type: "string" }, n: { type: "integer", maximum: 5 } } };
const tool: Tool = { name: "echo", title: "Echo", description: "d", inputSchema: schema, run: async (args) => ({ got: args.a }) };
const meta = { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {} };
const server = (o: Partial<ConstructorParameters<typeof McpServer>[0]> = {}) => new McpServer({ name: "s", version: "1", instructions: "i", tools: [tool], ...o });
const call = (s: McpServer, method: string, params: Record<string, unknown> = {}, id = 1) => s.handle({ jsonrpc: "2.0", id, method, params });

test("tool arguments are checked against the schema", () => {
  assert.equal(validate(schema, { a: "x", n: 2 }), null);
  assert.match(validate(schema, {})!, /a is required/);
  assert.match(validate(schema, { a: "x", value: "secret" })!, /isn't a known argument/);
  assert.match(validate(schema, { a: "x", __proto__x: 1 })!, /isn't a known argument/);
  assert.match(validate(schema, JSON.parse('{"a":"x","constructor":1}'))!, /isn't a known argument/);
  assert.match(validate(schema, { a: "x", n: 9 })!, /at most 5/);
  assert.match(validate(schema, [])!, /object/);
});

test("legacy clients: initialize negotiates a version, then tools work", async () => {
  const s = server();
  assert.equal((await call(s, "tools/list"))!.error!.code, -32602);
  assert.equal((await call(s, "initialize", { protocolVersion: "2025-06-18" }))!.result!.protocolVersion, "2025-06-18");
  assert.equal((await call(s, "initialize", { protocolVersion: "2099-01-01" }))!.result!.protocolVersion, "2025-11-25");
  const r = (await call(s, "tools/call", { name: "echo", arguments: { a: "hi" } }))!.result!;
  assert.deepEqual([r.structuredContent, r.isError, r.resultType], [{ got: "hi" }, false, undefined]);
  assert.equal((await call(s, "tools/call", { name: "nope" }))!.error!.code, -32602);
  assert.equal(await s.handle({ jsonrpc: "2.0", method: "notifications/initialized" }), null);
  assert.equal(await s.handle({ jsonrpc: "2.0", id: 9, result: {} }), null);
  assert.equal((await s.handle({ id: 1 }))!.error!.code, -32600);
});

test("modern clients: per-request metadata, discover, no ping", async () => {
  const s = server();
  const d = (await call(s, "server/discover", { _meta: meta }))!.result!;
  assert.equal(d.resultType, "complete");
  assert.equal(typeof d.ttlMs, "number");
  assert.equal((await call(s, "ping", { _meta: meta }))!.error!.code, -32601);
  assert.equal((await call(s, "initialize", { _meta: meta }))!.error!.code, -32601);
  const bad = (await call(s, "tools/list", { _meta: { ...meta, "io.modelcontextprotocol/protocolVersion": "2025-11-25" } }))!.error!;
  assert.equal(bad.code, -32022);
});

test("tool failures are results, and calls are rate limited", async () => {
  const s = server({ tools: [{ ...tool, run: async () => Promise.reject(new Error("nope")) }], errorText: (e) => `told: ${(e as Error).message}`, rateLimit: { calls: 2, heavy: 1 } });
  const run = () => call(s, "tools/call", { _meta: meta, name: "echo", arguments: { a: "x" } });
  assert.deepEqual((await run())!.result!.content, [{ type: "text", text: "told: nope" }]);
  await run();
  assert.match(JSON.stringify((await run())!.result), /Rate limit/);
});

test("stdio: parse errors, batches, cancellation, one message per line", async () => {
  const slow: Tool = { ...tool, name: "slow", run: (_a, { signal }) => new Promise((r) => signal.addEventListener("abort", () => r({}))) };
  const input = new PassThrough();
  const output = new PassThrough();
  let out = "";
  output.on("data", (d) => (out += d));
  const done = serveStdio(server({ tools: [tool, slow] }), input, output);
  const send = (m: unknown) => input.write((typeof m === "string" ? m : JSON.stringify(m)) + "\n");
  send("not json");
  send([{ jsonrpc: "2.0", id: "a", method: "server/discover", params: { _meta: meta } }]);
  send({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { _meta: meta, name: "slow", arguments: { a: "" } } });
  send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 7 } });
  await new Promise((r) => setTimeout(r, 50));
  input.end();
  await done;
  const messages = out.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(messages.length, 2);
  assert.equal(messages[0].error.code, -32700);
  assert.equal(messages[1][0].id, "a");
});

const vault = (id: string, name: string) => ({ id, name }) as Vault;
const env = (id: string, vaultId: string, title: string): Item => ({ ...setEnvironmentVariables({ ...newItem("ENVIRONMENT", vaultId), title }, [{ name: "K", value: "v" }]), id });
const data = {
  vaults: [vault("v1", "Eng"), vault("v2", "Ops"), vault("v3", "Ops")],
  items: Object.fromEntries([env("e1", "v1", "Dev"), env("e2", "v1", "Prod"), env("e3", "v2", "Dev"), { ...env("e4", "v1", "Gone"), trashedAt: 1 }].map((i) => [i.id, i])),
};

test("limits fail closed and hide everything else", () => {
  const ids = (l: { vaults?: string[]; environments?: string[] }) => Object.keys(exposed(data, { vaults: [], environments: [], ...l }).items).sort();
  assert.deepEqual(ids({}), ["e1", "e2", "e3"]);
  assert.deepEqual(ids({ vaults: ["eng"] }), ["e1", "e2"]);
  assert.deepEqual(ids({ environments: ["Prod", "Ops/Dev".replace("Ops", "v2")] }), ["e2", "e3"]);
  assert.throws(() => ids({ vaults: ["Ops"] }), /More than one vault/);
  assert.throws(() => ids({ vaults: ["Typo"] }), /No vault/);
  assert.throws(() => ids({ environments: ["Dev"] }), /More than one/);
  assert.throws(() => ids({ vaults: ["eng"], environments: ["e3"] }), /No environment/);
});

test("vault names are made harmless before a model sees them", () => {
  assert.equal(clean("a\nb\u202ec\u200bd\u{e0041}e"), "a b c d e");
  assert.equal(clean("x".repeat(300)).length, 200);
  const item = env("e9", "v1", "$(rm -rf) ${HOME}");
  const d = { vaults: data.vaults, items: { e9: item } };
  const field = item.sections[0].fields[0];
  assert.equal(safeReference(d, item, item.sections[0], field), `opw://v1/e9/${field.id}`);
  assert.equal(safeReference(data, data.items.e2, data.items.e2.sections[0], data.items.e2.sections[0].fields[0]), "opw://Eng/Prod/K");
});

test("programs don't get opw's credentials; their output is masked", async () => {
  assert.deepEqual(childEnv({ PATH: "p", OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: "t", OPENPASSWORD_SESSION_me: "s", OPENPASSWORD_SERVER: "u" }, { A: "1" }), { PATH: "p", OPENPASSWORD_SERVER: "u", A: "1" });
  const secret = 'p@ss "word"/1';
  assert.ok(maskVariants([secret]).length >= 4);
  const r = await runMasked({
    command: [process.execPath, "-e", "const s=process.env.S; console.log(s, Buffer.from(s).toString('base64'), JSON.stringify(s), encodeURIComponent(s)); console.log('x'.repeat(40000))"],
    env: childEnv(process.env, { S: secret }),
    secrets: [secret],
    timeoutMs: 20_000,
    signal: new AbortController().signal,
  });
  assert.equal(r.exitCode, 0);
  assert.ok(r.truncated);
  assert.ok(!r.stdout.includes("p@ss"));
});

test("the CLI knows how to start itself again", () => {
  assert.deepEqual(selfCommand(["/n", "/x/opw.mjs"], "/n", []), ["/n", "/x/opw.mjs"]);
  assert.deepEqual(selfCommand(["/n", "/x/main.ts"], "/n", ["--experimental-strip-types"]), ["/n", "--experimental-strip-types", "/x/main.ts"]);
  assert.deepEqual(selfCommand(["bun", "/$bunfs/root/opw.mjs"], "/usr/bin/opw", []), ["/usr/bin/opw"]);
});
