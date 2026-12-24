import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { findSecrets, isConfigFile } from "../src/detect.ts";
import { OpwError, findOpw, runOpw } from "../src/opw.ts";
import { findReferences, parseRef, pickField, referenceText, type FieldMeta } from "../src/refs.ts";
import { parseRef as sdkParseRef } from "../../../packages/sdk/src/refs.ts";

const found = (text: string, config = false) => findReferences(text, { config }).map((f) => f.ref.raw);

test("references: quotes, braces, config lines, shell commands, prose", () => {
  assert.deepEqual(found('k = "opw://Personal/My Item/password" # x'), ["opw://Personal/My Item/password"]);
  assert.deepEqual(found("url: postgres://u:{{ opw://Prod/db/password }}@host"), ["opw://Prod/db/password"]);
  assert.deepEqual(found("DB=opw://Prod/My DB/password # comment\nexport T=opw://a/b/c\r\n", true), ["opw://Prod/My DB/password", "opw://a/b/c"]);
  assert.deepEqual(found("DB_PASSWORD=opw://Prod/db/password opw run -- ./migrate.sh"), ["opw://Prod/db/password"]);
  assert.deepEqual(found("Use opw://a/b/c, then (opw://a/b/s/otp?attribute=otp)."), ["opw://a/b/c", "opw://a/b/s/otp?attribute=otp"]);
  assert.deepEqual(found("opw://a/b opw:// opw://a/b/c/d/e"), []);
  const text = "x\n  opw://a/b/c\n";
  const [f] = findReferences(text);
  assert.equal(text.slice(f.start, f.end), "opw://a/b/c");
});

test("references are parsed as the SDK parses them", () => {
  const cases = ["opw://v/i/f", "opw://v/i/s/f", "opw://v/i%2Fx/f%20g", "opw://v/i/f?attribute=OTP", "opw://v/i", "opw://v//f", "opw://v/i/f?x=1", "opw://v/i/f?attribute=nope", "opw://v/i/k?ssh-format=PKCS8", "opw://v/i/k?ssh-format=pem", "opw://v/i/k?ssh-format=openssh&attribute=otp", "opw://v/i/%zz", "op://v/i/f"];
  for (const c of cases) {
    let theirs: unknown = null;
    try {
      theirs = sdkParseRef(c);
    } catch {
      /* invalid */
    }
    assert.deepEqual(parseRef(c), theirs, c);
  }
});

test("fields are picked as opw picks them", () => {
  const f = (id: string, label: string, section = "", purpose?: string): FieldMeta => ({ id, label, type: "text", purpose, section: { id: `s${section}`, label: section } });
  const fields = [f("1", "user", "", "USERNAME"), f("2", "token"), f("3", "token", "CI")];
  assert.equal((pickField(fields, parseRef("opw://v/i/token")!) as FieldMeta).id, "2");
  assert.equal((pickField(fields, parseRef("opw://v/i/ci/TOKEN")!) as FieldMeta).id, "3");
  assert.equal((pickField(fields, parseRef("opw://v/i/username")!) as FieldMeta).id, "1");
  assert.equal(pickField(fields, parseRef("opw://v/i/notesPlain")!), "notes");
  assert.equal(pickField(fields, parseRef("opw://v/i/nope")!), null);
});

test("inserted references stay one reference", () => {
  assert.equal(referenceText("opw://a/b/c", "X="), "opw://a/b/c");
  assert.equal(referenceText("opw://a/My Item/c", "X="), '"opw://a/My Item/c"');
  assert.equal(referenceText("opw://a/My Item/c", 'x = "'), "opw://a/My Item/c");
  const odd = referenceText("opw://a/$HOME {x} \"q\"/c", "");
  assert.equal(odd, '"opw://a/%24HOME %7Bx%7D %22q%22/c"');
  assert.equal(parseRef(findReferences(odd)[0].ref.raw)!.item, '$HOME {x} "q"');
});

// fake tokens, put together here so that no scanner takes this file for a leak
const fake = (prefix: string, n: number) => prefix + "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zC".repeat(3).slice(0, n);

test("likely secrets are found, by offset only", () => {
  const cases: [string, string][] = [
    [`aws = AKIA${"ABCD1234EFGH5678"}`, "AWS access key ID"],
    [`t: ${fake("ghp_", 36)}`, "GitHub token"],
    [fake("sk_live_", 24), "Stripe live key"],
    [fake("sk-ant-api03-", 40), "Anthropic API key"],
    [fake("sk-proj-", 40), "OpenAI API key"],
    [`const password = "Tr0ub4dor&3xyz";`, "hardcoded secret"],
    [`"client_secret": "a8Fk2-Lq9Zp0Xc"`, "hardcoded secret"],
    [`db = "postgres://app:S3cretPassw0rd@db:5432/x"`, "password in a URL"],
  ];
  for (const [text, kind] of cases) {
    const hits = findSecrets(text);
    assert.equal(hits.length, 1, text);
    assert.equal(hits[0].kind, kind, text);
    assert.ok(!JSON.stringify(hits).includes(text.slice(hits[0].start, hits[0].end)));
  }
  assert.equal(findSecrets("API_KEY=abc123def456ghi\nexport DB_PASSWORD=hunter2hunter2", { config: true }).length, 2);
  assert.equal(findSecrets("API_KEY=abc123def456ghi").length, 0, "unquoted values only count in config files");
  const pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNz\n-----END OPENSSH PRIVATE KEY-----";
  assert.deepEqual(findSecrets(`a\n${pem}\nb`), [{ start: 2, end: 2 + pem.length, kind: "private key" }]);
});

test("placeholders, references and ordinary code aren't flagged", () => {
  const quiet = [
    'password = "changeme123"',
    'password: "${DB_PASSWORD}"',
    'token = "opw://Prod/api/token"',
    "PASSWORD=opw://Prod/db/password",
    'apiKey = process.env["API_KEY_1"]',
    'tokenEndpoint: "https://auth.example.com/oauth2/token"',
    'grant_token_type = "authorization_code"',
    'secretName = "my-app-secret"',
    'password_hint = "the name of your first pet"',
    'token_file = "/var/run/secrets/token1"',
    'password = "xxxxxxxxxxxx"',
    'const password = "Tr0ub4dor&3xyz"; // opw:ignore',
    "DATABASE_URL=postgres://app:${PASSWORD}@db/x",
  ];
  for (const line of quiet) assert.deepEqual(findSecrets(line, { config: true }), [], line);
  assert.ok(isConfigFile("/x/.env.local", "plaintext") && !isConfigFile("/x/a.ts", "typescript"));
});

test("long lines don't stall the check", () => {
  const started = Date.now();
  findSecrets(("password".repeat(200) + " = \n").repeat(300) + "x".repeat(500_000), { config: true });
  assert.ok(Date.now() - started < 5000, `${Date.now() - started} ms`);
});

const POSIX = process.platform !== "win32";
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "opw-vscode-"));
const program = (dir: string, name: string, body: string) => {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, name);
  fs.writeFileSync(file, body, { mode: 0o755 });
  return file;
};

test("opw is found on PATH, but never in the workspace or a relative entry", { skip: !POSIX }, () => {
  const root = tmp();
  const workspace = path.join(root, "project");
  program(path.join(workspace, "node_modules", ".bin"), "opw", "#!/bin/sh\n");
  const good = program(path.join(root, "bin"), "opw", "#!/bin/sh\n");
  const env = { PATH: `.:node_modules/.bin:${workspace}/node_modules/.bin:${root}/bin` };
  assert.equal(findOpw("", { env, exclude: [workspace], home: root }).file, good);
  // a link from outside into the workspace doesn't count either
  fs.mkdirSync(path.join(root, "linked"));
  fs.symlinkSync(path.join(workspace, "node_modules", ".bin", "opw"), path.join(root, "linked", "opw"));
  assert.equal(findOpw("", { env: { PATH: `${root}/linked:${root}/bin` }, exclude: [workspace], home: root }).file, good);
  assert.throws(() => findOpw("bin/opw", { env, home: root }), /absolute path/);
  assert.throws(() => findOpw(path.join(root, "none"), { env, home: root }), /no program/);
  // a script is run with node
  const script = program(root, "opw.mjs", "");
  const node = program(path.join(root, "bin"), "node", "#!/bin/sh\n");
  assert.deepEqual(findOpw(script, { env, home: root }), { file: node, pre: [fs.realpathSync(script)], env: {} });
});

test("values go to opw on stdin, and don't come back in errors", { skip: !POSIX }, async () => {
  const root = tmp();
  const record = path.join(root, "record.json");
  const file = program(
    root,
    "fake.mjs",
    `import fs from "node:fs";
     const stdin = fs.readFileSync(0, "utf8");
     fs.writeFileSync(${JSON.stringify(record)}, JSON.stringify({ argv: process.argv.slice(2), stdin }));
     if (process.argv[2] === "fail") { process.stderr.write("[WARN] offline\\n" + JSON.stringify({ error: { message: "bad value " + stdin, hint: "try again" } }) + "\\n"); process.exit(3); }
     if (process.argv[2] === "crash") { process.stderr.write("stack trace with " + stdin); process.exit(1); }
     process.stdout.write("ok");`,
  );
  const opw = { file: process.execPath, pre: [file], env: {} };
  assert.equal(await runOpw(opw, ["item", "create"], { input: "s3cr3t-value" }), "ok");
  assert.deepEqual(JSON.parse(fs.readFileSync(record, "utf8")), { argv: ["item", "create"], stdin: "s3cr3t-value" });
  await assert.rejects(runOpw(opw, ["fail"], { input: "s3cr3t-value" }), (e: unknown) => e instanceof OpwError && e.exitCode === 3 && e.message === "bad value …" && e.hint === "try again");
  await assert.rejects(runOpw(opw, ["crash"], { input: "s3cr3t-value" }), (e: unknown) => e instanceof OpwError && e.message === "opw exited with code 1.");
});
