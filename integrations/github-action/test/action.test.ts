/** Unit tests (no server): node --experimental-strip-types --no-warnings --test integrations/github-action/test/action.test.ts */
import assert from "node:assert/strict";
import { test } from "node:test";
import { OpenPasswordError } from "../../../packages/sdk/src/index.ts";
import { blockedName, booleanInput, escapeData, fileEntry, input, logSafe, maskCommand, maskVariants, parseEnvironmentList } from "../src/github.ts";
import { referenceVariables, run, withRetry } from "../src/main.ts";

test("inputs use the runner's INPUT_ names, hyphens kept", () => {
  const env = { "INPUT_SERVICE-ACCOUNT-TOKEN": " t ", "INPUT_EXPORT-ENV": "false" };
  assert.equal(input(env, "service-account-token"), "t");
  assert.equal(booleanInput(env, "export-env", true), false);
  assert.equal(booleanInput(env, "export-outputs", true), true);
  assert.throws(() => booleanInput({ INPUT_X: "yes" }, "x", true), /true or false/);
});

test("environment lists: one per line, optional vault, %2F for slashes", () => {
  assert.deepEqual(parseEnvironmentList("api\n\n# comment\r\n Prod/web app \nopw://Prod/a%2Fb\n", "Deploy"), [
    { vault: "Deploy", environment: "api" },
    { vault: "Prod", environment: "web app" },
    { vault: "Prod", environment: "a/b" },
  ]);
  for (const bad of ["a/b/c", "/x", "x/", "100%"]) assert.throws(() => parseEnvironmentList(bad, null), /Invalid environment/);
});

test("dangerous variable names are refused, ordinary ones aren't", () => {
  for (const n of ["PATH", "Path", "NODE_OPTIONS", "node_options", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "GITHUB_ENV", "GITHUB_TOKEN", "RUNNER_TEMP", "ACTIONS_STEP_DEBUG", "INPUT_X", "BASH_ENV", "HOME", "GIT_SSH_COMMAND", "GIT_CONFIG_COUNT", "npm_config_script_shell", "A=B", "A<<EOF", "A\nB", "", "1A"]) {
    assert.ok(blockedName(n), JSON.stringify(n));
  }
  for (const n of ["API_KEY", "DATABASE_URL", "NODE_ENV", "NODE_AUTH_TOKEN", "NPM_TOKEN", "GH_TOKEN", "ENV", "PATH_PREFIX", "my.setting-1", "AWS_SECRET_ACCESS_KEY"]) assert.equal(blockedName(n), null, n);
});

test("file entries: random delimiter, and one that occurs in the value is replaced", () => {
  const value = "a\nEOF\nEVIL=1\nb<<c\n";
  const entry = fileEntry("NAME", value);
  const [, d] = /^NAME<<(opw_[0-9a-f]{36})\n/.exec(entry)!;
  assert.equal(entry, `NAME<<${d}\n${value}\n${d}\n`);
  assert.notEqual(fileEntry("NAME", value), entry);
  const picks = ["d1", "d2"];
  assert.equal(fileEntry("N", "x\nd1\ny", () => picks.shift()!), "N<<d2\nx\nd1\ny\nd2\n");
  assert.throws(() => fileEntry("N", "d", () => "d"), /delimiter/);
  assert.throws(() => fileEntry("N\nX", "v"), /valid variable name/);
});

test("masks: the value, every line, the password in a URL; command data is escaped", () => {
  assert.deepEqual(maskVariants("s3cret"), ["s3cret"]);
  assert.deepEqual(maskVariants(""), []);
  assert.deepEqual(maskVariants(" \n "), []);
  assert.deepEqual(maskVariants("-----BEGIN KEY-----\r\n  abcdef\n}\n"), ["-----BEGIN KEY-----\r\n  abcdef\n}\n", "-----BEGIN KEY-----\r\n  abcdef\n}", "-----BEGIN KEY-----", "  abcdef", "abcdef"]);
  assert.ok(maskVariants("postgres://app:p%40ss@db/x").includes("p@ss"));
  assert.equal(maskCommand("a%0A\r\nb"), "::add-mask::a%250A%0D%0Ab");
  assert.equal(escapeData("100%"), "100%25");
});

test("log lines can't carry workflow commands", () => {
  assert.equal(logSafe("a\n::set-output name=x::y"), "a ::set-output name=x::y");
  assert.equal(logSafe("  ::error::x"), ": :error::x");
  assert.equal(logSafe("x ##[add-path]/tmp"), "x ## [add-path]/tmp");
});

test("reference variables: whole references and templates, never the action's inputs", () => {
  assert.deepEqual(referenceVariables({ B: "opw://v/i/f", A: "x {{ opw://v/i/f }}", C: "plain", "INPUT_ENVIRONMENTS": "opw://v/env", STATE_X: "opw://v/i/f", D: undefined }), ["A", "B"]);
});

test("rate-limited sign-ins are retried, other errors aren't", async () => {
  const waits: number[] = [];
  const limited = () => new OpenPasswordError("error", "Too many attempts.", { status: 429 });
  let calls = 0;
  const ok = await withRetry(async () => (++calls < 3 ? Promise.reject(limited()) : "in"), () => {}, [10, 20], async (ms) => void waits.push(ms));
  assert.deepEqual([ok, calls, waits], ["in", 3, [10, 20]]);
  await assert.rejects(withRetry(async () => Promise.reject(limited()), () => {}, [1], async () => {}), /Too many/);
  calls = 0;
  await assert.rejects(withRetry(async () => (calls++, Promise.reject(new Error("nope"))), () => {}, [1], async () => {}), /nope/);
  assert.equal(calls, 1);
});

test("configuration errors fail before signing in, with the token masked first", async () => {
  const go = async (env: Record<string, string>) => {
    const out: string[] = [];
    return { code: await run(env, (l) => out.push(l)), out };
  };
  const none = await go({});
  assert.equal(none.code, 1);
  assert.match(none.out.join("\n"), /::error::No service account token/);
  const nothing = await go({ "INPUT_SERVICE-ACCOUNT-TOKEN": "opw_sa_zzz" });
  assert.equal(nothing.out[0], "::add-mask::opw_sa_zzz");
  assert.match(nothing.out.join("\n"), /Nothing to load/);
  const outside = await go({ "INPUT_SERVICE-ACCOUNT-TOKEN": "opw_sa_zzz", INPUT_ENVIRONMENTS: "x" });
  assert.match(outside.out.join("\n"), /GITHUB_ENV isn't set/);
  const bad = await go({ "INPUT_SERVICE-ACCOUNT-TOKEN": "opw_sa_zzz", INPUT_ENVIRONMENTS: "x", GITHUB_ENV: "/nonexistent", GITHUB_OUTPUT: "/nonexistent" });
  assert.match(bad.out.join("\n"), /isn't a valid OpenPassword service account token/);
  assert.equal(bad.out.filter((l) => l.includes("opw_sa_zzz")).length, 1);
});
