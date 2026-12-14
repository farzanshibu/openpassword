/**
 * Builds the package in a temporary copy (so nothing is installed into the repository) and runs its tests. With a
 * `pulumi` CLI (on PATH or $PULUMI_BIN) and a Connect server (run through ../../python/tests/with_connect.ts), also
 * runs a real `pulumi up` against a local file backend (no Pulumi account) and checks the state for plaintext.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const work = fs.mkdtempSync(path.join(os.tmpdir(), "opw-pulumi-"));
for (const f of ["package.json", "tsconfig.json", "src", "tests"]) fs.cpSync(path.join(root, f), path.join(work, f), { recursive: true });

function run(command, args, { cwd = work, env = process.env, quiet = false } = {}) {
  const r = spawnSync(command, args, { cwd, env, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  const output = (r.stdout ?? "") + (r.stderr ?? "");
  if (r.status !== 0 || !quiet) console.log(output);
  assert.equal(r.status, 0, `${command} ${args.join(" ")} failed${r.error ? `: ${r.error.message}` : ""}`);
  return { stdout: r.stdout, output };
}

try {
  run("npm", ["install", "--no-audit", "--no-fund"], { quiet: true });
  run("npx", ["tsc", "-p", "."]);
  run(process.execPath, ["--test", "tests/connect.test.js"]);

  const pulumi = process.env.PULUMI_BIN || "pulumi";
  if (spawnSync(pulumi, ["version"]).status !== 0 || !process.env.OPW_TEST_SEED) {
    console.log("SKIPPED: the end-to-end run needs a pulumi CLI and a Connect server (tests/with_connect.ts).");
  } else {
    const seed = JSON.parse(process.env.OPW_TEST_SEED);
    const cwd = path.join(work, "tests", "program");
    fs.mkdirSync(path.join(work, "state"));
    const env = {
      ...process.env,
      PATH: `${path.dirname(path.resolve(pulumi))}${path.delimiter}${process.env.PATH}`,
      PULUMI_HOME: path.join(work, "home"),
      PULUMI_BACKEND_URL: `file://${path.join(work, "state")}`,
      PULUMI_CONFIG_PASSPHRASE: "test-passphrase",
      PULUMI_SKIP_UPDATE_CHECK: "1",
    };
    const q = { cwd, env, quiet: true };
    const logs = [];
    logs.push(run(pulumi, ["stack", "init", "test"], q).output);
    logs.push(run(pulumi, ["preview", "--non-interactive", "--diff"], q).output);
    logs.push(run(pulumi, ["up", "--yes", "--non-interactive", "--skip-preview"], q).output);
    logs.push(run(pulumi, ["up", "--yes", "--non-interactive", "--diff"], q).output);
    logs.push(run(pulumi, ["stack", "output"], q).output);
    console.log(logs.join("\n"));

    const secrets = [seed.password, seed.apiKey, process.env.OPENPASSWORD_CONNECT_TOKEN];
    const exported = run(pulumi, ["stack", "export"], q).stdout;
    const files = fs.readdirSync(path.join(work, "state"), { recursive: true }).map((f) => path.join(work, "state", f)).filter((f) => fs.statSync(f).isFile());
    assert.ok(files.length > 0, "no state files");
    for (const [i, s] of secrets.entries()) {
      assert.ok(!logs.join("").includes(s), `secret #${i} shown in the output of pulumi`);
      assert.ok(!exported.includes(s), `secret #${i} in plaintext in the exported state`);
      for (const f of files) assert.ok(!fs.readFileSync(f, "utf8").includes(s), `secret #${i} in plaintext in ${f}`);
    }
    assert.ok(exported.includes('"ciphertext"'), "no encrypted values in the state");
    const outputs = JSON.parse(run(pulumi, ["stack", "output", "--json", "--show-secrets"], q).stdout);
    assert.equal(outputs.password, seed.password);
    assert.equal(outputs.url, `postgres://app:${seed.password}@db`);
    assert.deepEqual(outputs.many, { KEY: seed.apiKey });
    assert.equal(outputs.env.API_KEY, seed.apiKey);
    console.log(`Pulumi: up/preview against a file backend passed; ${files.length} state files hold no plaintext secrets or token`);
  }
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
