/**
 * Runs a command against a real `opw connect serve`: makes a test account, vaults, items and a service account on
 * a running OpenPassword server, starts Connect with that service account and runs the command with these in its
 * environment. Used by the end-to-end tests of the Go client, the Terraform provider and the Kubernetes operator.
 *
 *   node --experimental-strip-types --no-warnings integrations/go/e2e/with-connect.ts \
 *     --server http://127.0.0.1:3611 --data <server data dir> --tmp <scratch dir> [--port 3612] -- <command…>
 *
 * OPENPASSWORD_CONNECT_URL, OPENPASSWORD_CONNECT_TOKEN   Connect and a read-write token (vault Eng and Ops)
 * OPW_E2E_TOKEN_RO, OPW_E2E_TOKEN_OPS                    a read-only token; a token for the vault Ops only
 * OPW_E2E_SERVICE_ACCOUNT_TOKEN, OPW_E2E_CONNECT_JSON    to run another Connect server with the same tokens
 * OPW_E2E_OWNER_ENV, OPW_E2E_CLI                         JSON: environment and command to act as the vault owner
 * OPW_E2E_ID_TOKEN                                       an ID token that a trust rule of this Connect accepts
 * OPW_E2E_SERVER, OPW_E2E_OWNER_EMAIL,                   the OpenPassword server, and the vault owner's sign-in
 * OPW_E2E_OWNER_PASSWORD, OPW_E2E_OWNER_SECRET_KEY        details (for the native Go SDK's test)
 *
 * Only for a throwaway server: the accounts it makes stay there.
 */
import { spawn } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  KeyRing,
  applySync,
  createAccountMaterial,
  generateSecretKey,
  importPublicKey,
  randomBytes,
  toB64Url,
  utf8,
  wrapVaultKey,
} from "../../../packages/core/src/index.ts";
import { createAccount, json, mkTemp, ok, type Runner } from "../../../apps/cli/test/e2e-lib.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const split = process.argv.indexOf("--");
if (split === -1) throw new Error("put the command to run after --");
const args = process.argv.slice(2, split);
const command = process.argv.slice(split + 1);
const arg = (name: string, def?: string): string => {
  const i = args.indexOf(`--${name}`);
  const v = i === -1 ? def : args[i + 1];
  if (v === undefined) throw new Error(`--${name} is required`);
  return v;
};
const SERVER = arg("server");
const DATA = arg("data");
const PORT = arg("port", "0");
const work = mkTemp(arg("tmp"), "with-connect");

const CLI = [process.execPath, "--experimental-strip-types", "--no-warnings", path.join(here, "..", "..", "..", "apps", "cli", "src", "main.ts")];
const newEnv = (name: string): NodeJS.ProcessEnv => ({ PATH: process.env.PATH, HOME: work, TMPDIR: work, OPENPASSWORD_CONFIG_DIR: path.join(work, name), OPENPASSWORD_KEYCHAIN: "0", NO_COLOR: "1" });
const owner: Runner = { command: CLI, env: newEnv("owner") };

// ───────────────────────────── the vault owner ─────────────────────────────

const run = Date.now().toString(36);
const PASSWORD = "correct horse battery staple 42";
const alice = await createAccount(SERVER, DATA, `infra-${run}@example.com`, PASSWORD);
await alice.api.updatePolicies({ autoLockMinutes: 1440 });
{
  const res = await ok(owner, ["signin", "--server", SERVER, "--email", alice.email], { input: `${alice.secretKey}\n${PASSWORD}\n` });
  const m = /^export (OPENPASSWORD_SESSION_[A-Za-z0-9_]+)="([^"]+)"$/m.exec(res.stdout)!;
  owner.env[m[1]] = m[2];
}
await ok(owner, ["vault", "create", "Eng"]);
await ok(owner, ["vault", "create", "Ops"]);
await ok(owner, ["environment", "create", "Production", "--vault", "Eng", "LOG_LEVEL=info", "--plain"]);
await ok(owner, ["environment", "set", "Production", "API_KEY=sk_live_e2e_0123456789"]);
await ok(owner, ["environment", "set", "Production", "PRIVATE_KEY"], { input: "line one\nline two\n\n" });
await ok(owner, ["item", "create", "--category", "login", "--vault", "Eng", "--title", "Database", "username=app", "password=db-pass-e2e-xyz", "Server.port[text]=5432", "url[url]=postgres://db/app"]);
await ok(owner, ["item", "create", "--category", "api-credential", "--vault", "Ops", "--title", "Deploy key", "credential=ops-cred-e2e-abc"]);
// an attachment that isn't text
fs.writeFileSync(path.join(work, "blob.bin"), Buffer.from([0, 1, 0xff, 0xfe]));
await ok(owner, ["item", "create", "--category", "secure-note", "--vault", "Eng", "--title", "Binary", `blob[file]=${path.join(work, "blob.bin")}`]);

// ───────────────────────────── service account ─────────────────────────────

const email = `svc-infra-${run}@service.openpassword.local`;
const secretKey = generateSecretKey();
const password = toB64Url(randomBytes(30));
const m = await createAccountMaterial(email, password, secretKey);
const sa = await alice.api.createServiceAccount({ name: "Connect", email, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset });
const ring = new KeyRing(alice.keys);
await applySync(ring, await alice.api.sync(), {}, true);
const vaults = await json<{ id: string; name: string }[]>(owner, ["vault", "list"]);
for (const name of ["Eng", "Ops"]) {
  const id = vaults.find((v) => v.name === name)!.id;
  await alice.api.grantVault(id, { userId: sa.id, permission: "edit", encVaultKey: await wrapVaultKey(ring.vaultKeys.get(id)!, await importPublicKey(m.keyset.publicKey)) });
}
const saToken = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: SERVER, email, secretKey, password })));

// ───────────────────────────── connect ─────────────────────────────

const connect: Runner = { command: CLI, env: { ...newEnv("connect"), OPENPASSWORD_SERVICE_ACCOUNT_TOKEN: saToken } };
const token = async (name: string, ...flags: string[]) => (await ok(connect, ["connect", "token", "create", "--name", name, ...flags])).stdout.trim();
const rw = await token("rw", "--write");
const ro = await token("ro");
const ops = await token("ops", "--vault", "Ops");

// workload identity: a trust rule for a made-up issuer whose key we hold, and a token signed with it
const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwks = path.join(work, "jwks.json");
fs.writeFileSync(jwks, JSON.stringify({ keys: [{ ...keys.publicKey.export({ format: "jwk" }), kid: "e2e", alg: "RS256", use: "sig" }] }));
await ok(connect, ["connect", "trust", "add", "--name", "e2e", "--issuer", "https://issuer.invalid", "--jwks-file", jwks, "--audience", "opw-e2e", "--subject", "infra-e2e", "--all-vaults"]);
const part = (v: object) => Buffer.from(JSON.stringify(v)).toString("base64url");
const now = Math.floor(Date.now() / 1000);
const unsigned = `${part({ alg: "RS256", kid: "e2e", typ: "JWT" })}.${part({ iss: "https://issuer.invalid", aud: "opw-e2e", sub: "infra-e2e", iat: now, exp: now + 1800 })}`;
const idToken = `${unsigned}.${sign("sha256", Buffer.from(unsigned), keys.privateKey).toString("base64url")}`;

const server = spawn(CLI[0], [...CLI.slice(1), "connect", "serve", "--port", PORT, "--cache-ttl", "0s"], { env: connect.env, stdio: ["ignore", "pipe", "pipe"] });
const logFile = path.join(work, "connect.log");
server.stderr.pipe(fs.createWriteStream(logFile));
let code = 1;
try {
  const url = await new Promise<string>((resolve, reject) => {
    server.stdout.setEncoding("utf8").once("data", (d: string) => resolve(d.trim()));
    server.once("close", (c) => reject(new Error(`connect serve exited ${c}, see ${logFile}`)));
  });
  const child = spawn(command[0], command.slice(1), {
    stdio: "inherit",
    env: {
      ...process.env,
      OPENPASSWORD_CONNECT_URL: url,
      OPENPASSWORD_CONNECT_TOKEN: rw,
      OPW_E2E_TOKEN_RO: ro,
      OPW_E2E_TOKEN_OPS: ops,
      OPW_E2E_ID_TOKEN: idToken,
      OPW_E2E_SERVICE_ACCOUNT_TOKEN: saToken,
      OPW_E2E_CONNECT_JSON: path.join(work, "connect", "connect.json"),
      OPW_E2E_OWNER_ENV: JSON.stringify(owner.env),
      OPW_E2E_CLI: JSON.stringify(CLI),
      OPW_E2E_SERVER: SERVER,
      OPW_E2E_OWNER_EMAIL: alice.email,
      OPW_E2E_OWNER_PASSWORD: PASSWORD,
      OPW_E2E_OWNER_SECRET_KEY: alice.secretKey,
    },
  });
  code = await new Promise<number>((resolve, reject) => {
    child.on("error", reject);
    child.on("close", (c) => resolve(c ?? 1));
  });
  // the request log has methods, paths and statuses, never values or tokens
  const log = fs.readFileSync(logFile, "utf8");
  for (const secret of ["sk_live_e2e_0123456789", "db-pass-e2e-xyz", "ops-cred-e2e-abc", rw, ro, ops, saToken, idToken]) {
    if (log.includes(secret)) throw new Error("the Connect log holds a secret");
  }
} finally {
  server.kill("SIGTERM");
}
process.exit(code);
