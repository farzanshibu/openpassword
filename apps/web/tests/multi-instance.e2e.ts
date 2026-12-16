/**
 * Two server processes on one database (and one data directory), as behind a load balancer: the steps of a sign-in
 * answered by different processes, single-use values used once across both, rate limits counted across both, and
 * concurrent writes through both. scripts/ci.sh starts the two servers (SQLite, or PostgreSQL with CI_DATABASE_URL).
 *
 *   node --experimental-strip-types --no-warnings tests/multi-instance.e2e.ts http://127.0.0.1:3106 http://127.0.0.1:3107 path/to/.data
 *
 * Set DATABASE_URL as for the servers when they use PostgreSQL (the test reads the database too).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { testDb } from "./test-db.ts";
import {
  ApiClient,
  ApiError,
  KeyRing,
  MfaRequiredError,
  applySync,
  createAccountMaterial,
  encryptItem,
  generateSecretKey,
  login,
  newItem,
  newVaultRecord,
  parseOtp,
  srpAuthenticate,
  totp,
  type Credentials,
} from "../../../packages/core/src/index.ts";

const [A, B] = [process.argv[2] ?? "http://127.0.0.1:3106", process.argv[3] ?? "http://127.0.0.1:3107"];
const DATA = process.argv[4] ?? path.join(process.cwd(), ".data");
const run = Date.now().toString(36);
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};
const status = (n: number, code?: string) => (e: unknown) => e instanceof ApiError && e.status === n && (!code || e.code === code);
/** A client of one of the two servers, from its own address (rate limits are per address). */
const client = (base: string, ip: string, token?: string) =>
  new ApiClient({
    baseUrl: base,
    token: token ?? null,
    fetch: (input, init = {}) => {
      const h = new Headers(init.headers);
      h.set("x-forwarded-for", ip);
      return fetch(input, { ...init, headers: h });
    },
  });

function lastMail(to: string): string {
  const dir = path.join(DATA, "outbox");
  const files = fs.readdirSync(dir).filter((f) => f.includes(to.replace(/[^a-z0-9@.]/gi, "_"))).sort();
  return fs.readFileSync(path.join(dir, files[files.length - 1]), "utf8");
}

console.log(`OpenPassword with two server processes: ${A} and ${B}`);

let creds!: Credentials;
let vaultKey!: CryptoKey;
let vaultId!: string;
let tokenA!: string;

await step("both processes are up on the same database schema", async () => {
  const [ha, hb] = await Promise.all([A, B].map(async (u) => (await fetch(`${u}/api/health`)).json() as Promise<{ status: string; schemaVersion: number }>));
  assert.equal(ha.status, "ok");
  assert.equal(hb.status, "ok");
  assert.equal(ha.schemaVersion, hb.schemaVersion);
});

await step("sign-up: the email code is requested from A and checked by B", async () => {
  const email = `multi-${run}@example.com`;
  const a = client(A, "10.88.0.1");
  const b = client(B, "10.88.0.1");
  let emailToken: string | undefined;
  if ((await a.signupConfig()).emailVerification) {
    const { verificationId } = await a.signupEmail(email);
    emailToken = (await b.signupEmailVerify(verificationId, lastMail(email).match(/^\d{6}$/m)![0])).emailToken;
  }
  const secretKey = generateSecretKey();
  const password = "two processes, one vault 42";
  const m = await createAccountMaterial(email, password, secretKey);
  const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await a.signup({
    account: { name: `Multi ${run}`, type: "individual" },
    user: { name: "Multi", email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "multi-instance e2e",
    emailToken,
  });
  creds = { email, password, secretKey };
  vaultKey = personal.key;
  vaultId = personal.record.id;
  tokenA = s.token;
});

await step("SRP sign-in: the handshake starts on A and the proof is verified by B (and the other way round)", async () => {
  for (const [first, second] of [
    [A, B],
    [B, A],
  ]) {
    const proof = await srpAuthenticate(client(first, "10.88.0.2"), creds);
    const r = await client(second, "10.88.0.2").srpVerify({ ...proof.proof, deviceName: "multi-instance e2e" });
    assert.ok(!("mfaRequired" in r));
    assert.equal(r.M2, proof.expectedM2, "server proof from the other process");
    assert.equal(r.user.email, creds.email);
    // the session works on both
    for (const base of [A, B]) assert.ok((await client(base, "10.88.0.2", r.token).sync()).vaults.length >= 1);
  }
});

await step("a handshake is single use: B used it, so A refuses the same proof", async () => {
  const proof = await srpAuthenticate(client(A, "10.88.0.3"), creds);
  await client(B, "10.88.0.3").srpVerify({ ...proof.proof, deviceName: "multi-instance e2e" });
  await assert.rejects(client(A, "10.88.0.3").srpVerify({ ...proof.proof, deviceName: "multi-instance e2e" }), status(401, "bad_credentials"));
  await assert.rejects(client(B, "10.88.0.3").srpVerify({ ...proof.proof, deviceName: "multi-instance e2e" }), status(401, "bad_credentials"));
});

await step("the same proof sent to both processes at once signs in exactly once", async () => {
  for (let i = 0; i < 5; i++) {
    const proof = await srpAuthenticate(client(A, "10.88.0.4"), creds);
    const results = await Promise.allSettled([A, B].map((base) => client(base, "10.88.0.4").srpVerify({ ...proof.proof, deviceName: "race" })));
    assert.equal(results.filter((r) => r.status === "fulfilled").length, 1, JSON.stringify(results.map((r) => r.status)));
  }
});

await step("rate limits count requests to both processes", async () => {
  // srp/start allows 60 a minute per address: 30 to each process, then both refuse
  const ip = "10.88.0.5";
  for (let i = 0; i < 30; i++) for (const base of [A, B]) await client(base, ip).srpStart(creds.email);
  for (const base of [A, B]) await assert.rejects(client(base, ip).srpStart(creds.email), status(429, "rate_limited"));
});

await step("items written through both processes at once all arrive, each version exactly once", async () => {
  const items = Array.from({ length: 24 }, (_, i) => ({ ...newItem("LOGIN", vaultId), title: `item ${i}` }));
  await Promise.all(
    items.map(async (it, i) => {
      const e = await encryptItem(vaultKey, it);
      await client(i % 2 ? A : B, "10.88.0.6", tokenA).putItem(it.id, { vaultId, ...e, baseVersion: 0, fileIds: [] });
    }),
  );
  // the same item saved through both at once: one wins, the other gets a conflict
  const it = items[0];
  const e = await encryptItem(vaultKey, { ...it, title: "edited" });
  const results = await Promise.allSettled([A, B].map((base) => client(base, "10.88.0.6", tokenA).putItem(it.id, { vaultId, ...e, baseVersion: 1, fileIds: [] })));
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1, "one save of version 1 wins");
  for (const base of [A, B]) {
    const api = client(base, "10.88.0.6", tokenA);
    const r = await api.sync();
    const ring = new KeyRing((await login(client(base, "10.88.0.6"), creds, "check")).keys);
    const { items: got } = await applySync(ring, r, {}, true);
    const mine = Object.values(got).filter((x) => x.vaultId === vaultId);
    assert.equal(mine.length, items.length, `all items through ${base}`);
    assert.equal(mine.find((x) => x.id === it.id)!.version, 2);
  }
});

await step("a two-factor code sent to both processes at once is accepted once", async () => {
  const api = client(A, "10.88.0.7", tokenA);
  const { uri } = await api.mfaSetup();
  const otp = parseOtp(uri)!;
  await client(B, "10.88.0.7", tokenA).mfaEnable((await totp(otp)).code);
  // the next 30-second step, so the code isn't the one just used to turn it on
  const later = Date.now() + 30_000;
  const pending = (await login(client(B, "10.88.0.7"), creds, "mfa").catch((e) => e)) as MfaRequiredError;
  assert.ok(pending instanceof MfaRequiredError);
  const code = (await totp(otp, later)).code;
  const results = await Promise.allSettled([A, B].map((base) => client(base, "10.88.0.7").mfaVerify({ mfaToken: pending.mfaToken, code })));
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1, JSON.stringify(results.map((r) => (r.status === "rejected" ? String(r.reason) : "ok"))));
});

await step("background jobs: each is claimed by one process at a time (job_runs)", async () => {
  const jobs = testDb(DATA).all<{ name: string; holder: string; started_at: number }>("SELECT name, holder, started_at FROM job_runs ORDER BY name");
  assert.deepEqual(
    jobs.map((j) => j.name),
    ["garbage-collection", "recovery-reminders"],
  );
  for (const j of jobs) assert.ok(j.holder && j.started_at > 0);
  // nothing left in memory: handshakes are rows, removed as they are used
  const open = testDb(DATA).get<{ n: number }>("SELECT COUNT(*) n FROM srp_handshakes WHERE expires_at > ?", Date.now())!.n;
  assert.ok(open > 0, "handshakes of the rate-limit test are stored (unused)");
});

console.log(`\n${passed} multi-instance checks passed`);
