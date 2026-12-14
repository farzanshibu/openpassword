/**
 * Load test with a large vault, using the real client crypto and protocol from @openpassword/core:
 * creates an account with N items (default 10,000) through the API, then measures full sync, delta sync,
 * unlock (SRP sign-in + key derivation) and decrypting everything in Node, plus server response times.
 *
 *   node --experimental-strip-types --no-warnings scripts/load-test.ts <base url> [options]
 *   npm run load-test -- http://localhost:3470 --data-dir /path/to/data
 *
 * Options:
 *   --items <n>         items to create (default 10000)
 *   --concurrency <n>   parallel uploads (default 8)
 *   --data-dir <dir>    the server's data directory, to read the sign-up code from outbox/ when the server
 *                       has no SMTP_URL (not needed with SIGNUP_EMAIL_VERIFICATION=false)
 *   --json <file>       also write the results as JSON
 *
 * Use a throwaway server: it creates an account and lots of data. Sign-in endpoints are rate limited per IP
 * (60 SRP starts / 30 verifies a minute), which this stays well below.
 */
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import {
  ApiClient,
  KeyRing,
  applySync,
  createAccountMaterial,
  encryptItem,
  generateSecretKey,
  login,
  newItem,
  newVaultRecord,
  type Item,
} from "../packages/core/src/index.ts";

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    items: { type: "string", default: "10000" },
    concurrency: { type: "string", default: "8" },
    "data-dir": { type: "string" },
    json: { type: "string" },
  },
});
const BASE = (positionals[0] ?? "http://localhost:3000").replace(/\/$/, "");
const N = Number(values.items);
const CONCURRENCY = Number(values.concurrency);
const DATA = values["data-dir"];

const now = () => performance.now();
const ms = (t: number) => Math.round(t * 10) / 10;
function stats(samples: number[]) {
  const s = [...samples].sort((a, b) => a - b);
  const q = (p: number) => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  return { n: s.length, min: ms(s[0]), p50: ms(q(0.5)), p95: ms(q(0.95)), p99: ms(q(0.99)), max: ms(s[s.length - 1]), mean: ms(s.reduce((a, b) => a + b, 0) / s.length) };
}
async function timed<T>(fn: () => Promise<T>): Promise<[T, number]> {
  const t = now();
  const r = await fn();
  return [r, now() - t];
}
const results: Record<string, unknown> = { base: BASE, items: N, concurrency: CONCURRENCY, node: process.version, at: new Date().toISOString() };
const say = (s: string) => console.log(s);

/** fetch that records latency per endpoint (path without ids or query) for the ApiClient. */
const latencies = new Map<string, number[]>();
const timedFetch: typeof fetch = async (input, init) => {
  const url = new URL(String(input));
  const key = `${init?.method ?? "GET"} ${url.pathname.replace(/\/[a-z0-9]{20,}(?=\/|$)/g, "/:id")}${url.searchParams.has("since") ? "?since" : ""}`;
  const t = now();
  const res = await fetch(input, init);
  const body = await res.arrayBuffer(); // the whole response, not just the headers
  (latencies.get(key) ?? latencies.set(key, []).get(key)!).push(now() - t);
  return new Response(body, { status: res.status, statusText: res.statusText, headers: res.headers });
};

function signupCode(email: string): string {
  if (!DATA) throw new Error("The server wants an email code: pass --data-dir (server without SMTP_URL) or run it with SIGNUP_EMAIL_VERIFICATION=false");
  const dir = path.join(DATA, "outbox");
  const files = fs.readdirSync(dir).filter((f) => f.includes(email.replace(/[^a-z0-9@.]/gi, "_"))).sort();
  const code = files.length ? fs.readFileSync(path.join(dir, files[files.length - 1]), "utf8").match(/^\d{6}$/m)?.[0] : undefined;
  if (!code) throw new Error(`No sign-up code for ${email} in ${dir}`);
  return code;
}

const WORDS = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar papa quebec romeo sierra tango".split(" ");
const pick = (i: number, k: number) => WORDS[(i * 7 + k * 13) % WORDS.length];
function makeItem(i: number, vaultId: string): Item {
  const it = newItem("LOGIN", vaultId);
  it.title = `${pick(i, 1)} ${pick(i, 2)} ${i}`;
  for (const f of it.sections.flatMap((s) => s.fields)) {
    if (f.purpose === "USERNAME") f.value = `user${i}@${pick(i, 3)}.example.com`;
    if (f.purpose === "PASSWORD") f.value = `${pick(i, 4)}-${pick(i, 5)}-${(i * 2654435761) % 1e9}-${pick(i, 6)}`;
  }
  if (it.websites[0]) it.websites[0].url = `https://${pick(i, 7)}${i % 500}.example.com/login`;
  it.tags = i % 3 ? [pick(i, 8)] : [];
  it.notes = i % 10 === 0 ? `Notes for item ${i}. `.repeat(20) : "";
  it.favorite = i % 50 === 0;
  return it;
}

// ───────────────────────────── 1. account ─────────────────────────────
const email = `load-${Date.now().toString(36)}@example.com`;
const password = "load test account passphrase 42";
const secretKey = generateSecretKey();
const api = new ApiClient({ baseUrl: BASE, fetch: timedFetch });
say(`OpenPassword load test against ${BASE}: ${N} items, ${CONCURRENCY} parallel uploads`);
const cfg = await api.signupConfig();
let emailToken: string | undefined;
if (cfg.emailVerification) {
  const { verificationId } = await api.signupEmail(email);
  emailToken = (await api.signupEmailVerify(verificationId, signupCode(email))).emailToken;
}
const [m, tMaterial] = await timed(() => createAccountMaterial(email, password, secretKey));
const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
const session = await api.signup({
  account: { name: "Load test", type: "individual" },
  user: { name: "Load Test", email },
  salt: m.salt,
  iterations: m.iterations,
  verifier: m.verifier,
  keyset: m.keyset,
  vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
  deviceName: "load-test",
  emailToken,
});
api.token = session.token;
const vaultId = personal.record.id;
say(`• account ${email} created (key derivation for sign-up: ${ms(tMaterial)} ms)`);

// ───────────────────────────── 2. items ─────────────────────────────
let encryptMs = 0;
const items: Item[] = [];
const tCreate = now();
let next = 0;
let done = 0;
async function uploader() {
  for (;;) {
    const i = next++;
    if (i >= N) return;
    const it = makeItem(i, vaultId);
    const t = now();
    const enc = await encryptItem(personal.key, it);
    encryptMs += now() - t;
    const rec = await api.putItem(it.id, { vaultId, ...enc, baseVersion: 0 });
    it.version = rec.version;
    items[i] = it;
    if (++done % 1000 === 0) process.stdout.write(`  ${done} items…\r`);
  }
}
await Promise.all(Array.from({ length: CONCURRENCY }, uploader));
const createSecs = (now() - tCreate) / 1000;
results.create = { seconds: Math.round(createSecs * 10) / 10, itemsPerSecond: Math.round(N / createSecs), encryptMsTotal: ms(encryptMs), put: stats(latencies.get("PUT /api/items/:id")!) };
say(`• created ${N} items in ${createSecs.toFixed(1)} s (${Math.round(N / createSecs)}/s; client encryption ${ms(encryptMs)} ms in total)`);

// ───────────────────────────── 3. sync ─────────────────────────────
const RUNS = 5;
const full: number[] = [];
let fullBytes = 0;
let fullCount = 0;
let serverTime = 0;
for (let i = 0; i < RUNS; i++) {
  const t = now();
  const res = await fetch(`${BASE}/api/sync`, { headers: { authorization: `Bearer ${api.token}` } });
  const text = await res.text();
  const r = JSON.parse(text);
  full.push(now() - t);
  fullBytes = text.length;
  fullCount = r.items.length;
  serverTime = r.serverTime;
}
results.fullSync = { items: fullCount, bytes: fullBytes, ...stats(full) };
say(`• full sync: ${fullCount} items, ${(fullBytes / 1024 / 1024).toFixed(1)} MB, p50 ${stats(full).p50} ms (fetch + JSON parse, ${RUNS} runs)`);

// change 25 items, then delta sync
for (const it of items.slice(0, 25)) {
  it.title += " (edited)";
  const rec = await api.putItem(it.id, { vaultId, ...(await encryptItem(personal.key, it)), baseVersion: it.version });
  it.version = rec.version;
}
const delta: number[] = [];
let deltaCount = 0;
for (let i = 0; i < RUNS; i++) {
  const [r, t] = await timed(() => api.sync(serverTime));
  delta.push(t);
  deltaCount = r.items.length;
}
const [emptyDelta, tEmpty] = await timed(() => api.sync(Date.now() + 1000));
results.deltaSync = { changedItems: deltaCount, ...stats(delta), emptyMs: ms(tEmpty), emptyItems: emptyDelta.items.length };
say(`• delta sync: ${deltaCount} changed items p50 ${stats(delta).p50} ms; nothing changed ${ms(tEmpty)} ms`);

// ───────────────────────────── 4. unlock + decrypt (a fresh device) ─────────────────────────────
const device = new ApiClient({ baseUrl: BASE, fetch: timedFetch });
const [lr, tLogin] = await timed(() => login(device, { email, secretKey, password }, "load-test unlock"));
if (!("keys" in lr) || !lr.keys) throw new Error("sign-in needs two-factor; use a fresh account");
const [syncRes, tFetch] = await timed(() => device.sync());
const ring = new KeyRing(lr.keys);
const [state, tDecrypt] = await timed(() => applySync(ring, syncRes, {}, true));
const decrypted = Object.keys(state.items).length;
if (decrypted !== N) throw new Error(`decrypted ${decrypted} items, expected ${N}`);
results.unlock = { signInMs: ms(tLogin), syncFetchMs: ms(tFetch), decryptMs: ms(tDecrypt), items: decrypted, totalMs: ms(tLogin + tFetch + tDecrypt) };
say(`• unlock on a new device: sign-in (SRP + PBKDF2) ${ms(tLogin)} ms, full sync ${ms(tFetch)} ms, decrypt ${decrypted} items ${ms(tDecrypt)} ms`);

// ───────────────────────────── 5. other endpoints under a big vault ─────────────────────────────
for (let i = 0; i < 20; i++) await api.me();
for (let i = 0; i < 20; i++) await api.sessions();

const endpoints: Record<string, ReturnType<typeof stats>> = {};
for (const [k, v] of [...latencies].sort()) endpoints[k] = stats(v);
results.endpoints = endpoints;
say("\nResponse times (client side, including the full response body), ms:");
say("  endpoint                                  n      p50      p95      p99      max");
for (const [k, s] of Object.entries(endpoints)) {
  say(`  ${k.padEnd(38)} ${String(s.n).padStart(6)} ${String(s.p50).padStart(8)} ${String(s.p95).padStart(8)} ${String(s.p99).padStart(8)} ${String(s.max).padStart(8)}`);
}
if (values.json) fs.writeFileSync(values.json, JSON.stringify(results, null, 2));
