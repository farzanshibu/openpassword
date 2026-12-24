/**
 * Known-answer vectors for the Go SDK, made by the TypeScript code it reimplements (packages/core, packages/sdk):
 *
 *   node --experimental-strip-types --no-warnings integrations/go/native/gen/vectors.ts > integrations/go/native/testdata/vectors.json
 *
 * Randomness is replaced, where a vector needs it, by a seeded stream patched into WebCrypto's getRandomValues; each
 * vector lists the random bytes the TypeScript code asked for ("rng"), so the Go test can feed it the same.
 */
import { execFileSync } from "node:child_process";
import { createHash as sha, generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as core from "../../../../packages/core/src/index.ts";
import { kemWrap, publicKeyHandle, xwingDecapsulate, xwingEncapsulate, xwingPublicKey } from "../../../../packages/core/src/kem.ts";
import { parseCategory } from "../../../../packages/sdk/src/categories.ts";
import { OpenPasswordError } from "../../../../packages/sdk/src/errors.ts";
import { applyAssignments, templateAssignments, type Assignment, type TemplateField } from "../../../../packages/sdk/src/item-input.ts";
import { findItem, findVault, type Data } from "../../../../packages/sdk/src/lookup.ts";
import { parseRef, resolveRef } from "../../../../packages/sdk/src/refs.ts";

const hex = (b: Uint8Array | ArrayBuffer) => Buffer.from(b instanceof ArrayBuffer ? new Uint8Array(b) : b).toString("hex");
const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));

// ───────────────────────────── a seeded RNG inside WebCrypto ─────────────────────────────

const realRandom = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
let stream: { seed: string; n: number; calls: string[] } | null = null;
globalThis.crypto.getRandomValues = (<T extends ArrayBufferView | null>(a: T): T => {
  if (!stream || !a) return realRandom(a as never) as T;
  const out = new Uint8Array(a.buffer, a.byteOffset, a.byteLength);
  for (let off = 0; off < out.length; off += 32) {
    const block = sha("sha256").update(`${stream.seed}/${stream.n++}`).digest();
    out.set(block.subarray(0, Math.min(32, out.length - off)), off);
  }
  stream.calls.push(hex(out));
  return a;
}) as typeof globalThis.crypto.getRandomValues;

async function seeded<T>(seed: string, fn: () => Promise<T> | T): Promise<{ result: T; rng: string[] }> {
  stream = { seed, n: 0, calls: [] };
  try {
    const result = await fn();
    return { result, rng: stream.calls };
  } finally {
    stream = null;
  }
}

const errCode = (e: unknown) => (e instanceof OpenPasswordError ? e.code : `throw:${(e as Error)?.message}`);

// ───────────────────────────── strings ─────────────────────────────

function pick<T>(list: T[], r: () => number) {
  return list[Math.floor(r() * list.length)];
}
let lcg = 42;
const rand = () => ((lcg = (lcg * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);
const pool = [
  ..."aAeEoOsS σΣςİIıi0129 -_.\t\n",
  " ", "　", "﻿", " ", "\u0085", "​",
  "é", "é", "́", "̣", "̂", "ͅ", "̴", "ְ", "ֱ", "ཱ", "ི", "〪", "゙",
  "ﬁ", "ﬃ", "Ⅻ", "½", "²", "ℌ", "Å", "Ω", "ǅ", "ẛ", "ᾳ", "ﾊﾟ", "ｶ", "㌀", "가", "각", "힣", "ᄀ", "ᅡ", "ᆨ",
  "𝔄", "🙂", "\u{1d15e}", "\u{1d160}", "ß", "ŉ", "ǰ", "ΐ", "Ꭰ", "ꭰ", "\u{10400}", "\u{1e900}", "Ǆ", "ǈ",
];
const strings: string[] = ["", "plain ascii", "  café  ", "café", "Ａｂｃ", "ΑΣ", "ΑΣ.", "σΣ", "ΑΣΑ", "Σ", "ΑΣ'Σ", "İstanbul", "x̣́̂", "각"];
for (let i = 0; i < 400; i++) {
  let s = "";
  const n = 1 + Math.floor(rand() * 10);
  for (let j = 0; j < n; j++) s += pick(pool, rand);
  strings.push(s);
}

const text = {
  nfkd: strings.map((s) => [s, s.normalize("NFKD")]),
  password: strings.map((s) => [s, core.normalizePassword(s)]),
  lower: strings.map((s) => [s, s.toLowerCase()]),
  trim: strings.map((s) => [s, s.trim()]),
  secretKey: [...strings, "k2-7kxq9p-m4trwz", "ß ﬁ ı ſ ŉ ǰ"].map((s) => [s, core.normalizeSecretKey(s)]),
  fromB64: ["", "YWJj", "YWI", "YWI=", "YWI==", "YW I=", "YWJjZ", "-_-_", "+/+/", "YQ", "YQ=", "YQ===", "Y=Q=", "\tYWJj\n"].map((s) => {
    try {
      return [s, hex(core.fromB64(s))];
    } catch {
      return [s, null];
    }
  }),
};

// ───────────────────────────── primitives ─────────────────────────────

const aes = [];
for (const [i, aad] of [undefined, "", "OPW-SYM-KEY", "vault:ü", "item-id-123"].entries()) {
  const key = core.randomBytes(32);
  const pt = core.utf8(`plaintext ${i} ✓`);
  const { result, rng } = await seeded(`aes${i}`, async () => core.encryptBytes(await core.importAesKey(key), pt, aad));
  aes.push({ key: hex(key), plaintext: hex(pt), aad: aad ?? "", rng, blob: result });
}

const xwing = [];
for (let i = 0; i < 3; i++) {
  const seed = core.randomBytes(32);
  const eseed = core.randomBytes(64);
  const pk = xwingPublicKey(seed);
  const { cipherText, sharedSecret } = xwingEncapsulate(pk, eseed);
  if (hex(xwingDecapsulate(cipherText, seed)) !== hex(sharedSecret)) throw new Error("x-wing round trip");
  xwing.push({ seed: hex(seed), publicKey: core.toB64(pk), eseed: hex(eseed), cipherText: core.toB64(cipherText), sharedSecret: hex(sharedSecret) });
}

const wraps = [];
for (const [i, purpose] of (["key", "account-key", "key"] as const).entries()) {
  const seed = core.randomBytes(32);
  const pub = publicKeyHandle(xwingPublicKey(seed));
  const data = core.randomBytes(32);
  const { result, rng } = await seeded(`wrap${i}`, () => kemWrap(data, pub, purpose));
  // X-Wing's 64 bytes (ML-KEM coins ‖ X25519 ephemeral secret), the AES-GCM nonce; noble also draws 16-byte
  // blinding values for its scalar multiplications, which don't change any output
  const used = rng.filter((r) => r.length !== 32);
  if (used.length !== 2 || used[0].length !== 128 || used[1].length !== 24) throw new Error("kemWrap used randomness differently: " + rng.map((r) => r.length / 2));
  wraps.push({ seed: hex(seed), purpose, data: hex(data), eseed: used[0], iv: used[1], wrapped: result });
}

const kdf = [];
for (const v of [
  { password: "correct horse battery staple", email: "alice@example.com", iterations: 1000 },
  { password: "  café ﬁ Ⅻ  ", email: "  Bob.Smith@EXAMPLE.org ", iterations: 2000 },
  { password: "café ﬁ XII", email: "bob.smith@example.org", iterations: 2000 },
  { password: "ΑΣ σΣ İ", email: "ΣΑΣ@example.com", iterations: 1500 },
  { password: "default iterations", email: "carol@example.com", iterations: core.KDF_ITERATIONS },
]) {
  const secretKey = core.generateSecretKey();
  const sk = v.iterations === 2000 ? secretKey.toLowerCase().replace(/-/g, " ") : secretKey;
  const salt = core.newSalt();
  const d = await core.deriveKeys(v.password, sk, v.email, salt, v.iterations);
  const { keyset, unlocked } = await core.createKeyset(d.encKey);
  kdf.push({ ...v, secretKey: sk, salt, authKey: d.authKey, verifier: core.srpVerifier(d.authKey), keyset, symKey: hex(await core.exportAesKey(unlocked.symKey)) });
}

const srp = [];
for (let i = 0; i < 3; i++) {
  const authKey = core.toB64(core.randomBytes(32));
  const verifier = core.srpVerifier(authKey);
  const h = await core.srpServerStart(verifier);
  const { result, rng } = await seeded(`srp${i}`, () => core.srpClientProof(authKey, h.B));
  const ok = await core.srpServerVerify(verifier, h, result.A, result.M1);
  if (!ok || ok.M2 !== result.M2) throw new Error("srp");
  srp.push({ authKey, verifier, B: h.B, a: rng[0], A: result.A, M1: result.M1, M2: result.M2, K: result.K });
}

const totp = [];
const totpAt = 1_765_432_109_876;
for (const input of [
  "JBSWY3DPEHPK3PXP",
  "jbsw y3dp-ehpk 3pxp",
  "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
  "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60",
  "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=sha-512&digits=7",
  "otpauth://TOTP/a%20b?secret=jbswy3dpehpk3pxp&digits=abc&period=0",
  "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP",
  "otpauth://totp/x?issuer=nothing",
  "otpauth://totp/100%?secret=JBSWY3DPEHPK3PXP",
  "steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
  "otpauth://totp/Steam:gabe?secret=JBSWY3DPEHPK3PXP",
  "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam",
  "steam://otpauth://totp/x",
  "not base32!",
  "ABC",
  "",
]) {
  const p = core.parseOtp(input);
  totp.push({ input, at: totpAt, code: p ? (await core.totp(p, totpAt)).code : null, remaining: p ? (await core.totp(p, totpAt)).remaining : null });
}

// ───────────────────────────── SSH keys ─────────────────────────────

const sshKeys: { text: string; publicKey: string | null; fingerprint: string | null; keyType: string | null; encrypted: boolean; openssh: string | null; pkcs8: string | null }[] = [];
const sshTexts = [(await core.generateEd25519("ci@example")).privateKey, "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n", "not a key"];
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "opw-vectors-"));
try {
  for (const [t, bits] of [["rsa", "1024"], ["ecdsa", "256"]]) {
    const f = path.join(tmp, t);
    execFileSync("ssh-keygen", ["-q", "-t", t, "-b", bits, "-N", "", "-C", "kat", "-f", f]);
    sshTexts.push(fs.readFileSync(f, "utf8"));
  }
} catch {
  /* no ssh-keygen: ed25519 only */
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
// PEM keys as OpenSSL writes them, and one of each with a passphrase
const pairs = [generateKeyPairSync("ed25519"), generateKeyPairSync("rsa", { modulusLength: 2048 }), ...["P-256", "P-384", "P-521", "P-224"].map((namedCurve) => generateKeyPairSync("ec", { namedCurve }))];
for (const { privateKey: k } of pairs) sshTexts.push(String(k.export({ type: "pkcs8", format: "pem" })));
sshTexts.push(String(pairs[1].privateKey.export({ type: "pkcs1", format: "pem" })), String(pairs[2].privateKey.export({ type: "sec1", format: "pem" })));
sshTexts.push(String(pairs[0].privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "x" })));
const inFormat = (text: string, format: core.SshKeyFormat) => core.convertSshKey(text, format).catch(() => null);
for (const text of sshTexts) {
  const info = await core.inspectSshKey(text);
  sshKeys.push({ text, publicKey: info?.publicKey ?? null, fingerprint: info?.fingerprint ?? null, keyType: info?.keyType ?? null, encrypted: !!info?.encrypted, openssh: await inFormat(text, "openssh"), pkcs8: await inFormat(text, "pkcs8") });
}

// ───────────────────────────── a whole account ─────────────────────────────

const FIXED_NOW = 1_765_500_000_000;
const realNow = Date.now;
Date.now = () => FIXED_NOW;

const email = "  Native.Go+KAT@Example.COM ";
const password = "  corréct horse ﬁ battery Ⅻ  ";
const secretKey = core.generateSecretKey();
const salt = core.newSalt();
const iterations = 5000;
const derived = await core.deriveKeys(password, secretKey.toLowerCase(), email.trim().toLowerCase(), salt, iterations);
const { keyset, unlocked } = await core.createKeyset(derived.encKey);
const userId = "user-kat";

type VaultRec = core.VaultRecord;
const vaultRecords: VaultRec[] = [];
const vaultKeys = new Map<string, CryptoKey>();
async function addVault(name: string, type: core.VaultType, perms: { permission: core.VaultPermission; permissions?: number }, to: CryptoKey = unlocked.publicKey, via?: VaultRec["via"]) {
  const { key, record } = await core.newVaultRecord({ name, description: `${name} vault`, icon: "vault", color: "#4f7cff" }, type, to);
  const rec: VaultRec = { id: record.id, type, encAttrs: record.encAttrs, encVaultKey: record.encVaultKey, ...perms, memberCount: 2, createdAt: 1_700_000_000_000, updatedAt: 1_700_000_000_001, travelSafe: type === "personal", recoveryWrapped: false };
  if (perms.permissions === undefined) delete rec.permissions;
  if (via) rec.via = via;
  vaultRecords.push(rec);
  vaultKeys.set(rec.id, key);
  return rec.id;
}
const personal = await addVault("Personal", "personal", { permission: "manage", permissions: core.ALL_PERMISSIONS });
const eng = await addVault("Eng", "shared", { permission: "edit", permissions: core.presetMask("edit") });
const fillOnly = await addVault("Fill Only", "shared", { permission: "view", permissions: core.PERM.VIEW_ITEMS });
const legacy = await addVault("Legacy", "shared", { permission: "view" });
await addVault("Legacy Edit", "shared", { permission: "edit" });
await addVault("Legacy Manage", "shared", { permission: "manage" });
const groupId = "group-kat";
const group = await core.createSharedKeypair(core.groupAad(groupId));
const viaGroup = { groupId, encGroupKey: await core.wrapVaultKey(group.holderKey, unlocked.publicKey), groupEncPrivateKey: group.encPrivateKey };
const groupVault = await addVault("Group Vault", "shared", { permission: "manage", permissions: core.presetMask("manage") }, group.publicKey, viaGroup);
const dup1 = await addVault("Dup", "shared", { permission: "edit", permissions: core.presetMask("edit") });
await addVault("dup", "shared", { permission: "edit", permissions: core.presetMask("edit") });
const stranger = (await core.createKeyset(await core.generateAesKey())).unlocked;
const strangerVault = await addVault("Stranger", "shared", { permission: "edit", permissions: core.presetMask("edit") }, stranger.publicKey);

const itemRecords: core.ItemRecord[] = [];
const files: Record<string, string> = {};
const ids: Record<string, string> = {};
let version = 1;

async function addItem(key: string, vaultId: string, category: core.CategoryId, edit: (it: core.Item) => void | Promise<void>, recState?: core.ItemState) {
  const it = core.newItem(category, vaultId, userId);
  it.createdAt = 1_760_000_000_000 + version;
  it.updatedAt = it.createdAt + 1;
  await edit(it);
  const vk = vaultKeys.get(vaultId)!;
  const enc = await core.encryptItem(vk, it);
  itemRecords.push({ id: it.id, vaultId, enc: enc.enc, state: recState ?? enc.state, version: version++, updatedAt: 1_765_000_000_000 + version, deleted: false });
  ids[key] = it.id;
  return it;
}
const set = (it: core.Item, label: string, value: string) => {
  const f = core.fieldByLabel(it, label);
  if (!f) throw new Error(`no field ${label}`);
  f.value = value;
};

await addItem("github", personal, "LOGIN", (it) => {
  it.title = "GitHub";
  set(it, "username", "octocat");
  set(it, "password", "gh-pass-123");
  it.websites[0].url = "https://www.github.com/login";
  it.sections[0].fields.push({ id: core.newId(), type: "otp", label: "one-time password", value: "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub" });
  it.tags = ["dev", "dev/code"];
  it.favorite = true;
});
await addItem("database", eng, "DATABASE", (it) => {
  it.title = "Database";
  set(it, "server", "db.internal");
  set(it, "port", "5432");
  set(it, "username", "app");
  set(it, "password", "db-pass-e2e");
  set(it, "type", "PostgreSQL");
  it.sections.push({ id: core.newId(), title: "Replica", fields: [{ id: core.newId(), type: "text", label: "port", value: "5433" }, { id: core.newId(), type: "concealed", label: "Password", value: "replica-pass" }] });
});
for (const n of [1, 2]) await addItem(`twin${n}`, eng, "LOGIN", (it) => {
  it.title = "Twin";
  set(it, "password", `twin-${n}`);
});
await addItem("old", eng, "LOGIN", (it) => {
  it.title = "Old";
  set(it, "password", "old-pass");
  it.archivedAt = 1_764_000_000_000;
});
await addItem("gone", eng, "LOGIN", (it) => {
  it.title = "Gone";
  set(it, "password", "gone-pass");
  it.trashedAt = 1_764_000_000_000;
});
await addItem("serverState", eng, "LOGIN", (it) => {
  it.title = "Server Says Archived";
}, "archived");
await addItem("deploy", fillOnly, "API_CREDENTIAL", (it) => {
  it.title = "Deploy";
  set(it, "username", "deployer");
  set(it, "credential", "fill-only-secret");
});
await addItem("legacyNote", legacy, "SECURE_NOTE", (it) => {
  it.title = "Legacy Note";
  it.notes = "line one\nline two";
});
await addItem("groupSecret", groupVault, "PASSWORD", (it) => {
  it.title = "Group Secret";
  set(it, "password", "group-pass");
});
await addItem("sshKey", personal, "SSH_KEY", (it) => {
  it.title = "Deploy Key";
  set(it, "private key", sshTexts[0]);
});
await addItem("card", personal, "CREDIT_CARD", (it) => {
  it.title = "Card";
  set(it, "number", "4111 1111 1111 1111");
  set(it, "cardholder name", "A. Person");
});
await addItem("identity", personal, "IDENTITY", (it) => {
  it.title = "Me";
  set(it, "first name", "Ada");
  set(it, "last name", "Lovelace");
  core.fieldByLabel(it, "address")!.address = { street: "1 Main St", city: "Springfield", state: "", zip: "12345", country: "US" };
});
await addItem("social", personal, "LOGIN", (it) => {
  it.title = "Social";
  it.sections[0].fields.push(core.signInWithField("google", "me@gmail.com"));
  it.sections[0].fields.push({ id: core.newId(), type: "reference", label: "related item", value: "GitHub", ref: ids.github, related: true });
});
const contract = core.utf8("﻿hello\nworld ü");
const blob = new Uint8Array([0, 1, 255, 254, 0xe2, 0x82]);
await addItem("contract", personal, "DOCUMENT", async (it) => {
  it.title = "Contract";
  const vk = vaultKeys.get(personal)!;
  const doc = it.sections[0].fields[0];
  doc.file = { fileId: "file-kat-contract", name: "contract.txt", size: contract.length, mime: "text/plain", sha256: await core.fileDigest(contract) };
  doc.value = "contract.txt";
  files["file-kat-contract"] = core.toB64(await core.encryptFile(vk, contract));
  it.sections[0].fields.push({ id: core.newId(), type: "file", label: "blob", value: "blob.bin", file: { fileId: "file-kat-blob", name: "blob.bin", size: blob.length, mime: "application/octet-stream", sha256: await core.fileDigest(blob) } });
  files["file-kat-blob"] = core.toB64(await core.encryptFile(vk, blob));
  it.sections[0].fields.push({ id: core.newId(), type: "file", label: "tampered", value: "t.bin", file: { fileId: "file-kat-blob", name: "t.bin", size: 1, mime: "application/octet-stream", sha256: await core.fileDigest(core.utf8("other")) } });
});
await addItem("future", personal, "LOGIN", (it) => {
  it.title = "Passkey Site";
  set(it, "username", "pk-user");
  const pw = core.fieldByLabel(it, "password")!;
  pw.value = "recipe-pass";
  pw.recipe = { mode: "random", length: 24, digits: true, symbols: true, words: 5, separator: "hyphen", capitalize: true, fullWords: true };
  it.sections[0].fields.push({ id: core.newId(), type: "passkey", label: "passkey", value: "", passkey: { credentialId: "Y3JlZA", rpId: "example.com", rpName: "Example", userHandle: "dXNlcg", userName: "pk-user", userDisplayName: "PK", privateKeyJwk: { kty: "EC", crv: "P-256", d: "secret-d" }, publicKeyCose: "cose", signCount: 3, createdAt: 1 } });
  it.websites[0].url = "https://example.com";
  (it.websites[0] as unknown as Record<string, unknown>)["x-future"] = { nested: [1, 2.5, "x"] };
  (it.sections[0] as unknown as Record<string, unknown>).collapsed = true;
  it.ignoredAlerts = ["weak"];
  it.lastUsedAt = 1_765_000_000_123;
  it.shares = [{ id: "share-1", createdAt: 1, expiresAt: 2, oneTime: false, key: "k", emails: [], v: 2 }];
  it.history = [{ savedAt: 1_759_000_000_000, savedBy: userId, snapshot: { ...core.itemPayload({ ...it, history: [] }), history: undefined } as never }];
  (it as unknown as Record<string, unknown>)["futureTopLevel"] = { a: true };
});
await addItem("production", eng, "ENVIRONMENT", (it) => {
  const e = core.setEnvironmentVariables(it, [
    { name: "API_KEY", value: "sk_live_kat" },
    { name: "LOG_LEVEL", value: "info", secret: false },
    { name: "MULTI", value: "a\nb\n" },
  ]);
  Object.assign(it, e, { title: "Production", notes: "env notes" });
});
await addItem("sharedPersonal", personal, "LOGIN", (it) => {
  it.title = "Shared Title";
  set(it, "password", "personal-shared");
});
await addItem("sharedEng", eng, "LOGIN", (it) => {
  it.title = "Shared Title";
  set(it, "password", "eng-shared");
});
await addItem("hostOnly", eng, "LOGIN", (it) => {
  it.title = "Host Only";
  it.websites[0].url = "https://www.Example.ORG/path";
  set(it, "password", "host-pass");
});
await addItem("inDup", dup1, "SECURE_NOTE", (it) => {
  it.title = "In Dup";
  it.notes = "dup note";
});
await addItem("inStranger", strangerVault, "SECURE_NOTE", (it) => {
  it.title = "Hidden";
});
await addItem("corrupt", eng, "SECURE_NOTE", (it) => {
  it.title = "Corrupt";
});
{
  const rec = itemRecords[itemRecords.length - 1];
  const ct = core.fromB64(rec.enc.ct);
  ct[0] ^= 1;
  rec.enc = { ...rec.enc, ct: core.toB64(ct) };
}
itemRecords.push({ id: "tombstone-kat", vaultId: eng, enc: { iv: "", ct: "" }, state: "active", version: 99, updatedAt: 1, deleted: true });

const sync: core.SyncResponse = { serverTime: 1_765_000_000_999, vaults: vaultRecords, items: itemRecords, travelMode: false, recoveryPublicKey: null };
const ring = new core.KeyRing(unlocked);
const warn = console.warn;
console.warn = () => {};
const state = await core.applySync(ring, sync, {}, true);
console.warn = warn;
const data: Data = { vaults: state.vaults, items: state.items };

const readFile = async (item: core.Item, field: core.Field) => core.decryptFile(ring.vaultKeys.get(item.vaultId)!, core.fromB64(files[field.file!.fileId]), field.file!);
const refs = [];
for (const r of [
  "opw://Personal/GitHub/password",
  "opw://personal/github/USERNAME",
  "opw://Personal/github.com/password",
  "opw://Personal/GitHub/one-time password?attribute=otp",
  "opw://Personal/GitHub/one-time password?attribute=TOTP",
  "opw://Personal/GitHub/password?attribute=type",
  "opw://Personal/GitHub/password?attribute=label",
  "opw://Personal/GitHub/username?attribute=otp",
  "opw://Personal/GitHub/notesPlain",
  "opw://Personal/GitHub/title",
  "opw://Personal/GitHub/website",
  "opw://Personal/GitHub/URL?attribute=label",
  "opw://Personal/GitHub/nope",
  "opw://Personal/GitHub/nope/password",
  "opw://Eng/Database/password",
  "opw://Eng/Database/port",
  "opw://Eng/Database/Replica/port",
  "opw://Eng/Database/replica/password",
  "opw://Eng/Database/server?attribute=id",
  "opw://Eng/Twin/password",
  "opw://Eng/Old/password",
  "opw://Eng/Gone/password",
  `opw://Eng/${ids.gone}/password`,
  "opw://Eng/Server Says Archived/title",
  "opw://Fill Only/Deploy/credential",
  "opw://Fill Only/Deploy/credential?attribute=type",
  "opw://Fill Only/Deploy/username",
  "opw://Legacy/Legacy Note/notes",
  "opw://Group Vault/Group Secret/password",
  "opw://Personal/Deploy Key/private key?attribute=public-key",
  "opw://Personal/Deploy Key/private key?attribute=fingerprint",
  "opw://Personal/Deploy Key/private key?ssh-format=openssh",
  "opw://Personal/Deploy Key/private key?ssh-format=PKCS8",
  "opw://Personal/Deploy Key/private key?attribute=value&ssh-format=pkcs8",
  "opw://Personal/Deploy Key/private key?ssh-format=putty",
  "opw://Personal/Deploy Key/private key?ssh-format=",
  "opw://Personal/Deploy Key/private key?attribute=type&ssh-format=pkcs8",
  "opw://Personal/GitHub/password?ssh-format=pkcs8",
  "opw://Personal/Card/number",
  "opw://Personal/Card/number?attribute=public-key",
  "opw://Personal/Me/address",
  "opw://Personal/Me/Address/address",
  "opw://Personal/Social/sign in with",
  "opw://Personal/Social/related item",
  "opw://Personal/Contract/document",
  "opw://Personal/Contract/blob",
  "opw://Personal/Contract/tampered",
  "opw://Personal/Passkey Site/passkey",
  "opw://Personal/Passkey Site/passkey?attribute=type",
  "opw://Eng/Production/API_KEY",
  "opw://Shared Title/x/y",
  "opw://Personal/Shared Title/password",
  "opw://Eng/Shared Title/password",
  "opw://Eng/example.org/password",
  "opw://Eng/EXAMPLE.ORG/password",
  "opw://Dup/In Dup/notes",
  `opw://${dup1}/In Dup/notes`,
  "opw://Stranger/Hidden/notes",
  "opw://Personal/GitHub",
  "opw://Personal/GitHub/a/b/c",
  "opw://Personal/ /password",
  "opw://Personal/GitHub/password?attribute=nope",
  "opw://Personal/GitHub/password?foo=1",
  "opw://Personal/Git%48ub/password",
  "opw://Personal/GitHub/pass%word",
  "opw://Personal/GitHub/pass%FFword",
  "opw://Personal/GitHub/password?attribute=VALUE&attribute=type",
  "  opw://Personal/GitHub/password  ",
  "https://Personal/GitHub/password",
]) {
  try {
    const v = (await resolveRef({ data, readFile }, parseRef(r))).value;
    refs.push({ ref: r, value: typeof v === "string" ? v : null, bytes: typeof v === "string" ? null : hex(v) });
  } catch (e) {
    refs.push({ ref: r, error: errCode(e) });
  }
}

const finds = [];
for (const q of [
  { q: "GitHub" },
  { q: "github" },
  { q: "  GITHUB " },
  { q: "github.com" },
  { q: "Twin" },
  { q: "Twin", vault: "Eng" },
  { q: "Old" },
  { q: "Old", excludeArchived: true },
  { q: "Gone" },
  { q: "Gone", includeTrashed: true },
  { q: ids.gone },
  { q: ids.gone, vault: "Personal" },
  { q: "Shared Title" },
  { q: "Shared Title", vault: "Personal" },
  { q: "example.org" },
  { q: "Hidden" },
  { q: "Corrupt" },
  { q: "nothing" },
]) {
  try {
    const vault = q.vault ? findVault(data, q.vault) : null;
    finds.push({ ...q, id: findItem(data, q.q, { vault, includeArchived: !q.excludeArchived, includeTrashed: !!q.includeTrashed }).id });
  } catch (e) {
    finds.push({ ...q, error: errCode(e) });
  }
}
const findVaults = [];
for (const q of ["Eng", "eng", " ENG ", "Dup", dup1, "Stranger", "Group Vault", "nope"]) {
  try {
    findVaults.push({ q, id: findVault(data, q).id });
  } catch (e) {
    findVaults.push({ q, error: errCode(e) });
  }
}

// a delta sync: a newer version of one item, a deletion, and a record older than the one held (ignored)
const githubRec = itemRecords.find((r) => r.id === ids.github)!;
const renamed = structuredClone(data.items[ids.github]);
renamed.title = "GitHub (renamed)";
const newer = { ...githubRec, version: 500, enc: (await core.encryptItem(vaultKeys.get(personal)!, renamed)).enc };
const dbRec = itemRecords.find((r) => r.id === ids.database)!;
const stale = { ...dbRec, version: 0, enc: (await core.encryptItem(vaultKeys.get(eng)!, { ...data.items[ids.database], title: "stale" })).enc };
const delta: core.SyncResponse = { serverTime: sync.serverTime + 1000, vaults: vaultRecords, items: [newer, stale, { ...itemRecords.find((r) => r.id === ids.twin1)!, deleted: true }], travelMode: false, recoveryPublicKey: null };
const merged = core.mergeSyncRecords(core.mergeSyncRecords(null, sync, true), delta, false);
console.warn = () => {};
const afterDelta = await core.applySync(new core.KeyRing(unlocked), { ...merged, recoveryPublicKey: null }, {}, true);
console.warn = warn;
const deltaVector = { sync: delta, titles: Object.fromEntries(Object.values(afterDelta.items).map((i) => [i.id, i.title])) };

const subtitles = Object.fromEntries(Object.values(data.items).map((i) => [i.id, core.itemSubtitle(i)]));
const payloads = Object.fromEntries(Object.values(data.items).map((i) => [i.id, core.itemPayload(i)]));
const environment = core.environmentVariables(data.items[ids.production]);

// withHistory with the clock fixed: what an edit saves
const future = data.items[ids.future];
const edited = core.withHistory(future, { ...structuredClone(future), title: "Renamed", updatedBy: userId }, userId);

// ───────────────────────────── building items (item-input.ts) ─────────────────────────────

const normalizeIds = (it: core.Item) => {
  const c = structuredClone(it);
  for (const s of c.sections) {
    if (s.id !== "main") s.id = "S";
    for (const f of s.fields) f.id = "F";
  }
  for (const w of c.websites) w.id = "W";
  return { sections: c.sections, notes: c.notes, websites: c.websites };
};
const edits = [];
const editCases: { category: core.CategoryId; fields: (TemplateField & { section?: string | null })[]; removals?: string[] }[] = [
  { category: "LOGIN", fields: [{ label: "username", value: "alice" }, { label: "password", value: "s3cret" }] },
  { category: "LOGIN", fields: [{ label: "pin", type: "password", value: "1234" }, { label: "Password", value: "x" }, { label: "note2", value: "n" }] },
  { category: "SECURE_NOTE", fields: [{ label: "Password", value: "x" }, { label: " password ", value: "y" }] },
  { category: "LOGIN", fields: [{ section: "Server", label: "port", type: "text", value: "5432" }, { section: "server", label: "host", value: "h" }] },
  { category: "LOGIN", fields: [{ label: "notesPlain", value: "the notes" }] },
  { category: "LOGIN", fields: [{ label: "NOTES", value: "the notes" }, { label: "notes", type: "delete" }] },
  { category: "LOGIN", fields: [{ label: "username", type: "email", value: " a@b.c " }] },
  { category: "LOGIN", fields: [{ label: "e", type: "email", value: "not an email" }] },
  { category: "LOGIN", fields: [{ label: "d", type: "date", value: "2024-02-30" }, { label: "d2", type: "date", value: " 2024-12-31 " }] },
  { category: "LOGIN", fields: [{ label: "d", type: "date", value: "2024-13-01" }] },
  { category: "LOGIN", fields: [{ label: "m", type: "monthYear", value: "3/27" }, { label: "m2", type: "month", value: "2024-7" }, { label: "m3", type: "monthyear", value: "12 / 2031" }] },
  { category: "LOGIN", fields: [{ label: "m", type: "monthYear", value: "March" }] },
  { category: "LOGIN", fields: [{ label: "code", type: "totp", value: " JBSWY3DPEHPK3PXP " }] },
  { category: "LOGIN", fields: [{ label: "code", type: "otp", value: "not base32!" }] },
  { category: "CREDIT_CARD", fields: [{ label: "number", value: "4111 1111-1111 1111" }, { label: "type", value: "visa" }] },
  { category: "API_CREDENTIAL", fields: [{ label: "type", value: "BEARER" }] },
  { category: "API_CREDENTIAL", fields: [{ label: "type", value: "nope" }] },
  { category: "API_CREDENTIAL", fields: [{ label: "kind", type: "menu", value: "B", options: ["a", "b"] }] },
  { category: "IDENTITY", fields: [{ section: "Address", label: "address", value: "1 Main, Town, ST, 999, US" }] },
  { category: "IDENTITY", fields: [{ label: "address", address: { city: "Paris" } }] },
  { category: "IDENTITY", fields: [{ label: "address", value: "a,b,c,d,e,f" }] },
  { category: "LOGIN", fields: [{ label: "linked", type: "reference", value: "GitHub" }, { label: "username", type: "reference", value: "Deploy" }] },
  { category: "LOGIN", fields: [{ label: "linked", type: "reference", value: "Twin" }] },
  { category: "LOGIN", fields: [{ label: "password", type: "delete" }] },
  { category: "LOGIN", fields: [{ label: "nope", type: "delete" }] },
  { category: "LOGIN", fields: [{ section: "Nope", label: "x", type: "delete" }] },
  { category: "CREDIT_CARD", fields: [{ section: "Additional Details", label: "PIN", type: "delete" }], removals: ["Additional Details.credit limit", "cash withdrawal limit", "interest rate", "issue number"] },
  { category: "CREDIT_CARD", fields: [], removals: ["Contact.website"] },
  { category: "LOGIN", fields: [{ label: "p", type: "passkey", value: "x" }, { label: "q", value: null }, { label: "r" }] },
  { category: "LOGIN", fields: [{ label: "w", type: "weird", value: "x" }] },
  { category: "LOGIN", fields: [{ label: "w", type: "Pass-Word", value: "x" }, { label: "ssh", type: "SSH", value: "k" }] },
  { category: "LOGIN", fields: [{ label: "username", type: "address", value: "x, y" }, { label: "password", type: "multiline", value: "a\nb" }] },
  { category: "LOGIN", fields: [{ label: "", value: "x" }] },
  { category: "IDENTITY", fields: [{ label: "address", type: "text", value: "plain" }, { section: "Internet Details", label: "email", type: "url", value: "https://x" }] },
  { category: "LOGIN", fields: [{ label: "linked", type: "reference", value: "GitHub" }, { label: "linked", type: "text", value: "t" }] },
];
for (const c of editCases) {
  const it = core.newItem(c.category, "vault-x", "user-x");
  try {
    const list: Assignment[] = templateAssignments({ fields: c.fields });
    for (const r of c.removals ?? []) {
      const dot = r.indexOf(".");
      const inSection = dot > 0 && it.sections.some((s) => s.title.toLowerCase() === r.slice(0, dot).toLowerCase());
      list.push({ section: inSection ? r.slice(0, dot) : null, label: inSection ? r.slice(dot + 1) : r, type: "delete", value: "", raw: r });
    }
    await applyAssignments(it, list, {
      resolveReference: (q) => {
        const t = findItem(data, q, { includeArchived: true });
        return { id: t.id, title: t.title };
      },
    });
    edits.push({ ...c, result: normalizeIds(it) });
  } catch (e) {
    edits.push({ ...c, error: errCode(e) });
  }
}

const categoryVectors = core.CATEGORIES.map((c) => ({ id: c.id, name: c.name, plural: c.plural, website: c.website, subtitle: c.subtitle, fields: c.fields, sections: c.sections }));
const parseCategories = ["login", "Login", "LOGIN", "secure-note", "Secure Note", "API Credentials", "api_credential", "note", "ssn", "wifi", "Email Accounts", "email", "nope", ""].map((s) => {
  try {
    return [s, parseCategory(s)];
  } catch {
    return [s, null];
  }
});
const urls = ["https://www.github.com/login", "github.com", "WWW.Example.COM.", "postgres://DB/app", "https://user:p@Host:8080/x", "mailto:x@y.z", "https://[::1]:3/", "ftp://FTP.example.com", "", "not a url at all", "https://"].map((u) => [u, core.hostname(u), core.normalizeUrl(u)]);

Date.now = realNow;

process.stdout.write(
  JSON.stringify(
    {
      generatedBy: `gen/vectors.ts, Node.js ${process.versions.node}`,
      text,
      aes,
      xwing,
      wraps,
      kdf,
      srp,
      totp,
      sshKeys,
      urls,
      categories: categoryVectors,
      parseCategories,
      account: {
        email,
        password,
        secretKey: secretKey.toLowerCase(),
        salt,
        iterations,
        authKey: derived.authKey,
        keyset,
        userId,
        now: FIXED_NOW,
        sync,
        files,
        ids,
        vaults: state.vaults,
        items: state.items,
        refs,
        finds,
        findVaults,
        subtitles,
        payloads,
        environment,
        edited: { id: ids.future, item: edited },
        delta: deltaVector,
      },
      edits,
    },
    null,
    1,
  ) + "\n",
);
