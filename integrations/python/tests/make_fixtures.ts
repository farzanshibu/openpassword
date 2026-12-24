/**
 * Known-answer fixtures for the native Python SDK (integrations/python/src/openpassword), made by the TypeScript code
 * the apps use (packages/core, packages/sdk and @noble/post-quantum), so the Python tests check the Python code
 * against the reference rather than against itself. Run from the repository root:
 *
 *   node --experimental-strip-types --no-warnings integrations/python/tests/make_fixtures.ts
 *
 * Writes tests/fixtures/{primitives,account,items}.json and src/openpassword/_categories.json (the item templates).
 * The values are random each run (ids, keys, nonces), so the files change completely when regenerated; the tests only
 * need them to be consistent. Everything in them is throwaway test data.
 */
import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { shake256 } from "@noble/hashes/sha3.js";
import {
  CATEGORIES,
  KeyRing,
  applySync,
  convertSshKey,
  createAccountMaterial,
  createSharedKeypair,
  decryptFile,
  deriveKeys,
  encryptBytes,
  encryptFile,
  encryptItem,
  fileDigest,
  generateEd25519,
  groupAad,
  importAesKey,
  inspectSshKey,
  itemSubtitle,
  newId,
  newItem,
  newVaultRecord,
  parseOtp,
  signInWithField,
  srpClientProof,
  srpServerStart,
  srpServerVerify,
  srpVerifier,
  toB64,
  toHex,
  totp,
  utf8,
  withHistory,
  wrapVaultKey,
  environmentVariables,
  type Field,
  type Item,
  type ItemRecord,
  type SyncResponse,
  type VaultRecord,
} from "../../../packages/core/src/index.ts";
import { kemWrap, publicKeyHandle, xwingDecapsulate, xwingEncapsulate, xwingPublicKey } from "../../../packages/core/src/kem.ts";
import { OpenPasswordError } from "../../../packages/sdk/src/errors.ts";
import { parseRef, resolveRef, type ResolveDeps } from "../../../packages/sdk/src/refs.ts";
import { injectTemplate } from "../../../packages/sdk/src/inject.ts";
import { parseCategory } from "../../../packages/sdk/src/categories.ts";
import { applyAssignments, templateAssignments, type TemplateField } from "../../../packages/sdk/src/item-input.ts";
import { readableVariables, listEnvironments, findEnvironment } from "../../../packages/sdk/src/environments.ts";
import { Client } from "../../../packages/sdk/src/client.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const out = (name: string, value: unknown) => {
  const file = path.join(here, "fixtures", name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value, null, 1) + "\n");
  console.log(`wrote ${path.relative(process.cwd(), file)}`);
};
const hex = (b: Uint8Array) => toHex(b);
/** deterministic test bytes */
const det = (label: string, n: number) => new Uint8Array(shake256(utf8(label), { dkLen: n }));

/** Runs fn with crypto.getRandomValues answering from `bytes` (in order), and returns what each call took. */
async function withRandom<T>(bytes: Uint8Array, fn: () => Promise<T> | T): Promise<{ value: T; taken: Uint8Array[] }> {
  const original = crypto.getRandomValues;
  let at = 0;
  const taken: Uint8Array[] = [];
  (crypto as { getRandomValues: unknown }).getRandomValues = <A extends ArrayBufferView | null>(a: A): A => {
    const view = new Uint8Array(a!.buffer, a!.byteOffset, a!.byteLength);
    if (at + view.length > bytes.length) throw new Error("withRandom: ran out of bytes");
    view.set(bytes.subarray(at, at + view.length));
    taken.push(view.slice());
    at += view.length;
    return a;
  };
  try {
    return { value: await fn(), taken };
  } finally {
    (crypto as { getRandomValues: unknown }).getRandomValues = original;
  }
}

/** Runs fn with Date.now() fixed. */
async function atTime<T>(ms: number, fn: () => Promise<T> | T): Promise<T> {
  const original = Date.now;
  Date.now = () => ms;
  try {
    return await fn();
  } finally {
    Date.now = original;
  }
}

const errorOf = (e: unknown) => {
  if (e instanceof OpenPasswordError) return { code: e.code, message: e.message, hint: e.hint ?? null };
  throw e;
};

// ───────────────────────────── primitives ─────────────────────────────

const official = JSON.parse(fs.readFileSync(path.join(here, "..", "..", "..", "packages", "core", "src", "fixtures", "xwing-vectors.json"), "utf8"));

const mlkem = [0, 1, 2].map((i) => {
  const seed = det(`mlkem-seed-${i}`, 64);
  const m = det(`mlkem-m-${i}`, 32);
  const { publicKey, secretKey } = ml_kem768.keygen(seed);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey, m);
  const tampered = cipherText.slice();
  tampered[i * 100] ^= 1;
  return {
    seed: hex(seed),
    ek: hex(publicKey),
    dk: hex(secretKey),
    m: hex(m),
    ct: hex(cipherText),
    ss: hex(sharedSecret),
    tampered: hex(tampered),
    // implicit rejection: a changed ciphertext gives J(z || c), not an error
    tamperedSs: hex(ml_kem768.decapsulate(tampered, secretKey)),
  };
});

const xwing = [0, 1, 2, 3].map((i) => {
  const seed = det(`xwing-seed-${i}`, 32);
  const eseed = det(`xwing-eseed-${i}`, 64);
  const pk = xwingPublicKey(seed);
  const { cipherText, sharedSecret } = xwingEncapsulate(pk, eseed);
  if (hex(xwingDecapsulate(cipherText, seed)) !== hex(sharedSecret)) throw new Error("x-wing round trip");
  return { seed: hex(seed), eseed: hex(eseed), pk: hex(pk), ct: hex(cipherText), ss: hex(sharedSecret) };
});

const wraps = [];
for (const [i, purpose] of (["key", "account-key", "key"] as const).entries()) {
  const seed = det(`wrap-seed-${i}`, 32);
  const data = det(`wrap-data-${i}`, 32);
  const pub = publicKeyHandle(xwingPublicKey(seed));
  const { value: wrapped, taken } = await withRandom(det(`wrap-random-${i}`, 4096), () => kemWrap(data, pub, purpose));
  wraps.push({
    seed: hex(seed),
    purpose,
    data: hex(data),
    eseed: hex(taken.find((t) => t.length === 64)!),
    iv: hex(taken.find((t) => t.length === 12)!),
    wrapped,
  });
}

const aes = [];
for (const [i, aad] of ["OPW-SYM-KEY", "", "vault:abc", "ünïcödé"].entries()) {
  const raw = det(`aes-key-${i}`, 32);
  const key = await importAesKey(raw);
  const plaintext = i === 3 ? JSON.stringify({ title: "Grüße ✓", n: 1, list: [true, null] }) : `plaintext ${i}`;
  const blob = await encryptBytes(key, utf8(plaintext), aad || undefined);
  aes.push({ key: hex(raw), aad, plaintext, blob });
}

const kdf = [];
for (const c of [
  { password: "  pässwörd ﬁ ", secretKey: "k2-7kxq9p-m4trwz-h8n3c-5vj2d-qxb6f-9lte4", email: " Alice@Example.COM ", iterations: 1000 },
  { password: "correct horse battery staple", secretKey: "K2-23456A-BCDEFG-HJKLM-NPQRS-TUVWX-YZ234", email: "bob@example.com", iterations: 650_000 },
  { password: "Ω≈ç√ 🔑\t", secretKey: "K2 ZZZZZZ ZZZZZZ ZZZZZ ZZZZZ ZZZZZ ZZZZZ", email: "ÇAFÉ@Example.org", iterations: 2 },
]) {
  const salt = toB64(det(`salt-${c.email}`, 16));
  const { encKey, authKey } = await deriveKeys(c.password, c.secretKey, c.email, salt, c.iterations);
  kdf.push({ ...c, salt, authKey, probe: await encryptBytes(encKey, utf8("probe"), "OPW-SYM-KEY"), verifier: srpVerifier(authKey) });
}

const srp = [];
for (let i = 0; i < 3; i++) {
  const authKey = toB64(det(`srp-auth-${i}`, 32));
  const verifier = srpVerifier(authKey);
  const server = await srpServerStart(verifier);
  const aBytes = det(`srp-a-${i}`, 32);
  const { value: proof } = await withRandom(aBytes, () => srpClientProof(authKey, server.B));
  const check = await srpServerVerify(verifier, server, proof.A, proof.M1);
  if (!check || check.M2 !== proof.M2) throw new Error("srp self-check");
  srp.push({ authKey, verifier, B: server.B, a: hex(aBytes), A: proof.A, M1: proof.M1, M2: proof.M2, K: proof.K });
}

const files = [];
for (const [i, data] of [utf8("-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"), det("file-binary", 3000), new Uint8Array([0])].entries()) {
  const raw = det(`file-key-${i}`, 32);
  const key = await importAesKey(raw);
  const enc = await encryptFile(key, data);
  files.push({ key: hex(raw), data: toB64(data), sha256: await fileDigest(data), enc: toB64(enc) });
}

const totps = [];
for (const input of ["JBSWY3DPEHPK3PXP", "jbsw y3dp-ehpk 3pxp", "otpauth://totp/ACME:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME&algorithm=SHA256&digits=8&period=60", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&algorithm=SHA512", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", "steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "otpauth://totp/Steam:gabe?secret=JBSWY3DPEHPK3PXP", "steam://otpauth://totp/x", "not base32!", "ABCD"]) {
  const params = parseOtp(input);
  const codes = [];
  if (params) for (const now of [0, 59_000, 1_111_111_109_000, 1_234_567_890_000, 2_000_000_000_000]) codes.push({ now, ...(await totp(params, now)) });
  totps.push({ input, params, codes });
}

const ssh = [];
for (const comment of ["", "test@example"]) {
  const k = await generateEd25519(comment);
  ssh.push({ text: k.privateKey, info: await inspectSshKey(k.privateKey) });
}
const pairs = [generateKeyPairSync("ed25519"), generateKeyPairSync("rsa", { modulusLength: 2048 }), ...["P-256", "P-384", "P-521", "P-224"].map((namedCurve) => generateKeyPairSync("ec", { namedCurve }))];
const pems = pairs.map((k) => String(k.privateKey.export({ type: "pkcs8", format: "pem" })));
pems.push(String(pairs[1].privateKey.export({ type: "pkcs1", format: "pem" })), String(pairs[2].privateKey.export({ type: "sec1", format: "pem" })));
pems.push(String(pairs[0].privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "x" })));
for (const text of pems) ssh.push({ text, info: await inspectSshKey(text) });
ssh.push({ text: "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n", info: await inspectSshKey("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n") });
ssh.push({ text: "not a key", info: await inspectSshKey("not a key") });
// the same key in each format (null: it can't be)
const sshFormats = await Promise.all(ssh.map(async ({ text }) => ({ text, openssh: await convertSshKey(text, "openssh").catch(() => null), pkcs8: await convertSshKey(text, "pkcs8").catch(() => null) })));

out("primitives.json", { xwingOfficial: official, xwing, mlkem, wraps, aes, kdf, srp, files, totp: totps, ssh, sshFormats });

// ───────────────────────────── a whole account ─────────────────────────────

const email = "Fixture.User@Example.com";
const password = "fixture account password ✓";
// a valid Secret Key: K2 and 32 symbols of the alphabet (no 0, 1, I or O)
const sk = "K2-FXTRE2-345678-9ABCD-EFGHJ-KLMNP-QRSTU";
const material = await createAccountMaterial(email, password, sk);
const ring = new KeyRing(material.keys);
const T0 = 1_765_000_000_000;

const vaultRecords: VaultRecord[] = [];
const vaultKeys = new Map<string, CryptoKey>();
async function addVault(name: string, type: "personal" | "shared", permissions: number, o: { group?: boolean; icon?: string } = {}) {
  let wrapTo = material.keys.publicKey;
  let via: VaultRecord["via"];
  if (o.group) {
    const groupId = newId();
    const shared = await createSharedKeypair(groupAad(groupId));
    via = { groupId, encGroupKey: await wrapVaultKey(shared.holderKey, material.keys.publicKey), groupEncPrivateKey: shared.encPrivateKey };
    wrapTo = shared.publicKey;
  }
  const { key, record } = await newVaultRecord({ name, description: `${name} vault`, icon: (o.icon ?? "vault") as "vault", color: "#4f7cff" }, type, wrapTo);
  vaultKeys.set(record.id, key);
  const rec: VaultRecord = {
    id: record.id,
    type,
    encAttrs: record.encAttrs,
    encVaultKey: record.encVaultKey,
    permission: permissions & 2048 ? "manage" : permissions & 6 ? "edit" : "view",
    permissions,
    memberCount: 1,
    createdAt: T0,
    updatedAt: T0 + 1000,
    travelSafe: type === "personal",
    recoveryWrapped: false,
    ...(via ? { via } : {}),
  };
  vaultRecords.push(rec);
  return rec;
}
const ALL = 4095;
const personal = await addVault("Personal", "personal", ALL, { icon: "personal" });
const shared = await addVault("Shared", "shared", 1 | 2 | 4 | 8 | 16 | 32 | 64, { group: true });
const fillOnly = await addVault("FillOnly", "shared", 1);
const teamA = await addVault("Team", "shared", ALL);
const teamB = await addVault("team", "shared", ALL, { group: true });

const itemRecords: ItemRecord[] = [];
const encFiles: Record<string, string> = {};
let version = 1;
async function addItem(vault: VaultRecord, category: Parameters<typeof newItem>[0], title: string, edit: (i: Item) => void = () => {}, state: "active" | "archived" | "trashed" = "active") {
  const item = newItem(category, vault.id, "user-1");
  item.title = title;
  item.createdAt = T0 + version * 1000;
  item.updatedAt = T0 + version * 2000;
  edit(item);
  if (state === "archived") item.archivedAt = T0 + 5000;
  if (state === "trashed") item.trashedAt = T0 + 6000;
  const { enc, state: s } = await encryptItem(vaultKeys.get(vault.id)!, item);
  itemRecords.push({ id: item.id, vaultId: vault.id, enc, state: s, version: version++, updatedAt: item.updatedAt, deleted: false });
  return item;
}
const set = (i: Item, label: string, value: string) => {
  const f = i.sections.flatMap((s) => s.fields).find((x) => x.label === label);
  if (!f) throw new Error(`no field ${label}`);
  f.value = value;
};
const field = (type: Field["type"], label: string, value: string, extra: Partial<Field> = {}): Field => ({ id: newId(), type, label, value, ...extra });

const github = await addItem(personal, "LOGIN", "GitHub", (i) => {
  set(i, "username", "octocat");
  set(i, "password", "gh-pässword-1");
  i.websites[0].url = "https://www.github.com/login";
  i.notes = "line one\nline two";
  i.tags = ["dev", "dev/code"];
  i.favorite = true;
  i.sections[0].fields.push(field("otp", "one-time password", "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"));
  i.sections[0].fields.push(field("text", "backup seed", "GEZDGNBVGY3TQOJQ"));
  i.sections.push({ id: newId(), title: "Extra", fields: [field("text", "recovery", "extra-recovery"), field("concealed", "password", "section-password")] });
});
await addItem(personal, "LOGIN", "Old login", (i) => {
  set(i, "username", "old-user");
  set(i, "password", "old-password");
}, "archived");
await addItem(personal, "LOGIN", "Deleted login", (i) => set(i, "password", "deleted-password"), "trashed");
await addItem(personal, "LOGIN", "Same", (i) => set(i, "password", "same-active"));
await addItem(personal, "LOGIN", "Same", (i) => set(i, "password", "same-archived"), "archived");
await addItem(personal, "PASSWORD", "a/b?c%d", (i) => set(i, "password", "slashes"));
await addItem(personal, "LOGIN", "Mail", (i) => {
  // no "username" label: the USERNAME purpose field is labelled "email"
  i.sections[0].fields[0].label = "email";
  i.sections[0].fields[0].value = "me@example.com";
  i.sections[0].fields.push(signInWithField("google", "me@gmail.com", github.id));
  i.sections[0].fields.push(field("reference", "related item", "GitHub", { ref: github.id, related: true }));
  i.websites[0].url = "mail.example.com";
});
const key = await generateEd25519("fixture@example");
await addItem(personal, "SSH_KEY", "deploy key", (i) => {
  i.sections[0].fields = [field("sshKey", "private key", key.privateKey), field("text", "comment", "fixture")];
});
await addItem(personal, "IDENTITY", "Me", (i) => {
  const a = i.sections.flatMap((s) => s.fields).find((f) => f.type === "address")!;
  a.address = { street: "1 Main St", city: "Springfield", state: "", zip: "62701", country: "US" };
  set(i, "first name", "Ada");
  set(i, "last name", "Lovelace");
});
await addItem(personal, "CREDIT_CARD", "Visa card", (i) => {
  set(i, "number", "4111111111111111");
  set(i, "verification number", "123");
});
await addItem(personal, "LOGIN", "Passkey site", (i) => {
  i.sections[0].fields.push(
    field("passkey", "passkey", "", {
      passkey: { credentialId: "AAAA", rpId: "example.com", rpName: "Example", userHandle: "BBBB", userName: "me", userDisplayName: "Me", privateKeyJwk: { kty: "EC" }, publicKeyCose: "CCCC", signCount: 0, createdAt: T0 },
    }),
  );
});
const fileData = utf8("file contents ✓\n");
const fileId = "file-" + newId();
const fileSha = await fileDigest(fileData);
encFiles[fileId] = toB64(await encryptFile(vaultKeys.get(personal.id)!, fileData));
await addItem(personal, "DOCUMENT", "Contract", (i) => {
  const f = i.sections[0].fields.find((x) => x.type === "file")!;
  f.file = { fileId, name: "contract.txt", size: fileData.length, mime: "text/plain", sha256: fileSha };
  f.value = "contract.txt";
});
await addItem(shared, "SERVER", "AWS", (i) => {
  set(i, "URL", "https://aws.example.com");
  set(i, "username", "admin");
  set(i, "password", "aws-password");
  i.sections.push({ id: "sec-server", title: "Server", fields: [field("text", "port", "5432"), field("concealed", "token", "aws-token")] });
});
await addItem(shared, "LOGIN", "twin", (i) => set(i, "password", "twin-1"));
await addItem(shared, "LOGIN", "twin", (i) => set(i, "password", "twin-2"));
await addItem(shared, "ENVIRONMENT", "Production", (i) => {
  i.sections[0].fields.push(field("concealed", "API_KEY", "sk_live_123"), field("text", "REGION", "eu-west-1"), field("concealed", "API_KEY", "ignored duplicate"), field("text", "not a name", "x"), field("file", "FILE", "f"));
});
await addItem(fillOnly, "LOGIN", "Fill", (i) => {
  set(i, "username", "fill-user");
  set(i, "password", "fill-password");
});
await addItem(fillOnly, "ENVIRONMENT", "Hidden env", (i) => i.sections[0].fields.push(field("concealed", "TOKEN", "t"), field("text", "PUBLIC", "p")));
await addItem(teamA, "LOGIN", "In team A", (i) => set(i, "password", "team-a"));
await addItem(teamB, "LOGIN", "In team B", (i) => set(i, "password", "team-b"));

const sync: SyncResponse = { serverTime: T0 + 99_000, vaults: vaultRecords, items: itemRecords, travelMode: false, recoveryPublicKey: null };
const state = await applySync(ring, sync, {}, true);
if (state.vaults.length !== vaultRecords.length || Object.keys(state.items).length !== itemRecords.length) throw new Error("fixture didn't open completely");
const data = { vaults: state.vaults, items: state.items };

const NOW = 1_765_432_100_000;
const deps: ResolveDeps = {
  data,
  readFile: async (item, f) => decryptFile(vaultKeys.get(item.vaultId)!, new Uint8Array(Buffer.from(encFiles[f.file!.fileId], "base64")), f.file!),
};
const P = personal.id;
const refs = [
  "opw://Personal/GitHub/password",
  "opw://personal/github/USERNAME",
  `opw://${P}/${github.id}/${github.sections[0].fields[1].id}`,
  "opw://Personal/GitHub/one-time password?attribute=otp",
  "opw://Personal/GitHub/one-time password?attribute=TOTP",
  "opw://Personal/GitHub/backup seed?attribute=otp",
  "opw://Personal/GitHub/username?attribute=otp",
  "opw://Personal/GitHub/password?attribute=type",
  "opw://Personal/GitHub/password?attribute=id",
  "opw://Personal/GitHub/Password?attribute=label",
  "opw://Personal/GitHub/notesPlain",
  "opw://Personal/GitHub/notes",
  "opw://Personal/GitHub/title",
  "opw://Personal/GitHub/website",
  "opw://Personal/GitHub/url",
  "opw://Personal/GitHub/website?attribute=label",
  "opw://Personal/GitHub/website?attribute=type",
  "opw://Personal/GitHub/recovery",
  "opw://Personal/GitHub/Extra/password",
  "opw://Personal/GitHub/extra/RECOVERY",
  "opw://Personal/GitHub/Nope/password",
  "opw://Personal/GitHub/nope",
  "opw://Personal/github.com/password",
  "opw://Personal/Nope/password",
  "opw://Nope/GitHub/password",
  "opw://Personal/Old login/password",
  "opw://Personal/Deleted login/password",
  "opw://Personal/Same/password",
  "opw://Personal/a%2Fb%3Fc%25d/password",
  "opw://Personal/Mail/username",
  "opw://Personal/Mail/sign in with",
  "opw://Personal/Mail/related item",
  "opw://Personal/mail.example.com/email",
  "opw://Personal/deploy key/private key?attribute=public-key",
  "opw://Personal/deploy key/private key?attribute=fingerprint",
  "opw://Personal/deploy key/comment?attribute=fingerprint",
  "opw://Personal/deploy key/private key?ssh-format=openssh",
  "opw://Personal/deploy key/private key?ssh-format=PKCS8",
  "opw://Personal/deploy key/private key?ssh-format=putty",
  "opw://Personal/deploy key/private key?ssh-format=",
  "opw://Personal/deploy key/private key?attribute=type&ssh-format=pkcs8",
  "opw://Personal/deploy key/comment?ssh-format=pkcs8",
  "opw://Personal/Me/address",
  "opw://Personal/Me/first name",
  "opw://Personal/Visa card/number",
  "opw://Personal/Passkey site/passkey",
  "opw://Personal/Passkey site/passkey?attribute=type",
  "opw://Personal/Contract/document",
  "opw://Shared/AWS/Server/port",
  "opw://Shared/AWS/sec-server/token",
  "opw://Shared/AWS/port",
  "opw://Shared/AWS/URL",
  "opw://Shared/twin/password",
  "opw://Shared/Production/API_KEY",
  "opw://FillOnly/Fill/password",
  "opw://FillOnly/Fill/password?attribute=label",
  "opw://FillOnly/Fill/username",
  "opw://Team/In team A/password",
  `opw://${teamA.id}/In team A/password`,
  `opw://${teamB.id}/In team B/password`,
  `opw://Personal/${itemRecords.find((r) => r.vaultId === shared.id)!.id}/password`,
  "opw://Personal/GitHub/password?attribute=nope",
  "opw://Personal/GitHub/password?foo=bar",
  "opw://Personal/GitHub",
  "opw://Personal/GitHub/a/b/c",
  "opw://Personal//password",
  "opw://Personal/ /password",
  "opw://Personal/GitHub/%E0%A4%A",
  "opw://Personal/GitHub/%zz",
  "https://example.com/a/b",
  "  opw://Personal/GitHub/password  ",
  "opw://Personal/GitHub/password?attribute=",
  "opw://Personal/GitHub/password?attribute=value&attribute=type",
  "opw://Personal/GitHub/pass+word?attribute=va%6Cue",
];
const refResults = [];
for (const r of refs) {
  try {
    const parsed = parseRef(r);
    const res = await atTime(NOW, () => resolveRef(deps, parsed));
    refResults.push({ ref: r, parsed, value: typeof res.value === "string" ? res.value : { bytes: toB64(res.value as Uint8Array<ArrayBuffer>) } });
  } catch (e) {
    refResults.push({ ref: r, error: errorOf(e) });
  }
}

const templates = [
  "DB={{ opw://Personal/GitHub/password }} USER={{opw://Personal/GitHub/username}} again {{ opw://Personal/GitHub/password }}",
  "region={{ opw://$VAULT/Production/REGION }} braces={{ opw://${VAULT}/Production/API_KEY }}",
  "missing={{ opw://$NOPE/Production/REGION }}",
  "bad={{ opw://Personal/GitHub/nope }}",
  "no refs {{ not-a-ref }} {{ opw://Personal/GitHub/username }",
];
const injected = [];
for (const t of templates) {
  try {
    injected.push({ template: t, output: (await atTime(NOW, () => injectTemplate(t, async (r) => String((await resolveRef(deps, parseRef(r))).value), { VAULT: "Shared" }))).output });
  } catch (e) {
    injected.push({ template: t, error: errorOf(e) });
  }
}

const environments = [];
for (const q of [{ q: "Production" }, { q: "production", vault: "Shared" }, { q: "Hidden env" }, { q: "Nope" }, { q: "GitHub" }]) {
  try {
    const item = findEnvironment(data, q.q, q.vault ? data.vaults.find((v) => v.name === q.vault) : null);
    environments.push({ ...q, id: item.id, variables: environmentVariables(item), readable: (() => { try { return readableVariables(data, item); } catch (e) { return errorOf(e); } })() });
  } catch (e) {
    environments.push({ ...q, error: errorOf(e) });
  }
}

out("account.json", {
  email,
  password,
  secretKey: sk,
  salt: material.salt,
  iterations: material.iterations,
  verifier: material.verifier,
  keyset: material.keyset,
  sync,
  files: encFiles,
  expected: {
    vaults: state.vaults,
    items: state.items,
    subtitles: Object.fromEntries(Object.values(state.items).map((i) => [i.id, itemSubtitle(i)])),
    environmentList: listEnvironments(data).map((i) => i.id),
  },
  now: NOW,
  refs: refResults,
  inject: injected,
  environments,
});

// ───────────────────────────── building items ─────────────────────────────

const categoryInputs = ["login", "Secure Note", "secure-note", "SECURE_NOTE", "API Credentials", "api-credential", "note", "ssn", "wifi", "Wireless Router", "credit card", "nope", "", "Environment"];
const categories = categoryInputs.map((input) => {
  try {
    return { input, id: parseCategory(input) };
  } catch (e) {
    return { input, error: errorOf(e) };
  }
});

const strip = (i: Item) => ({
  title: i.title,
  notes: i.notes,
  tags: i.tags,
  websites: i.websites.map((w) => ({ url: w.url, label: w.label, autofill: w.autofill })),
  sections: i.sections.map((s) => ({ main: s.id === "main", title: s.title, fields: s.fields.map(({ id: _id, ...f }) => f) })),
});
const references: Record<string, { id: string; title: string }> = { github: { id: "id-github", title: "GitHub" } };
const cases: { category: string; fields: TemplateField[]; remove?: string[]; title?: string; urls?: string[]; tags?: string[] }[] = [
  { category: "LOGIN", title: " ", urls: ["github.com", "", "ftp://files.example.com"], tags: [" a ", "a", "", "b/c"], fields: [{ label: "username", value: "alice" }, { label: "password", type: "concealed", value: "pw" }, { label: "one-time password", type: "otp", value: " JBSWY3DPEHPK3PXP " }, { section: "Server", label: "port", value: "5432" }, { label: "email", type: "email", value: " a@b.co " }] },
  { category: "LOGIN", fields: [{ label: "Password", value: "matched by label" }, { label: "USERNAME", type: "email", value: "x@y.z" }] },
  { category: "SECURE_NOTE", fields: [{ label: "password", value: "concealed by name" }, { label: "Password2", value: "plain" }, { label: "notesPlain", value: "the notes" }] },
  { category: "SECURE_NOTE", fields: [{ label: "notes", value: "n" }, { label: "notes", type: "delete" }] },
  { category: "IDENTITY", fields: [{ label: "address", value: "1 Main St, Springfield, IL, 62701, US" }, { label: "home addr", type: "address", address: { city: "Paris" } }, { section: "internet details", label: "username", value: "ada" }] },
  { category: "CREDIT_CARD", fields: [{ label: "type", value: "visa" }, { label: "number", value: "4111 1111-1111 1111" }, { label: "expiry date", value: "12/27" }, { label: "valid from", value: "2027-1" }, { section: "Contact Information", label: "issuing bank", value: "Bank" }] },
  { category: "CREDIT_CARD", fields: [{ label: "type", value: "Monopoly" }] },
  { category: "CREDIT_CARD", fields: [{ label: "expiry date", value: "13-2020" }] },
  { category: "LOGIN", fields: [{ label: "birthday", type: "date", value: "2020-13-45" }] },
  { category: "LOGIN", fields: [{ label: "birthday", type: "date", value: "2020-02-29" }, { label: "when", type: "monthYear", value: "" }] },
  { category: "LOGIN", fields: [{ label: "mail", type: "email", value: "not an email" }] },
  { category: "LOGIN", fields: [{ label: "code", type: "otp", value: "not base32 !" }] },
  { category: "LOGIN", fields: [{ label: "x", type: "wat", value: "1" }] },
  { category: "LOGIN", fields: [{ label: "x", type: "passkey", value: "1" }, { label: "y", type: "Pass-Key", value: "1" }] },
  { category: "LOGIN", fields: [{ label: "username" }, { label: "password", value: null }, { label: "  ", value: "x" }] },
  { category: "LOGIN", fields: [{ label: "username", type: "delete" }, { label: "password", type: "delete" }] },
  { category: "LOGIN", fields: [{ label: "nope", type: "delete" }] },
  { category: "LOGIN", fields: [{ section: "Nope", label: "x", type: "delete" }] },
  { category: "LOGIN", fields: [{ section: "Temp", label: "only", value: "1" }, { section: "temp", label: "ONLY", type: "delete" }] },
  { category: "LOGIN", fields: [{ label: "linked", type: "reference", value: "github" }, { label: "unlinked", type: "reference", value: "" }] },
  { category: "LOGIN", fields: [{ label: "username", type: "multiline", value: "a\nb" }, { label: "s", type: "sshkey", value: "k" }, { label: "c", type: "ccnum", value: "4111 1111" }, { label: "t", type: "Credit Card Type", value: "x" }, { label: "u", type: "link", value: "https://x" }] },
  { category: "LOGIN", fields: [{ label: "username", value: "a" }, { section: "Server", label: "port", value: "1" }], remove: ["username", "Server.port", "password", "nope.x"] },
  { category: "LOGIN", fields: [{ label: "username", value: "a" }], remove: ["nope"] },
  { category: "LOGIN", fields: [{ section: { title: "Obj" }, label: "a", value: "1" }, { section: { label: "Obj" }, label: "b", value: "2" }, { section: "", label: "c", value: "3" }] },
  { category: "LOGIN", fields: [{ label: "a\\.b", value: "dots stay" }, { label: "x", type: "menu", value: "anything", options: ["One", "Two"] }] },
  { category: "API_CREDENTIAL", fields: [{ label: "credential", value: "secret" }, { label: "type", value: "bearer" }, { label: "expires", value: "2030-01-01" }] },
];
const built = [];
for (const c of cases) {
  const item = newItem(c.category as Parameters<typeof newItem>[0], "vault-1", "user-1");
  try {
    item.title = c.title ?? "";
    if (c.urls) item.websites = c.urls.map((u) => ({ id: newId(), url: u, label: "website", autofill: "default" as const }));
    if (c.tags) item.tags = c.tags;
    const assignments = templateAssignments({ fields: c.fields });
    for (const r of c.remove ?? []) {
      const dot = r.indexOf(".");
      const inSection = dot > 0 && item.sections.some((s) => s.title.toLowerCase() === r.slice(0, dot).toLowerCase());
      assignments.push({ section: inSection ? r.slice(0, dot) : null, label: inSection ? r.slice(dot + 1) : r, type: "delete", value: "", raw: r });
    }
    await applyAssignments(item, assignments, { resolveReference: (q) => references[q.toLowerCase()] ?? (() => { throw new OpenPasswordError("not_found", `No item "${q}"`); })() });
    (Client as unknown as { tidy: (i: Item) => void }).tidy(item);
    built.push({ ...c, result: strip(item) });
  } catch (e) {
    built.push({ ...c, error: errorOf(e) });
  }
}

const prev = newItem("LOGIN", "vault-1", "user-1");
prev.title = "before";
prev.updatedAt = T0;
prev.history = Array.from({ length: 30 }, (_, i) => ({ savedAt: T0 - i, snapshot: { ...prev, history: undefined, shares: undefined } as never }));
prev.shares = [{ id: "s", createdAt: 1, expiresAt: 2, oneTime: false, key: "k", emails: [] }];
const next = { ...prev, title: "after", updatedBy: "user-2" };
const history = await atTime(NOW, () => withHistory(prev, next, "user-2"));

out("items.json", { categories, built, history: { prev, next, result: history, now: NOW } });

// ───────────────────────────── item templates for the Python package ─────────────────────────────

const catFile = path.join(here, "..", "src", "openpassword", "_categories.json");
fs.writeFileSync(
  catFile,
  JSON.stringify(
    CATEGORIES.map((c) => ({ id: c.id, name: c.name, plural: c.plural, fields: c.fields, sections: c.sections, website: c.website, subtitle: c.subtitle })),
    null,
    1,
  ) + "\n",
);
console.log(`wrote ${path.relative(process.cwd(), catFile)} (generated from packages/core/src/categories.ts)`);
