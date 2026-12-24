import assert from "node:assert/strict";
import { test } from "node:test";
import { createPasskey } from "../passkey.ts";
import { generateEd25519 } from "../ssh.ts";
import { allFields, getPassword, getUsername, newItem, passwordHistory, withHistory } from "../items.ts";
import { parseOtp } from "../totp.ts";
import { utf8 } from "../encoding.ts";
import type { Item } from "../types.ts";
import { findDuplicates, importFile } from "../import/index.ts";
import { PENDING_FILE_PREFIX, ImportError } from "../import/types.ts";
import { readZip } from "../import/zip.ts";
import { scrypt } from "./scrypt.ts";
import { ExportPassphraseError, createEncryptedExport, decryptExport, encryptExport, exportFileRefs, isEncryptedExport, plainJsonExport, readEncryptedExportHeader, type ExportData } from "./encrypted.ts";
import { exportCxf } from "./cxf.ts";

const FAST = { N: 1024, r: 8, p: 1 };
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

test("scrypt matches RFC 7914 test vectors", async () => {
  assert.equal(hex(await scrypt("", new Uint8Array(0), { N: 16, r: 1, p: 1 }, 64)), "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906");
  assert.equal(hex(await scrypt("password", utf8("NaCl"), { N: 1024, r: 8, p: 16 }, 64)), "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640");
  await assert.rejects(scrypt("x", new Uint8Array(1), { N: 1000, r: 8, p: 1 }), /power of two/);
});

function sampleItems(): Item[] {
  const login = newItem("LOGIN", "v1");
  login.title = "GitHub";
  login.sections[0].fields[0].value = "taylor";
  login.sections[0].fields[1].value = "new-pass";
  login.websites[0].url = "https://github.com";
  login.sections[0].fields.push({ id: "att", type: "file", label: "notes.txt", value: "notes.txt", file: { fileId: "file-1", name: "notes.txt", size: 5, mime: "text/plain", sha256: "" } });
  const old = { ...structuredClone(login), sections: structuredClone(login.sections) };
  old.sections[0].fields[1].value = "old-pass";
  old.sections[0].fields[2] = { ...old.sections[0].fields[2], file: { fileId: "file-0", name: "old.txt", size: 3, mime: "text/plain", sha256: "" } };
  const withHist = withHistory(old, login);
  withHist.shares = [{ id: "s", createdAt: 1, expiresAt: 2, oneTime: false, key: "k", emails: [] }];
  const note = newItem("SECURE_NOTE", "v2");
  note.title = "Note";
  note.notes = "hello";
  note.archivedAt = Date.now();
  return [withHist, note];
}

const sampleData = (): ExportData => ({
  account: { name: "Taylor", email: "t@example.com" },
  vaults: [
    { id: "v1", name: "Personal", description: "", icon: "personal", color: "#4f7cff", type: "personal" },
    { id: "v2", name: "Work", description: "team", icon: "briefcase", color: "#30a46c", type: "shared" },
  ],
  items: sampleItems(),
  files: new Map([
    ["file-1", { ref: { fileId: "file-1", name: "notes.txt", size: 5, mime: "text/plain", sha256: "" }, data: utf8("hello") }],
    ["file-0", { ref: { fileId: "file-0", name: "old.txt", size: 3, mime: "text/plain", sha256: "" }, data: utf8("old") }],
  ]),
});

test("encrypted export: round trip with files and history, then import", async () => {
  const data = sampleData();
  assert.deepEqual(exportFileRefs(data.items).map((f) => f.fileId).sort(), ["file-0", "file-1"]);
  const enc = await createEncryptedExport(data, "correct horse battery", { kdf: FAST });
  assert.ok(isEncryptedExport(enc));
  const { header } = readEncryptedExportHeader(enc);
  assert.equal(header.version, 1);
  assert.deepEqual([header.kdf.N, header.kdf.r, header.kdf.p], [1024, 8, 1]);
  assert.ok(!new TextDecoder().decode(enc).includes("new-pass"), "nothing readable");
  const zip = await decryptExport(enc, "correct horse battery");
  const names = readZip(zip).map((e) => e.name).sort();
  assert.deepEqual(names, ["export.json", "files/file-0", "files/file-1"]);

  await assert.rejects(importFile({ name: "x.opwex", bytes: enc }), (e: unknown) => e instanceof ImportError && e.code === "passphrase");
  await assert.rejects(importFile({ name: "x.opwex", bytes: enc }, { passphrase: "wrong" }), /Wrong passphrase/);
  const r = await importFile({ name: "x.opwex", bytes: enc }, { passphrase: "correct horse battery" });
  assert.equal(r.format, "openpassword-encrypted");
  assert.deepEqual(r.vaults.map((v) => [v.key, v.name, v.personal]), [["v1", "Personal", true], ["v2", "Work", false]]);
  const gh = r.items.find((x) => x.item.title === "GitHub")!;
  assert.equal(gh.vault, "v1");
  assert.notEqual(gh.item.id, data.items[0].id, "new ids");
  assert.equal(getPassword(gh.item), "new-pass");
  assert.deepEqual(passwordHistory(gh.item).map((h) => h.value), ["old-pass"]);
  assert.deepEqual(gh.item.shares, []);
  const f = allFields(gh.item).find((x) => x.type === "file")!;
  assert.equal(f.file!.fileId, PENDING_FILE_PREFIX + "file-1");
  assert.equal(new TextDecoder().decode(await r.files["file-1"].read()), "hello");
  const hf = gh.item.history[0].snapshot.sections[0].fields.find((x) => x.type === "file")!;
  assert.equal(hf.file!.fileId, PENDING_FILE_PREFIX + "file-0");
  assert.ok(r.items.find((x) => x.item.title === "Note")!.item.archivedAt);
});

test("encrypted export: tampering, truncation and wrong passphrases are rejected", async () => {
  // > 1 segment (1 MiB each)
  const payload = new Uint8Array(1024 * 1024 * 2 + 123);
  for (let i = 0; i < payload.length; i++) payload[i] = i & 0xff;
  const enc = await encryptExport(payload, "pw", { kdf: FAST });
  assert.deepEqual(await decryptExport(enc, "pw"), payload);
  await assert.rejects(decryptExport(enc, "pW"), ExportPassphraseError);
  const flipped = enc.slice();
  flipped[flipped.length - 100] ^= 1;
  await assert.rejects(decryptExport(flipped, "pw"), ExportPassphraseError);
  // drop the last segment: the new last one wasn't encrypted as "last"
  const { body } = readEncryptedExportHeader(enc);
  const cut = enc.slice(0, enc.length - (body.length - 2 * (1024 * 1024 + 16)));
  await assert.rejects(decryptExport(cut, "pw"), ExportPassphraseError);
  // the header is authenticated: lowering the KDF cost breaks every segment
  const text = new TextDecoder().decode(enc.slice(0, 400));
  const i = text.indexOf('"N":1024');
  const forged = enc.slice();
  forged.set(utf8('"N":1025'), i);
  await assert.rejects(decryptExport(forged, "pw"));
  // a header asking for absurd memory is refused before deriving anything
  const { header } = readEncryptedExportHeader(enc);
  const bad = utf8(JSON.stringify({ ...header, kdf: { ...header.kdf, N: 1 << 24 } }));
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, bad.length);
  const huge = new Uint8Array([...utf8("OPWEXPORT"), ...len, ...bad, ...new Uint8Array(32)]);
  assert.throws(() => readEncryptedExportHeader(huge), /out of range/);
  // empty payload works too
  assert.equal((await decryptExport(await encryptExport(new Uint8Array(0), "pw", { kdf: FAST }), "pw")).length, 0);
});

test("plain JSON export → import (files can't come along)", async () => {
  const json = plainJsonExport(sampleData());
  assert.ok(!json.includes('"shares"'));
  const r = await importFile({ name: "export.json", bytes: utf8(json) });
  assert.equal(r.format, "openpassword-json");
  assert.equal(r.items.length, 2);
  assert.ok(r.warnings.some((w) => /attachment/.test(w.message)));
  assert.equal(allFields(r.items[0].item).find((f) => f.type === "file")?.file, undefined);
});

test("CXF export → import round trip: logins, passkeys, TOTP, cards, SSH, Wi-Fi, identity, collections", async () => {
  const login = newItem("LOGIN", "v1");
  login.title = "Site";
  login.sections[0].fields[0].value = "taylor";
  login.sections[0].fields[1].value = "pw-1";
  login.websites[0].url = "https://site.example";
  login.sections[0].fields.push({ id: "o", type: "otp", label: "one-time password", value: "otpauth://totp/Site:taylor?secret=JBSWY3DPEHPK3PXP&issuer=Site&digits=8" });
  const pk = (await createPasskey({ rp: { id: "site.example" }, user: { id: "dXNlcg", name: "taylor" }, challenge: "AAAA", origin: "https://site.example", prf: {} })).passkey;
  login.sections[0].fields.push({ id: "p", type: "passkey", label: "passkey", value: "taylor", passkey: pk });
  login.sections.push({ id: "s", title: "Extra", fields: [{ id: "x", type: "concealed", label: "recovery", value: "r-1" }] });
  login.notes = "notes here";
  login.tags = ["a/b"];
  login.favorite = true;

  const card = newItem("CREDIT_CARD", "v2");
  card.title = "Card";
  const set = (i: Item, label: string, v: string) => (allFields(i).find((f) => f.label === label)!.value = v);
  set(card, "number", "4111111111111111");
  set(card, "cardholder name", "Taylor");
  set(card, "expiry date", "2027-08");
  set(card, "verification number", "123");
  set(card, "issuing bank", "Bank");

  const ssh = newItem("SSH_KEY", "v1");
  ssh.title = "Key";
  ssh.sections[0].fields[0].value = (await generateEd25519("me@host")).privateKey;

  const wifi = newItem("WIRELESS_ROUTER", "v1");
  wifi.title = "Wi-Fi";
  set(wifi, "network name", "Home");
  set(wifi, "wireless network password", "wifi-pw");
  set(wifi, "wireless security", "WPA2 Personal");
  set(wifi, "base station name", "Router");

  const id = newItem("IDENTITY", "v1");
  id.title = "Me";
  set(id, "first name", "Taylor");
  set(id, "initial", "Q");
  set(id, "last name", "Example");
  allFields(id).find((f) => f.type === "address")!.address = { street: "1 Main", city: "Town", state: "IL", zip: "123", country: "US" };
  set(id, "email", "t@example.com");

  const bank = newItem("BANK_ACCOUNT", "v2");
  bank.title = "Bank";
  set(bank, "bank name", "Example");
  set(bank, "account number", "999");
  bank.archivedAt = Date.now();

  const doc = newItem("DOCUMENT", "v1");
  doc.title = "Doc";
  doc.sections[0].fields[0].file = { fileId: "f", name: "a.pdf", size: 1, mime: "application/pdf", sha256: "" };

  const items = [login, card, ssh, wifi, id, bank, doc];
  const { header, warnings } = await exportCxf(items, { account: { id: "u1", name: "Taylor", email: "t@example.com" }, vaults: [{ id: "v1", name: "Personal" }, { id: "v2", name: "Work" }] });
  assert.equal(header.version.major, 1);
  assert.equal(header.accounts[0].collections.length, 2);
  const cx = header.accounts[0].items[0];
  assert.deepEqual(cx.credentials.map((c) => c.type), ["basic-auth", "passkey", "totp", "custom-fields", "note"]);
  assert.equal(cx.credentials[2].digits, 8);
  assert.equal(header.accounts[0].items[2].credentials[0].type, "ssh-key");
  assert.ok(warnings.some((w) => w.title === "Doc"));

  const json = JSON.stringify(header);
  const r = await importFile({ name: "export.json", bytes: utf8(json) });
  assert.equal(r.format, "cxf");
  const get = (t: string) => r.items.find((x) => x.item.title === t)!;
  const l = get("Site").item;
  assert.equal(getUsername(l), "taylor");
  assert.equal(getPassword(l), "pw-1");
  assert.equal(parseOtp(allFields(l).find((f) => f.type === "otp")!.value)?.digits, 8);
  const pk2 = allFields(l).find((f) => f.type === "passkey")!.passkey!;
  assert.equal(pk2.credentialId, pk.credentialId);
  assert.equal(pk2.userHandle, pk.userHandle);
  assert.deepEqual(cx.credentials[1].fido2Extensions, { hmacCredentials: { algorithm: "hmac-sha256", credWithUV: pk.hmac!.uv, credWithoutUV: pk.hmac!.noUv } });
  assert.deepEqual(pk2.hmac, pk.hmac, "the PRF secrets survive");
  assert.deepEqual(pk2.privateKeyJwk.d, pk.privateKeyJwk.d);
  assert.equal(allFields(l).find((f) => f.label === "recovery")!.value, "r-1");
  assert.equal(l.notes, "notes here");
  assert.deepEqual(l.tags, ["a/b"]);
  assert.equal(l.favorite, true);
  assert.equal(get("Site").vault, r.vaults.find((v) => v.name === "Personal")!.key);
  const c = get("Card").item;
  assert.equal(c.category, "CREDIT_CARD");
  assert.equal(allFields(c).find((f) => f.label === "expiry date")!.value, "2027-08");
  assert.equal(allFields(c).find((f) => f.label === "issuing bank")!.value, "Bank");
  assert.equal(get("Card").vault, r.vaults.find((v) => v.name === "Work")!.key);
  const k = get("Key").item;
  assert.equal(allFields(k)[0].value.split("\n").slice(1, -2).join("").length > 100, true);
  assert.match(allFields(k)[0].value, /OPENSSH PRIVATE KEY/);
  const w = get("Wi-Fi").item;
  assert.equal(allFields(w).find((f) => f.label === "wireless security")!.value, "WPA2 Personal");
  assert.equal(allFields(w).find((f) => f.label === "base station name")!.value, "Router");
  const me = get("Me").item;
  assert.equal(me.category, "IDENTITY");
  assert.equal(allFields(me).find((f) => f.type === "address")!.address!.city, "Town");
  assert.equal(allFields(me).find((f) => f.label === "email")!.value, "t@example.com");
  assert.equal(allFields(me).find((f) => f.label === "initial")!.value, "Q");
  // a second round trip gives exactly the same items (so they're recognised as duplicates)
  const again = await importFile({ name: "again.json", bytes: utf8(JSON.stringify((await exportCxf(r.items.map((x) => ({ ...x.item, vaultId: "v1" })), { account: { id: "u1", name: "T", email: "t@example.com" }, vaults: [{ id: "v1", name: "Personal" }] })).header)) });
  assert.equal(findDuplicates(again, r.items.map((x) => x.item)).size, again.items.length);
  const b = get("Bank").item;
  assert.equal(b.category, "BANK_ACCOUNT", "the OpenPassword extension keeps the category");
  assert.ok(b.archivedAt);
  assert.equal(allFields(b).find((f) => f.label === "account number")!.value, "999");
});
