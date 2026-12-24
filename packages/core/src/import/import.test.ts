import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { assertPasskey } from "../passkey.ts";
import { allFields, getPassword, getUsername, passwordHistory } from "../items.ts";
import { parseOtp } from "../totp.ts";
import type { Item } from "../types.ts";
import { applyImport, defaultImportPlan, detectImportFormat, findDuplicates, importFile, importStats, type ImportSink } from "./index.ts";
import { PENDING_FILE_PREFIX, ImportError, type ImportFile, type ImportResult } from "./types.ts";
import { readZip, writeZip, type ZipInput } from "./zip.ts";
import { parseXml } from "./xml.ts";
import { lastPassDate } from "./lastpass.ts";

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures");
const bytes = (p: string) => new Uint8Array(readFileSync(path.join(dir, p)));
const file = (p: string): ImportFile => ({ name: path.basename(p), bytes: bytes(p) });

function walk(root: string, rel = ""): ZipInput[] {
  const out: ZipInput[] = [];
  for (const n of readdirSync(path.join(root, rel))) {
    const r = rel ? `${rel}/${n}` : n;
    if (statSync(path.join(root, r)).isDirectory()) out.push(...walk(root, r));
    else out.push({ name: r, data: new Uint8Array(readFileSync(path.join(root, r))) });
  }
  return out;
}
/** Zips a fixture folder (the .1pux, Dashlane and Proton Pass samples are ZIP archives). */
export async function zipFixture(folder: string, name: string): Promise<ImportFile> {
  return { name, bytes: await writeZip(walk(path.join(dir, folder))) };
}

const byTitle = (r: ImportResult, title: string): Item => {
  const it = r.items.find((x) => x.item.title === title)?.item;
  assert.ok(it, `item "${title}" missing; have ${r.items.map((x) => x.item.title).join(", ")}`);
  return it;
};
const field = (i: Item, label: string, section?: string) => i.sections.filter((s) => section === undefined || s.title === section).flatMap((s) => s.fields).find((f) => f.label.toLowerCase() === label.toLowerCase() && (f.value || f.address || f.file));
const val = (i: Item, label: string, section?: string) => field(i, label, section)?.value ?? "";
const otp = (i: Item) => allFields(i).find((f) => f.type === "otp")?.value ?? "";

// ───────────────────────────── building blocks ─────────────────────────────

test("zip: write → read round trip, stored and deflated, CRC checked", async () => {
  const big = "x".repeat(10_000);
  const z = await writeZip([{ name: "a.txt", data: "hello" }, { name: "dir/b.txt", data: big }, { name: "ünï.bin", data: new Uint8Array([0, 1, 2, 255]) }]);
  const entries = readZip(z);
  assert.deepEqual(entries.map((e) => e.name), ["a.txt", "dir/b.txt", "ünï.bin"]);
  assert.equal(await entries[0].text(), "hello");
  assert.equal(entries[1].method, 8, "large entry is deflated");
  assert.equal(await entries[1].text(), big);
  assert.deepEqual([...(await entries[2].read())], [0, 1, 2, 255]);
  const bad = z.slice();
  bad[36] ^= 0xff; // damage the first entry's data (local header 30 + name 5)
  await assert.rejects(readZip(bad)[0].read());
});

test("xml: entities, CDATA, attributes, self-closing", () => {
  const doc = parseXml(`<?xml version="1.0"?><!-- c --><a x="1 &amp; 2"><b>&lt;hi&gt; &#65;&#x42;</b><c/><d><![CDATA[<raw>]]></d></a>`);
  const a = doc.children[0];
  assert.equal(a.attrs.x, "1 & 2");
  assert.equal(a.children[0].text, "<hi> AB");
  assert.equal(a.children[1].name, "c");
  assert.equal(a.children[2].text, "<raw>");
  assert.throws(() => parseXml("<a><b></a>"));
  assert.throws(() => parseXml(`<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>`), "no internal DTD subsets (no XXE)");
});

test("LastPass dates", () => {
  assert.equal(lastPassDate("March,2028", true), "2028-03");
  assert.equal(lastPassDate("July,4,1990"), "1990-07-04");
  assert.equal(lastPassDate(","), ",");
});

// ───────────────────────────── detection ─────────────────────────────

test("detects every sample's format", async () => {
  const cases: [ImportFile, string][] = [
    [await zipFixture("1pux", "1PasswordExport.1pux"), "1pux"],
    [file("1password.csv"), "1password-csv"],
    [file("bitwarden.json"), "bitwarden-json"],
    [file("bitwarden-encrypted.json"), "bitwarden-json"],
    [file("bitwarden.csv"), "bitwarden-csv"],
    [file("lastpass.csv"), "lastpass-csv"],
    [file("chrome.csv"), "chrome-csv"],
    [file("firefox.csv"), "firefox-csv"],
    [file("safari.csv"), "safari-csv"],
    [await zipFixture("dashlane", "dashlane.zip"), "dashlane-csv"],
    [file("dashlane/credentials.csv"), "dashlane-csv"],
    [await zipFixture("proton", "proton.zip"), "proton-pass-json"],
    [file("proton/Proton Pass/data.json"), "proton-pass-json"],
    [file("proton.csv"), "proton-pass-csv"],
    [file("keepass.xml"), "keepass-xml"],
    [file("keeper.json"), "keeper-json"],
    [file("enpass.json"), "enpass-json"],
    [file("nordpass.csv"), "nordpass-csv"],
    [file("cxf.json"), "cxf"],
  ];
  for (const [f, want] of cases) assert.equal(await detectImportFormat(f), want, f.name);
  // Keeper's CSV has no header row: it's read when the person says it's from Keeper
  const r = await importFile(file("keeper.csv"), { source: "keeper" });
  assert.equal(r.format, "keeper-csv");
  await assert.rejects(importFile(file("chrome.csv"), { source: "lastpass" }), /doesn't look like a LastPass export/);
});

// ───────────────────────────── 1Password ─────────────────────────────

test("1Password .1pux: vaults, categories, fields, files, history, archive, passkey note", async () => {
  const r = await importFile(await zipFixture("1pux", "export.1pux"));
  assert.equal(r.format, "1pux");
  assert.deepEqual(r.vaults.map((v) => [v.name, v.personal]), [["Private", true], ["Work", false]]);
  assert.equal(r.items.length, 10);

  const gh = byTitle(r, "GitHub");
  assert.equal(gh.category, "LOGIN");
  assert.equal(getUsername(gh), "taylor@example.com");
  assert.equal(getPassword(gh), "Gh-Secr3t!pass");
  assert.equal(gh.favorite, true);
  assert.deepEqual(gh.tags, ["Work/Dev", "favorites"]);
  assert.deepEqual(gh.websites.map((w) => [w.url, w.label]), [["https://github.com/login", "website"], ["https://gist.github.com", "gist"]]);
  assert.match(otp(gh), /^otpauth:\/\/totp\/GitHub/);
  assert.equal(val(gh, "recovery code", "Security"), "1111-2222-3333");
  assert.equal(field(gh, "recovery code")!.type, "concealed");
  assert.equal(val(gh, "since"), "2020-01-01");
  assert.equal(val(gh, "backup email"), "backup@example.com");
  assert.equal(val(gh, "organisation", "Login fields"), "org-taylor");
  assert.ok(!field(gh, "remember_me"), "checkboxes are skipped");
  assert.equal(gh.notes, "## Recovery\nCodes are in the **safe**.");
  assert.equal(gh.createdAt, 1600000000_000);
  assert.equal(gh.updatedAt, 1700000000_000);
  const receipt = field(gh, "receipt")!;
  assert.ok(receipt.file?.fileId.startsWith(PENDING_FILE_PREFIX));
  assert.equal(receipt.file!.name, "lease.pdf");
  assert.deepEqual(passwordHistory(gh).map((h) => h.value), ["old-pass-2", "old-pass-1"]);
  assert.ok(r.warnings.some((w) => w.title === "GitHub" && /passkey/.test(w.message)));

  const card = byTitle(r, "Visa Rewards");
  assert.equal(card.category, "CREDIT_CARD");
  assert.equal(val(card, "cardholder name"), "Taylor Example");
  assert.equal(val(card, "type"), "Visa");
  assert.equal(val(card, "number"), "4111111111111111");
  assert.equal(val(card, "verification number"), "123");
  assert.equal(val(card, "expiry date"), "2027-12");
  assert.equal(val(card, "issuing bank", "Contact Information"), "Example Bank");
  assert.equal(val(card, "PIN", "Additional Details"), "4321");
  assert.equal(val(card, "rewards tier"), "Gold");
  assert.equal(card.sections.filter((s) => s.title === "Contact Information").length, 1, "sections merge into the template's");

  const id = byTitle(r, "Taylor (personal)");
  assert.equal(val(id, "first name"), "Taylor");
  assert.equal(val(id, "sex"), "Female");
  assert.equal(val(id, "birth date"), "1990-01-01");
  assert.equal(field(id, "address")!.address!.city, "Springfield");
  assert.equal(val(id, "cell"), "+1 555 0101");
  assert.equal(val(id, "email"), "taylor@example.com");
  assert.equal(val(id, "skype", "Internet Details"), "taylor.ex");

  const doc = byTitle(r, "Passport scan");
  assert.equal(doc.category, "DOCUMENT");
  const f = allFields(doc).find((x) => x.type === "file")!;
  assert.equal(f.file!.name, "passport-scan.txt");
  assert.equal(new TextDecoder().decode(await r.files[f.file!.fileId.slice(PENDING_FILE_PREFIX.length)].read()), "Passport scan placeholder\n");

  const pw = byTitle(r, "Old router");
  assert.equal(pw.category, "PASSWORD");
  assert.equal(getPassword(pw), "router-admin-2017");
  assert.ok(pw.archivedAt);
  assert.equal(pw.websites[0]?.url, "http://192.168.1.1");

  assert.equal(byTitle(r, "Deploy key").category, "SSH_KEY");
  assert.match(val(byTitle(r, "Deploy key"), "private key"), /OPENSSH PRIVATE KEY/);
  const odd = byTitle(r, "Mystery item");
  assert.equal(odd.category, "SECURE_NOTE");
  assert.equal(val(odd, "code", "Details"), "XYZ");
  assert.ok(r.warnings.some((w) => w.title === "Mystery item"));

  const bank = byTitle(r, "Company checking");
  assert.equal(r.items.find((x) => x.item === bank)!.vault, r.vaults[1].key);
  assert.equal(val(bank, "type"), "Checking", "menu values match the template's options");
  assert.equal(val(bank, "account number"), "000123456789");
  assert.equal(val(bank, "phone", "Branch Information"), "555-0199");

  const st = importStats(r);
  assert.equal(st.total, 10);
  assert.equal(st.byCategory.LOGIN, 2);
  assert.equal(st.files, 2);
  assert.equal(st.archived, 1);
});

test("1Password CSV", async () => {
  const r = await importFile(file("1password.csv"));
  assert.equal(r.items.length, 2);
  const gh = byTitle(r, "GitHub");
  assert.equal(gh.favorite, true);
  assert.deepEqual(gh.tags, ["Work", "Dev"]);
  assert.equal(gh.notes, "Line one\nline two");
  assert.ok(parseOtp(otp(gh)));
  assert.ok(byTitle(r, "Old forum").archivedAt);
});

// ───────────────────────────── Bitwarden ─────────────────────────────

test("Bitwarden JSON: logins with passkeys, cards, identities, notes, SSH keys, history, folders", async () => {
  const r = await importFile(file("bitwarden.json"));
  assert.equal(r.items.length, 6);
  const s = byTitle(r, "Example Social");
  assert.equal(getUsername(s), "taylor");
  assert.equal(getPassword(s), "Soc-pass-3");
  assert.deepEqual(s.websites.map((w) => w.url), ["https://social.example", "https://m.social.example"]);
  assert.deepEqual(s.tags, ["Social"]);
  assert.equal(s.favorite, true);
  assert.equal(val(s, "PIN"), "1234");
  assert.equal(field(s, "PIN")!.type, "concealed");
  assert.equal(val(s, "Verified"), "true");
  assert.ok(!field(s, "Linked user"), "linked fields are skipped");
  assert.deepEqual(passwordHistory(s).map((h) => h.value), ["old-tw-2", "old-tw-1"]);
  const pk = allFields(s).find((f) => f.type === "passkey")!.passkey!;
  assert.equal(pk.rpId, "social.example");
  assert.equal(pk.userName, "taylor");
  assert.equal(pk.credentialId, "X30aDCs-T2CaGwwtPk9aaw", "GUID-shaped credential ids become their 16 bytes");
  // the imported passkey can sign
  const a = await assertPasskey(pk, { challenge: "AAAA", origin: "https://social.example" });
  assert.ok(a.signature.length > 60);

  const card = byTitle(r, "Travel Visa");
  assert.equal(val(card, "expiry date"), "2029-07");
  assert.equal(val(card, "type"), "Visa");
  assert.equal(val(card, "verification number"), "987");
  assert.deepEqual(card.tags, ["Finance/Cards"]);

  const me = byTitle(r, "Me");
  assert.equal(val(me, "first name"), "Taylor");
  assert.equal(val(me, "initial"), "Q");
  assert.equal(field(me, "address")!.address!.street, "1 Main St, Apt 2");
  assert.equal(val(me, "social security number"), "078-05-1120");
  assert.equal(byTitle(r, "Alarm codes").notes, "front 1122\nback 3344");
  assert.match(val(byTitle(r, "Build server key"), "private key"), /OPENSSH/);
  assert.equal(val(byTitle(r, "Build server key"), "fingerprint"), "SHA256:xyz");
  const steam = byTitle(r, "Steam");
  assert.equal(val(steam, "Steam Guard secret"), "ABCDEFGHIJ");
});

test("Bitwarden password-protected export: asks for the password, decrypts, rejects a wrong one", async () => {
  const enc = new TextEncoder();
  const bin = (b: Uint8Array) => Buffer.from(b).toString("base64");
  const salt = "c2FsdC1mb3ItdGVzdA==";
  const iterations = 1000;
  const master = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations }, await crypto.subtle.importKey("raw", enc.encode("hunter2"), "PBKDF2", false, ["deriveBits"]), 256));
  const sign = async (k: Uint8Array<ArrayBuffer>, d: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.sign("HMAC", await crypto.subtle.importKey("raw", k, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]), d));
  const encKeyBytes = await sign(master, new Uint8Array([...enc.encode("enc"), 1]));
  const macKey = await sign(master, new Uint8Array([...enc.encode("mac"), 1]));
  const encKey = await crypto.subtle.importKey("raw", encKeyBytes, "AES-CBC", false, ["encrypt"]);
  const encString = async (text: string) => {
    const iv = crypto.getRandomValues(new Uint8Array(16));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, encKey, enc.encode(text)));
    return `2.${bin(iv)}|${bin(ct)}|${bin(await sign(macKey, new Uint8Array([...iv, ...ct])))}`;
  };
  const plain = JSON.stringify({ encrypted: false, folders: [], items: [{ type: 1, name: "Example", login: { username: "me", password: "pw-1", uris: [{ uri: "https://example.com" }] } }] });
  const exported = { encrypted: true, passwordProtected: true, salt, kdfType: 0, kdfIterations: iterations, encKeyValidation_DO_NOT_EDIT: await encString(crypto.randomUUID()), data: await encString(plain) };
  const f: ImportFile = { name: "bitwarden_encrypted_export.json", bytes: enc.encode(JSON.stringify(exported)) as ImportFile["bytes"] };

  await assert.rejects(importFile(f), (e: unknown) => e instanceof ImportError && e.code === "passphrase");
  await assert.rejects(importFile(f, { passphrase: "wrong" }), (e: unknown) => e instanceof ImportError && e.code === "passphrase" && /Wrong password/.test(e.message));
  const r = await importFile(f, { passphrase: "hunter2" });
  assert.equal(r.items.length, 1);
  assert.equal(getPassword(r.items[0].item), "pw-1");
  await assert.rejects(importFile({ ...f, bytes: enc.encode(JSON.stringify({ ...exported, kdfType: 1 })) as ImportFile["bytes"] }, { passphrase: "hunter2" }), (e: unknown) => e instanceof ImportError && e.code === "encrypted");
});

test("Bitwarden CSV", async () => {
  const r = await importFile(file("bitwarden.csv"));
  assert.equal(r.items.length, 3);
  const tw = byTitle(r, "Twitter");
  assert.deepEqual(tw.websites.map((w) => w.url), ["https://twitter.com", "https://x.com"]);
  assert.equal(val(tw, "PIN"), "1234");
  assert.equal(val(tw, "Recovery"), "abc-def");
  assert.equal(byTitle(r, "Wi-Fi").category, "SECURE_NOTE");
  assert.deepEqual(byTitle(r, "Jira").tags, ["Work"]);
  assert.ok(r.skipped.some((s) => s.title === "My Visa"));
});

// ───────────────────────────── LastPass ─────────────────────────────

test("LastPass CSV: logins, notes, typed notes, folders, favourites", async () => {
  const r = await importFile(file("lastpass.csv"));
  assert.equal(r.items.length, 7);
  const amz = byTitle(r, "Amazon");
  assert.equal(amz.favorite, true);
  assert.deepEqual(amz.tags, ["Shopping"]);
  assert.equal(amz.notes, "Prime renews in May");
  const home = byTitle(r, "Home codes");
  assert.equal(home.category, "SECURE_NOTE");
  assert.deepEqual(home.tags, ["Home/Security"]);
  assert.equal(home.notes, "Door code 4455\nAlarm 9911");
  const card = byTitle(r, "Travel card");
  assert.equal(card.category, "CREDIT_CARD");
  assert.equal(val(card, "cardholder name"), "Taylor Example");
  assert.equal(val(card, "type"), "Mastercard");
  assert.equal(val(card, "expiry date"), "2028-03");
  assert.equal(val(card, "valid from"), "2022-01");
  assert.equal(card.notes, "Use for travel\nsecond line");
  const addr = byTitle(r, "Home address");
  assert.equal(addr.category, "IDENTITY");
  assert.equal(val(addr, "first name"), "Taylor");
  assert.equal(val(addr, "birth date"), "1990-07-04");
  assert.deepEqual(field(addr, "address")!.address, { street: "1 Main St, Apt 2", city: "Springfield", state: "IL", zip: "12345", country: "US" });
  const bank = byTitle(r, "Savings");
  assert.equal(bank.category, "BANK_ACCOUNT");
  assert.equal(val(bank, "type"), "Savings");
  assert.equal(val(bank, "SWIFT"), "EXAMUS33");
  const ins = byTitle(r, "Car insurance");
  assert.equal(ins.category, "SECURE_NOTE");
  assert.equal(val(ins, "Policy Number"), "POL-778");
  assert.ok(r.warnings.some((w) => w.title === "Car insurance"));
  assert.ok(otp(byTitle(r, "Webmail")));
});

// ───────────────────────────── browsers ─────────────────────────────

test("Chrome / Edge / Brave CSV", async () => {
  const r = await importFile(file("chrome.csv"));
  assert.equal(r.items.length, 3);
  const g = byTitle(r, "accounts.google.com");
  assert.equal(getPassword(g), 'pa,ss"word');
  assert.equal(g.notes, "recovery phone ends 42");
  assert.ok(byTitle(r, "intranet.local"), "untitled rows are named after the website");
});

test("Firefox CSV: hosts, dates, skips Firefox's own entry", async () => {
  const r = await importFile(file("firefox.csv"));
  assert.equal(r.items.length, 2);
  const m = byTitle(r, "mozilla.org");
  assert.equal(m.createdAt, 1600000000000);
  assert.equal(m.updatedAt, 1650000000000);
  assert.equal(m.websites.length, 2);
  assert.match(byTitle(r, "router.home").notes, /Router Admin/);
  assert.equal(r.skipped.length, 1);
});

test("Safari / Apple Passwords CSV", async () => {
  const r = await importFile(file("safari.csv"));
  assert.equal(r.items.length, 2);
  const e = byTitle(r, "example.com (taylor)");
  assert.equal(e.notes, "Shared with family");
  assert.equal(parseOtp(otp(e))?.secret, "GEZDGNBVGY3TQOJQ");
});

// ───────────────────────────── others ─────────────────────────────

test("Dashlane ZIP: credentials, notes, payments, IDs, personal info", async () => {
  const r = await importFile(await zipFixture("dashlane", "dashlane.zip"));
  assert.equal(r.items.length, 8);
  const nf = byTitle(r, "Netflix");
  assert.equal(getUsername(nf), "taylor@example.com");
  assert.equal(val(nf, "username 2"), "taylor");
  assert.deepEqual(nf.tags, ["Entertainment"]);
  assert.ok(otp(byTitle(r, "GitLab")));
  assert.equal(byTitle(r, "Locker").notes, "Code 2468");
  assert.equal(val(byTitle(r, "Visa Gold"), "expiry date"), "2028-06");
  assert.equal(byTitle(r, "Checking").category, "BANK_ACCOUNT");
  const pp = r.items.find((x) => x.item.category === "PASSPORT")!.item;
  assert.equal(val(pp, "number"), "X1234567");
  assert.equal(val(pp, "expiry date"), "2030-01-14");
  const dl = r.items.find((x) => x.item.category === "DRIVER_LICENSE")!.item;
  assert.equal(val(dl, "expiry date"), "2029-03");
  const me = byTitle(r, "Me");
  assert.equal(val(me, "first name"), "Taylor");
  assert.equal(field(me, "address")!.address!.zip, "12345");
});

test("Proton Pass JSON (ZIP): vaults, logins, aliases, cards, identities, trash", async () => {
  const r = await importFile(await zipFixture("proton", "Proton Pass_export.zip"));
  assert.deepEqual(r.vaults.map((v) => [v.name, v.personal]), [["Personal", true], ["Family", false]]);
  assert.equal(r.items.length, 6);
  const pm = byTitle(r, "Proton Mail");
  assert.equal(getUsername(pm), "taylor@proton.me");
  assert.equal(pm.websites.length, 2);
  assert.equal(pm.favorite, true);
  assert.equal(val(pm, "recovery"), "rec-123");
  assert.equal(allFields(pm).filter((f) => f.type === "otp").length, 2);
  assert.equal(getUsername(byTitle(r, "Shopping alias")), "shop.xyz@passmail.net");
  assert.equal(val(byTitle(r, "Debit card"), "expiry date"), "2028-11");
  assert.ok(byTitle(r, "Old login").trashedAt);
  const me = byTitle(r, "Me");
  assert.equal(r.items.find((x) => x.item === me)!.vault, "share-family");
  assert.equal(val(me, "passport number"), "X1234567");
});

test("Proton Pass CSV", async () => {
  const r = await importFile(file("proton.csv"));
  assert.equal(r.items.length, 3);
  assert.deepEqual(r.vaults.map((v) => v.name), ["Personal", "Family"]);
  assert.equal(getUsername(byTitle(r, "Proton Mail")), "taylor@proton.me");
  assert.equal(r.skipped.length, 1);
});

test("KeePass XML: groups as tags, attachments (gzip), custom fields, history, legacy TOTP, recycle bin", async () => {
  const r = await importFile(file("keepass.xml"));
  assert.equal(r.items.length, 3);
  const mail = byTitle(r, "Mail & Calendar");
  assert.equal(getPassword(mail), "M<ai>l-pass-1");
  assert.deepEqual(mail.websites.map((w) => w.url), ["https://mail.example.com", "https://calendar.example.com"]);
  assert.deepEqual(mail.tags, ["personal", "email"]);
  assert.equal(val(mail, "Recovery code"), "ABCD-EFGH");
  assert.equal(field(mail, "Recovery code")!.type, "concealed");
  assert.equal(mail.notes, "Line 1\nLine 2");
  assert.ok(parseOtp(otp(mail)));
  const att = field(mail, "db-config.txt")!;
  assert.equal(new TextDecoder().decode(await r.files[att.file!.fileId.slice(PENDING_FILE_PREFIX.length)].read()), "server: db.internal\nport: 5432\n");
  assert.deepEqual(passwordHistory(mail as Item).map((h) => h.value), ["old-mail-pass"]);
  const build = byTitle(r, "Build box");
  assert.deepEqual(build.tags, ["Work/Servers"]);
  assert.equal(parseOtp(otp(build))?.digits, 8);
  assert.equal(val(build, "expires"), "2025-12-31");
  const door = byTitle(r, "Door codes");
  assert.equal(door.category, "SECURE_NOTE");
  assert.equal(door.notes, "Front: 1234 <main>\nBack: 5678");
  assert.ok(r.skipped.some((s) => s.title === "Recycle Bin"));
});

test("Keeper JSON and CSV", async () => {
  const r = await importFile(file("keeper.json"));
  assert.equal(r.items.length, 5);
  const d = byTitle(r, "Dropbox");
  assert.ok(otp(d));
  assert.equal(val(d, "Team ID"), "T-42");
  assert.equal(val(d, "Security question"), "First pet");
  assert.deepEqual(d.tags, ["Personal/Cloud"]);
  const amex = byTitle(r, "Corporate Amex");
  assert.equal(amex.category, "CREDIT_CARD");
  assert.equal(val(amex, "number"), "378282246310005");
  assert.equal(val(amex, "expiry date"), "2029-09");
  assert.equal(val(amex, "PIN"), "5555");
  assert.deepEqual(amex.tags, ["Engineering/Cards"]);
  const db = byTitle(r, "Prod DB");
  assert.equal(db.category, "DATABASE");
  assert.equal(val(db, "server"), "db.example.com");
  assert.equal(val(db, "port"), "5432");
  assert.equal(getUsername(db), "app");
  assert.equal(byTitle(r, "Server notes").notes, "Reboot on Sundays");
  assert.ok(r.warnings.some((w) => w.title === "Pet insurance"));

  const c = await importFile(file("keeper.csv"), { format: "keeper-csv" });
  assert.equal(c.items.length, 3);
  const db2 = byTitle(c, "Dropbox");
  assert.ok(otp(db2));
  assert.equal(val(db2, "Security question"), "First pet");
  assert.deepEqual(byTitle(c, "VPN").tags, ["Work", "Engineering"]);
});

test("Enpass JSON: folders, sections, cards, attachments, archive", async () => {
  const r = await importFile(file("enpass.json"));
  assert.equal(r.items.length, 3);
  const a = byTitle(r, "Acme portal");
  assert.equal(getUsername(a), "taylor");
  assert.equal(getPassword(a), "Acm-pass-1");
  assert.equal(val(a, "E-mail"), "taylor@acme.example");
  assert.equal(a.websites[0].url, "https://portal.acme.example");
  assert.equal(val(a, "Security answer", "Additional Details"), "blue");
  assert.ok(!field(a, "Old"), "deleted fields are skipped");
  assert.deepEqual(a.tags, ["Work/Clients"]);
  assert.ok(otp(a));
  const att = field(a, "contract.txt")!;
  assert.equal(new TextDecoder().decode(await r.files[att.file!.fileId.slice(PENDING_FILE_PREFIX.length)].read()), "contract text");
  const mc = byTitle(r, "Mastercard");
  assert.equal(val(mc, "expiry date"), "2027-04");
  assert.equal(val(mc, "type"), "Mastercard");
  assert.equal(val(mc, "issuing bank"), "Example Bank");
  assert.ok(byTitle(r, "Archived note").archivedAt);
});

test("NordPass CSV", async () => {
  const r = await importFile(file("nordpass.csv"));
  assert.equal(r.items.length, 4);
  const s = byTitle(r, "Slack");
  assert.deepEqual(s.websites.map((w) => w.url), ["https://slack.com", "https://app.slack.com"]);
  assert.equal(val(s, "workspace"), "acme");
  assert.equal(field(s, "recovery")!.type, "concealed");
  assert.deepEqual(s.tags, ["Work"]);
  const amex = byTitle(r, "Amex");
  assert.equal(val(amex, "type"), "American Express");
  assert.equal(val(amex, "expiry date"), "2029-09");
  const t = byTitle(r, "Taylor");
  assert.equal(val(t, "first name"), "Taylor");
  assert.equal(val(t, "last name"), "Q Example");
});

test("CXF import: collections, passkeys, TOTP, cards, Wi-Fi, identity, SSH, unsupported parts", async () => {
  const r = await importFile(file("cxf.json"));
  assert.equal(r.items.length, 7);
  assert.deepEqual(r.vaults.map((v) => v.name), ["Work"]);
  const site = byTitle(r, "Example Site");
  assert.equal(getPassword(site), "Site-pass-1");
  assert.equal(site.notes, "Primary account");
  assert.equal(site.createdAt, 1700000000_000);
  assert.equal(parseOtp(otp(site))?.issuer, "Example Site");
  assert.equal(val(site, "Android app"), "com.example.site");
  const pk = allFields(site).find((f) => f.type === "passkey")!.passkey!;
  assert.equal(pk.credentialId, "AQIDBAUGBwgJCgsMDQ4PEA");
  await assertPasskey(pk, { challenge: "AAAA", origin: "https://site.example" });
  const card = byTitle(r, "Corporate card");
  assert.equal(card.category, "CREDIT_CARD");
  assert.equal(val(card, "expiry date"), "2027-08");
  assert.equal(val(card, "valid from"), "2023-08");
  const wifi = byTitle(r, "Office Wi-Fi");
  assert.equal(wifi.category, "WIRELESS_ROUTER");
  assert.equal(val(wifi, "wireless security"), "WPA2 Personal");
  const home = byTitle(r, "Home");
  assert.equal(home.category, "IDENTITY");
  assert.equal(field(home, "address")!.address!.state, "IL");
  const key = byTitle(r, "Deploy key");
  assert.match(val(key, "private key"), /BEGIN OPENSSH PRIVATE KEY/);
  const api = byTitle(r, "API token");
  assert.equal(val(api, "credential"), "sk_live_abc");
  assert.equal(val(api, "rate per minute", "Limits"), "1000");
  assert.deepEqual(api.tags, ["Dev"], "nested collections become tags");
  assert.ok(r.warnings.some((w) => /contract\.pdf/.test(w.message)));
  assert.ok(r.warnings.some((w) => /loyalty-card/.test(w.message)));
});

test("CXF import: passkey extensions (PRF secrets kept, anything else reported)", async () => {
  const uv = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
  const noUv = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
  const run = async (fido2Extensions: unknown) => {
    const f = file("cxf.json");
    const json = JSON.parse(new TextDecoder().decode(f.bytes));
    for (const i of json.accounts[0].items) for (const c of i.credentials) if (c.type === "passkey") c.fido2Extensions = fido2Extensions;
    const r = await importFile({ ...f, bytes: new TextEncoder().encode(JSON.stringify(json)) });
    return { hmac: allFields(byTitle(r, "Example Site")).find((x) => x.type === "passkey")!.passkey!.hmac, warned: r.warnings.some((w) => /extension data/.test(w.message)) };
  };
  const hmacCredentials = { algorithm: "hmac-sha256", credWithUV: uv, credWithoutUV: noUv };
  assert.deepEqual(await run({ hmacCredentials }), { hmac: { uv, noUv }, warned: false });
  assert.deepEqual(await run({}), { hmac: undefined, warned: false });
  assert.deepEqual(await run({ hmacCredentials, largeBlob: { size: 1, data: "AA" } }), { hmac: { uv, noUv }, warned: true });
  // another algorithm, or secrets of the wrong size, can't be used
  assert.deepEqual(await run({ hmacCredentials: { ...hmacCredentials, algorithm: "hmac-sha512" } }), { hmac: undefined, warned: true });
  assert.deepEqual(await run({ hmacCredentials: { ...hmacCredentials, credWithUV: "AAEC" } }), { hmac: undefined, warned: true });
});

// ───────────────────────────── duplicates and applying ─────────────────────────────

test("duplicates against existing items and within the file", async () => {
  const r = await importFile(file("chrome.csv"));
  const again = await importFile(file("chrome.csv"));
  const existing = again.items.slice(0, 1).map((x) => ({ ...x.item, vaultId: "v" }));
  const d = findDuplicates(r, existing);
  assert.deepEqual([...d.keys()], [0]);
  assert.equal(d.get(0), existing[0].id);
  const twice: ImportResult = { ...r, items: [...r.items, ...again.items] };
  assert.equal(findDuplicates(twice, []).size, 3);
});

test("applyImport: creates vaults, uploads each file once per vault, skips duplicates", async () => {
  const r = await importFile(await zipFixture("1pux", "export.1pux"));
  const vaults: string[] = [];
  const uploads: { vaultId: string; name: string; size: number }[] = [];
  const saved: Item[] = [];
  const sink: ImportSink = {
    createVault: async (a) => {
      vaults.push(a.name);
      return `new-${vaults.length}`;
    },
    uploadFile: async (vaultId, f) => {
      uploads.push({ vaultId, name: f.name, size: f.data.length });
      return { fileId: `file-${uploads.length}`, name: f.name, size: f.data.length, mime: f.mime, sha256: "" };
    },
    saveItem: async (i) => void saved.push(i),
  };
  const plan = defaultImportPlan(r, "personal", true);
  plan.skip = new Set([0]);
  const progress: number[] = [];
  const sum = await applyImport(r, plan, sink, (p) => progress.push(p.done));
  assert.deepEqual(vaults, ["Work"], "the personal vault maps to the chosen vault; others are created");
  assert.equal(sum.imported, 9);
  assert.equal(sum.skipped, 1);
  assert.equal(sum.failed.length, 0);
  assert.equal(saved.find((i) => i.title === "Company checking")!.vaultId, "new-1");
  assert.equal(saved.find((i) => i.title === "Passport scan")!.vaultId, "personal");
  assert.ok(!saved.some((i) => i.title === "GitHub"), "skipped");
  assert.deepEqual(uploads, [{ vaultId: "personal", name: "passport-scan.txt", size: 26 }]);
  const doc = saved.find((i) => i.title === "Passport scan")!;
  assert.equal(allFields(doc).find((f) => f.type === "file")!.file!.fileId, "file-1");
  assert.equal(progress.at(-1), 9);
});
