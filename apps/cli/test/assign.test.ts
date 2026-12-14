import assert from "node:assert/strict";
import { test } from "node:test";
import { allFields, newId, newItem, type Item } from "@openpassword/core";
import { applyAssignments, normalizeMonthYear, parseAssignment, templateAssignments } from "../src/assign.ts";
import { toCliError } from "../src/errors.ts";

const usage = (e: unknown) => toCliError(e)?.exitCode === 2;

test("parseAssignment: field, section, type, escapes, delete", () => {
  assert.deepEqual(parseAssignment("username=alice"), { section: null, label: "username", type: null, value: "alice", raw: "username=alice" });
  const a = parseAssignment("Server Details.port[text]=5432");
  assert.deepEqual([a.section, a.label, a.type, a.value], ["Server Details", "port", "text", "5432"]);
  const b = parseAssignment("password[password]=a=b.c[d]");
  assert.deepEqual([b.section, b.label, b.type, b.value], [null, "password", "password", "a=b.c[d]"], "only the first = splits; the value is taken as is");
  const c = parseAssignment("e\\.g\\. field\\=x=1");
  assert.deepEqual([c.section, c.label, c.value], [null, "e.g. field=x", "1"]);
  const d = parseAssignment("Sec\\.tion.na\\[me\\]=v");
  assert.deepEqual([d.section, d.label], ["Sec.tion", "na[me]"]);
  const del = parseAssignment("Extra.old[delete]");
  assert.deepEqual([del.section, del.label, del.type], ["Extra", "old", "delete"]);
  assert.equal(parseAssignment("empty=").value, "");
  for (const bad of ["novalue", "a.b.c=1", "=x", "f[text]x=1", "f[text=1"]) assert.throws(() => parseAssignment(bad), usage, bad);
});

async function apply(item: Item, ...list: string[]) {
  await applyAssignments(item, list.map(parseAssignment), {
    uploadFile: async (p) => ({ fileId: "file-" + p, name: p.split("/").pop()!, size: 3, mime: "text/plain", sha256: "" }),
    resolveReference: (q) => ({ id: "item-" + q, title: q }),
  });
  return item;
}

test("applyAssignments: template fields by label, new fields and sections, every type", async () => {
  const it = await apply(
    newItem("LOGIN", "v"),
    "username=alice",
    "password=pw",
    "Extra.pin[password]=1234",
    "Extra.mail[email]=a@b.co",
    "Extra.day[date]=2026-02-03",
    "Extra.exp[monthYear]=4/27",
    "Extra.otp[otp]=JBSWY3DPEHPK3PXP",
    "Extra.home[address]=1 Main St, Town, ST, 12345, US",
    "Extra.notes2[multiline]=a\nb",
    "Extra.card[creditCardNumber]=4111-1111-1111-1111",
    "Extra.brand[creditCardType]=Visa",
    "Extra.link[reference]=Other",
    "Extra.att[file]=./x.txt",
    "Extra.site[url]=https://x.test",
    "Extra.tel[phone]=555",
    "notesPlain=hello",
    "newfield=plain",
    "password=secret-later",
  );
  const f = (l: string) => allFields(it).find((x) => x.label === l)!;
  assert.equal(f("username").value, "alice");
  assert.equal(f("password").value, "secret-later");
  assert.equal(f("password").purpose, "PASSWORD", "the template's password field is reused");
  assert.equal(it.sections.length, 2);
  assert.equal(it.sections[1].title, "Extra");
  assert.deepEqual(
    it.sections[1].fields.map((x) => x.type),
    ["concealed", "email", "date", "monthYear", "otp", "address", "multiline", "creditCardNumber", "creditCardType", "reference", "file", "url", "phone"],
  );
  assert.equal(f("exp").value, "2027-04");
  assert.equal(f("card").value, "4111111111111111");
  assert.deepEqual(f("home").address, { street: "1 Main St", city: "Town", state: "ST", zip: "12345", country: "US" });
  assert.equal(f("link").ref, "item-Other");
  assert.equal(f("att").file!.fileId, "file-./x.txt");
  assert.equal(it.notes, "hello");
  assert.equal(f("newfield").type, "text");
  assert.equal(it.sections[0].fields.find((x) => x.label === "newfield") !== undefined, true);
});

test("applyAssignments: type change, delete (and empty section removal), menu options, validation", async () => {
  const it = await apply(newItem("IDENTITY", "v"), "Identification.sex=female", "Identification.first name=Ann", "Extra.x=1");
  assert.equal(allFields(it).find((x) => x.label === "sex")!.value, "Female", "menu options match case-insensitively");
  await apply(it, "Extra.x[delete]");
  assert.ok(!it.sections.some((s) => s.title === "Extra"), "an emptied section goes away");
  await apply(it, "Identification.occupation[password]=spy");
  assert.equal(allFields(it).find((x) => x.label === "occupation")!.type, "concealed");
  for (const bad of ["Identification.sex=robot", "x[date]=2026-13-45", "x[email]=nope", "x[otp]=not base32!", "x[monthYear]=2026/1", "nope[delete]", "Nope.x[delete]", "x[weird]=1", "x[passkey]=1"]) {
    await assert.rejects(apply(newItem("IDENTITY", "v"), bad), usage, bad);
  }
});

test("applyAssignments refuses to change or delete passkeys", async () => {
  const it = newItem("LOGIN", "v");
  it.sections[0].fields.push({ id: newId(), type: "passkey", label: "passkey", value: "", passkey: { credentialId: "c", rpId: "x.test", rpName: "X", userHandle: "u", userName: "a", userDisplayName: "A", privateKeyJwk: { kty: "EC" }, publicKeyCose: "", signCount: 0, createdAt: 1 } });
  await assert.rejects(apply(it, "passkey=x"), usage);
  await assert.rejects(apply(it, "passkey[delete]"), usage);
  await apply(it, "username=still fine");
  assert.equal(allFields(it).find((x) => x.type === "passkey")!.passkey!.rpId, "x.test");
});

test("normalizeMonthYear", () => {
  assert.equal(normalizeMonthYear("2027-4"), "2027-04");
  assert.equal(normalizeMonthYear("04/2027"), "2027-04");
  assert.equal(normalizeMonthYear("4/27"), "2027-04");
  assert.equal(normalizeMonthYear(""), "");
});

test("templateAssignments: flat fields, nested sections, item JSON (null = not revealed, passkeys skipped)", async () => {
  const list = templateAssignments({
    fields: [
      { section: null, label: "username", type: "text", value: "bob" },
      { section: { id: "s", label: "Server" }, label: "port", type: "text", value: "22" },
      { section: { id: "main", label: "" }, label: "password", type: "concealed", value: null },
      { label: "pk", type: "passkey", value: null },
      { label: "home", type: "address", address: { city: "Paris" } },
    ],
    sections: [{ title: "Extra", fields: [{ label: "note", type: "multiline", value: "x" }] }],
  });
  assert.deepEqual(list.map((a) => [a.section, a.label, a.value]), [[null, "username", "bob"], ["Server", "port", "22"], [null, "home", ""], ["Extra", "note", "x"]]);
  const it = await apply(newItem("SERVER", "v"));
  await applyAssignments(it, list);
  assert.equal(allFields(it).find((f) => f.label === "home")!.address!.city, "Paris");
  assert.throws(() => templateAssignments({ fields: [{ label: "", value: "x" }] }), usage);
});
