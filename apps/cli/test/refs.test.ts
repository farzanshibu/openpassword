import assert from "node:assert/strict";
import { test } from "node:test";
import { newId, newItem, parseOtp, totp, type Item, type Vault } from "@openpassword/core";
import { CliError, toCliError } from "../src/errors.ts";
import { injectTemplate, isReferenceValue, resolveEnvValue, findReferences } from "../src/inject.ts";
import { expandEnv, parseRef, resolveRef, resolveText, type ResolveDeps } from "../src/refs.ts";
import { fieldReference } from "../src/render.ts";

const exitOf = (code: number) => (e: unknown) => toCliError(e)?.exitCode === code;

test("parseRef: 3 and 4 segments, percent-encoding, attributes", () => {
  assert.deepEqual(parseRef("opw://Personal/GitHub/password"), { vault: "Personal", item: "GitHub", section: null, field: "password", attribute: "value", sshFormat: null, raw: "opw://Personal/GitHub/password" });
  const r = parseRef("opw://My Vault/A%2FB item/Server Details/port?attribute=type");
  assert.deepEqual([r.vault, r.item, r.section, r.field, r.attribute], ["My Vault", "A/B item", "Server Details", "port", "type"]);
  assert.equal(parseRef("opw://v/i/one-time password?attribute=OTP").attribute, "otp");
  for (const bad of ["op://v/i/f", "opw://v/i", "opw://v/i/s/f/x", "opw://v//f", "opw://v/i/f?attribute=nope", "opw://v/i/f?x=1", "opw://v/i/%E0%A4%A"]) {
    assert.throws(() => parseRef(bad), exitOf(2), bad);
  }
});

test("expandEnv: $VAR and ${VAR}; unset is an error", () => {
  assert.equal(expandEnv("opw://$ENV/db-${APP}/password", { ENV: "prod", APP: "api" }), "opw://prod/db-api/password");
  assert.throws(() => expandEnv("opw://$NOPE/x/y", {}), exitOf(2));
});

// a small in-memory account
const vault = (id: string, name: string): Vault => ({ id, name, description: "", icon: "vault", color: "#000", type: "shared", permission: "manage", createdAt: 0, updatedAt: 0, memberCount: 1, travelSafe: false });
const vaults = [vault("v1", "Personal"), vault("v2", "Eng")];
const OTP = "otpauth://totp/X:a?secret=JBSWY3DPEHPK3PXP&issuer=X";
function login(vaultId: string, title: string): Item {
  const it = newItem("LOGIN", vaultId);
  it.title = title;
  it.sections[0].fields[0].value = "alice";
  it.sections[0].fields[1].value = "pw-1";
  it.sections[0].fields.push({ id: newId(), type: "otp", label: "one-time password", value: OTP });
  it.sections.push({ id: newId(), title: "Server", fields: [{ id: newId(), type: "text", label: "port", value: "5432" }, { id: newId(), type: "file", label: "cert", value: "cert.pem", file: { fileId: "f1", name: "cert.pem", size: 4, mime: "text/plain", sha256: "" } }] });
  it.notes = "some notes";
  return it;
}
const gh = login("v1", "GitHub");
const db = login("v2", "DB");
const dup1 = login("v2", "Dup");
const dup2 = login("v2", "Dup");
const deps: ResolveDeps = { data: { vaults, items: Object.fromEntries([gh, db, dup1, dup2].map((i) => [i.id, i])) }, readFile: async () => new TextEncoder().encode("CERT") };

test("resolveRef: labels, purposes, sections, ids, pseudo fields, attributes, files", async () => {
  const v = async (r: string) => (await resolveRef(deps, parseRef(r))).value;
  assert.equal(await v("opw://Personal/GitHub/username"), "alice");
  assert.equal(await v("opw://personal/github/PASSWORD"), "pw-1");
  assert.equal(await v(`opw://v1/${gh.id}/password`), "pw-1");
  assert.equal(await v("opw://Eng/DB/Server/port"), "5432");
  assert.equal(await v("opw://Eng/DB/port"), "5432", "searches other sections too");
  assert.equal(await v("opw://Personal/GitHub/notesPlain"), "some notes");
  assert.equal(await v("opw://Personal/GitHub/title"), "GitHub");
  assert.equal(await v("opw://Personal/GitHub/password?attribute=type"), "concealed");
  assert.equal(await v("opw://Personal/GitHub/one-time password"), OTP);
  const code = await v("opw://Personal/GitHub/one-time password?attribute=otp");
  assert.ok((await Promise.all([-30_000, 0, 30_000].map(async (d) => (await totp(parseOtp(OTP)!, Date.now() + d)).code))).includes(code as string));
  assert.deepEqual(await v("opw://Eng/DB/Server/cert"), new TextEncoder().encode("CERT"));
  assert.equal(await resolveText(deps, "opw://Eng/DB/cert"), "CERT");
});

test("resolveRef: not found and ambiguous are exit 4; wrong attribute use too", async () => {
  await assert.rejects(resolveRef(deps, parseRef("opw://Nope/GitHub/username")), exitOf(4));
  await assert.rejects(resolveRef(deps, parseRef("opw://Personal/Nope/username")), exitOf(4));
  await assert.rejects(resolveRef(deps, parseRef("opw://Personal/GitHub/nope")), exitOf(4));
  await assert.rejects(resolveRef(deps, parseRef("opw://Personal/GitHub/Nope/port")), exitOf(4));
  await assert.rejects(resolveRef(deps, parseRef("opw://Eng/Dup/username")), (e: unknown) => toCliError(e)?.code === "ambiguous");
  await assert.rejects(resolveRef(deps, parseRef("opw://Personal/GitHub/username?attribute=otp")), exitOf(4));
  assert.equal((await resolveRef(deps, parseRef(`opw://Eng/${dup1.id}/username`))).value, "alice");
});

test("fieldReference produces references that resolve back to the same field", async () => {
  for (const item of [gh, db, dup1]) {
    for (const s of item.sections)
      for (const f of s.fields) {
        const ref = fieldReference(deps.data, item, s, f);
        const r = await resolveRef(deps, parseRef(ref));
        assert.equal(r.field?.id, f.id, ref);
      }
  }
  assert.equal(fieldReference(deps.data, gh, gh.sections[0], gh.sections[0].fields[1]), "opw://Personal/GitHub/password");
  assert.match(fieldReference(deps.data, dup1, dup1.sections[0], dup1.sections[0].fields[0]), new RegExp(`^opw://Eng/${dup1.id}/username$`));
});

test("parseRef: ?ssh-format= takes openssh and pkcs8, alone or with attribute=value", () => {
  assert.equal(parseRef("opw://v/i/private key?ssh-format=OpenSSH").sshFormat, "openssh");
  assert.equal(parseRef("opw://v/i/private key?attribute=value&ssh-format=pkcs8").sshFormat, "pkcs8");
  for (const bad of ["ssh-format=putty", "ssh-format=", "attribute=type&ssh-format=pkcs8"]) assert.throws(() => parseRef(`opw://v/i/private key?${bad}`), Error, bad);
});

test("inject: templates, whitespace, env vars, repeated refs, non-references untouched", async () => {
  const calls: string[] = [];
  const resolve = async (r: string) => {
    calls.push(r);
    return r.toUpperCase().replace("OPW://", "");
  };
  const tpl = "a={{ opw://v/i/f }}\nb={{opw://v/i/f}}\nc={{  opw://$E/item with spaces/field  }}\nd={{ not-a-ref }}\ne={{ opw://v/i/f }}";
  const { output, secrets } = await injectTemplate(tpl, resolve, { E: "prod" });
  assert.equal(output, "a=V/I/F\nb=V/I/F\nc=PROD/ITEM WITH SPACES/FIELD\nd={{ not-a-ref }}\ne=V/I/F");
  assert.deepEqual(calls.sort(), ["opw://prod/item with spaces/field", "opw://v/i/f"], "each distinct reference resolved once");
  assert.deepEqual(secrets.sort(), ["PROD/ITEM WITH SPACES/FIELD", "V/I/F"]);
  assert.deepEqual(findReferences("x {{ opw://a/b/c }} y {{opw://d/e/f?attribute=otp}}"), ["opw://a/b/c", "opw://d/e/f?attribute=otp"]);
  await assert.rejects(injectTemplate("{{ opw://v/i/f }}", async () => Promise.reject(new CliError("No field", { exit: 4 }))), (e: unknown) => e instanceof Error && e.message.startsWith("opw://v/i/f"));
});

test("inject --strict refuses values that could change the file, without showing them", async () => {
  const run = (value: string, strict = true) => injectTemplate('k: "{{ opw://v/i/f }}"', async () => value, {}, { strict });
  assert.equal((await run("plain-Value_1.2/x=")).output, 'k: "plain-Value_1.2/x="');
  for (const v of ["a\nadmin: true", 'x" y', "it's", "back\\slash", "`id`", "$(id)", "a\u2028b"]) {
    await assert.rejects(run(v), (e: unknown) => e instanceof Error && e.message.startsWith("opw://v/i/f") && !e.message.includes(v));
    const r = await run(v, false);
    assert.equal(r.output, `k: "${v}"`);
    assert.deepEqual(r.unsafe, ["opw://v/i/f"], "named, for the warning");
  }
  assert.deepEqual((await run("plain", false)).unsafe, []);
});

test("run env values: whole-value references and embedded templates", async () => {
  const resolve = async (r: string) => `<${r}>`;
  assert.equal(isReferenceValue("opw://a/b/c"), true);
  assert.equal(isReferenceValue("  opw://a/b/c"), true);
  assert.equal(isReferenceValue("postgres://{{ opw://a/b/c }}@h"), true);
  assert.equal(isReferenceValue("https://example.com"), false);
  assert.deepEqual(await resolveEnvValue("opw://a/b/c", resolve, {}), { value: "<opw://a/b/c>", secrets: ["<opw://a/b/c>"] });
  assert.deepEqual(await resolveEnvValue("u={{ opw://a/b/c }}", resolve, {}), { value: "u=<opw://a/b/c>", secrets: ["<opw://a/b/c>"] });
});
