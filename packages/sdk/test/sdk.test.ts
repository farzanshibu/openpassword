import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { ApiError, allFields, createKeyset, deriveKeys, generateSecretKey, newItem, newSalt, newWebsite, rawSymKey, toB64, toB64Url, utf8, type Item, generateAesKey, unwrapVaultKey, wrapVaultKey } from "@openpassword/core";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opw-sdk-unit-"));
process.env.OPENPASSWORD_CONFIG_DIR = dir;
process.env.OPENPASSWORD_KEYCHAIN = "0";

const { OpenPasswordError } = await import("../src/errors.ts");
const { NetworkError, toOpenPasswordError, unreachable } = await import("../src/net.ts");
const { parseServiceToken, openCliSession } = await import("../src/auth.ts");
const io = await import("../src/item-input.ts");
const cli = await import("../src/cli-session.ts");
const sdk = await import("../src/index.ts");

const code = (c: string) => (e: unknown) => e instanceof OpenPasswordError && e.code === c;

test("public API", () => {
  for (const k of ["createClient", "Client", "OpenPasswordError", "parseRef", "parseRecipe", "parseServiceToken", "templateFor", "parseSignInWith"]) assert.ok(k in sdk, k);
  assert.equal(sdk.parseRef("opw://Vault/Item/Section/field?attribute=otp").section, "Section");
  assert.equal(sdk.templateFor("LOGIN").category, "LOGIN");
});

test("API and network errors become OpenPasswordErrors with stable codes", () => {
  const map = (status: number) => toOpenPasswordError(new ApiError(status, "x", "msg"), "https://s").code;
  assert.deepEqual([401, 403, 404, 409, 410, 400, 500, 502, 503].map(map), ["auth", "forbidden", "not_found", "conflict", "conflict", "invalid", "error", "offline", "offline"]);
  assert.equal(toOpenPasswordError(new NetworkError("refused"), "https://s").code, "offline");
  assert.equal(unreachable(new DOMException("t", "TimeoutError")), true);
  const e = toOpenPasswordError(new ApiError(409, "conflict", "changed"), "https://s");
  assert.deepEqual([e.status, e.serverCode], [409, "conflict"]);
});

test("service account tokens", () => {
  const body = { v: 1, url: "https://vault.example.com", email: "svc@service.openpassword.local", secretKey: generateSecretKey(), password: "p" };
  assert.deepEqual(parseServiceToken("opw_sa_" + toB64Url(utf8(JSON.stringify(body)))), body);
  for (const bad of ["", "nope", "opw_sa_!!", "opw_sa_" + toB64Url(utf8("{}"))]) assert.throws(() => parseServiceToken(bad), code("auth"), bad);
});

const login = (title: string, url: string, username = "") => {
  const it = newItem("LOGIN", "v1");
  it.title = title;
  it.websites = [newWebsite(url)];
  it.sections[0].fields[0].value = username;
  return it;
};

test("sign in with: providers, specs, adding, merging, removing", () => {
  assert.equal(io.providerId("Google"), "google");
  assert.equal(io.providerId("twitter"), "x");
  assert.equal(io.providerId("Microsoft 365"), "microsoft");
  assert.equal(io.providerId("Okta"), "okta", "custom providers are kept");
  assert.throws(() => io.providerId("not valid!"), code("invalid"));
  assert.deepEqual(io.parseSignInWith("google:me@gmail.com"), { provider: "google", account: "me@gmail.com" });
  assert.deepEqual(io.parseSignInWith("apple"), { provider: "apple", account: undefined });

  const item = login("Figma", "https://figma.com");
  io.applySignIn(item, { provider: "google" });
  io.applySignIn(item, { provider: "google", account: "me@gmail.com", ref: "g1" }); // completes the first one
  io.applySignIn(item, { provider: "google", account: "work@corp.com" }); // a second Google account
  io.applySignIn(item, { provider: "apple" });
  const si = allFields(item).filter((f) => f.signIn);
  assert.deepEqual(si.map((f) => [f.signIn!.provider, f.signIn!.account ?? null, f.ref ?? null, f.label, f.value, f.type]), [
    ["google", "me@gmail.com", "g1", "sign in with", "Google", "reference"],
    ["google", "work@corp.com", null, "sign in with", "Google", "reference"],
    ["apple", null, null, "sign in with", "Apple", "reference"],
  ]);
  io.removeSignIn(item, { provider: "google", account: "work@corp.com" });
  assert.equal(allFields(item).filter((f) => f.signIn).length, 2);
  io.removeSignIn(item, { provider: "google" });
  assert.deepEqual(allFields(item).filter((f) => f.signIn).map((f) => f.signIn!.provider), ["apple"]);
  assert.throws(() => io.removeSignIn(item, { provider: "github" }), code("not_found"));
});

test("sign in with: linking provider account items", () => {
  const g1 = login("Google", "https://accounts.google.com", "me@gmail.com");
  const g2 = login("Google (work)", "https://google.com", "work@corp.com");
  const gh = login("GitHub", "https://github.com", "octo");
  const all: Item[] = [g1, g2, gh];
  const site = login("Notion", "https://notion.so");
  const r = io.applySignInWith(site, [{ provider: "google", account: "me@gmail.com" }, { provider: "google" }, { provider: "github" }], all);
  assert.equal(r[0].spec.ref, g1.id, "the account picks the item");
  assert.equal(r[1].spec.ref, g1.id, "an existing method for the provider is completed, not duplicated");
  assert.equal(r[2].spec.ref, gh.id, "a single candidate is linked");
  const other = login("Miro", "https://miro.com");
  const r2 = io.applySignInWith(other, [{ provider: "google" }], all);
  assert.equal(r2[0].spec.ref, undefined, "two Google items: ambiguous, not linked");
  assert.deepEqual(r2[0].candidates.map((c) => c.title).sort(), ["Google", "Google (work)"]);
  assert.deepEqual(io.signInFromItem(gh), { provider: "github", account: "octo", ref: gh.id });
  assert.throws(() => io.signInFromItem(login("Intranet", "https://intranet.corp")), code("invalid"));
  assert.equal(io.signInFromItem(login("Intranet", "https://intranet.corp"), "okta").provider, "okta");
});

test("templates: signInWith strings, objects, and the item JSON shape; sign-in fields", async () => {
  const specs = io.templateSignIns({ signInWith: ["google:me@gmail.com", { provider: "apple", account: "a@icloud.com" }, { provider: { id: "github" }, item: { id: "item1" } }] });
  assert.deepEqual(specs, [{ provider: "google", account: "me@gmail.com" }, { provider: "apple", account: "a@icloud.com", item: undefined }, { provider: "github", account: undefined, item: "item1" }]);
  assert.throws(() => io.templateSignIns({ signInWith: [{} as never] }), code("invalid"));
  const it = newItem("LOGIN", "v1");
  await io.applyAssignments(it, io.templateAssignments({ fields: [{ label: "sign in with", type: "reference", value: "", signIn: { provider: "google", account: "me@gmail.com" } }] }));
  assert.deepEqual(allFields(it).filter((f) => f.signIn).map((f) => f.signIn), [{ provider: "google", account: "me@gmail.com" }]);
  assert.ok("signInWith" in io.templateFor("LOGIN"));
  assert.ok(!("signInWith" in io.templateFor("SECURE_NOTE")));
});

test("an `opw signin` session can be reused (same format as the CLI writes)", async () => {
  // what `opw signin` leaves behind: config, session file; the secret in OPENPASSWORD_SESSION_<shorthand>
  const email = "me@example.com";
  const secretKey = generateSecretKey();
  const salt = newSalt();
  const { encKey } = await deriveKeys("pw", secretKey, email, salt, 100_000);
  const { keyset, unlocked } = await createKeyset(encKey);
  const acct = { shorthand: "me", server: "https://vault.example.com", email, userId: "u1", userName: "Me", accountId: "a1", accountName: "Acme", secretKeyStore: "file" as const, secretKey, sessionStore: "env" as const, kdf: { salt, iterations: 100_000 }, keyset, addedAt: 0, lastSigninAt: 0 };
  cli.saveConfig({ version: 1, accounts: [acct], latest: "u1" });
  const secret = cli.newSessionSecret();
  const now = Date.now();
  const unlockedBlob = await cli.sealSession(secret, { userId: "u1", id: "s1" }, { symKey: toB64(await rawSymKey(unlocked)), token: "server-token" });
  const file = { v: 1 as const, userId: "u1", id: "s1", createdAt: now, lastUsedAt: now - 1000, idleMs: 60_000, maxMs: 3_600_000, store: "env" as const, unlocked: unlockedBlob, lockedToken: null, offline: false };
  cli.writeSession(file);
  await assert.rejects(openCliSession({}), code("auth"), "no OPENPASSWORD_SESSION_me yet");
  process.env.OPENPASSWORD_SESSION_me = secret;
  const s = await openCliSession({});
  assert.deepEqual([s.server, s.token, s.user.id, s.kind], ["https://vault.example.com", "server-token", "u1", "user"]);
  assert.deepEqual(s.keys.publicKeyJwk, keyset.publicKey);
  await unwrapVaultKey(await wrapVaultKey(await generateAesKey(), s.keys.publicKey), s.keys.privateKey);
  assert.ok(cli.readSession("u1")!.lastUsedAt >= now, "counts as using the session");
  cli.writeSession({ ...file, lastUsedAt: now - 120_000 });
  await assert.rejects(openCliSession({}), code("auth"), "idle-expired sessions aren't reused");
  delete process.env.OPENPASSWORD_SESSION_me;
});

test.after(() => fs.rmSync(dir, { recursive: true, force: true }));
