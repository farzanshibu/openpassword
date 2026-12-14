/**
 * Test-account helper for the mobile app (talks to an OpenPassword server with the real @openpassword/core client crypto).
 *
 *   SERVER=http://localhost:3440 OPENPASSWORD_DATA_DIR=/path/to/server/data node --experimental-strip-types --no-warnings tests/seed.ts <command>
 *
 * Commands:
 *   create            new account with two-factor turned on + sample items (login with TOTP, card, identity, note…)
 *   setup-code        the openpassword://setup?… code for the account (what Settings → Devices shows)
 *   mfa               the current two-factor code
 *   items             decrypted items as JSON
 *   rename <title> <newTitle>   edits an item (a change made "on another device")
 *   add-login <title> <username> <password> <url>
 *   add-otp <title> [otpauth]   adds a one-time password to an item
 *   totp [otpauth]    the current code for an otpauth URI (default: the sample one)
 *   revoke [forget]   signs every mobile-app session out (forget: "Remove this device" — the app must delete its
 *                     offline copy, Secret Key, biometric key and autofill index)
 *   member            invites a family member (tests/.account-member.json, no two-factor) and shares a vault
 *                     "Shared (fill only)" with them with only View items (docs/vault-permissions.md "Fill only"):
 *                     a login for the local test site, with a password and a one-time password
 *
 * The account (email, password, Secret Key, two-factor secret) is written to tests/.account.json (git-ignored).
 */
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import {
  ApiClient,
  KeyRing,
  MfaRequiredError,
  applySync,
  createAccountMaterial,
  encodeSetupCode,
  encryptItem,
  generateSecretKey,
  login,
  newId,
  newItem,
  newVaultRecord,
  wrapVaultKey,
  parseOtp,
  totp,
  addSignInMethod,
  type Item,
} from "../../../packages/core/src/index.ts";

const SERVER = process.env.SERVER ?? "http://localhost:3440";
const DATA = process.env.OPENPASSWORD_DATA_DIR ?? "";
/** ACCOUNT=second (or any name) keeps a second test account in tests/.account-second.json */
const ACCOUNT_FILE = new URL(process.env.ACCOUNT ? `./.account-${process.env.ACCOUNT}.json` : "./.account.json", import.meta.url);
export const ITEM_OTP = "otpauth://totp/Acme:alice%40acme.test?secret=JBSWY3DPEHPK3PXP&issuer=Acme";

async function emailCode(email: string): Promise<string> {
  const outbox = `${DATA}/outbox`;
  for (let i = 0; i < 50; i++) {
    if (existsSync(outbox))
      for (const f of readdirSync(outbox).filter((n) => n.endsWith(".eml")).sort().reverse().slice(0, 30)) {
        const lines = readFileSync(`${outbox}/${f}`, "utf8").split(/\r?\n/);
        if (!lines.some((l) => l.trim().toLowerCase() === `to: ${email}`)) continue;
        const code = lines.find((l) => /^\d{6}$/.test(l.trim()));
        if (code) return code.trim();
      }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`no verification email for ${email} in ${outbox} (set OPENPASSWORD_DATA_DIR)`);
}

const account = () => JSON.parse(readFileSync(ACCOUNT_FILE, "utf8"));

async function mfaCode(secret: string, offset = 0) {
  return (await totp(parseOtp(secret)!, Date.now() + offset)).code;
}

async function signedIn(label: string) {
  const a = account();
  const api = new ApiClient({ baseUrl: a.server });
  let r;
  try {
    r = await login(api, { email: a.email, secretKey: a.secretKey, password: a.password }, label);
  } catch (e) {
    if (!(e instanceof MfaRequiredError)) throw e;
    try {
      r = await e.complete({ code: await mfaCode(a.mfaSecret) });
    } catch {
      // the server refuses a code that was already used: wait for the next 30-second window
      await new Promise((res) => setTimeout(res, 30_000 - (Date.now() % 30_000) + 500));
      r = await e.complete({ code: await mfaCode(a.mfaSecret) });
    }
  }
  const ring = new KeyRing(r.keys);
  const st = await applySync(ring, await api.sync(), {}, true);
  return { api, ring, st, a };
}

async function put(api: ApiClient, ring: KeyRing, it: Item) {
  const { enc, state, trashedAt } = await encryptItem(ring.vaultKeys.get(it.vaultId)!, it);
  return api.putItem(it.id, { vaultId: it.vaultId, enc, state, trashedAt, baseVersion: it.version });
}

const setField = (it: Item, label: string, value: string) => {
  const f = it.sections.flatMap((s) => s.fields).find((x) => x.label.toLowerCase() === label);
  if (!f) throw new Error(`no field ${label} in ${it.category}`);
  f.value = value;
};

async function create() {
  const email = `mobile-${Date.now().toString(36)}@example.com`;
  const password = "correct horse battery staple 42";
  const secretKey = generateSecretKey();
  const api = new ApiClient({ baseUrl: SERVER });
  let emailToken: string | undefined;
  if ((await api.signupConfig()).emailVerification) {
    const { verificationId } = await api.signupEmail(email);
    ({ emailToken } = await api.signupEmailVerify(verificationId, await emailCode(email)));
  }
  const m = await createAccountMaterial(email, password, secretKey);
  const v = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: { name: process.env.ACCOUNT ? `Mobile Test (${process.env.ACCOUNT})` : "Mobile Test", type: "family" },
    user: { name: process.env.ACCOUNT ? "Sam Second" : "Mia Mobile", email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: v.record.id, encAttrs: v.record.encAttrs, encVaultKey: v.record.encVaultKey },
    deviceName: "mobile seed script",
    emailToken,
  });
  api.token = s.token;
  await api.updatePolicies({ autoLockMinutes: 1440 }).catch(() => {});
  const { secret } = await api.mfaSetup();
  const { recoveryCodes } = await api.mfaEnable(await mfaCode(secret));
  const ring = new KeyRing(m.keys);
  ring.vaultKeys.set(v.record.id, v.key);
  const vaultId = v.record.id;

  const login1 = newItem("LOGIN", vaultId, s.user.id);
  login1.title = "Acme";
  setField(login1, "username", "alice@acme.test");
  setField(login1, "password", "Acme-Pa55word!");
  login1.websites[0].url = "https://acme.test";
  login1.sections[0].fields.push({ id: newId(), type: "otp", label: "one-time password", value: ITEM_OTP });
  login1.favorite = true;
  login1.tags = ["Work", "Work/Clients"];

  const login2 = newItem("LOGIN", vaultId, s.user.id);
  login2.title = "Local test site";
  setField(login2, "username", "tester");
  setField(login2, "password", "LocalPa55!");
  login2.websites[0].url = "http://localhost:3450";

  const card = newItem("CREDIT_CARD", vaultId, s.user.id);
  card.title = "Travel Visa";
  setField(card, "cardholder name", "Mia Mobile");
  setField(card, "number", "4111111111111111");
  setField(card, "verification number", "123");
  setField(card, "expiry date", "2029-08");
  setField(card, "type", "Visa");

  const ident = newItem("IDENTITY", vaultId, s.user.id);
  ident.title = "Mia (home)";
  setField(ident, "first name", "Mia");
  setField(ident, "last name", "Mobile");
  setField(ident, "email", "mia@example.com");
  setField(ident, "cell", "+1 555 0100");
  const addr = ident.sections.flatMap((x) => x.fields).find((f) => f.type === "address")!;
  addr.address = { street: "1 Infinite Loop", city: "Cupertino", state: "CA", zip: "95014", country: "US" };

  const note = newItem("SECURE_NOTE", vaultId, s.user.id);
  note.title = "Wi-Fi at the cabin";
  note.notes = "Network: Cabin\nPassword: pinecone-lake-42";
  note.tags = ["Home"];

  for (const it of [login1, login2, card, ident, note]) await put(api, ring, it);
  await api.signout().catch(() => {});
  const acct = { server: SERVER, email, password, secretKey, userId: s.user.id, vaultId, mfaSecret: secret, recoveryCodes };
  writeFileSync(ACCOUNT_FILE, JSON.stringify(acct, null, 2));
  return { ...acct, setupCode: encodeSetupCode({ server: SERVER, email, secretKey }) };
}

const cmd = process.argv[2];
if (cmd === "create") console.log(JSON.stringify(await create(), null, 2));
if (cmd === "setup-code") {
  const a = account();
  console.log(encodeSetupCode({ server: a.server, email: a.email, secretKey: a.secretKey }));
}
if (cmd === "mfa") console.log(await mfaCode(account().mfaSecret));
if (cmd === "items") {
  const { api, st } = await signedIn("mobile seed (items)");
  await api.signout().catch(() => {});
  console.log(JSON.stringify(Object.values(st.items), null, 2));
}
if (cmd === "rename") {
  const { api, ring, st } = await signedIn("mobile seed (rename)");
  const it = Object.values(st.items).find((i) => i.title === process.argv[3]);
  if (!it) throw new Error("no item titled " + process.argv[3]);
  it.title = process.argv[4];
  it.updatedAt = Date.now();
  const rec = await put(api, ring, it);
  await api.signout().catch(() => {});
  console.log(JSON.stringify({ id: it.id, version: rec.version }));
}
if (cmd === "add-login") {
  const { api, ring, a } = await signedIn("mobile seed (add)");
  const it = newItem("LOGIN", a.vaultId, a.userId);
  it.title = process.argv[3];
  setField(it, "username", process.argv[4]);
  setField(it, "password", process.argv[5]);
  it.websites[0].url = process.argv[6];
  await put(api, ring, it);
  await api.signout().catch(() => {});
  console.log(it.id);
}
if (cmd === "add-otp") {
  const { api, ring, st } = await signedIn("mobile seed (otp)");
  const it = Object.values(st.items).find((i) => i.title === process.argv[3]);
  if (!it) throw new Error("no item titled " + process.argv[3]);
  it.sections[0].fields.push({ id: newId(), type: "otp", label: "one-time password", value: process.argv[4] ?? ITEM_OTP });
  it.updatedAt = Date.now();
  await put(api, ring, it);
  await api.signout().catch(() => {});
  console.log("ok");
}
if (cmd === "add-social") {
  // a Google account login + a site you sign in to with Google (real domains, so the icon service has logos)
  const { api, ring, a } = await signedIn("mobile seed (social)");
  const google = newItem("LOGIN", a.vaultId, a.userId);
  google.title = "Google";
  setField(google, "username", "mia.mobile@gmail.com");
  setField(google, "password", "G00gle-Pa55!");
  google.websites[0].url = "https://accounts.google.com";
  let figma = newItem("LOGIN", a.vaultId, a.userId);
  figma.title = "Figma";
  figma.websites[0].url = "https://www.figma.com";
  figma = addSignInMethod(figma, "google", "mia.mobile@gmail.com", google.id);
  const gh = newItem("LOGIN", a.vaultId, a.userId);
  gh.title = "GitHub";
  setField(gh, "username", "mia-mobile");
  setField(gh, "password", "Gh-Pa55-word");
  gh.websites[0].url = "https://github.com";
  for (const it of [google, figma, gh]) await put(api, ring, it);
  await api.signout().catch(() => {});
  console.log("ok");
}
if (cmd === "totp") console.log((await totp(parseOtp(process.argv[3] ?? ITEM_OTP)!)).code);
if (cmd === "revoke") {
  const { api } = await signedIn("mobile seed (revoke)");
  const mine = (await api.sessions()).filter((s) => s.deviceName.startsWith("OpenPassword for"));
  for (const s of mine) await api.revokeSession(s.id, process.argv[3] === "forget");
  await api.signout().catch(() => {});
  console.log(JSON.stringify(mine.map((s) => s.deviceName)));
}

if (cmd === "member") {
  // the owner (tests/.account.json) invites a member, who signs up with the invitation
  const { api, ring, a } = await signedIn("mobile seed (member)");
  const email = `member-${Date.now().toString(36)}@example.com`;
  const password = "correct horse battery staple 42";
  const secretKey = generateSecretKey();
  const inv = await api.invite({ email, role: "member" });
  const mapi = new ApiClient({ baseUrl: SERVER });
  const m = await createAccountMaterial(email, password, secretKey);
  const pv = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await mapi.signup({
    inviteToken: inv.token,
    user: { name: "Max Member", email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: pv.record.id, encAttrs: pv.record.encAttrs, encVaultKey: pv.record.encVaultKey },
    deviceName: "mobile seed script",
  });
  await mapi.signout().catch(() => {});
  // a shared vault: the member may only fill (View items = 1)
  const v = await newVaultRecord({ name: "Shared (fill only)", description: "", icon: "vault", color: "#11806a" }, "shared", ring.keys.publicKey);
  await api.createVault(v.record);
  ring.vaultKeys.set(v.record.id, v.key);
  const it = newItem("LOGIN", v.record.id, a.userId);
  it.title = "Fill-only site";
  setField(it, "username", "fill-only");
  setField(it, "password", "F1ll-Only-Pa55!");
  it.websites[0].url = "http://localhost:3450";
  it.sections[0].fields.push({ id: newId(), type: "otp", label: "one-time password", value: ITEM_OTP });
  await put(api, ring, it);
  await api.grantVault(v.record.id, { userId: s.user.id, encVaultKey: await wrapVaultKey(v.key, m.keys.publicKey), permissions: 1 });
  await api.signout().catch(() => {});
  const acct = { server: SERVER, email, password, secretKey, userId: s.user.id, vaultId: pv.record.id, sharedVaultId: v.record.id };
  writeFileSync(new URL("./.account-member.json", import.meta.url), JSON.stringify(acct, null, 2));
  console.log(JSON.stringify({ email, setupCode: encodeSetupCode({ server: SERVER, email, secretKey }) }));
}
