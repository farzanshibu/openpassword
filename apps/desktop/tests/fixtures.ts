/**
 * Test fixtures: creates an account and items on an OpenPassword server through its API, with the real client
 * crypto from @openpassword/core (as the web app would), and launches the desktop app with Playwright's Electron driver.
 *
 * Environment:
 *   OPENPASSWORD_TEST_SERVER   server origin (default http://localhost:3001)
 *   OPENPASSWORD_TEST_OUTBOX   the server's outbox folder (sign-up verification codes), e.g. <data dir>/outbox
 */
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { _electron as electron, type ElectronApplication, type Page } from "playwright";
import {
  ApiClient,
  KeyRing,
  applySync,
  createAccountMaterial,
  encodeSetupCode,
  encryptItem,
  generateSecretKey,
  login,
  newId,
  newItem,
  newVaultRecord,
  newWebsite,
  importPublicKey,
  wrapVaultKey,
  type Item,
} from "../../../packages/core/src/index.ts";

export const SERVER = process.env.OPENPASSWORD_TEST_SERVER ?? "http://localhost:3001";
export const APP_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
/** where test profiles and server data go (OPENPASSWORD_TEST_TMP, e.g. a folder on a roomy disk; default: the OS temp folder) */
export const TEST_TMP = process.env.OPENPASSWORD_TEST_TMP || os.tmpdir();

export interface TestAccount {
  server: string;
  email: string;
  password: string;
  secretKey: string;
  userId: string;
  vaultId: string;
}

async function emailCode(email: string): Promise<string> {
  const OUTBOX = process.env.OPENPASSWORD_TEST_OUTBOX ?? "";
  if (!OUTBOX) throw new Error("Set OPENPASSWORD_TEST_OUTBOX to the server's outbox folder");
  for (let i = 0; i < 100; i++) {
    for (const f of readdirSync(OUTBOX).filter((n) => n.endsWith(".eml")).sort().reverse().slice(0, 40)) {
      const lines = readFileSync(path.join(OUTBOX, f), "utf8").split(/\r?\n/);
      if (!lines.some((l) => l.trim().toLowerCase() === `to: ${email}`)) continue;
      const code = lines.find((l) => /^\d{6}$/.test(l.trim()));
      if (code) return code.trim();
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`no verification email for ${email}`);
}

export const OTP_URI = "otpauth://totp/Acme:alice%40acme.test?secret=JBSWY3DPEHPK3PXP&issuer=Acme";

function field(item: Item, label: string, value: string) {
  const f = item.sections.flatMap((s) => s.fields).find((x) => x.label === label);
  if (!f) throw new Error(`no field ${label} in ${item.category}`);
  f.value = value;
}

/** Creates a test account; production servers throttle sign-ups, so back off and retry when told to. */
export async function createAccount(): Promise<TestAccount> {
  for (let attempt = 0; ; attempt++) {
    try {
      const { api, ...a } = await createAccountOnce();
      await api.signout().catch(() => {});
      return a;
    } catch (e) {
      if (attempt >= 5 || !/Too many attempts/i.test(String((e as Error).message))) throw e;
      await sleep(15_000);
    }
  }
}

async function createAccountOnce(opts: { type?: "individual" | "business"; inviteToken?: string; email?: string } = {}): Promise<TestAccount & { api: ApiClient }> {
  const email = opts.email ?? `desk-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}@example.com`;
  const password = "correct horse battery staple 42";
  const secretKey = generateSecretKey();
  const api = new ApiClient({ baseUrl: SERVER });
  let emailToken: string | undefined;
  if (!opts.inviteToken && (await api.signupConfig()).emailVerification) {
    const { verificationId } = await api.signupEmail(email);
    ({ emailToken } = await api.signupEmailVerify(verificationId, await emailCode(email)));
  }
  const m = await createAccountMaterial(email, password, secretKey);
  const v = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: opts.inviteToken ? undefined : { name: "Desktop Test", type: opts.type ?? "individual" },
    inviteToken: opts.inviteToken,
    user: { name: "Desk Tester", email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: v.record.id, encAttrs: v.record.encAttrs, encVaultKey: v.record.encVaultKey },
    deviceName: "desktop test script",
    emailToken,
  });
  api.token = s.token;
  if (!opts.inviteToken) await api.updatePolicies({ autoLockMinutes: 1440 }).catch(() => {});
  const acct = { server: SERVER, email, password, secretKey, userId: s.user.id, vaultId: v.record.id };
  if (!opts.inviteToken) await addItems(acct, api, new KeyRing(m.keys));
  return { ...acct, api, keys: m.keys } as TestAccount & { api: ApiClient };
}

export interface Team {
  /** a business account's owner, signed in through the API (admin calls, reports) */
  owner: TestAccount & { api: ApiClient };
  /** an invited member, confirmed, with the shared vault granted with `permissions` */
  member: TestAccount;
  shared: { id: string; key: CryptoKey };
}

/**
 * A business account with an owner and a member who gets a shared vault (made by the owner, holding `sharedItems`)
 * with the given permissions bitmask — e.g. 1 = "View items" only ("Fill only").
 */
export async function createTeam(permissions: number, sharedItems: (vaultId: string, ownerId: string) => Item[]): Promise<Team> {
  const retry = async <T>(fn: () => Promise<T>) => {
    for (let attempt = 0; ; attempt++) {
      try {
        return await fn();
      } catch (e) {
        if (attempt >= 5 || !/Too many attempts/i.test(String((e as Error).message))) throw e;
        await sleep(15_000);
      }
    }
  };
  const owner = await retry(() => createAccountOnce({ type: "business" }));
  const memberEmail = `desk-m-${Date.now().toString(36)}@example.com`;
  const inv = await owner.api.invite({ email: memberEmail, role: "member" });
  const member = await retry(() => createAccountOnce({ inviteToken: inv.token, email: memberEmail }));
  await member.api.signout().catch(() => {});
  await owner.api.confirmMember(member.userId, []);
  const ownerKeys = (owner as unknown as { keys: { publicKey: CryptoKey } }).keys;
  const vault = await newVaultRecord({ name: "Shared fill-only", description: "", icon: "briefcase", color: "#f76b15" }, "shared", ownerKeys.publicKey);
  await owner.api.createVault(vault.record);
  for (const it of sharedItems(vault.record.id, owner.userId)) {
    const { enc, state, trashedAt } = await encryptItem(vault.key, it);
    await owner.api.putItem(it.id, { vaultId: vault.record.id, enc, state, trashedAt, baseVersion: 0 });
  }
  const memberPub = await importPublicKey((await owner.api.adminMembers()).find((m) => m.id === member.userId)!.publicKey!);
  await owner.api.grantVault(vault.record.id, { userId: member.userId, permissions, encVaultKey: await wrapVaultKey(vault.key, memberPub) });
  const { api: _api, ...memberAccount } = member;
  void _api;
  return { owner, member: memberAccount, shared: { id: vault.record.id, key: vault.key } };
}

async function addItems(a: TestAccount, api: ApiClient, ring: KeyRing) {
  const st = await applySync(ring, await api.sync(), {}, true);
  void st;
  const key = ring.vaultKeys.get(a.vaultId)!;
  const items: Item[] = [];

  const acme = newItem("LOGIN", a.vaultId, a.userId);
  acme.title = "Acme Corp";
  acme.sections[0].fields.find((f) => f.purpose === "USERNAME")!.value = "alice@acme.test";
  acme.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value = 'S3cret-"quote"\\back+^%~(x){y}[z]';
  acme.sections[0].fields.push({ id: newId(), type: "otp", label: "one-time password", value: OTP_URI });
  acme.websites = [newWebsite("https://acme.test/login")];
  items.push(acme);

  const git = newItem("LOGIN", a.vaultId, a.userId);
  git.title = "Gitforge";
  git.sections[0].fields.find((f) => f.purpose === "USERNAME")!.value = "bob";
  git.sections[0].fields.find((f) => f.purpose === "PASSWORD")!.value = "hunter2-gitforge";
  git.websites = [newWebsite("https://gitforge.test")];
  items.push(git);

  const card = newItem("CREDIT_CARD", a.vaultId, a.userId);
  card.title = "Travel Visa";
  field(card, "cardholder name", "Alice Example");
  field(card, "number", "4111111111111111");
  field(card, "verification number", "123");
  items.push(card);

  const id = newItem("IDENTITY", a.vaultId, a.userId);
  id.title = "Alice Example";
  field(id, "first name", "Alice");
  field(id, "last name", "Example");
  items.push(id);

  for (const [i, it] of items.entries()) {
    it.createdAt = it.updatedAt = Date.now() - (items.length - i) * 1000;
    const { enc, state, trashedAt } = await encryptItem(key, it);
    await api.putItem(it.id, { vaultId: a.vaultId, enc, state, trashedAt, baseVersion: 0 });
  }
}

/** Adds items to an existing test account, signing in with SRP like any client. */
export async function addItemsTo(a: TestAccount, make: (vaultId: string, userId: string) => Item[]): Promise<Item[]> {
  const api = new ApiClient({ baseUrl: a.server });
  const r = await login(api, { email: a.email, secretKey: a.secretKey, password: a.password }, "desktop test script");
  const ring = new KeyRing(r.keys);
  await applySync(ring, await api.sync(), {}, true);
  const key = ring.vaultKeys.get(a.vaultId)!;
  const items = make(a.vaultId, a.userId);
  for (const it of items) {
    const { enc, state, trashedAt } = await encryptItem(key, it);
    await api.putItem(it.id, { vaultId: a.vaultId, enc, state, trashedAt, baseVersion: 0 });
  }
  await api.signout().catch(() => {});
  return items;
}

/** Every item in the account, decrypted (for checking what the app saved). */
export async function fetchItems(a: TestAccount): Promise<Item[]> {
  const api = new ApiClient({ baseUrl: a.server });
  const r = await login(api, { email: a.email, secretKey: a.secretKey, password: a.password }, "desktop test verify");
  const st = await applySync(new KeyRing(r.keys), await api.sync(), {}, true);
  await api.signout().catch(() => {});
  return Object.values(st.items);
}

export const setupCode = (a: TestAccount) => encodeSetupCode({ server: a.server, email: a.email, secretKey: a.secretKey });

export interface Launched {
  app: ElectronApplication;
  userData: string;
}

/** Starts the desktop app (dist/ must be built) with a fresh or given data folder and the test hooks on. */
export async function launch(opts: { userData?: string; env?: Record<string, string>; args?: string[] } = {}): Promise<Launched> {
  const userData = opts.userData ?? mkdtempSync(path.join(TEST_TMP, "opw-desktop-"));
  const app = await electron.launch({
    args: [APP_DIR, ...(opts.args ?? [])],
    cwd: APP_DIR,
    env: {
      ...process.env,
      OPENPASSWORD_DESKTOP_TEST: "1",
      OPENPASSWORD_DESKTOP_USER_DATA: userData,
      OPENPASSWORD_DESKTOP_TEST_BIOMETRICS: "approve",
      OPENPASSWORD_DESKTOP_IDLE_CHECK_MS: "1000",
      ...opts.env,
    } as Record<string, string>,
    timeout: 60_000,
  });
  return { app, userData };
}

/** The first window whose URL matches. */
export async function windowMatching(app: ElectronApplication, test: (url: string) => boolean, timeout = 30_000): Promise<Page> {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    for (const w of app.windows()) if (test(w.url())) return w;
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`no window matched; open: ${app.windows().map((w) => w.url()).join(", ")}`);
}

/** Calls a main-process test hook (see the end of src/main/main.ts). */
export function hook<T>(app: ElectronApplication, name: string, ...args: unknown[]): Promise<T> {
  return app.evaluate(
    async (_electron, [n, a]) => {
      const g = globalThis as unknown as { __openPasswordTest?: Record<string, (...x: unknown[]) => unknown> };
      for (let i = 0; i < 200 && !g.__openPasswordTest; i++) await new Promise((r) => setTimeout(r, 50)); // app still starting
      return (await g.__openPasswordTest![n as string](...(a as unknown[]))) as never;
    },
    [name, args] as const,
  ) as Promise<T>;
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
