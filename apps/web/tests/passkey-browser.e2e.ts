/**
 * Passkey sign-in and unlock, and the Duo prompt, in a real browser: Chrome with a CDP virtual authenticator that
 * supports PRF, against a running server.
 *
 *   node --experimental-strip-types --no-warnings tests/passkey-browser.e2e.ts http://localhost:3000 [path/to/.data]
 *
 * The server's address must be the one the page is opened at (localhost, or PUBLIC_URL). Uses the installed Google
 * Chrome (CHROME_CHANNEL to pick another). The Duo part needs OPENPASSWORD_TEST_DUO_ALLOW_HTTP=1 on the server.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { chromium, type CDPSession, type Page } from "playwright";
import { ApiClient, ApiError, createAccountMaterial, generateSecretKey, newVaultRecord } from "../../../packages/core/src/index.ts";
import { DUO_CLIENT_ID, DUO_CLIENT_SECRET, startDuoMock } from "./duo-mock.ts";

const BASE = process.argv[2] ?? "http://localhost:3000";
const DATA = process.argv[3] ?? path.join(process.cwd(), ".data");
const run = Date.now().toString(36);
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};

const lastMail = (to: string) => {
  const dir = path.join(DATA, "outbox");
  const f = fs.readdirSync(dir).filter((n) => n.includes(to.replace(/[^a-z0-9@.]/gi, "_"))).sort().at(-1)!;
  return fs.readFileSync(path.join(dir, f), "utf8");
};

async function signup(name: string) {
  const email = `${name}-${run}@example.com`;
  const password = "a long browser passphrase";
  const api = new ApiClient({ baseUrl: BASE });
  const { verificationId } = await api.signupEmail(email);
  const emailToken = (await api.signupEmailVerify(verificationId, lastMail(email).match(/^\d{6}$/m)![0])).emailToken;
  const secretKey = generateSecretKey();
  const m = await createAccountMaterial(email, password, secretKey);
  const personal = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
  const s = await api.signup({
    account: { name: `Browser ${run}`, type: "business" },
    user: { name, email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: personal.record.id, encAttrs: personal.record.encAttrs, encVaultKey: personal.record.encVaultKey },
    deviceName: "setup",
    emailToken,
  });
  api.token = s.token;
  return { api, email, password, secretKey };
}

async function authenticator(page: Page, hasPrf = true): Promise<{ cdp: CDPSession; id: string }> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf },
  });
  return { cdp, id: authenticatorId };
}

/** Records what the page sends, and the PRF outputs the browser hands it (to check they're never among the former). */
async function spy(page: Page) {
  const sent: string[] = [];
  page.on("request", (r) => sent.push(r.postData() ?? ""));
  await page.addInitScript(() => {
    const w = window as unknown as { __prf: string[] };
    w.__prf = [];
    for (const name of ["create", "get"] as const) {
      const real = navigator.credentials[name].bind(navigator.credentials) as (o: unknown) => Promise<Credential | null>;
      navigator.credentials[name] = (async (o: unknown) => {
        const c = (await real(o)) as PublicKeyCredential | null;
        const out = (c?.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer } } } | undefined)?.prf?.results?.first;
        if (out) w.__prf.push(btoa(String.fromCharCode(...new Uint8Array(out))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""));
        return c;
      }) as never;
    }
  });
  return { sent, prfs: () => page.evaluate(() => (window as unknown as { __prf: string[] }).__prf) };
}

async function passwordSignIn(page: Page, u: Awaited<ReturnType<typeof signup>>) {
  await page.goto(`${BASE}/signin`);
  await page.getByPlaceholder("you@example.com").fill(u.email);
  await page.getByPlaceholder(/^K2-/).fill(u.secretKey);
  await page.locator('input[autocomplete="current-password"]').fill(u.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

async function expectEventually(check: () => Promise<boolean>) {
  for (let i = 0; i < 50; i++) {
    if (await check()) return;
    await new Promise((r) => setTimeout(r, 200));
  }
  assert.fail("condition not met in time");
}
const inVault = (page: Page) => page.getByText("All Items").first().waitFor({ timeout: 30_000 });
const mod = process.platform === "darwin" ? "Meta" : "Control";

async function openSettings(page: Page, tab: string) {
  await page.keyboard.press(`${mod}+,`);
  await page.getByRole("dialog").getByText(tab, { exact: true }).first().click();
}

async function addPasskeyInSettings(page: Page, password: string, name: string) {
  await page.getByRole("button", { name: "Add Passkey" }).click();
  const prompt = page.getByRole("dialog").last();
  await prompt.locator("input").fill(name);
  await prompt.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("dialog").last().locator('input[type="password"]').fill(password);
  await page.getByRole("button", { name: "Create Passkey" }).click();
}

/** Forgets everything the browser keeps for the site, as on a new device (the authenticator keeps its passkeys). */
async function newDevice(page: Page) {
  await page.goto(`${BASE}/signin`);
  await page.context().clearCookies();
  await page.evaluate(async () => {
    localStorage.clear();
    sessionStorage.clear();
    for (const db of await indexedDB.databases()) indexedDB.deleteDatabase(db.name!);
  });
  await page.goto(`${BASE}/signin`);
}

console.log(`Passkey browser e2e against ${BASE}`);
const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL ?? "chrome", headless: true });
const errors: string[] = [];
try {
  const user = await signup("browser-pat");
  const page = await (await browser.newContext()).newPage();
  page.on("pageerror", (e) => errors.push(e.message));
  const watched = await spy(page);
  const auth = await authenticator(page);

  await step("add a passkey in Settings → Security (account password, then the browser's prompt)", async () => {
    await passwordSignIn(page, user);
    await inVault(page);
    await openSettings(page, "Security");
    await addPasskeyInSettings(page, user.password, "Browser key");
    await page.getByRole("list", { name: "Passkeys" }).getByText("Browser key").waitFor();
    assert.equal((await user.api.accountPasskeys()).length, 1);
    const { credentials } = await auth.cdp.send("WebAuthn.getCredentials", { authenticatorId: auth.id });
    assert.equal(credentials.length, 1);
    assert.ok(credentials[0].isResidentCredential);
  });

  await step("unlock with the passkey from the lock screen", async () => {
    await page.reload();
    await page.getByRole("button", { name: "Unlock with a passkey" }).click();
    await inVault(page);
  });

  await step("sign in on a new device with no email, password or Secret Key; the PRF output is never sent", async () => {
    await newDevice(page);
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
    await inVault(page);
    await openSettings(page, "Account");
    await page.getByText("Not on this device").waitFor();
    const prfs = await watched.prfs();
    assert.ok(prfs.length >= 1);
    const everything = watched.sent.join("\n");
    for (const p of prfs) assert.ok(!everything.includes(p) && !everything.includes(p.replace(/-/g, "+").replace(/_/g, "/")));
  });

  await step("a passkey-only device unlocks with the passkey (no password field)", async () => {
    await page.reload();
    await page.getByRole("button", { name: "Unlock with a passkey" }).waitFor();
    assert.equal(await page.locator('input[aria-label="Password"]').count(), 0);
    await page.getByRole("button", { name: "Unlock with a passkey" }).click();
    await inVault(page);
  });

  await step("an authenticator without PRF is refused with a clear message", async () => {
    const other = await signup("browser-noprf");
    const p2 = await (await browser.newContext()).newPage();
    await authenticator(p2, false);
    await passwordSignIn(p2, other);
    await inVault(p2);
    await openSettings(p2, "Security");
    await addPasskeyInSettings(p2, other.password, "No PRF");
    await p2.getByText(/doesn't support the PRF extension/).first().waitFor({ timeout: 30_000 });
    assert.deepEqual(await other.api.accountPasskeys(), []);
  });

  const duo = await startDuoMock();
  try {
    const admin = await signup("browser-admin");
    await step("admin console: passkey sign-in policy, and Duo settings under Integrations", async () => {
      const p4 = await (await browser.newContext()).newPage();
      p4.on("pageerror", (e) => errors.push(e.message));
      await passwordSignIn(p4, admin);
      await inVault(p4);
      const unlockAt = async (where: string) => {
        await p4.goto(`${BASE}${where}`);
        await p4.locator('input[aria-label="Password"]').fill(admin.password);
        await p4.getByRole("button", { name: "Unlock", exact: true }).click();
      };
      await unlockAt("/admin/policies");
      await p4.getByRole("switch", { name: "Passkey sign-in" }).click();
      await p4.getByRole("button", { name: /^Save/ }).click();
      await expectEventually(async () => (await admin.api.policies()).passkeySignIn === false);
      await unlockAt("/admin/integrations");
      await p4.getByText("Redirect address (Duo asks your browser to return here)").waitFor();
      await p4.getByPlaceholder("api-xxxxxxxx.duosecurity.com").fill("api-abc12345.duosecurity.com");
      await p4.getByRole("button", { name: "Turn On Duo" }).waitFor();
    });

    const owner = await signup("browser-duo");
    let available = true;
    try {
      await owner.api.updateDuoConfig({ enabled: true, apiHost: duo.url, clientId: DUO_CLIENT_ID, clientSecret: DUO_CLIENT_SECRET });
    } catch (e) {
      if (!(e instanceof ApiError) || e.code !== "invalid") throw e;
      available = false;
      console.log("  - Duo step skipped: start the server with OPENPASSWORD_TEST_DUO_ALLOW_HTTP=1");
    }
    if (available) {
      await step("password sign-in with Duo: the prompt opens in its own window and the page finishes by itself", async () => {
        const context = await browser.newContext();
        const p3 = await context.newPage();
        p3.on("pageerror", (e) => errors.push(e.message));
        await passwordSignIn(p3, owner);
        await p3.getByRole("button", { name: "Continue with Duo" }).click();
        await inVault(p3);
        assert.equal(duo.state.exchanges, 1);
        assert.deepEqual(duo.state.problems, []);
      });
    }
  } finally {
    await duo.close();
  }
  assert.deepEqual(errors, []);
  console.log(`\n${passed} browser steps passed`);
} finally {
  await browser.close();
}
