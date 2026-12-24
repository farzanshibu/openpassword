/**
 * Item views in a real browser: search filters, duplicates in Watchtower, JSON Web Token details, the Wi-Fi QR code,
 * Steam Guard codes and "Copy Secret Reference".
 *
 *   node --experimental-strip-types --no-warnings tests/items-browser.e2e.ts http://127.0.0.1:3000 [path/to/.data] [screenshot dir]
 *
 * Uses Playwright's Chromium (CHROME_CHANNEL to use an installed Chrome instead).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";
import { ApiClient, createAccountMaterial, encryptItem, generateSecretKey, newItem, newVaultRecord, type Item } from "../../../packages/core/src/index.ts";

const BASE = process.argv[2] ?? "http://127.0.0.1:3000";
const DATA = process.argv[3] ?? path.join(process.cwd(), ".data");
const SHOTS = process.argv[4];
let passed = 0;
const step = async (name: string, fn: () => Promise<void>) => {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
};

const email = `items-${Date.now().toString(36)}@example.com`;
const password = "a long items passphrase";
const secretKey = generateSecretKey();
const api = new ApiClient({ baseUrl: BASE });
const { verificationId } = await api.signupEmail(email);
const box = path.join(DATA, "outbox");
const mail = fs.readdirSync(box).filter((n) => n.includes(email.replace(/[^a-z0-9@.]/gi, "_"))).sort().at(-1)!;
const { emailToken } = await api.signupEmailVerify(verificationId, fs.readFileSync(path.join(box, mail), "utf8").match(/^\d{6}$/m)![0]);
const m = await createAccountMaterial(email, password, secretKey);
const v = await newVaultRecord({ name: "Personal", description: "", icon: "personal", color: "#4f7cff" }, "personal", m.keys.publicKey);
api.token = (
  await api.signup({
    account: { name: "Items", type: "individual" },
    user: { name: "Items Tester", email },
    salt: m.salt,
    iterations: m.iterations,
    verifier: m.verifier,
    keyset: m.keyset,
    vault: { id: v.record.id, encAttrs: v.record.encAttrs, encVaultKey: v.record.encVaultKey },
    deviceName: "other device",
    emailToken,
  })
).token;
const add = async (category: Parameters<typeof newItem>[0], title: string, edit: (i: Item) => void) => {
  const i = { ...newItem(category, v.record.id), title };
  edit(i);
  await api.putItem(i.id, { vaultId: i.vaultId, ...(await encryptItem(v.key, i)), baseVersion: 0 });
};
const part = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const login = (url: string) => (i: Item) => {
  i.websites[0].url = url;
  for (const f of i.sections[0].fields) f.value = f.purpose === "USERNAME" ? "me" : "Gx7#pL2!vQ9@wE4$zR1-long";
};
await add("LOGIN", "Shop one", login("https://shop.example"));
await add("LOGIN", "Shop two", (i) => {
  login("https://www.shop.example")(i);
  i.favorite = true;
  i.sections[0].fields.push({ id: "otp", type: "otp", label: "one-time password", value: "steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" });
});
await add("LOGIN", "Token", (i) => i.sections[0].fields.push({ id: "jwt", type: "concealed", label: "api key", value: `${part({ alg: "HS256" })}.${part({ sub: "robot-7", exp: 1_700_000_000 })}.c2ln` }));
await add("WIRELESS_ROUTER", "Home Wi-Fi", (i) => {
  for (const f of i.sections[0].fields) f.value = f.label === "network name" ? "Home" : f.label === "wireless network password" ? "wifi-pass-123" : f.value;
});

const browser = await chromium.launch({ headless: true, ...(process.env.CHROME_CHANNEL ? { channel: process.env.CHROME_CHANNEL } : {}) });
const context = await browser.newContext({ viewport: { width: 1280, height: 860 }, permissions: ["clipboard-read", "clipboard-write"] });
const page = await context.newPage();
page.setDefaultTimeout(20_000);
const row = (title: string) => page.locator("[data-item-row]", { hasText: title }).first();
const shot = async (name: string) => {
  if (SHOTS) await page.screenshot({ path: path.join(SHOTS, `${name}.png`) });
};

try {
  await page.goto(`${BASE}/signin`);
  await page.fill("input[type=email]", email);
  await page.fill("input[placeholder^=K2]", secretKey);
  await page.fill("input[autocomplete=current-password]", password);
  await page.click("button[type=submit]");
  await row("Shop one").waitFor({ timeout: 60_000 });

  await step("search filters narrow the list", async () => {
    const search = page.locator('input[type=search], input[placeholder*="Search"]').first();
    for (const [q, yes, no] of [["=favorite", "Shop two", "Shop one"], ["=otp", "Shop two", "Token"], ["=vault:personal wi-fi", "Home Wi-Fi", "Token"]]) {
      await search.fill(q);
      await row(yes).waitFor();
      await row(no).waitFor({ state: "detached" });
    }
    await search.fill("");
    await row("Token").waitFor();
  });

  await step("a Steam Guard code has five characters", async () => {
    await row("Shop two").click();
    await page.getByText(/^[2-9BCDFGHJKMNPQRTVWXY]{5}$/).waitFor();
  });

  await step("a JSON Web Token is decoded once it's revealed", async () => {
    await row("Token").click();
    const field = page.locator(".group", { hasText: "api key" }).first();
    await field.waitFor();
    assert.equal(await page.locator("[data-jwt]").count(), 0);
    await field.hover();
    await field.getByRole("button", { name: "Reveal" }).click();
    await page.locator("[data-jwt] summary").click();
    await page.locator("[data-jwt] pre", { hasText: "robot-7" }).waitFor();
    assert.match(await page.locator("[data-jwt] summary").innerText(), /expired/);
    await shot("jwt");
  });

  await step("Copy Secret Reference copies the field's opw:// address", async () => {
    const field = page.locator(".group", { hasText: "api key" }).first();
    await field.hover();
    await field.getByRole("button", { name: "More actions" }).click();
    await page.getByText("Copy Secret Reference").click();
    await page.waitForFunction(async () => (await navigator.clipboard.readText()).startsWith("opw://"));
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), "opw://Personal/Token/api key");
  });

  await step("a Wireless Router shows a QR code with its revealed password", async () => {
    await row("Home Wi-Fi").click();
    const field = page.locator(".group", { hasText: "wireless network password" }).first();
    await field.waitFor();
    assert.equal(await page.locator("[data-wifi-qr]").count(), 0);
    await field.hover();
    await field.getByRole("button", { name: "Reveal" }).click();
    await page.waitForFunction(() => (document.querySelector<HTMLImageElement>("[data-wifi-qr] img")?.naturalWidth ?? 0) > 100);
    await shot("wifi");
  });

  await step("Watchtower lists duplicates", async () => {
    await page.getByText("Watchtower", { exact: true }).first().click();
    const card = page.locator(".rounded-xl", { hasText: "Duplicate Items" }).last();
    await card.waitFor();
    await shot("watchtower");
    await card.getByRole("button", { name: "Review" }).click();
    await row("Token").waitFor({ state: "detached" });
    await row("Shop one").waitFor();
    await row("Shop two").waitFor();
    assert.equal(await page.locator("[data-item-row]").count(), 2);
    await shot("duplicates");
  });
  console.log(`\n${passed} steps passed`);
} catch (e) {
  await shot("failed");
  throw e;
} finally {
  await browser.close();
}
