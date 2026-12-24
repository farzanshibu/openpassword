/**
 * Item views in a real browser: search filters, duplicates in Watchtower (keeping one), JSON Web Token details, the
 * Wi-Fi QR code, Steam Guard codes, "Copy Secret Reference", expiry alerts, places, SSH servers, post-quantum passkeys,
 * sharing history, recently opened items and orders by use, the default vault and the view the app opens to.
 *
 *   node --experimental-strip-types --no-warnings tests/items-browser.e2e.ts http://127.0.0.1:3000 [path/to/.data] [screenshot dir]
 *
 * Uses Playwright's Chromium (CHROME_CHANNEL to use an installed Chrome instead).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";
import { ApiClient, createAccountMaterial, createPasskey, decryptItem, encryptItem, generateSecretKey, mlDsaCose, newItem, newVaultRecord, type Item, type ItemRecord } from "../../../packages/core/src/index.ts";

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

const inDays = (n: number) => {
  const d = new Date(Date.now() + n * 864e5);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
};
await add("PASSPORT", "Passport", (i) => {
  const f = i.sections.flatMap((x) => x.fields).find((x) => x.type === "date" && /expir/.test(x.label))!;
  f.value = inDays(50);
});
const pq = await createPasskey({ rp: { id: "pq.example", name: "PQ" }, user: { id: "dXNlcg", name: "me" }, challenge: "Y2hhbGxlbmdl", origin: "https://pq.example", alg: mlDsaCose("ML-DSA-65") });
await add("LOGIN", "Quantum", (i) => i.sections[0].fields.push({ id: "pk", type: "passkey", label: "passkey", value: "me", passkey: pq.passkey }));
await add("SSH_KEY", "Deploy key", () => {});
const work = await newVaultRecord({ name: "Work", description: "", icon: "briefcase", color: "#f76b15" }, "shared", m.keys.publicKey);
await api.createVault(work.record);
/** an item as the server has it now */
const stored = async (title: string): Promise<Item> => {
  for (const rec of (await api.sync()).items as ItemRecord[]) {
    const item = await decryptItem(rec.vaultId === work.record.id ? work.key : v.key, rec).catch(() => null);
    if (item?.title === title && !item.trashedAt) return item;
  }
  throw new Error(`no item ${title}`);
};

const browser = await chromium.launch({ headless: true, ...(process.env.CHROME_CHANNEL ? { channel: process.env.CHROME_CHANNEL } : {}) });
const context = await browser.newContext({ viewport: { width: 1280, height: 860 }, permissions: ["clipboard-read", "clipboard-write", "geolocation"], geolocation: { latitude: 48.8584, longitude: 2.2945 } });
const page = await context.newPage();
page.setDefaultTimeout(20_000);
const row = (title: string) => page.locator("[data-item-row]", { hasText: title }).first();
const shot = async (name: string) => {
  if (!SHOTS) return;
  await page.waitForTimeout(400); // animations
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`) });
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
  await step("Keep This One moves the copies to Recently Deleted, after saying what only they have", async () => {
    await row("Shop one").click();
    await page.getByRole("button", { name: "Keep This One…" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("one-time password").waitFor();
    await shot("keep-one");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await row("Shop two").click();
    await page.getByRole("button", { name: "Keep This One…" }).click();
    await dialog.waitFor();
    assert.equal(await dialog.getByText("aren't identical").count(), 0, "the kept one has everything the other has");
    await dialog.getByRole("button", { name: "Delete the Others" }).click();
    await page.getByText("Nothing needs your attention here").waitFor();
    await page.goto(`${BASE}/app#/RecentlyDeleted`);
    await row("Shop one").waitFor();
    await page.goto(`${BASE}/app#/AllItems`);
  });

  const edit = async (title: string) => {
    await row(title).click();
    await page.locator("h1", { hasText: title }).waitFor();
    await page.getByRole("button", { name: "Edit", exact: true }).click();
  };
  const save = async () => {
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await page.getByRole("button", { name: "Edit", exact: true }).waitFor();
  };

  await step("a date can warn earlier, and the banner says which date and how long", async () => {
    await row("Passport").click();
    await page.locator("h1", { hasText: "Passport" }).waitFor();
    assert.equal(await page.getByText(/Expires in/).count(), 0, "50 days away, warned 30 days before by default");
    await edit("Passport");
    const alert = page.getByRole("combobox", { name: /Alert for expir/ });
    assert.match(await alert.innerText(), /30 days before/);
    await alert.click();
    await shot("alert-choices");
    await page.getByRole("option", { name: "60 days before" }).click();
    await save();
    await page.getByText(/Expires in 50 days, on .*\(expir.*\)\./).waitFor();
    await shot("expiring");
    assert.equal((await stored("Passport")).sections.flatMap((x) => x.fields).find((f) => f.alertDays !== undefined)?.alertDays, 60);
  });

  await step("places: my position on a click, a map link, wrong text refused; shown with a map link", async () => {
    await edit("Passport");
    await page.getByRole("button", { name: "add more" }).click();
    await page.getByRole("menuitem", { name: /^Location/ }).click();
    const box = page.locator("[data-places]");
    await box.getByPlaceholder("Name of the place").fill("Home safe");
    await box.getByRole("button", { name: "Add Place" }).click();
    await box.getByRole("alert").waitFor();
    await box.getByRole("button", { name: "Use My Position" }).click();
    await page.waitForFunction(() => document.querySelector<HTMLInputElement>('[data-places] input[placeholder^="Coordinates"]')?.value === "48.8584, 2.2945");
    await box.getByRole("button", { name: "Add Place" }).click();
    await box.getByRole("button", { name: "add another place" }).click();
    await box.getByPlaceholder("Name of the place").last().fill("Consulate");
    await box.getByPlaceholder("Coordinates or a map link").fill("https://www.openstreetmap.org/#map=17/40.7484/-73.9857");
    await shot("places-edit");
    await page.keyboard.press("Enter");
    await save();
    const link = page.getByRole("link", { name: "Open in OpenStreetMap" }).first();
    assert.equal(await link.getAttribute("href"), "https://www.openstreetmap.org/?mlat=48.8584&mlon=2.2945#map=16/48.8584/2.2945");
    assert.match((await link.getAttribute("rel"))!, /noreferrer/);
    await shot("places");
    assert.deepEqual((await stored("Passport")).locations?.map((l) => [l.name, l.lat, l.lng]), [["Home safe", 48.8584, 2.2945], ["Consulate", 40.7484, -73.9857]]);
  });

  await step("an SSH key lists its servers as ssh:// addresses", async () => {
    await edit("Deploy key");
    await page.getByRole("button", { name: "add a server this key is for" }).click();
    const input = page.getByRole("textbox", { name: "Server address" });
    await input.fill("-oProxyCommand=x@host");
    await input.blur();
    await page.getByText("Enter a server like").waitFor();
    await input.fill("git@github.com");
    await input.blur();
    assert.equal(await input.inputValue(), "ssh://git@github.com");
    await shot("ssh-server");
    await save();
    await page.getByText("ssh://git@github.com").waitFor();
    assert.equal((await stored("Deploy key")).websites[0].url, "ssh://git@github.com");
  });

  await step("a passkey names its algorithm", async () => {
    await row("Quantum").click();
    await page.getByText(/ML-DSA-65 \(post-quantum\)/).waitFor();
    await shot("passkey");
  });

  await step("the title can be copied", async () => {
    await page.locator("h1", { hasText: "Quantum" }).hover();
    await page.getByRole("button", { name: "Copy title" }).click();
    await page.waitForFunction(async () => (await navigator.clipboard.readText()) === "Quantum");
  });

  await step("sharing history keeps deleted links, with views, without their secret", async () => {
    await row("Token").click();
    const share = async () => {
      await page.getByRole("button", { name: "Share", exact: true }).click();
      await page.getByRole("button", { name: "Get Link to Share" }).click();
      const url = await page.locator("[role=dialog] input[readonly]").inputValue();
      await page.keyboard.press("Escape");
      await page.getByRole("dialog").waitFor({ state: "detached" });
      return url;
    };
    const first = await share();
    await share();
    const reader = await context.newPage();
    await reader.goto(first);
    await reader.getByText("Token").first().waitFor();
    await reader.close();
    await page.getByRole("button", { name: "Sharing History…" }).click();
    const list = page.locator("[data-share-history]");
    await list.getByText("Viewed 1 time", { exact: true }).waitFor();
    await list.getByRole("button", { name: "Delete" }).first().click();
    await list.locator("[data-share=deleted]").waitFor();
    assert.equal(await list.locator("[data-share=active]").count(), 1);
    await shot("share-history");
    await list.getByRole("button", { name: "Copy Link" }).click();
    await page.waitForFunction(async (u) => (await navigator.clipboard.readText()) === u, first);
    await page.keyboard.press("Escape");
    const shares = (await stored("Token")).shares!;
    assert.equal(shares.length, 2);
    assert.deepEqual([shares[0].key, shares[0].expiresAt <= Date.now()], ["", true]);
  });

  await step("recently opened items under the empty search field and in the palette; orders by use", async () => {
    await page.waitForTimeout(1000); // an item counts as opened after a moment
    const search = page.getByRole("textbox", { name: "Search", exact: true });
    await search.click();
    const recents = page.locator("[data-recents]");
    await recents.waitFor();
    assert.equal(await recents.locator("button").first().locator("span").nth(1).innerText().catch(() => ""), "Token");
    await shot("recents");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    await recents.waitFor({ state: "detached" });
    assert.equal(await page.locator("h1", { hasText: "Token" }).count(), 0);
    await page.keyboard.press("ControlOrMeta+k");
    await page.getByRole("dialog").getByText("Recently opened").waitFor();
    await shot("palette");
    await page.keyboard.press("Escape");
    await page.getByRole("dialog").waitFor({ state: "detached" });
    await page.getByRole("button", { name: "Sort" }).click();
    await page.getByRole("menuitemcheckbox", { name: "Recently Used" }).click();
    await page.keyboard.press("Escape"); // the menu stays open for choosing a direction too
    await page.getByRole("group", { name: "Used on this device" }).waitFor();
    await page.getByRole("group", { name: "Not used yet" }).waitFor();
    await shot("sorted-by-use");
    // ids, counts and times only
    const kept = await page.evaluate(() => Object.entries(localStorage).filter(([k]) => k.startsWith("opw.account.")).map(([, x]) => x).join());
    assert.ok(kept.includes('"uses"') && !/Token|Quantum|Passport/.test(kept), kept);
  });

  await step("Settings → General: default vault for new items, and what the app opens to", async () => {
    await page.keyboard.press("ControlOrMeta+,");
    await page.getByRole("tab", { name: "General" }).click();
    await page.getByRole("combobox", { name: "Save new items in" }).click();
    await page.getByRole("option", { name: "Work" }).click();
    await page.getByRole("combobox", { name: "Open to" }).click();
    await page.getByRole("option", { name: "Favorites" }).click();
    await shot("settings-general");
    await page.keyboard.press("Escape");
    await page.getByRole("dialog").waitFor({ state: "detached" });
    await page.getByRole("button", { name: /^New Item/ }).click();
    await page.getByRole("dialog").getByText("Secure Note").click();
    await page.getByPlaceholder("Enter a title").fill("At work");
    await page.getByRole("dialog").getByRole("button", { name: "Save", exact: true }).click();
    await page.getByRole("dialog").waitFor({ state: "detached" });
    await page.waitForTimeout(500);
    assert.equal((await stored("At work")).vaultId, work.record.id);
    await page.goto("about:blank");
    await page.goto(`${BASE}/app`);
    await page.locator("input[type=password]").first().fill(password);
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => location.hash.startsWith("#/Favorites"), undefined, { timeout: 60_000 });
    await row("Shop two").waitFor();
  });

  if (SHOTS)
    await step("the same in the dark", async () => {
      await page.evaluate(() => (document.documentElement.dataset.theme = "dark"));
      await page.goto(`${BASE}/app#/AllItems`);
      await row("Passport").click();
      await page.getByText(/Expires in 50 days/).waitFor();
      await shot("dark-item");
      await row("Token").click();
      await page.getByRole("button", { name: "Sharing History…" }).click();
      await page.locator("[data-share=deleted]").waitFor();
      await shot("dark-share-history");
      await page.keyboard.press("Escape");
      await page.getByRole("textbox", { name: "Search", exact: true }).click();
      await page.locator("[data-recents]").waitFor();
      await shot("dark-recents");
    });

  await step("Save as Template keeps an item's layout; new items start from it; templates stay out of lists, search and Watchtower", async () => {
    await page.goto(`${BASE}/app#/AllItems`);
    await row("Shop two").click({ button: "right" });
    await page.getByRole("menuitem", { name: "Save as Template…" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("textbox").fill("Shop template");
    await dialog.getByRole("button", { name: "Save Template" }).click();
    await page.getByRole("button", { name: "Show", exact: true }).click();
    await page.getByText("This is a template").waitFor();
    await page.locator("[data-template-fields]", { hasText: "one-time password" }).waitFor();
    await shot("template");
    const tpl = await stored("Shop template");
    assert.equal(tpl.template, true);
    assert.ok(tpl.sections.flatMap((x) => x.fields).every((f) => !f.value));
    assert.equal(tpl.websites[0].url, "https://www.shop.example");
    assert.equal(await page.locator("[data-item-row]").count(), 1);
    // a note filled in in the template is in every new item
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await page.getByPlaceholder(/notes/i).fill("Ask Kim for access");
    await save();

    await page.evaluate(() => void (location.hash = "#/AllItems"));
    await row("Shop two").waitFor();
    assert.equal(await row("Shop template").count(), 0);
    const search = page.locator('input[type=search], input[placeholder*="Search"]').first();
    await search.fill("shop");
    await row("Shop two").waitFor();
    assert.equal(await row("Shop template").count(), 0);
    await search.fill("");

    await page.getByRole("button", { name: /^New Item/ }).click();
    await dialog.getByRole("button", { name: "Shop template" }).waitFor();
    await shot("template-picker");
    await dialog.getByPlaceholder("Search categories").fill("shop");
    await page.keyboard.press("Enter");
    await dialog.getByPlaceholder("Enter a title").fill("Third shop");
    await shot("template-new-item");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await page.locator("h1", { hasText: "Third shop" }).waitFor();
    const made = await stored("Third shop");
    assert.deepEqual([made.template, made.notes, made.websites[0].url, made.sections[0].fields.some((f) => f.type === "otp")], [undefined, "Ask Kim for access", "https://www.shop.example", true]);

    // from scratch, and thrown away again
    await page.locator("nav").getByRole("button", { name: /^Templates/ }).click();
    await page.getByRole("button", { name: /^New Item/ }).click();
    await dialog.getByText("New Template").waitFor();
    await dialog.getByText("Secure Note").click();
    await dialog.getByPlaceholder("Enter a title").fill("Meeting note");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await row("Meeting note").waitFor();
    assert.equal((await stored("Meeting note")).template, true);
    for (const title of ["Meeting note", "Shop template"]) {
      await row(title).click({ button: "right" });
      await page.getByRole("menuitem", { name: "Delete", exact: false }).click();
      await row(title).waitFor({ state: "detached" });
    }
    await page.getByText("No templates yet").waitFor();
    await shot("templates-empty");
  });

  await step("signing out forgets which items were used", async () => {
    await page.evaluate(() => void (location.hash = "#/AllItems"));
    await page.keyboard.press("Escape");
    await page.locator("aside, nav").getByRole("button", { name: /Items Tester|Items/ }).first().click();
    await page.getByText("Sign Out", { exact: false }).last().click();
    const confirm = page.getByRole("dialog").getByRole("button", { name: /Sign Out/i });
    await confirm.click({ timeout: 3000 }).catch(() => {});
    await page.waitForFunction(() => !Object.keys(localStorage).some((k) => k.startsWith("opw.account.")));
  });
  console.log(`\n${passed} steps passed`);
} catch (e) {
  await shot("failed");
  throw e;
} finally {
  await browser.close();
}
