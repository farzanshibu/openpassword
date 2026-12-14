/**
 * Quick Access: website logos from the server's icon service (fetched by the main process with the app window's
 * session, handed to Quick Access as data: URLs) and "Sign in with …" methods.
 *
 * The sign-in methods come from canned search results (test hook): the vault page sends them once the web app
 * includes them in its Quick Access answers (README → "Web app changes"). The logos are real: the server fetches
 * them from the internet, so this test needs a network connection.
 */
import assert from "node:assert/strict";
import path from "node:path";
import { after, before, test } from "node:test";
import type { ElectronApplication, Page } from "playwright";
import { ApiClient, login } from "../../../packages/core/src/index.ts";
import { SERVER, createAccount, hook, launch, sleep, windowMatching, type TestAccount } from "./fixtures.ts";

const SHOTS = process.env.OPENPASSWORD_TEST_SHOTS ?? "";
let a: TestAccount;
let app: ElectronApplication;
let qa: Page;

const item = (id: string, title: string, host: string, extra: Record<string, unknown> = {}) => ({
  id,
  title,
  subtitle: "",
  category: "LOGIN",
  vault: "Personal",
  host,
  favorite: false,
  hasWebsite: true,
  canFill: false,
  fields: [],
  ...extra,
});

before(async () => {
  a = await createAccount();
  ({ app } = await launch());
  const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
  await setup.fill("#server", SERVER);
  await setup.click("#server-go");
  const main = await windowMatching(app, (u) => u.startsWith(SERVER));
  await main.waitForURL(/\/signin/, { timeout: 60_000 });
  await main.fill("input[type=email]", a.email);
  await main.fill("input[placeholder^=K2]", a.secretKey);
  await main.fill("input[autocomplete=current-password]", a.password);
  await main.click("button[type=submit]");
  for (let i = 0; i < 200 && (await hook<{ phase: string }>(app, "vaultState")).phase !== "unlocked"; i++) await sleep(150);
});
after(() => app?.close());

test("website logos come from the server, as data: URLs; unknown sites keep the letter tile", async () => {
  await hook(app, "stubQuickAccess", [
    item("i-gh", "GitHub", "github.com", {
      subtitle: "octocat",
      canFill: true,
      fields: [{ id: "u", label: "username", kind: "username", preview: "octocat" }, { id: "p", label: "password", kind: "password" }],
    }),
    item("i-figma", "Figma", "www.figma.com", {
      signIn: [
        { provider: "google", name: "Google", color: "#4285f4", account: "me@gmail.com", iconDomain: "google.com", ref: "i-google" },
        { provider: "apple", name: "Apple", color: "#000000", iconDomain: "apple.com" },
      ],
    }),
    item("i-none", "Intranet", "nothing-here.invalid"),
  ]);
  await hook(app, "showQuickAccess");
  qa = await windowMatching(app, (u) => u.endsWith("/renderer/quick-access.html"));
  await qa.waitForSelector("#list li");
  await qa.waitForFunction(() => document.querySelector('#list li .tile[data-host="github.com"] img')?.getAttribute("src")?.startsWith("data:image/"), null, { timeout: 30_000 });
  assert.equal(await qa.locator('#list li .tile[data-host="nothing-here.invalid"] img').count(), 0, "no logo: letter tile");
  assert.equal((await qa.textContent('#list li .tile[data-host="nothing-here.invalid"]'))?.trim(), "I");
  // the page itself can't fetch anything: logos only arrive as data: URLs
  assert.ok(!(await qa.content()).includes(`${SERVER}/api/icons`));
  if (SHOTS) await qa.screenshot({ path: path.join(SHOTS, "qa-icons.png") });
});

test("sign-in methods: listed with the provider's logo, linked account item opens", async () => {
  await qa.fill("#q", "figma");
  await qa.waitForFunction(() => document.querySelector("#list li.sel .title")?.textContent?.startsWith("Figma"));
  assert.equal(await qa.textContent("#list li.sel .sub"), "Sign in with Google · me@gmail.com");
  const rows = qa.locator("#detail .signin");
  assert.equal(await rows.count(), 2);
  assert.match((await rows.first().textContent()) ?? "", /Sign in with Google\s*me@gmail\.com/);
  await qa.waitForFunction(() => document.querySelector('#detail .signin .tile[data-host="google.com"] img'), null, { timeout: 30_000 });
  assert.equal(await rows.nth(1).getByRole("button").count(), 0, "no linked item, no button");
  assert.equal(await rows.first().getByRole("button", { name: "Open Google login" }).count(), 1);
  if (SHOTS) await qa.screenshot({ path: path.join(SHOTS, "qa-sign-in-methods.png") });
});

test("when the account turns website icons off (403), Quick Access falls back to tiles", async () => {
  const api = new ApiClient({ baseUrl: SERVER });
  await login(api, { email: a.email, secretKey: a.secretKey, password: a.password }, "desktop test policy");
  await api.updatePolicies({ websiteIcons: false } as never);
  await hook(app, "stubQuickAccess", [item("i-gl", "GitLab", "gitlab.com")]);
  await qa.fill("#q", "");
  await qa.fill("#q", "gitlab");
  await qa.waitForFunction(() => document.querySelector("#list li.sel .title")?.textContent === "GitLab");
  await sleep(2500);
  assert.equal(await qa.locator('.tile[data-host="gitlab.com"] img').count(), 0);
  await api.signout().catch(() => {});
});
