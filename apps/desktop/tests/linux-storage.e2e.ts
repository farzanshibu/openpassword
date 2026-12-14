/**
 * Linux without a keyring (Playwright starts Electron with --password-store=basic, the same backend a desktop without
 * GNOME Keyring or KWallet gets), with no test stand-ins: the app must not keep anything secret in weak form.
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { SERVER, createAccount, hook, launch, sleep, windowMatching } from "./fixtures.ts";

const skip = process.platform !== "linux" && "Linux only";

function cookiesOnDisk(userData: string): string[] {
  const file = [path.join(userData, "Cookies"), path.join(userData, "Network", "Cookies")].find((f) => existsSync(f));
  if (!file) return [];
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    return (db.prepare("SELECT name FROM cookies").all() as { name: string }[]).map((r) => r.name);
  } finally {
    db.close();
  }
}

test("no keyring: quick unlock is unavailable and the session cookie isn't written to disk", { skip }, async () => {
  const a = await createAccount();
  const { app, userData } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_BIOMETRICS: "" } });
  try {
    const setup = await windowMatching(app, (u) => u.endsWith("/renderer/setup.html"));
    await setup.fill("#server", SERVER);
    await setup.click("#server-go");
    const main = await windowMatching(app, (u) => u.startsWith(SERVER));
    await main.waitForURL(/\/signin/, { timeout: 60_000 });
    await main.fill("input[type=email]", a.email);
    await main.fill("input[placeholder^=K2]", a.secretKey);
    await main.fill("input[autocomplete=current-password]", a.password);
    await main.click("button[type=submit]");
    await main.waitForURL(/\/app/, { timeout: 60_000 });
    assert.equal(await app.evaluate(({ safeStorage }) => safeStorage.getSelectedStorageBackend()), "basic_text");
    // the signed-in session works (the cookie is there, in memory)
    const cookie = await app.evaluate(async ({ session }) => (await session.defaultSession.cookies.get({ name: "opw_session" })).map((c) => ({ session: c.session, httpOnly: c.httpOnly, sameSite: c.sameSite })));
    assert.deepEqual(cookie, [{ session: true, httpOnly: true, sameSite: "lax" }]);

    await hook(app, "openSettings");
    const section = main.locator("[data-testid=desktop-settings]");
    await section.waitFor();
    assert.match((await section.textContent()) ?? "", /Quick unlock needs Touch ID or Windows Hello/);
    assert.equal(await main.locator('button[role=switch][aria-label^="Unlock with"]').count(), 0);
    await app.evaluate(({ session }) => session.defaultSession.cookies.flushStore());
    await sleep(500);
  } finally {
    await app.close();
  }
  assert.ok(!cookiesOnDisk(userData).includes("opw_session"), "no session on disk");
  assert.ok(!readdirSync(userData).includes("unlock-keys.json") || JSON.parse(readFileSync(path.join(userData, "unlock-keys.json"), "utf8")).entries.length === 0);
});
