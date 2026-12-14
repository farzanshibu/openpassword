/**
 * macOS AutoFill, end to end without the system UI: the app writes the encrypted index (Settings → Desktop app →
 * AutoFill in other apps), the extension's own Swift code (native/macos, compiled here) opens it with the account
 * password and creates a passkey, and the app saves that passkey to the vault on the server.
 *
 * The shared App Group container is replaced by a temporary folder (OPENPASSWORD_DESKTOP_TEST_AUTOFILL_DIR, honoured only
 * by development builds in test mode). Needs macOS with Xcode's command line tools.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { parseOtp, totp } from "../../../packages/core/src/index.ts";
import { APP_DIR, OTP_URI, SERVER, TEST_TMP, createAccount, fetchItems, hook, launch, sleep, windowMatching } from "./fixtures.ts";

const hasSwift = (() => {
  try {
    execFileSync("xcrun", ["--find", "swiftc"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();
const skip = process.platform !== "darwin" ? "macOS only" : !hasSwift ? "needs Xcode (swiftc)" : false;

function buildSwift(dir: string): string {
  const native = path.join(APP_DIR, "native/macos");
  const bin = path.join(dir, "autofill-e2e");
  const src = ["Crypto.swift", "Passkeys.swift", "TOTP.swift", "Store.swift"].map((f) => path.join(native, "AutoFill", f));
  execFileSync("xcrun", ["swiftc", "-O", "-o", bin, ...src, path.join(native, "tests/main.swift")], { stdio: "inherit" });
  return bin;
}

async function until<T>(fn: () => T | Promise<T>, ok: (v: T) => boolean, timeout = 30_000): Promise<T> {
  const end = Date.now() + timeout;
  let v = await fn();
  while (!ok(v) && Date.now() < end) {
    await sleep(250);
    v = await fn();
  }
  if (!ok(v)) throw new Error(`timed out (last: ${JSON.stringify(v)})`);
  return v;
}

test("AutoFill: encrypted index → Swift extension code → new passkey saved to the vault", { skip }, async () => {
  const work = mkdtempSync(path.join(TEST_TMP, "opw-autofill-e2e-"));
  const shared = path.join(work, "group-container");
  const swift = buildSwift(work);
  const a = await createAccount();
  const { app } = await launch({ env: { OPENPASSWORD_DESKTOP_TEST_AUTOFILL_DIR: shared } });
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
    await until(() => hook<{ phase: string }>(app, "vaultState"), (s) => s.phase === "unlocked", 60_000);

    // turn it on in Settings → Security → Desktop app
    await hook(app, "openSettings");
    const toggle = main.locator('button[role=switch][aria-label="AutoFill in other apps"]');
    await toggle.click();
    const file = path.join(shared, "autofill-v1.json");
    await until(() => existsSync(file), Boolean);
    const raw = readFileSync(file, "utf8");
    for (const secret of ["S3cret", "hunter2", "JBSWY3DPEHPK3PXP", "4111111111111111"]) assert.ok(!raw.includes(secret), `${secret} isn't in the shared file in the clear`);
    assert.ok(!raw.includes(a.password));
    const f = JSON.parse(raw);
    assert.equal(f.server, SERVER);
    assert.equal(f.userId, a.userId);

    // the extension's code opens it with the account password and queues a passkey it created
    const out = JSON.parse(execFileSync(swift, ["e2e", shared, "swift.example"], { input: `${a.password}\n` }).toString());
    const acme = out.logins.find((l: { title: string }) => l.title === "Acme Corp");
    assert.equal(acme.username, "alice@acme.test");
    assert.equal(acme.password, 'S3cret-"quote"\\back+^%~(x){y}[z]');
    assert.ok([(await totp(parseOtp(OTP_URI)!)).code, (await totp(parseOtp(OTP_URI)!, Date.now() - 30_000)).code].includes(acme.otp));
    assert.ok(out.logins.some((l: { title: string }) => l.title === "Gitforge"));
    assert.deepEqual(out.passkeys, []);

    // the app notices, decrypts it and saves it in the vault; the queue is emptied
    const saved = await until(
      async () => (await fetchItems(a)).find((i) => i.sections.flatMap((s) => s.fields).some((x) => x.type === "passkey" && x.passkey?.credentialId === out.created)),
      Boolean,
      30_000,
    );
    assert.equal(saved!.title, "swift.example");
    assert.equal(saved!.websites[0]?.url, "https://swift.example");
    await until(() => readdirSync(path.join(shared, "pending")).length, (n) => n === 0);

    // and the next index includes it
    await until(() => JSON.parse(execFileSync(swift, ["e2e", shared, "other.example"], { input: `${a.password}\n` }).toString()).passkeys as string[], (p) => p.includes("swift.example"));

    // turning AutoFill off removes the shared file
    await toggle.click();
    await until(() => existsSync(file), (e) => !e);
  } finally {
    await app.close();
  }
});
