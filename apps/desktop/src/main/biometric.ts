import { safeStorage, systemPreferences } from "electron";
import { powershellRunner, processRunner, type HelloRunner } from "../shared/hello.ts";
import type { BiometricStatus } from "../shared/protocol.ts";
import { findEntry, helloEnable, helloUnlock, putEntry, readUnlockFile, removeEntry, type UnlockStore } from "../shared/unlock-keys.ts";
import { biometricBypass, fakeHelloHelper } from "./env.ts";
import { secretStorageReason } from "./secret-storage.ts";
import { readJson, writeJson } from "./store.ts";
import { t } from "@openpassword/core/i18n/index";

/**
 * Quick unlock: Touch ID (macOS) or Windows Hello.
 *
 * What's stored: for each (server origin, user id) that turned it on, the account's 256-bit symmetric key
 * (the key that opens the account's private key — the same key the account password unlocks), encrypted:
 *  - macOS: with Electron safeStorage (a key in the login Keychain under this app's name); only decrypted after a
 *    successful Touch ID prompt;
 *  - Windows: with a key derived from a Windows Hello signature (shared/hello.ts): without a Hello prompt the key
 *    doesn't exist.
 * The file alone (<userData>/unlock-keys.json) is useless, and the key is only handed to the vault page of the same
 * server origin. Nothing else is stored: no password, no Secret Key, no item data.
 */

const FILE = "unlock-keys.json";
const store: UnlockStore = { read: () => readJson(FILE), write: (f) => writeJson(FILE, f) };

type Kind = "touchid" | "hello";
const NAME: Record<Kind, string> = { touchid: "Touch ID", hello: "Windows Hello" };

/** Windows, or a test standing in a fake helper */
const useHello = () => process.platform === "win32" || !!fakeHelloHelper();
const kind = (): Kind => (useHello() ? "hello" : "touchid");

let runner: HelloRunner | null = null;
function hello(): HelloRunner {
  const fake = fakeHelloHelper();
  // the unpackaged Electron binary runs the fake as plain Node (tests only)
  runner ??= fake ? processRunner(process.execPath, [fake], { ...process.env, ELECTRON_RUN_AS_NODE: "1" }) : powershellRunner();
  return runner;
}

/** whether Windows Hello is set up (asking takes a PowerShell start, so it's remembered for a minute) */
let helloSupport: { at: number; supported: boolean } | null = null;
async function helloSupported(): Promise<boolean> {
  if (helloSupport && Date.now() - helloSupport.at < 60_000) return helloSupport.supported;
  const r = await hello()({ op: "check" });
  helloSupport = { at: Date.now(), supported: r.ok && !!r.supported };
  return helloSupport.supported;
}

/** Why it can't be used right now, from what's known without asking Windows (null: it can, as far as we know). */
function knownReason(): string | null {
  if (useHello()) return helloSupport && !helloSupport.supported ? t("Windows Hello isn't set up on this PC. Turn it on in Windows Settings → Accounts → Sign-in options.") : null;
  if (biometricBypass()) return null;
  if (process.platform !== "darwin") return t("Quick unlock needs Touch ID or Windows Hello. On this computer, unlock with your account password.");
  if (!systemPreferences.canPromptTouchID()) return t("Touch ID isn't set up on this Mac, or it's turned off for apps.");
  return secretStorageReason();
}

async function unavailableReason(): Promise<string | null> {
  if (useHello()) await helloSupported();
  return knownReason();
}

/** an entry made for the other kind of unlock (a copied profile) doesn't count */
const enabledFor = (origin: string, userId: string) => {
  const e = findEntry(readUnlockFile(store), origin, userId);
  return !!e && !!(useHello() ? e.hello : e.data);
};

export async function biometricStatus(origin: string | null, userId: unknown): Promise<BiometricStatus> {
  const reason = await unavailableReason();
  const enabled = !!origin && typeof userId === "string" && enabledFor(origin, userId);
  return { available: !reason, kind: reason ? null : kind(), enabled, ...(reason ? { reason } : {}) };
}

/** which unlock button to offer, or null */
export const biometricUnlockKind = (origin: string | null, userId: string | null): Kind | null => (origin && userId && !knownReason() && enabledFor(origin, userId) ? kind() : null);

let prompting: Promise<boolean> | null = null;

/** Shows the Touch ID prompt (one at a time). Resolves false when cancelled or failed. */
export function promptBiometric(reason: string): Promise<boolean> {
  const bypass = biometricBypass();
  if (bypass) return Promise.resolve(bypass === "approve");
  prompting ??= systemPreferences
    .promptTouchID(reason)
    .then(() => true)
    .catch(() => false)
    .finally(() => {
      prompting = null;
    });
  return prompting;
}

const KEY_RE = /^[A-Za-z0-9+/]{43}=$/; // 32 bytes, base64

/** one Windows Hello prompt at a time */
let helloBusy: Promise<unknown> = Promise.resolve();
function oneAtATime<T>(fn: () => Promise<T>): Promise<T> {
  const next = helloBusy.then(fn, fn);
  helloBusy = next.catch(() => {});
  return next;
}

export async function enableBiometric(origin: string, userId: unknown, keyB64: unknown): Promise<void> {
  if (typeof userId !== "string" || !/^[\w-]{1,128}$/.test(userId)) throw new Error(t("Invalid account"));
  if (typeof keyB64 !== "string" || !KEY_RE.test(keyB64)) throw new Error(t("Invalid key"));
  const reason = await unavailableReason();
  if (reason) throw new Error(reason);
  const off = t("{name} unlock is still off.", { name: NAME[kind()] });
  if (useHello()) {
    await oneAtATime(() => helloEnable(store, hello(), origin, userId, keyB64)).catch((e) => {
      throw new Error(`${e instanceof Error ? e.message : t("Windows Hello didn't work.")} ${off}`);
    });
    return;
  }
  if (!(await promptBiometric(t("turn on Touch ID unlock for OpenPassword")))) throw new Error(`${t("Touch ID was cancelled.")} ${off}`);
  putEntry(store, { origin, userId, data: safeStorage.encryptString(keyB64).toString("base64"), createdAt: Date.now() });
}

/** Prompts and returns the account key, or null (cancelled, not enabled, unavailable). `reason`: what macOS says it's for. */
export async function unlockWithBiometric(origin: string, userId: unknown, reason = t("unlock OpenPassword")): Promise<string | null> {
  if (typeof userId !== "string") return null;
  if (!findEntry(readUnlockFile(store), origin, userId) || (await unavailableReason())) return null;
  if (useHello()) {
    const key = await oneAtATime(() => helloUnlock(store, hello(), origin, userId));
    return key && KEY_RE.test(key) ? key : null;
  }
  const data = findEntry(readUnlockFile(store), origin, userId)?.data;
  if (!data || !(await promptBiometric(reason))) return null;
  try {
    const key = safeStorage.decryptString(Buffer.from(data, "base64"));
    return KEY_RE.test(key) ? key : null;
  } catch {
    // the Keychain key changed (e.g. the app was re-signed): the stored key can't be used anymore
    disableBiometric(origin, userId);
    return null;
  }
}

/** Accounts with quick unlock on this computer for a server. */
export const biometricUsers = (origin: string) =>
  readUnlockFile(store)
    .entries.filter((e) => e.origin === origin)
    .map((e) => e.userId);

export function disableBiometric(origin: string, userId: unknown) {
  if (typeof userId !== "string") return;
  void removeEntry(store, origin, userId, useHello() ? hello() : undefined);
}

/** Ask Windows early, so the lock screen and Quick Access know whether to offer Windows Hello. */
export function primeBiometric() {
  if (useHello() && readUnlockFile(store).entries.some((e) => e.hello)) void helloSupported();
}
