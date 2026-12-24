/**
 * Bridge between the vault and the system autofill integrations (native module "OpwAutofill"):
 *
 *  - After every sync / change, while "Autofill" is on, the app writes the autofill index for the unlocked account:
 *    logins (title, username, password, TOTP secret, website URLs + Android package names, passkeys), credit cards and
 *    identities. The JSON is handed to native code, which encrypts it right away (format: modules/opw-autofill/
 *    INDEX_FORMAT.md) — Android: Keystore keys (secrets need biometrics / device credential), iOS: an ECIES key in the
 *    shared Keychain group whose private half needs Face ID / Touch ID / passcode. JS never sees those keys.
 *  - The Android autofill service, Credential Manager provider and the iOS AutoFill extension hand back what they
 *    captured — "Save to OpenPassword" requests and newly created passkeys — through takeInbound(). Passkeys are saved
 *    into the vault (same item format as the web app and browser extension: a `passkey` field with PasskeyData);
 *    save requests open the Save screen. iOS saves the person already confirmed in the extension are added right
 *    away when they're new, and dropped when the vault has them already (src/lib/save-request.ts).
 */
import { router } from "expo-router";
import { useSyncExternalStore } from "react";
import { AppState, Platform } from "react-native";
import { allFields, getUsername, hostname, itemState, newId, newItem, newWebsite, withHistory, type Field, type ItemUsageField, type PasskeyData } from "@openpassword/core";
import Native from "../../modules/opw-autofill";
import {
  canEdit,
  createItem,
  reportUsage,
  getState,
  isUnlocked,
  onForgetAccount,
  onTravelModeStarted,
  onVaultChanged,
  defaultVault,
  saveSettings,
  session,
  updateItem,
} from "./vault";

import { buildIndex } from "./autofill-index";
import { classifySave, draftFor, type SaveRequest } from "./save-request";
export * from "./autofill-index";
export * from "./save-request";

// ───────────────────────────── writing ─────────────────────────────

let writeTimer: ReturnType<typeof setTimeout> | null = null;
let lastError: string | null = null;
export const autofillError = () => lastError;

export async function writeIndexNow(): Promise<void> {
  const s = session();
  const st = getState();
  if (!Native || !s || !isUnlocked() || !st.settings.autofill) return;
  const { meta, secrets } = buildIndex(Object.values(st.items), { id: s.accountId, name: st.account?.name ?? "", email: s.email }, Date.now(), {
    previews: st.settings.autofillPreviews,
    quickType: st.settings.quickType,
  });
  try {
    await Native.writeIndex(s.accountId, JSON.stringify(meta), JSON.stringify(secrets));
    lastError = null;
  } catch (e) {
    lastError = e instanceof Error ? e.message : String(e);
    console.warn("OpenPassword: couldn't write the autofill index:", lastError);
  }
}

function scheduleWrite() {
  if (writeTimer) clearTimeout(writeTimer);
  writeTimer = setTimeout(() => void writeIndexNow(), 600);
}

export async function setAutofill(on: boolean) {
  await saveSettings({ autofill: on });
  if (on) await writeIndexNow();
  else await Native?.clearIndex(null).catch(() => {});
}

export async function autofillStatus() {
  return Native ? Native.getStatus().catch(() => null) : null;
}

export async function identityReport(): Promise<string> {
  return Native?.identityReport ? Native.identityReport().catch((e) => String(e)) : "";
}

export async function openAutofillSettings() {
  return Native ? Native.openSettings().catch(() => false) : false;
}

// ───────────────────────────── inbound: saves & passkeys ─────────────────────────────

export interface PasskeyEvent {
  type: "passkey";
  accountId: string;
  origin: string;
  passkey: PasskeyData;
  /** an existing login the person chose to add it to */
  itemId?: string | null;
  _id?: string;
}

/** a fill by the Android autofill service / iOS extension, for the account's item usage reports (ids only) */
export interface UsageEvent {
  type: "usage";
  accountId: string;
  itemId: string;
  vaultId: string;
  action: "fill";
  field?: ItemUsageField;
  at?: number;
  _id?: string;
}

type Inbound = SaveRequest | PasskeyEvent | UsageEvent;

const saveQueue: SaveRequest[] = [];
const queueListeners = new Set<() => void>();
export const nextSaveRequest = () => saveQueue[0] ?? null;
export const finishSaveRequest = () => {
  const done = saveQueue.shift();
  if (done?._id) void Native?.ackInbound([done._id]).catch(() => {});
  for (const l of queueListeners) l();
};
/** the Save screen re-reads the queue when something arrives while it's open */
export function onSaveQueue(fn: () => void) {
  queueListeners.add(fn);
  return () => void queueListeners.delete(fn);
}
export const useSaveRequest = () => useSyncExternalStore(onSaveQueue, nextSaveRequest);
let saveScreenOpen = false;
export const setSaveScreenOpen = (open: boolean) => {
  saveScreenOpen = open;
};
let processing = false;
/** what the last takeInbound() returned (shown on the empty Save screen, for support) */
export let lastInbound = "";

export async function pendingInbound(): Promise<void> {
  if (!Native || !isUnlocked() || processing) {
    lastInbound = `${new Date().toLocaleTimeString()}: skipped (${!Native ? "no module" : !isUnlocked() ? "locked" : "busy"})`;
    if (processing) retry = true;
    return;
  }
  const s = session();
  if (!s) return;
  processing = true;
  try {
    const raw = await Native.takeInbound();
    const events = (JSON.parse(raw || "[]") as Inbound[]).filter(Boolean);
    lastInbound = `${new Date().toLocaleTimeString()}: ${events.map((e) => (e.type === "save" ? `save/${e.kind}` : e.type)).join(", ") || "none"}`;
    const reported: string[] = [];
    // a save the extension has since replaced (a later event of the same form) or that's gone: off the Save screen
    const present = new Set(events.map((e) => e._id));
    const stale = saveQueue.filter((q) => q._id && !present.has(q._id));
    if (stale.length) {
      for (const q of stale) saveQueue.splice(saveQueue.indexOf(q), 1);
      for (const l of queueListeners) l();
    }
    for (const ev of events) {
      if (ev.type === "usage") {
        if (ev.accountId !== s.accountId) continue; // another account's: reported when that account is unlocked
        reportUsage({ id: ev.itemId, vaultId: ev.vaultId }, "fill", ev.field, ev.at);
        if (ev._id) reported.push(ev._id);
        continue;
      }
      if (ev.type === "passkey") {
        if (ev.accountId && ev.accountId !== s.accountId) continue; // another account's: stays queued until it's unlocked
        try {
          await savePasskey(ev);
          if (ev._id) await Native.ackInbound([ev._id]);
        } catch (e) {
          console.warn("OpenPassword: couldn't save a passkey from autofill (will retry)", e);
        }
      } else if (ev.type === "save") {
        if (ev.accountId && ev.accountId !== s.accountId) continue; // chosen for another account: waits for it
        if (saveQueue.some((q) => q._id && q._id === ev._id)) continue; // already on the Save screen
        if (ev.source === "ios-extension" && (await settleIosSave(ev))) {
          if (ev._id) await Native.ackInbound([ev._id]).catch(() => {});
          continue;
        }
        saveQueue.push(ev);
      }
    }
    if (reported.length) await Native.ackInbound(reported).catch(() => {});
    if (saveQueue.length) {
      for (const l of queueListeners) l();
      if (!saveScreenOpen) router.push("/save");
    }
  } catch (e) {
    console.warn("OpenPassword: inbound failed", e);
  } finally {
    processing = false;
    if (retry) {
      retry = false;
      void pendingInbound();
    }
  }
}
let retry = false;

/**
 * An iOS save that needs no question: already in the vault (dropped), or confirmed in the extension and new (added
 * to the default vault). False: the Save screen asks.
 */
async function settleIosSave(ev: SaveRequest): Promise<boolean> {
  const st = getState();
  const verdict = classifySave(ev, Object.values(st.items));
  if (verdict === "duplicate") return true;
  if (verdict !== "new") return false;
  const vault = defaultVault();
  if (!vault) return false;
  try {
    await createItem(draftFor(ev, vault.id, st.user?.id));
    return true;
  } catch (e) {
    console.warn("OpenPassword: couldn't add a saved password from AutoFill (asking instead)", e);
    return false;
  }
}

/** Stores a passkey created by the iOS extension / Android provider (same layout as the browser extension). */
async function savePasskey(ev: PasskeyEvent) {
  const st = getState();
  const pk = ev.passkey;
  const field: Field = { id: newId(), type: "passkey", label: "passkey", value: pk.userName || pk.rpId, passkey: pk };
  // already saved (e.g. delivered twice)?
  if (Object.values(st.items).some((i) => allFields(i).some((f) => f.passkey?.credentialId === pk.credentialId))) return;
  const host = (u: string) => hostname(u).toLowerCase();
  // add it to an existing login only where I may edit items; otherwise a new item in a vault I can create items in
  const existing = ev.itemId ? st.items[ev.itemId] : undefined;
  const target =
    (existing && canEdit(existing.vaultId) ? existing : undefined) ||
    Object.values(st.items).find(
      (i) =>
        canEdit(i.vaultId) &&
        itemState(i) === "active" &&
        !i.template &&
        i.category === "LOGIN" &&
        getUsername(i) === pk.userName &&
        i.websites.some((w) => host(w.url) === pk.rpId || host(w.url).endsWith("." + pk.rpId)) &&
        !allFields(i).some((f) => f.type === "passkey" && f.passkey?.rpId === pk.rpId && f.passkey.userHandle === pk.userHandle),
    );
  if (target) {
    await updateItem(target.id, (cur) => {
      const next = structuredClone(cur);
      next.sections[0].fields.push(field);
      return withHistory(cur, next, st.user?.id);
    }, { history: false });
    return;
  }
  const vault = defaultVault();
  if (!vault) throw new Error("no writable vault");
  const item = newItem("LOGIN", vault.id, st.user?.id);
  item.title = pk.rpName && pk.rpName !== pk.rpId ? pk.rpName : pk.rpId;
  const uf = item.sections[0].fields.find((f) => f.purpose === "USERNAME");
  if (uf) uf.value = pk.userName;
  item.sections[0].fields.push(field);
  item.websites = [{ ...newWebsite(ev.origin || `https://${pk.rpId}`), label: "website" }];
  await createItem(item);
}

// ───────────────────────────── wiring ─────────────────────────────

let installed = false;
export function installAutofillHooks() {
  if (installed) return;
  installed = true;
  onVaultChanged(() => {
    if (getState().settings.autofill) scheduleWrite();
  });
  onVaultChanged((reason) => {
    if (reason === "sync") void pendingInbound();
  });
  onForgetAccount(async (id) => {
    await Native?.clearIndex(id);
  });
  // Travel Mode: rewrite the index (and the QuickType identities) right away, without the hidden vaults' items
  onTravelModeStarted(async () => {
    if (writeTimer) clearTimeout(writeTimer);
    if (getState().settings.autofill) await writeIndexNow();
  });
  AppState.addEventListener("change", (s) => {
    if (s === "active") setTimeout(() => void pendingInbound(), 300);
  });
  if (Native && Platform.OS === "android") {
    // the autofill service / passkey provider run in this process: pick their results up right away
    (Native as unknown as { addListener: (e: string, fn: () => void) => { remove(): void } }).addListener?.("onInbound", () => void pendingInbound());
  }
}
