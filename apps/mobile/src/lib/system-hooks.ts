/**
 * Keeps what the system holds for OpenPassword in step with the vault: Spotlight entries, expiry notifications and
 * the watch app. Each is opt-in, and each is taken back when the account signs out or its session ends, when Travel
 * Mode hides items, and when it's turned off. Locking alone changes nothing here.
 */
import { itemState, type Item } from "@openpassword/core";
import Native from "../../modules/opw-system";
import { buildAlerts } from "./expiry";
import { getState, isUnlocked, onForgetAccount, onTravelModeStarted, onVaultChanged, saveSettings, session, subscribe } from "./vault";
import { spotlightEntries } from "./spotlight";
import { buildWatchPayload } from "./watch-payload";

const activeItems = (): Item[] => Object.values(getState().items).filter((i) => itemState(i) === "active" && !i.template);
const warn = (what: string) => (e: unknown) => console.warn(`OpenPassword: ${what}:`, e instanceof Error ? e.message : String(e));

// ───────────────────────────── Spotlight ─────────────────────────────

/** what was last handed over, to leave the system alone when nothing changed */
let lastSpotlight = "";
let lastAlerts = "";
let lastWatch = "";

async function writeSpotlight() {
  const s = session();
  if (!Native?.spotlightSet || !s || !isUnlocked() || !getState().settings.spotlight) return;
  const entries = spotlightEntries(activeItems());
  const key = s.accountId + JSON.stringify(entries);
  if (key === lastSpotlight) return;
  await Native.spotlightSet(s.accountId, entries);
  lastSpotlight = key;
}

export async function setSpotlight(on: boolean) {
  await saveSettings({ spotlight: on });
  lastSpotlight = "";
  // off: every account's entries, also those of accounts that are locked now
  if (on) await writeSpotlight();
  else await Native?.spotlightClear?.(null);
}

// ───────────────────────────── expiry notifications ─────────────────────────────

async function writeAlerts() {
  const s = session();
  const { settings } = getState();
  if (!Native || !s || !isUnlocked() || !settings.expiryAlerts) return;
  const entries = buildAlerts(activeItems(), s.accountId, { titles: settings.expiryAlertTitles });
  const key = s.accountId + JSON.stringify(entries);
  if (key === lastAlerts) return;
  await Native.setAlerts(s.accountId, entries);
  lastAlerts = key;
}

/** False: the person (or the system) doesn't allow notifications. */
export async function setExpiryAlerts(on: boolean): Promise<boolean> {
  if (on && (await Native?.requestNotifications()) !== "granted") return false;
  await saveSettings({ expiryAlerts: on });
  lastAlerts = "";
  if (on) await writeAlerts();
  else for (const a of getState().accounts) await Native?.setAlerts(a.id, []);
  return true;
}

export async function setExpiryAlertTitles(on: boolean) {
  await saveSettings({ expiryAlertTitles: on });
  // also takes back the ones already shown with a name
  for (const a of getState().accounts) await Native?.setAlerts(a.id, []);
  lastAlerts = "";
  await writeAlerts();
}

// ───────────────────────────── watch ─────────────────────────────

export const watchStatus = async () => (await Native?.watchStatus().catch(() => null)) ?? null;
export const onWatchChange = (fn: () => void) => Native?.addListener("onWatch", fn);

/** What went wrong with the last transfer; null: nothing. */
let watchError: "tooLarge" | "failed" | null = null;
export const lastWatchError = () => watchError;

async function writeWatch() {
  const s = session();
  const st = getState();
  if (!Native || !s || !isUnlocked() || !st.settings.watch) return;
  const status = await watchStatus();
  if (!status?.ready) return;
  const items = buildWatchPayload(activeItems(), st.local.watchItems, st.vaults);
  const key = s.accountId + JSON.stringify(items);
  if (key === lastWatch) return;
  try {
    if (items.length) await Native.watchSend(JSON.stringify({ v: 1, at: Date.now(), items }));
    else await Native.watchWipe();
    lastWatch = key;
    watchError = null;
  } catch (e) {
    watchError = /tooLarge/.test(String(e)) ? "tooLarge" : "failed";
    warn("couldn't send items to the watch")(e);
  }
}

async function wipeWatch() {
  lastWatch = "";
  await Native?.watchWipe();
}

export async function setWatch(on: boolean) {
  await saveSettings({ watch: on });
  if (on) await writeWatch();
  else await wipeWatch();
}

export async function syncWatch() {
  await writeWatch();
}

// ───────────────────────────── wiring ─────────────────────────────

let timer: ReturnType<typeof setTimeout> | null = null;
function schedule() {
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => {
    timer = null;
    void writeSpotlight().catch(warn("Spotlight"));
    void writeAlerts().catch(warn("expiry notifications"));
    void writeWatch().catch(warn("watch"));
  }, 800);
}

let installed = false;
export function installSystemHooks() {
  if (installed || !Native) return;
  installed = true;
  onVaultChanged(schedule);
  onForgetAccount(async (id) => {
    lastSpotlight = lastAlerts = "";
    await Native?.spotlightClear?.(id).catch(warn("Spotlight"));
    await Native?.setAlerts(id, []).catch(warn("expiry notifications"));
    // the watch has one account's items: the one in use
    if (getState().settings.watch && getState().settings.currentAccountId === id) await wipeWatch().catch(warn("watch"));
  });
  onTravelModeStarted(async () => {
    if (timer) clearTimeout(timer);
    const s = session();
    if (!s) return;
    const { settings } = getState();
    // take everything back first: if writing the rest fails, the hidden items are still gone
    if (settings.spotlight) await Native?.spotlightClear?.(s.accountId).catch(warn("Spotlight"));
    if (settings.expiryAlerts) await Native?.setAlerts(s.accountId, []).catch(warn("expiry notifications"));
    lastSpotlight = lastAlerts = lastWatch = "";
    await writeSpotlight().catch(warn("Spotlight"));
    await writeAlerts().catch(warn("expiry notifications"));
    // replaces what the watch has (or deletes it when nothing marked is left)
    await writeWatch().catch(warn("watch"));
  });
  // another account: its items replace these only after its unlock, so delete them now
  let account = getState().settings.currentAccountId;
  subscribe(() => {
    const now = getState().settings.currentAccountId;
    if (now === account) return;
    const had = account;
    account = now;
    if (had && getState().settings.watch) void wipeWatch().catch(warn("watch"));
  });
  // a watch app that was just opened for the first time, or that has nothing
  onWatchChange(() => {
    lastWatch = "";
    void writeWatch().catch(warn("watch"));
  });
}
