import { Notification } from "electron";
import { t, tn } from "@openpassword/core/i18n/index";
import { isTestMode } from "./env.ts";
import { showAppWindow } from "./app-window.ts";
import { askPage, pageEvents, tellPage, vaultState } from "./page-bridge.ts";
import { settings, settingsEvents } from "./settings.ts";
import { readJson, writeJson } from "./store.ts";

/**
 * A notification when something in the vault is about to expire (Desktop Settings → Notifications, off by default):
 * how many items, or their titles when that's chosen, since notifications show on the lock screen too. Once per item
 * and date. Only while unlocked: nothing about items is kept for later except the ids already announced.
 */
const FILE = "expiry-notices.json";

interface Expiring {
  itemId: string;
  at: number;
  status: "expired" | "soon";
  title?: string;
}

const valid = (x: unknown): x is Expiring => !!x && typeof x === "object" && typeof (x as Expiring).itemId === "string" && Number.isFinite((x as Expiring).at) && ["expired", "soon"].includes((x as Expiring).status);

export function expiryText(items: readonly Expiring[], titles: boolean): { title: string; body: string } {
  const title = tn("{count} item needs attention", "{count} items need attention", items.length);
  const named = titles ? items.map((i) => (i.title ?? "").replace(/[\p{Cc}\p{Cf}]/gu, " ").trim().slice(0, 80)).filter(Boolean) : [];
  if (!named.length) return { title, body: t("Something has expired or expires soon. Open OpenPassword to see what.") };
  const list = named.slice(0, 3).join(", ");
  return { title, body: named.length > 3 ? t("Expired or expiring soon: {titles} and {count} more", { titles: list, count: named.length - 3 }) : t("Expired or expiring soon: {titles}", { titles: list }) };
}

/** Development/test only: what was shown. */
export const shownForTests: { title: string; body: string }[] = [];

let running = false;
export async function checkExpiring(): Promise<void> {
  const mode = settings().expiryNotifications;
  if (mode === "off" || running || vaultState().phase !== "unlocked") return;
  running = true;
  try {
    const raw = await askPage<unknown>({ type: "expiring", titles: mode === "titles" }).catch(() => null);
    if (!Array.isArray(raw)) return;
    const items = raw.filter(valid).slice(0, 1000);
    const seen = new Set((readJson(FILE) as string[] | null) ?? []);
    const keyOf = (i: Expiring) => `${i.itemId}:${i.at}:${i.status}`;
    const fresh = items.filter((i) => !seen.has(keyOf(i)));
    // items that no longer expire are forgotten with it
    if (fresh.length || seen.size !== items.length) writeJson(FILE, items.map(keyOf));
    if (!fresh.length) return;
    const text = expiryText(fresh, mode === "titles");
    if (isTestMode()) return void shownForTests.push(text);
    if (!Notification.isSupported()) return;
    const n = new Notification({ ...text, silent: true });
    n.on("click", () => {
      showAppWindow();
      if (fresh.length === 1) tellPage({ type: "open-item", itemId: fresh[0].itemId });
    });
    n.show();
  } finally {
    running = false;
  }
}

export function initExpiry() {
  const soon = () => setTimeout(() => void checkExpiring(), isTestMode() ? 200 : 20_000);
  pageEvents.on("state", (s: { phase: string }, prev: { phase: string }) => {
    if (s.phase === "unlocked" && prev.phase !== "unlocked") soon();
    if (s.phase === "signedOut" && prev.phase !== "signedOut" && readJson(FILE)) writeJson(FILE, []);
  });
  settingsEvents.on("change", (next: { expiryNotifications: string }, prev: { expiryNotifications: string }) => {
    if (next.expiryNotifications === prev.expiryNotifications) return;
    if (next.expiryNotifications === "off") writeJson(FILE, []);
    else soon();
  });
  setInterval(() => void checkExpiring(), 6 * 3600_000).unref();
}
