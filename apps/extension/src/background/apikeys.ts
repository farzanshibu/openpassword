/**
 * "Save API key?": a vendor's page shows a key it has just made (content/apikeys.ts). The page only sends what it found;
 * vendor, format and address are checked here again against the tab's own address. Prompts are the ones of autofill.ts.
 */
import { getUsername, newId, newItem, sha256, toB64, type Item } from "@openpassword/core";
import { t } from "@openpassword/core/i18n/index";
import { apiVendor, isAwsKeyId, isKeyOf, maskKey, type ApiKeyFound } from "../shared/apikeys.ts";
import { displayHost, parseUrl, websiteFor } from "../shared/match.ts";
import type { PromptInfo } from "../shared/messages.ts";
import { loginsFor, noSaveVault, onDismissPrompt, onLockedCapture, onSavePrompt, promptAccount, queueLocked, queuePrompt, livePrompt, senderUrl, type PendingPrompt } from "./autofill.ts";
import { S, heldWithTemplates, phase, saveTarget, unlockedAccounts } from "./session.ts";

const DISMISSED = "apiKeysDismissed";
const hashOf = async (key: string) => toB64(await sha256(`opw-api-key|${key}`));

/** said no to, in this browser session (also while locked); the private preferences remember it for good */
const dismissedNow = async () => ((await chrome.storage.session.get(DISMISSED))[DISMISSED] as string[] | undefined) ?? [];

async function isDismissed(key: string): Promise<boolean> {
  const h = await hashOf(key);
  if ((await dismissedNow()).includes(h)) return true;
  for (const acc of unlockedAccounts()) if ((await acc.prefs()).dismissedKeys?.includes(h)) return true;
  return false;
}

const inVault = (key: string) => heldWithTemplates().some(({ item }) => holds(item, key));
const holds = (item: Item, key: string) => item.notes.includes(key) || item.sections.some((s) => s.fields.some((f) => f.value.includes(key)));

/** what the page sent, as far as it can be true for the page it's on */
function checked(url: string, k: ApiKeyFound): ApiKeyFound | null {
  const vendor = apiVendor(url);
  if (!vendor || typeof k?.key !== "string" || k.vendor !== vendor.id || !isKeyOf(vendor, k.key)) return null;
  if (vendor.id === "aws" && !isAwsKeyId(String(k.username))) return null;
  return {
    vendor: vendor.id,
    key: k.key,
    ...(vendor.id === "aws" ? { username: k.username } : {}),
    ...(/^\d{4}-\d{2}-\d{2}$/.test(String(k.expires)) ? { expires: k.expires } : {}),
  };
}

const offered = () => S.settings.offerToSaveApiKeys !== false && phase() !== "setup";

export async function apiKeysFound(sender: chrome.runtime.MessageSender, found: ApiKeyFound[]): Promise<PromptInfo | null> {
  const tabId = sender.tab?.id;
  const url = senderUrl(sender);
  if (tabId == null || sender.frameId !== 0 || !offered() || !Array.isArray(found)) return null;
  for (const raw of found.slice(0, 5)) {
    const k = checked(url, raw);
    if (!k || (await isDismissed(k.key))) continue;
    const c = { tabId, origin: parseUrl(url)!.origin, url, username: k.username ?? "", password: "", apiKey: k };
    if (phase() === "locked") return queueLocked(c);
    const live = livePrompt(tabId, "apiKey");
    if (live?.apiKey?.key === k.key) return null; // already asking
    const p = await apiKeyPrompt(c);
    if (p) return queuePrompt(p, 0);
  }
  return null;
}

async function apiKeyPrompt(c: { tabId: number; origin: string; url: string; apiKey?: ApiKeyFound }): Promise<PendingPrompt | null> {
  const k = c.apiKey;
  const vendor = apiVendor(c.url);
  const acc = saveTarget()?.acc;
  if (!k || !vendor || !acc || !offered() || inVault(k.key) || (await isDismissed(k.key))) return null;
  const host = displayHost(c.url);
  if ((await acc.neverSaveHosts("apiKey")).includes(host)) return null;
  // the one login saved for the site is whose key this is; with several it isn't clear
  const names = [...new Set(loginsFor(c.url).map((h) => getUsername(h.item)).filter(Boolean))];
  const username = k.username ?? (names.length === 1 ? names[0] : "");
  const rows = [
    ...(username ? [{ label: t("username"), value: username }] : []),
    { label: t("credential"), value: maskKey(k.key) },
    ...(k.expires ? [{ label: t("expires"), value: k.expires }] : []),
  ];
  return { id: newId(), type: "apiKey", kind: "save", host, username, itemTitle: null, tabId: c.tabId, origin: c.origin, url: c.url, password: "", itemId: null, apiKey: k, rows, createdAt: Date.now(), ...promptAccount(acc) };
}
onLockedCapture((c) => (c.apiKey ? apiKeyPrompt(c) : null));

onDismissPrompt(async (key) => {
  const h = await hashOf(key);
  await chrome.storage.session.set({ [DISMISSED]: [h, ...(await dismissedNow()).filter((x) => x !== h)].slice(0, 100) });
  for (const acc of unlockedAccounts()) {
    const p = await acc.prefs();
    p.dismissedKeys = [h, ...(p.dismissedKeys ?? []).filter((x) => x !== h)].slice(0, 200);
    await acc.savePrefs(p);
  }
});

onSavePrompt(["apiKey"], async (p, acc) => {
  const vendor = apiVendor(p.url);
  const k = p.apiKey;
  const vault = acc.saveVault();
  if (!vault) throw noSaveVault();
  if (!vendor || !k) return {};
  const item = newItem("API_CREDENTIAL", vault.id, acc.config.userId ?? undefined);
  item.title = t("{name} API key", { name: vendor.name });
  const today = new Date();
  const values: Record<string, string> = {
    username: p.username,
    credential: k.key,
    type: vendor.type,
    hostname: vendor.hostname,
    "valid from": `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, "0")}-${String(today.getDate()).padStart(2, "0")}`,
    expires: k.expires ?? "",
  };
  for (const f of item.sections[0].fields) f.value = values[f.label] ?? f.value;
  item.websites = [websiteFor(p.origin)];
  return { title: (await acc.createItem(item)).title };
});
