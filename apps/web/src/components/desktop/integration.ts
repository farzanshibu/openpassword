"use client";
import { noteActivity } from "@/lib/activity";
import {
  allFields,
  generatePassword,
  getPassword,
  inspectSshKey,
  itemExpiry,
  formatSshAddress,
  parseSshAddress,
  isConcealedField,
  providerIconDomain,
  signInMethods,
  getUsername,
  hostname,
  itemSubtitle,
  matchesQuery,
  newItem,
  newWebsite,
  normalizeUrl,
  parseOtp,
  primaryUrl,
  rawSymKey,
  toB64,
  totp,
  type Field,
  type Item,
  type ItemUsageField,
  snippetHasText,
  snippetsOf,
  templateText,
  workingSnippets,
} from "@openpassword/core";
import { desktopBridge, type DesktopRequest, type DesktopSnippet, type DesktopVaultState, type NewLogin, type QuickAccessField, type QuickAccessItem } from "@/lib/desktop";
import { usePrefs } from "@/lib/prefs";
import { navigate } from "@/lib/router";
import { accountPrefs, defaultVault, recentItems } from "@/lib/account-prefs";
import { FriendlyError, NeedsMfa, NeedsSso, activeKnown, lock, saveItem, unlock, useVault } from "@/lib/vault";
import { can, reportUsage } from "@/lib/vault-model";
import { isSharedVault, visibleItem } from "@/lib/visible-items";
import { ui } from "@/components/vault/ui-store";
import { openAddCode } from "./add-code";
import { biometricUnlock } from "./biometric";
import { endAutofillSession, processPending, resumeAutofill, scheduleIndexWrite, autofillActive } from "./autofill";
import { t } from "@openpassword/core";

/**
 * Desktop app ↔ vault page. Started from boot() only when the desktop bridge is present.
 *  - reports the lock state and the effective auto-lock / clipboard settings (no secrets),
 *  - answers the main process: Quick Access search (titles and non-secret previews only), a single value when
 *    the person chooses Copy/Type/Fill in Quick Access, lock and unlock requests, saving a new login.
 */
let started = false;

export function startDesktopIntegration() {
  const b = desktopBridge();
  if (!b || started) return;
  started = true;
  let last = "";
  const report = () => {
    const s = currentState();
    const json = JSON.stringify(s);
    if (json === last) return;
    last = json;
    b.reportState(s);
  };
  report();
  useVault.subscribe(report);
  usePrefs.subscribe(report);
  b.onRequest(handle);

  // macOS AutoFill: keep the extension's encrypted index current while unlocked
  const resume = () => void resumeAutofill().catch((e) => console.warn("OpenPassword: AutoFill", e));
  useVault.subscribe((s, prev) => {
    if (s.phase === "unlocked" && (prev.phase !== "unlocked" || s.keys !== prev.keys)) resume();
    else if (s.phase !== "unlocked" && prev.phase === "unlocked") endAutofillSession();
    // Travel Mode on: hidden vaults leave the AutoFill index right away, not after the next sync
    else if (s.phase === "unlocked" && s.travelMode !== prev.travelMode && autofillActive()) scheduleIndexWrite(0);
    else if (s.phase === "unlocked" && (s.items !== prev.items || s.vaults !== prev.vaults) && autofillActive()) scheduleIndexWrite();
  });
  if (useVault.getState().phase === "unlocked") resume();
}

function currentState(): DesktopVaultState {
  const s = useVault.getState();
  const p = usePrefs.getState();
  const k = activeKnown();
  const max = s.policies.autoLockMinutes;
  return {
    phase: s.phase,
    userId: s.me?.id ?? k?.userId ?? null,
    email: s.me?.email ?? k?.email ?? null,
    authMethod: (s.me?.authMethod ?? k?.authMethod) === "sso" ? "sso" : k || s.me ? "password" : null,
    autoLockMinutes: s.phase === "unlocked" ? Math.min(p.autoLockMinutes || max, max) : 0,
    clipboardClearSeconds: p.clipboardClearSeconds,
    offline: s.offline,
    travelMode: s.travelMode,
    sshHosts: s.phase === "unlocked" ? sshHostsSignature() : undefined,
    snippets: s.phase === "unlocked" ? snippetsSignature() : undefined,
  };
}

/** A text that changes when one of these items does: it says that something changed, not what. */
function signatureOf(which: (i: Item) => boolean): () => string {
  let signed: { items: unknown; vaults: unknown; text: string } | null = null;
  return () => {
    const { items, vaults } = useVault.getState();
    if (signed?.items !== items || signed.vaults !== vaults) {
      let n = 0;
      let latest = 0;
      let sum = 0;
      for (const i of Object.values(items)) {
        if (!which(i) || !visibleItem(i)) continue;
        n++;
        latest = Math.max(latest, i.updatedAt);
        sum = (sum + i.version) % 1e9;
      }
      signed = { items, vaults, text: `${n}.${latest}.${sum}` };
    }
    return signed.text;
  };
}
/** Changes when an SSH key or the servers of one do, so the desktop app can refresh its ssh configuration file. */
const sshHostsSignature = signatureOf((i) => i.category === "SSH_KEY");
const snippetsSignature = signatureOf((i) => snippetsOf(i).length > 0);

const unlocked = () => useVault.getState().phase === "unlocked";


/** "View and copy passwords": without it concealed values can be filled, not copied, typed or shown (docs/vault-permissions.md rule 1). */
const canCopySecrets = (it: Pick<Item, "vaultId">) => can(it.vaultId, "view_and_copy_passwords");

function liveItem(id: string): Item {
  if (!unlocked()) throw new Error(t("OpenPassword is locked."));
  const it = useVault.getState().items[id];
  if (!visibleItem(it)) throw new Error(t("That item isn't in your vaults anymore."));
  return it;
}

function usageField(f: Pick<Field, "type" | "purpose">): ItemUsageField {
  if (f.purpose === "USERNAME") return "username";
  if (f.purpose === "PASSWORD") return "password";
  if (f.type === "otp") return "otp";
  if (f.type === "creditCardNumber") return "card";
  return "other";
}

async function handle(req: DesktopRequest): Promise<unknown> {
  switch (req.type) {
    case "lock":
      lock();
      return null;
    case "activity":
      // the person is active somewhere on this computer: keep the in-window inactivity timer from locking
      noteActivity();
      return null;
    case "open-settings":
      if (unlocked()) ui.set({ settings: "security" });
      return null;
    case "open-item":
      if (unlocked() && useVault.getState().items[req.itemId]) navigate({ itemId: req.itemId });
      return null;
    case "search":
      return unlocked() ? search(String(req.query ?? ""), req.front) : [];
    case "field":
      return fieldValue(liveItem(req.itemId), req.fieldId, req.use === "type" ? "type" : "copy");
    case "fill": {
      // filling is allowed without "View and copy passwords" (that's what "Fill only" is for)
      const it = liveItem(req.itemId);
      const username = getUsername(it);
      const password = getPassword(it);
      reportUsage(it, "fill", password ? "password" : "username");
      return { username, password };
    }
    case "website": {
      const url = primaryUrl(liveItem(req.itemId));
      return url ? normalizeUrl(url) : null;
    }
    case "generate":
      return generatePassword(usePrefs.getState().generator);
    case "save-login":
      return saveLogin(req.login);
    case "unlock-password":
      return unlockWithPassword(req.password);
    case "autofill-pending":
      return unlocked() ? processPending() : 0;
    case "ssh-keys":
      return unlocked() ? sshKeys() : [];
    case "ssh-private-key":
      return sshPrivateKey(req.itemId);
    case "ssh-public-keys":
      return unlocked() ? sshPublicKeys() : [];
    case "ssh-hosts":
      return unlocked() ? sshHosts() : [];
    case "save-ssh-key":
      return saveSshKey(req.title, req.privateKey);
    case "expiring":
      return unlocked() ? expiring(req.titles === true) : [];
    case "snippets":
      return unlocked() ? snippets(req.shared === true) : [];
    case "snippet-text":
      return snippetText(liveItem(req.itemId), req.fieldId, req.shortcut);
    case "add-code":
      if (!unlocked()) throw new Error(t("OpenPassword is locked."));
      if (typeof req.otp === "string" && parseOtp(req.otp)) openAddCode(req.otp);
      return null;
    case "cli-unlock-key":
      return accountKey(req.userId);
    case "unlock-biometric": {
      if (unlocked()) return { ok: true };
      const r = await biometricUnlock();
      return { ok: r.ok, error: r.ok ? undefined : r.error };
    }
    default:
      throw new Error(t("Unknown request"));
  }
}

// ── Quick Access search ────────────────────────────────

const SKIP: Field["type"][] = ["file", "reference", "passkey", "sshKey"];

function kindOf(f: Field): QuickAccessField["kind"] {
  if (f.purpose === "USERNAME") return "username";
  if (f.purpose === "PASSWORD") return "password";
  if (f.type === "otp") return "otp";
  if (f.type === "concealed" || f.type === "creditCardNumber") return "concealed";
  return "text";
}

function displayValue(f: Field): string {
  if (f.type === "address" && f.address) {
    const a = f.address;
    return [a.street, [a.city, a.state, a.zip].filter(Boolean).join(" "), a.country].filter(Boolean).join(", ");
  }
  return f.value;
}

function quickFields(item: Item): QuickAccessField[] {
  const out: QuickAccessField[] = [];
  const copyable = canCopySecrets(item);
  for (const f of allFields(item)) {
    if (SKIP.includes(f.type) || !displayValue(f)) continue;
    const kind = kindOf(f);
    const label = templateText(f.label) || (kind === "otp" ? t("one-time password") : kind);
    const fillOnly = !copyable && isConcealedField(f);
    out.push({ id: f.id, label, kind, ...(kind === "text" || kind === "username" ? { preview: displayValue(f).split("\n")[0].slice(0, 200) } : {}), ...(fillOnly ? { fillOnly } : {}) });
  }
  return out.slice(0, 30);
}

function toQuickItem(item: Item, vaultNames: Map<string, string>): QuickAccessItem {
  const fields = quickFields(item);
  const url = primaryUrl(item);
  return {
    id: item.id,
    title: item.title,
    subtitle: itemSubtitle(item),
    category: item.category,
    vault: vaultNames.get(item.vaultId) ?? "",
    host: url ? hostname(url) : "",
    favorite: !!item.favorite,
    hasWebsite: /^https?:/i.test(normalizeUrl(url)),
    canFill: fields.some((f) => f.kind === "username" || f.kind === "password"),
    fields,
    signIn: signInMethods(item, useVault.getState().items).map((m) => ({
      provider: m.provider.id,
      name: m.provider.name,
      color: m.provider.color,
      account: m.account,
      iconDomain: providerIconDomain(m.provider),
      ref: m.ref,
    })),
  };
}

// ── SSH agent ──────────────────────────────────────────

/** The SSH agent's key list: public keys only (inspectSshKey reads them without exposing anything else). */
async function sshKeys() {
  const out: { itemId: string; title: string; publicKey: string; vaultId: string; vault: string }[] = [];
  const { items, vaults } = useVault.getState();
  for (const it of Object.values(items)) {
    // a key is "copied" out of the vault to sign with it: only with "View and copy passwords", and not hidden by Travel Mode
    if (!visibleItem(it) || it.archivedAt || it.category !== "SSH_KEY" || !canCopySecrets(it)) continue;
    const f = allFields(it).find((x) => x.type === "sshKey" && x.value);
    const info = f ? await inspectSshKey(f.value).catch(() => null) : null;
    if (!info?.publicKey || info.encrypted) continue;
    // the vault: the agent's configuration file can choose keys by it
    out.push({ itemId: it.id, title: it.title || info.keyType, publicKey: info.publicKey, vaultId: it.vaultId, vault: vaults.find((v) => v.id === it.vaultId)?.name ?? "" });
  }
  return out;
}

/** The public half of every SSH key in view, to tell which key files are in the vault already. */
async function sshPublicKeys(): Promise<string[]> {
  const fields = Object.values(useVault.getState().items).filter(visibleItem).flatMap((it) => allFields(it).filter((f) => f.type === "sshKey" && f.value));
  const infos = await Promise.all(fields.map((f) => inspectSshKey(f.value).catch(() => null)));
  return infos.flatMap((i) => (i?.publicKey ? [i.publicKey] : []));
}

/** One private key, for a signature the person just approved in the desktop app (it isn't cached there). */
function sshPrivateKey(itemId: string): string | null {
  const it = liveItem(itemId);
  if (it.category !== "SSH_KEY" || !canCopySecrets(it)) return null;
  return allFields(it).find((x) => x.type === "sshKey")?.value ?? null;
}

export interface SshHost {
  itemId: string;
  title: string;
  vault: string;
  /** ssh://user@host:port (parseSshAddress) */
  address: string;
  /** the public key this server is for, when it's listed with an SSH key the agent may use */
  publicKey?: string;
  /** other people can edit the item, and with it the address */
  shared: boolean;
}

/** The ssh:// addresses in items: SSH keys' servers, and websites and URL fields of other items. */
async function sshHosts(): Promise<SshHost[]> {
  const { items, vaults } = useVault.getState();
  const keys = new Map((await sshKeys()).map((k) => [k.itemId, k.publicKey]));
  const out: SshHost[] = [];
  for (const it of Object.values(items)) {
    if (!visibleItem(it) || it.archivedAt) continue;
    const vault = vaults.find((v) => v.id === it.vaultId);
    const urls = [...it.websites.map((w) => w.url), ...allFields(it).filter((f) => f.type === "url").map((f) => f.value)];
    for (const address of new Set(urls.map(parseSshAddress).filter((a) => !!a).map(formatSshAddress)))
      out.push({ itemId: it.id, title: it.title, vault: vault?.name ?? "", address, ...(keys.has(it.id) ? { publicKey: keys.get(it.id) } : {}), shared: vault?.type !== "personal" && (vault?.memberCount ?? 1) > 1 });
  }
  return out.sort((a, b) => a.title.localeCompare(b.title) || a.address.localeCompare(b.address)).slice(0, 1000);
}

/** A key file the person chose to import in Desktop Settings → SSH, as a new SSH Key item. */
async function saveSshKey(title: string, privateKey: string): Promise<{ ok: boolean; itemId?: string; error?: string }> {
  if (!unlocked()) return { ok: false, error: t("OpenPassword is locked.") };
  const vault = defaultVault();
  if (!vault || !visibleItem({ ...newItem("SSH_KEY", vault.id) }) || !can(vault.id, "create_items")) return { ok: false, error: t("None of your vaults lets you add items.") };
  const item = newItem("SSH_KEY", vault.id, useVault.getState().me?.id);
  const field = allFields(item).find((f) => f.type === "sshKey");
  if (!field || !(await inspectSshKey(privateKey))) return { ok: false, error: t("This isn't an SSH key.") };
  item.title = title;
  field.value = privateKey;
  try {
    return { ok: true, itemId: (await saveItem(item)).id };
  } catch (e) {
    return { ok: false, error: e instanceof FriendlyError ? e.message : t("Couldn't save the key.") };
  }
}

/** Items about to expire, for the desktop app's notifications: titles only when the person allowed them there. */
function expiring(titles: boolean) {
  return Object.values(useVault.getState().items).flatMap((it) => {
    const e = visibleItem(it) && !it.archivedAt && !it.ignoredAlerts?.includes("expiring") ? itemExpiry(it) : null;
    return e ? [{ itemId: it.id, at: e.at, status: e.status, ...(titles ? { title: it.title } : {}) }] : [];
  });
}

// ── text snippets ──────────────────────────────────────

/** Every shortcut in my vaults and whether it works; what they insert is asked for one by one (snippetText). */
function snippets(shared: boolean): DesktopSnippet[] {
  const { items, vaults } = useVault.getState();
  const all = Object.values(items).flatMap((it) => {
    const own = visibleItem(it) && !it.archivedAt ? snippetsOf(it) : [];
    return own.map((s) => ({ ...s, it, shared: isSharedVault(it.vaultId), field: s.fieldId === null ? null : allFields(it).find((f) => f.id === s.fieldId) }));
  });
  // what can't be typed anyway isn't in the way of another one
  const why = all.map((s): DesktopSnippet["problem"] => (s.shared && !shared ? "shared" : !snippetHasText(s.it, s) ? "empty" : s.field && isConcealedField(s.field) && !canCopySecrets(s.it) ? "fill-only" : undefined));
  const rest = all.filter((_, n) => !why[n]);
  const working = workingSnippets(rest);
  const works = new Set(rest.filter((_, n) => working[n]));
  return all
    .map((s, n) => ({
      itemId: s.it.id,
      fieldId: s.fieldId,
      shortcut: s.shortcut,
      title: s.it.title,
      label: s.field ? templateText(s.field.label) : t("notes"),
      vault: vaults.find((v) => v.id === s.it.vaultId)?.name ?? "",
      ...((why[n] ?? (works.has(s) ? undefined : "clash")) ? { problem: why[n] ?? ("clash" as const) } : {}),
    }))
    .sort((a, b) => a.shortcut.localeCompare(b.shortcut))
    .slice(0, 1000);
}

/** The text of one snippet, just typed: only while the item still has that shortcut. */
async function snippetText(item: Item, fieldId: string | null, shortcut: string): Promise<{ text: string; concealed: boolean } | null> {
  if (!snippetsOf(item).some((s) => s.shortcut === shortcut && s.fieldId === fieldId)) return null;
  if (fieldId === null) {
    reportUsage(item, "fill", "other");
    return item.notes.trim() ? { text: item.notes, concealed: false } : null;
  }
  const r = await fieldValue(item, fieldId, "type");
  return r?.value ? { text: r.value, concealed: r.sensitive } : null;
}

// ── opw ────────────────────────────────────────────────

/** The account key, for an `opw signin` the person just approved in the desktop app (it isn't stored there). */
async function accountKey(userId: string): Promise<string | null> {
  const { keys, me } = useVault.getState();
  if (!unlocked() || !keys || me?.id !== userId) return null;
  return toB64(await rawSymKey(keys));
}

type FrontApp = Extract<DesktopRequest, { type: "search" }>["front"];

/** How well an item matches the app or website Quick Access was opened over: 2 the site, 1 the app's name, 0 not. */
function frontScore(item: Item, front: NonNullable<FrontApp>): number {
  const hosts = item.websites.filter((w) => w.url && w.autofill !== "never").map((w) => hostname(w.url).toLowerCase());
  const site = front.url ? hostname(front.url).toLowerCase() : "";
  if (site && hosts.some((h) => h && (h === site || site.endsWith(`.${h}`) || h.endsWith(`.${site}`)))) return 2;
  if (front.url) return 0; // in a browser, its own name says nothing
  const plain = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
  const app = plain(front.name ?? "");
  if (app.length < 3) return 0;
  // "Slack" ↔ slack.com, or an item called Slack
  return hosts.some((h) => h.split(".").slice(0, -1).some((part) => plain(part) === app)) || plain(item.title) === app ? 1 : 0;
}

function search(query: string, front?: FrontApp): QuickAccessItem[] {
  const { items, vaults } = useVault.getState();
  const vaultNames = new Map(vaults.map((v) => [v.id, v.name]));
  const live = Object.values(items).filter((i) => visibleItem(i) && !i.archivedAt);
  const q = query.trim().toLowerCase().slice(0, 200);
  const recent = (i: Item) => i.lastUsedAt ?? i.updatedAt ?? 0;
  let list: Item[];
  if (!q) {
    // for the app in front, then what was used last on this device, then favorites and recent changes
    const fits = front ? live.map((i) => [frontScore(i, front), i] as const).filter(([n]) => n > 0).sort((a, b) => b[0] - a[0] || recent(b[1]) - recent(a[1])).map(([, i]) => i).slice(0, 5) : [];
    const used = recentItems(accountPrefs().uses, items).filter((i) => visibleItem(i) && !fits.includes(i));
    const rest = live.filter((i) => !fits.includes(i) && !used.includes(i)).sort((a, b) => Number(!!b.favorite) - Number(!!a.favorite) || recent(b) - recent(a));
    const group = (items: Item[], reason?: QuickAccessItem["reason"]) => items.map((i) => ({ ...toQuickItem(i, vaultNames), ...(reason ? { reason } : {}) }));
    return [...group(fits, "front"), ...group(used, "recent"), ...group(rest)].slice(0, 50);
  } else {
    const score = (i: Item) => {
      const t_ = i.title.toLowerCase();
      if (t_.startsWith(q)) return 4;
      if (t_.includes(q)) return 3;
      if (i.websites.some((w) => hostname(w.url).includes(q))) return 2;
      return 1;
    };
    list = live
      .filter((i) => matchesQuery(i, q, (id) => vaultNames.get(id)))
      .map((i) => [score(i), i] as const)
      .sort((a, b) => b[0] - a[0] || a[1].title.localeCompare(b[1].title))
      .map(([, i]) => i);
  }
  return list.slice(0, 50).map((i) => toQuickItem(i, vaultNames));
}

/** One value the person chose to copy or type in Quick Access (reported as copy / fill: ids and field kind only). */
async function fieldValue(item: Item, fieldId: string, use: "copy" | "type"): Promise<{ value: string; sensitive: boolean } | null> {
  const f = allFields(item).find((x) => x.id === fieldId);
  if (!f || SKIP.includes(f.type)) return null;
  if (isConcealedField(f) && !canCopySecrets(item)) throw new Error(t("You can fill this item, but its vault doesn't let you copy or view passwords."));
  const kind = kindOf(f);
  let value: string;
  if (kind === "otp") {
    const p = parseOtp(f.value);
    if (!p) return null;
    value = (await totp(p)).code;
  } else value = displayValue(f);
  reportUsage(item, use === "type" ? "fill" : "copy", usageField(f));
  return { value, sensitive: kind === "password" || kind === "concealed" || kind === "otp" };
}

// ── save a new login ───────────────────────────────────

async function saveLogin(login: NewLogin): Promise<{ ok: boolean; itemId?: string; error?: string }> {
  if (!unlocked()) return { ok: false, error: t("OpenPassword is locked.") };
  if (useVault.getState().offline) return { ok: false, error: t("You're offline. New items can be saved once OpenPassword reconnects.") };
  // the default vault when I can add to it, else the first vault with "Create items" (Travel Mode: only visible ones)
  const { vaults, travelMode } = useVault.getState();
  const visible = vaults.filter((v) => !travelMode || v.travelSafe);
  const usual = defaultVault();
  const vault = usual && visible.includes(usual) && can(usual.id, "create_items") ? usual : visible.find((v) => can(v.id, "create_items"));
  if (!vault) return { ok: false, error: t("None of your vaults lets you add items.") };
  const item = newItem("LOGIN", vault.id, useVault.getState().me?.id);
  const url = login.url.trim();
  item.title = login.title.trim() || (url ? hostname(url) : "") || "Login";
  const fields = item.sections[0].fields;
  const user = fields.find((f) => f.purpose === "USERNAME");
  const pass = fields.find((f) => f.purpose === "PASSWORD");
  if (user) user.value = login.username;
  if (pass) pass.value = login.password;
  if (url) item.websites = [newWebsite(normalizeUrl(url))];
  try {
    const saved = await saveItem(item);
    return { ok: true, itemId: saved.id };
  } catch (e) {
    return { ok: false, error: e instanceof FriendlyError ? e.message : t("Couldn't save the login.") };
  }
}

// ── unlock from Quick Access ───────────────────────────

async function unlockWithPassword(password: string): Promise<{ ok: boolean; error?: string }> {
  if (unlocked()) return { ok: true };
  try {
    await unlock(password);
    return { ok: true };
  } catch (e) {
    if (e instanceof NeedsMfa) return { ok: false, error: t("Enter your two-factor code in the OpenPassword window to finish unlocking.") };
    if (e instanceof NeedsSso) return { ok: false, error: t("This account unlocks with single sign-on. Open OpenPassword to continue.") };
    return { ok: false, error: e instanceof FriendlyError ? e.message : t("Couldn't unlock.") };
  }
}
