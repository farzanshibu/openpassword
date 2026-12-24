/**
 * Creating and editing items from the popup: saving a draft on top of the stored item (so nothing the popup doesn't
 * have gets lost), moving to another vault, archive and Recently Deleted, attachments, unsaved drafts, and the
 * history of generated passwords. Permissions are checked by createItem / updateItem, like every other save.
 *
 * The drafts and the generator history hold secrets: they live in chrome.storage.session (memory only) and go when
 * OpenPassword locks. Both are written here rather than by the popup, so nothing can be written after locking.
 */
import {
  decryptFile,
  encryptFile,
  fileDigest,
  fromB64,
  itemFileIds,
  itemState,
  missingPermission,
  newId,
  permissionsForSave,
  vaultCan,
  withHistory,
  type FileRef,
  type Item,
} from "@openpassword/core";
import { t } from "@openpassword/core/i18n/index";
import { applyDraft, cleanItem, restoreHidden, sameContents, variableProblems, type ItemDraft } from "../shared/itemdraft.ts";
import { displayHost } from "../shared/match.ts";
import { ExtError, type AttachPart, type GeneratedEntry, type ItemAction, type Msg, type MsgType } from "../shared/messages.ts";
import { rulesForSite, type FieldRules } from "../shared/passwordquirks.ts";
import { breachCheck } from "./breaches.ts";
import { accountOfVault, findItem, forbidden, friendly, onLock, onVaultsGone, phase, unlockedAccounts, type Account } from "./session.ts";

const session = chrome.storage.session;
const DRAFTS_KEY = "itemDrafts";
const HISTORY_KEY = "generatorHistory";

const locked = () => new ExtError(t("OpenPassword is locked."), "locked");
const assertUnlocked = () => {
  if (phase() !== "unlocked") throw locked();
};

onLock(async (acc, last) => {
  uploads.clear();
  // generated passwords aren't any account's: they go with the last one
  if (last) {
    offered.clear();
    await session.remove([DRAFTS_KEY, HISTORY_KEY]).catch(() => {});
  } else await changeDrafts((list) => list.filter((d) => d.accountId !== acc.id)).catch(() => {});
  // open popup windows drop what they show
  chrome.runtime.sendMessage({ target: "popup", type: "locked", accountId: acc.id, last }).catch(() => {});
});
onVaultsGone((_acc, ids) => changeDrafts((list) => list.filter((d) => !ids.includes(d.item.vaultId) && !ids.includes(d.vaultId))));

// ───────────── unsaved drafts ─────────────

/** the unlocked account a draft's item is in, or will be */
const accountOf = (d: ItemDraft): Account | null => findItem(d.item.id, d.accountId)?.acc ?? accountOfVault(d.item.vaultId, d.accountId);
/** the one with the vault it's to be saved in: the same, unless the person chose a vault of another account */
const targetOf = (d: ItemDraft): Account | null => (accountOf(d)?.vaultOf(d.vaultId) ? accountOf(d) : accountOfVault(d.vaultId));

const DRAFTS_MAX = 5;
const readDrafts = async (): Promise<ItemDraft[]> => ((await session.get(DRAFTS_KEY)) as { [DRAFTS_KEY]?: ItemDraft[] })[DRAFTS_KEY] ?? [];

/** one change at a time, and none once locked */
let drafting: Promise<unknown> = Promise.resolve();
function changeDrafts(change: (list: ItemDraft[]) => ItemDraft[]): Promise<void> {
  const p = drafting.then(async () => {
    const list = change(await readDrafts());
    if (phase() === "unlocked") await session.set({ [DRAFTS_KEY]: list.slice(0, DRAFTS_MAX) });
  });
  drafting = p.catch(() => {});
  return p;
}
const dropDraft = (itemId: string) => changeDrafts((list) => list.filter((d) => d.item.id !== itemId));

async function drafts(m: Msg<"drafts">): Promise<{ drafts: ItemDraft[] }> {
  assertUnlocked();
  if (m.op === "set") {
    const acc = accountOf(m.draft);
    if (!acc) throw locked();
    // its account may lock while this waits its turn
    await changeDrafts((list) => (acc.ring ? [{ ...m.draft, accountId: acc.id }, ...list.filter((d) => d.item.id !== m.draft.item.id)] : list));
  }
  else if (m.op === "clear") await dropDraft(m.itemId);
  else {
    await drafting;
    const list = await readDrafts();
    assertUnlocked();
    // not those of items that are gone meanwhile
    return { drafts: list.filter((d) => (d.mode === "new" ? accountOf(d) : accountOf(d)?.items[d.item.id])) };
  }
  return { drafts: [] };
}

// ───────────── saving ─────────────

const conflict = () => new ExtError(t("This item was changed on another device while you were editing it."), "conflict");

async function saveItem({ draft: d, overwrite }: Msg<"saveItem">): Promise<{ itemId: string; title: string }> {
  assertUnlocked();
  if (d.item.category === "ENVIRONMENT" && variableProblems(d.item).size) throw new ExtError(t("Fix the variable names marked in red first."));
  // a new item that's there already was saved by an attempt whose answer never arrived
  const acc = accountOf(d);
  const to = targetOf(d);
  if (!acc || !to) throw locked();
  const saved = d.mode === "new" && !acc.items[d.item.id] && !to.items[d.item.id] ? await saveNew(d, acc, to) : await saveEdit(d, !!overwrite, acc.items[d.item.id] ? acc : to, to);
  await dropDraft(d.item.id); // here and not in the popup, which may be gone by now
  return { itemId: saved.id, title: saved.title };
}

async function saveNew(d: ItemDraft, acc: Account, to: Account): Promise<Item> {
  try {
    return await create(d, acc, to);
  } catch (e) {
    // the server may have saved it before the answer was lost: then it's there after a sync
    if (to.offline || !to.ring) throw e;
    await to.sync(false);
    if (!to.items[d.item.id]) throw e;
    return saveEdit(d, true, to, to);
  }
}

async function create(d: ItemDraft, acc: Account, to: Account): Promise<Item> {
  const me = to.config.userId ?? undefined;
  const now = Date.now();
  const clean = cleanItem(d.item);
  const item: Item = { ...clean, sections: restoreHidden(clean.sections, null), version: 0, history: [], shares: [], createdAt: now, updatedAt: now, createdBy: me, updatedBy: me };
  if (d.vaultId === item.vaultId) return to.createItem(item);
  // attachments were encrypted for the vault that was chosen when they were added
  return to.createItem({ ...item, vaultId: d.vaultId, sections: await filesTo(acc, item, to, d.vaultId, item.id) });
}

async function saveEdit(d: ItemDraft, overwrite: boolean, acc: Account, to: Account): Promise<Item> {
  const me = acc.config.userId ?? undefined;
  const from = d.mode === "new" ? acc.items[d.item.id]?.version : d.initial.version;
  const merge = (cur: Item): Item => {
    if (cur.version !== from && !overwrite) throw conflict();
    return withHistory(cur, applyDraft(cur, d.item), me);
  };
  const cur = acc.items[d.item.id];
  if (!cur) throw new ExtError(t("That item no longer exists."));
  if (d.vaultId !== cur.vaultId) {
    await acc.ensureOnline();
    await acc.sync(false); // moving deletes the item where it was: only the version edited here may go
    const latest = acc.items[d.item.id];
    if (!latest) throw new ExtError(t("That item no longer exists."));
    return moveItem(acc, latest, merge(latest), to, d.vaultId);
  }
  if (cur.version === from && sameContents(cur, applyDraft(cur, d.item))) return cur;
  return acc.updateItem(cur.id, merge);
}

/**
 * Saves `next` in another vault and deletes the item where it was, like the web app: it gets a new id there, and its
 * history stays behind (its attachments are encrypted with the old vault's key).
 */
async function moveItem(acc: Account, cur: Item, next: Item, to: Account, vaultId: string): Promise<Item> {
  const state = itemState(cur);
  const miss = missingPermission(acc === to ? acc.vaults : [...acc.vaults, ...to.vaults], permissionsForSave({ vaultId: cur.vaultId, state }, { vaultId, state }));
  if (miss) throw forbidden(miss.vaultName, miss.label);
  if (!acc.canViewPasswords(cur.vaultId)) throw forbidden(acc.vaultOf(cur.vaultId)?.name ?? "", "View and copy passwords");
  const id = newId();
  // another account knows neither the person's id in this one nor its share links
  const own = acc === to ? {} : { createdBy: to.config.userId ?? undefined, updatedBy: to.config.userId ?? undefined, shares: [] };
  const saved = await to.createItem({ ...next, ...own, id, vaultId, version: 0, history: [], sections: await filesTo(acc, next, to, vaultId, id) });
  try {
    if (!acc.api) throw locked();
    await acc.api.deleteItem(cur.id);
  } catch (e) {
    throw new ExtError(t("“{title}” was saved in the other vault, but it couldn't be removed from this one: {reason}", { title: saved.title, reason: friendly(e).message }));
  }
  delete acc.items[cur.id];
  void acc.sync(false);
  return saved;
}

/** The item's sections with its attachments encrypted again for another vault. */
async function filesTo(acc: Account, item: Item, to: Account, vaultId: string, itemId: string): Promise<Item["sections"]> {
  if (!itemFileIds({ ...item, history: [] }).length) return item.sections;
  await acc.ensureOnline();
  await to.ensureOnline();
  const [oldKey, newKey] = [acc.ring?.vaultKeys.get(item.vaultId), to.ring?.vaultKeys.get(vaultId)];
  if (!acc.api || !to.api || !oldKey || !newKey) throw locked();
  try {
    const sections: Item["sections"] = [];
    for (const s of item.sections) {
      const fields: typeof s.fields = [];
      for (const f of s.fields) {
        if (!f.file) fields.push(f);
        else {
          const bytes = await decryptFile(oldKey, await acc.api.downloadFile(f.file.fileId), f.file);
          const { id } = await to.api.uploadFile(vaultId, await encryptFile(newKey, bytes), itemId);
          fields.push({ ...f, file: { ...f.file, fileId: id } });
        }
      }
      sections.push({ ...s, fields });
    }
    return sections;
  } catch (e) {
    throw friendly(e);
  }
}

async function itemAction(itemId: string, action: ItemAction, accountId?: string): Promise<object> {
  assertUnlocked();
  const acc = findItem(itemId, accountId)?.acc;
  if (!acc) throw new ExtError(t("That item no longer exists."));
  await acc.updateItem(itemId, (cur) => {
    const now = Date.now();
    const change =
      action === "archive" ? { archivedAt: now, trashedAt: null } : action === "trash" ? { trashedAt: now } : action === "restore" ? { archivedAt: null, trashedAt: null } : { favorite: action === "favorite" };
    return { ...cur, ...change, updatedAt: now, updatedBy: acc.config.userId ?? undefined };
  });
  return {};
}

// ───────────── attachments ─────────────

const MAX_FILE = 50 * 1024 * 1024;
/** attachments being received from the popup, part by part */
const uploads = new Map<string, Uint8Array<ArrayBuffer>[]>();

async function attachFile(p: AttachPart): Promise<{ file: FileRef | null }> {
  const acc = accountOfVault(p.vaultId, p.accountId);
  if (!acc) throw locked();
  if (p.part === 0) {
    uploads.clear(); // one at a time: an earlier one was given up
    await acc.ensureOnline();
    const vault = acc.vaultOf(p.vaultId);
    if (!vaultCan(vault, "create_items") && !vaultCan(vault, "edit_items")) throw forbidden(vault?.name ?? "", "Edit items");
    uploads.set(p.uploadId, []);
  }
  const got = uploads.get(p.uploadId);
  if (!got || got.length !== p.part) throw new ExtError(t("The file didn't arrive completely. Try again."));
  got.push(fromB64(p.data));
  const size = got.reduce((n, b) => n + b.length, 0);
  if (size > MAX_FILE) {
    uploads.clear();
    throw new ExtError(t("Files can be up to 50 MB"));
  }
  if (got.length < p.parts) return { file: null };
  uploads.delete(p.uploadId);
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const b of got) {
    bytes.set(b, at);
    at += b.length;
  }
  const key = acc.ring?.vaultKeys.get(p.vaultId);
  if (!acc.api || !key) throw locked();
  try {
    const { id } = await acc.api.uploadFile(p.vaultId, await encryptFile(key, bytes), p.itemId);
    return { file: { fileId: id, name: p.name, size, mime: p.mime || "application/octet-stream", sha256: await fileDigest(bytes) } };
  } catch (e) {
    throw friendly(e);
  }
}

// ───────────── generated passwords ─────────────

const HISTORY_MAX = 20;
let writing: Promise<unknown> = Promise.resolve();

const readHistory = async (): Promise<GeneratedEntry[]> => ((await session.get(HISTORY_KEY)) as { [HISTORY_KEY]?: GeneratedEntry[] })[HISTORY_KEY] ?? [];

/** Keeps a generated password that was copied or filled, in case the site it was for never got saved. */
export function rememberGenerated(password: string, url?: string): Promise<void> {
  const p = writing.then(async () => {
    const list = (await readHistory()).filter((e) => e.password !== password);
    if (phase() !== "unlocked") return;
    await session.set({ [HISTORY_KEY]: [{ password, at: Date.now(), ...(url ? { host: displayHost(url) } : {}) }, ...list].slice(0, HISTORY_MAX) });
  });
  writing = p.catch(() => {});
  return p;
}

async function generatorHistory(m: Msg<"generatorHistory">): Promise<{ entries: GeneratedEntry[] }> {
  assertUnlocked();
  if (m.op === "add") await rememberGenerated(m.password, m.host);
  await writing;
  if (m.op === "clear") await session.remove(HISTORY_KEY);
  return { entries: await readHistory() };
}

/**
 * Passwords suggested in pages, until they're used. A page's content script only says which one it filled, so it
 * can't put passwords of its own into the history.
 */
const offered = new Map<string, { password: string; url: string }>();

export function offerGenerated(password: string, url: string): { password: string; id: string } {
  const id = newId();
  offered.set(id, { password, url });
  if (offered.size > 50) offered.delete(offered.keys().next().value!);
  return { password, id };
}

export async function generatedUsed(id: string): Promise<object> {
  const o = offered.get(id);
  offered.delete(id);
  if (o) await rememberGenerated(o.password, o.url);
  return {};
}

// ───────────── what a site accepts ─────────────

/** Runs in the page: what its password field (the focused one, or the first for a new password) says. */
function readField() {
  const all = [...document.querySelectorAll<HTMLInputElement>('input[type="password"]')].filter((i) => i.getClientRects().length);
  const f = all.find((i) => i === document.activeElement) ?? all.find((i) => i.autocomplete.includes("new-password") || i.hasAttribute("passwordrules")) ?? all[0];
  return { origin: location.origin, field: f ? { passwordRules: f.getAttribute("passwordrules") ?? "", minLength: f.minLength, maxLength: f.maxLength } : null };
}

async function siteRules({ url, tabId }: Msg<"siteRules">) {
  const tab = tabId == null ? null : await chrome.tabs.get(tabId).catch(() => null);
  const page = url || tab?.url || "";
  if (!/^https?:/i.test(page)) return { host: null, rules: null };
  let field: FieldRules = {};
  if (tab?.id != null && tab.url && displayHost(tab.url) === displayHost(page)) {
    const origin = new URL(tab.url).origin;
    const frames = await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, func: readField }).catch(() => []);
    // only the site's own frames have a say
    field = frames.map((f) => f.result).find((r) => r?.field && r.origin === origin)?.field ?? {};
  }
  return { host: displayHost(page), rules: rulesForSite(page, field) };
}

// ───────────── registration (index.ts) ─────────────

export const itemHandlers: Partial<Record<MsgType, (m: Msg) => Promise<unknown>>> = {
  saveItem: (m) => saveItem(m as Msg<"saveItem">),
  itemAction: (m) => itemAction((m as Msg<"itemAction">).itemId, (m as Msg<"itemAction">).action, (m as Msg<"itemAction">).accountId),
  drafts: (m) => drafts(m as Msg<"drafts">),
  attachFile: (m) => attachFile(m as Msg<"attachFile">),
  generatorHistory: (m) => generatorHistory(m as Msg<"generatorHistory">),
  siteRules: (m) => siteRules(m as Msg<"siteRules">),
  breachCheck: (m) => breachCheck((m as Msg<"breachCheck">).itemId, (m as Msg<"breachCheck">).accountId),
  recentItems: async (m) => {
    const { opened, accountId } = m as Msg<"recentItems">;
    const at = opened ? findItem(opened, accountId)?.acc : null;
    const lists = await Promise.all(unlockedAccounts().map((acc) => acc.recentItems(acc === at ? opened : undefined)));
    // the one just opened first, then the accounts' lists in turn: they don't say when
    const merged = Array.from({ length: Math.max(0, ...lists.map((l) => l.length)) }, (_, i) => lists.map((l) => l[i])).flat().filter((id) => id !== undefined);
    return { ids: [...new Set([...(at ? [opened!] : []), ...merged])].slice(0, 20) };
  },
};
