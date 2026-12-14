/**
 * The SDK client: an unlocked account in memory, kept up to date with delta syncs. Everything is decrypted and
 * encrypted locally with @openpassword/core; the server only ever sees ciphertext.
 */
import {
  ApiError,
  CATEGORY_MAP,
  KeyRing,
  allFields,
  applySync,
  decryptFile,
  encryptFile,
  fileDigest,
  encryptItem,
  fieldByPurpose,
  generatePassword as coreGeneratePassword,
  itemFileIds,
  itemState,
  missingPermission,
  permissionsForSave,
  vaultCan,
  hostname,
  itemHasTag,
  itemSubtitle,
  mergeSyncRecords,
  newId,
  newItem,
  newWebsite,
  normalizeUrl,
  withHistory,
  type AccountInfo,
  type ApiClient,
  type CategoryId,
  type Field,
  type FileRef,
  type Item,
  type ItemRecord,
  type OfflineRecords,
  type UserInfo,
  type Vault,
} from "@openpassword/core";
import { openCliSession, signInWithCredentials, signInWithToken, type Credentials, type UnlockedSession } from "./auth.ts";
import { parseCategory } from "./categories.ts";
import { OpenPasswordError, invalid, notFound } from "./errors.ts";
import { injectTemplate } from "./inject.ts";
import { applyAssignments, applySignInWith, parseSignInWith, removeSignIn, signInFromItem, templateAssignments, type Assignment, type SignInSpec, type TemplateField } from "./item-input.ts";
import { defaultVault, findItem, findVault, type Data } from "./lookup.ts";
import { newApi, toOpenPasswordError, type FetchOptions } from "./net.ts";
import { parseRecipe } from "./recipe.ts";
import { parseRef, resolveRef } from "./refs.ts";

export interface ClientOptions {
  /** a service account token (default: the OPENPASSWORD_SERVICE_ACCOUNT_TOKEN environment variable) */
  token?: string;
  /** sign in as a person instead */
  credentials?: Credentials;
  /** reuse the session `opw signin` created (OPENPASSWORD_SESSION_<shorthand> or the OS keychain); `account` picks one */
  cliSession?: boolean | { account?: string };
  /** reuse synced data for this long before the next (delta) sync; default 0 = sync before each call */
  cacheTtlMs?: number;
  /** how long to wait for the server's response headers (default 15 s) */
  timeoutMs?: number;
  /** device name shown in Settings → Devices */
  deviceName?: string;
  fetch?: typeof fetch;
}

export interface ItemSummary {
  id: string;
  title: string;
  category: CategoryId;
  vault: { id: string; name: string | null };
  state: "active" | "archived" | "deleted";
  favorite: boolean;
  tags: string[];
  subtitle: string;
  urls: string[];
  createdAt: Date;
  updatedAt: Date;
}

export interface ItemFilter {
  vault?: string;
  /** e.g. ["login", "api-credential"] */
  categories?: string[];
  /** items with any of these tags (nested tags included) */
  tags?: string[];
  favorite?: boolean;
  includeArchived?: boolean;
  includeDeleted?: boolean;
  /** matches title, websites, tags and subtitle */
  search?: string;
}

/** A field to set: like a JSON template field. For files, give `file: { name, data }`. */
export interface FieldInput extends Omit<TemplateField, "value"> {
  value?: string;
  file?: { name: string; data: Uint8Array; mime?: string };
}

export interface ItemInput {
  /** vault name or id (default: the Personal vault, or the only vault you can edit) */
  vault?: string;
  /** category id or name, e.g. "login", "api-credential", "database" (default login) */
  category?: string;
  title?: string;
  fields?: FieldInput[];
  urls?: (string | { url: string; label?: string })[];
  tags?: string[];
  notes?: string;
  favorite?: boolean;
  /** "Sign in with …": "google", "google:me@gmail.com", or { provider, account?, item? } */
  signInWith?: (string | { provider: string; account?: string; item?: string })[];
  /** generate the password (true, or a recipe like "random,24" / "memorable,5") */
  generatePassword?: boolean | string;
}

export interface ItemChanges extends Omit<ItemInput, "vault" | "category"> {
  /** labels ("Section.label" works) or ids of fields to remove */
  removeFields?: string[];
  /** "provider" or "provider:account" */
  removeSignInWith?: string[];
}

export interface Document {
  name: string;
  mime: string;
  size: number;
  data: Uint8Array;
}

const MIME: Record<string, string> = { pdf: "application/pdf", txt: "text/plain", json: "application/json", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", csv: "text/csv", zip: "application/zip", pem: "application/x-pem-file" };
const mimeOf = (name: string) => MIME[name.split(".").pop()?.toLowerCase() ?? ""] ?? "application/octet-stream";
const MAX_FILE = 50 * 1024 * 1024;

export class Client {
  readonly server: string;
  readonly kind: "service" | "user";
  readonly user: UserInfo;
  readonly account: AccountInfo;

  private api: ApiClient;
  private ring: KeyRing;
  private records: OfflineRecords | null = null;
  private data: Data = { vaults: [], items: {} };
  private syncedAt = 0;
  private ttl: number;
  private closed = false;
  private signOutOnClose: boolean;
  private relogin: (() => Promise<UnlockedSession>) | null;

  /** @internal use createClient() */
  constructor(s: UnlockedSession, o: { ttl: number; fetchOptions: FetchOptions; signOutOnClose: boolean; relogin: (() => Promise<UnlockedSession>) | null }) {
    this.server = s.server;
    this.kind = s.kind;
    this.user = s.user;
    this.account = s.account;
    this.api = newApi(s.server, s.token, o.fetchOptions);
    this.ring = new KeyRing(s.keys);
    this.ttl = o.ttl;
    this.signOutOnClose = o.signOutOnClose;
    this.relogin = o.relogin;
    if (s.copy) this.records = { serverTime: s.copy.serverTime, vaults: s.copy.vaults, items: s.copy.items, travelMode: s.copy.travelMode };
  }

  // ───────────────────────────── plumbing ─────────────────────────────

  private async call<T>(fn: (api: ApiClient) => Promise<T>): Promise<T> {
    if (this.closed) throw new OpenPasswordError("auth", "This client was closed.");
    try {
      return await fn(this.api);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401 && this.relogin) {
        // service account sessions are renewed transparently
        const s = await this.relogin();
        this.api.token = s.token;
        this.ring = new KeyRing(s.keys);
        try {
          return await fn(this.api);
        } catch (e2) {
          throw toOpenPasswordError(e2, this.server);
        }
      }
      throw toOpenPasswordError(e, this.server);
    }
  }

  /** Fetches what changed since the last sync (everything with `full`). */
  async sync(full = false): Promise<void> {
    const r = await this.call((api) => api.sync(full || !this.records ? undefined : this.records.serverTime || undefined));
    this.records = mergeSyncRecords(this.records, r, full || !this.records);
    const warn = console.warn;
    console.warn = () => {};
    try {
      const state = await applySync(this.ring, { ...this.records, recoveryPublicKey: null }, {}, true);
      this.data = { vaults: state.vaults, items: state.items };
    } finally {
      console.warn = warn;
    }
    this.syncedAt = Date.now();
  }

  private async fresh(): Promise<Data> {
    if (!this.syncedAt || Date.now() - this.syncedAt > this.ttl) await this.sync();
    return this.data;
  }

  private vaultKey(vaultId: string): CryptoKey {
    const k = this.ring.vaultKeys.get(vaultId);
    if (!k) throw new OpenPasswordError("forbidden", "You don't have access to that vault.");
    return k;
  }

  private remember(rec: ItemRecord) {
    if (!this.records) return;
    this.records = { ...this.records, items: [...this.records.items.filter((i) => i.id !== rec.id), ...(rec.deleted ? [] : [rec])] };
  }

  private async put(item: Item, baseVersion: number): Promise<Item> {
    // The vault permissions the server checks (create, edit, archive, delete, move), explained up front.
    const prev = baseVersion ? this.data.items[item.id] : undefined;
    const missing = missingPermission(this.data.vaults, permissionsForSave(prev ? { vaultId: prev.vaultId, state: itemState(prev) } : null, { vaultId: item.vaultId, state: itemState(item) }));
    if (missing) throw new OpenPasswordError("forbidden", `You don't have permission to do that in "${missing.vaultName}" (needs "${missing.label}").`);
    const { enc, state, trashedAt } = await encryptItem(this.vaultKey(item.vaultId), item);
    const rec = await this.call((api) => api.putItem(item.id, { vaultId: item.vaultId, enc, state, trashedAt, baseVersion, fileIds: itemFileIds(item) }));
    this.remember(rec);
    const saved = { ...item, version: rec.version };
    this.data.items[item.id] = saved;
    return saved;
  }

  /** Changes an item; when it changed elsewhere meanwhile, syncs and applies the change again (twice at most). */
  private async change(id: string, mutate: (current: Item) => Item | Promise<Item>): Promise<Item> {
    for (let attempt = 0; ; attempt++) {
      const cur = this.data.items[id];
      if (!cur) throw notFound("That item no longer exists.");
      try {
        return await this.put(await mutate(structuredClone(cur)), cur.version);
      } catch (e) {
        if (e instanceof OpenPasswordError && e.code === "conflict" && e.status === 409 && attempt < 2) {
          await this.sync();
          continue;
        }
        throw e;
      }
    }
  }

  private async upload(vaultId: string, name: string, data: Uint8Array, mime?: string): Promise<FileRef> {
    if (data.length > MAX_FILE) throw invalid("Files can be up to 50 MB.");
    if (!data.length) throw invalid("The file is empty.");
    const bytes = new Uint8Array(data.byteLength);
    bytes.set(data);
    const enc = await encryptFile(this.vaultKey(vaultId), bytes);
    const { id } = await this.call((api) => api.uploadFile(vaultId, enc));
    return { fileId: id, name, size: bytes.length, mime: mime ?? mimeOf(name), sha256: await fileDigest(bytes) };
  }

  private async download(item: Item, field: Field): Promise<Uint8Array> {
    if (!field.file) throw notFound(`"${field.label}" has no file attached.`);
    const enc = await this.call((api) => api.downloadFile(field.file!.fileId));
    return decryptFile(this.vaultKey(item.vaultId), enc, field.file!);
  }

  private itemFor(d: Data, q: string | { vault?: string; item: string }, includeTrashed = false): Item {
    const query = typeof q === "string" ? { item: q } : q;
    return findItem(d, query.item, { vault: query.vault ? findVault(d, query.vault) : null, includeArchived: true, includeTrashed });
  }

  private summary(i: Item): ItemSummary {
    return {
      id: i.id,
      title: i.title,
      category: i.category,
      vault: { id: i.vaultId, name: this.data.vaults.find((v) => v.id === i.vaultId)?.name ?? null },
      state: i.trashedAt ? "deleted" : i.archivedAt ? "archived" : "active",
      favorite: i.favorite,
      tags: i.tags,
      subtitle: itemSubtitle(i),
      urls: i.websites.map((w) => w.url).filter(Boolean),
      createdAt: new Date(i.createdAt),
      updatedAt: new Date(i.updatedAt),
    };
  }

  /** Turns field inputs (with file data) into assignments, uploading files to the item's vault. */
  private async applyFields(item: Item, fields: FieldInput[], removals: string[] = []) {
    const uploads = new Map<string, { name: string; data: Uint8Array; mime?: string }>();
    const assignments: Assignment[] = templateAssignments({
      fields: fields.map((f) => {
        if (!f.file) return f as TemplateField;
        const key = `upload:${uploads.size}`;
        uploads.set(key, f.file);
        return { ...f, type: "file", value: key } as TemplateField;
      }),
    });
    for (const r of removals) {
      const dot = r.indexOf(".");
      const inSection = dot > 0 && item.sections.some((s) => s.title.toLowerCase() === r.slice(0, dot).toLowerCase());
      assignments.push({ section: inSection ? r.slice(0, dot) : null, label: inSection ? r.slice(dot + 1) : r, type: "delete", value: "", raw: r });
    }
    await applyAssignments(item, assignments, {
      uploadFile: async (key) => {
        const u = uploads.get(key);
        if (!u) throw invalid(`Give file fields as { file: { name, data } }.`);
        return this.upload(item.vaultId, u.name, u.data, u.mime);
      },
      resolveReference: (q) => {
        const t = findItem(this.data, q, { includeArchived: true });
        return { id: t.id, title: t.title };
      },
    });
  }

  private signIns(input: ItemInput["signInWith"]): SignInSpec[] {
    return (input ?? []).map((s) => {
      if (typeof s === "string") return parseSignInWith(s);
      if (s.item) {
        const linked = signInFromItem(findItem(this.data, s.item, { includeArchived: true }), s.provider);
        return { ...linked, account: s.account ?? linked.account };
      }
      return { ...parseSignInWith(s.provider), account: s.account };
    });
  }

  private static setPassword(item: Item, recipe: boolean | string) {
    const o = parseRecipe(typeof recipe === "string" ? recipe : null);
    let f = fieldByPurpose(item, "PASSWORD") ?? allFields(item).find((x) => x.type === "concealed" && /password/i.test(x.label));
    if (!f) {
      f = { id: newId(), type: "concealed", label: "password", value: "" };
      item.sections[0].fields.push(f);
    }
    f.value = coreGeneratePassword(o);
    f.recipe = o;
  }

  private static tidy(item: Item) {
    item.websites = item.websites.filter((w) => w.url.trim()).map((w) => ({ ...w, url: normalizeUrl(w.url) }));
    item.sections = item.sections.filter((s, i) => i === 0 || s.fields.length || s.title.trim());
    item.tags = [...new Set(item.tags.map((t) => t.trim()).filter(Boolean))];
    item.title = item.title.trim() || (item.websites[0]?.url ? hostname(item.websites[0].url) : "") || `Untitled ${CATEGORY_MAP[item.category].name}`;
  }

  // ───────────────────────────── vaults ─────────────────────────────

  readonly vaults = {
    /** Vaults you can open. */
    list: async (): Promise<Vault[]> => (await this.fresh()).vaults,
    /** A vault by name or id. */
    get: async (q: string): Promise<Vault> => findVault(await this.fresh(), q),
  };

  // ───────────────────────────── items ─────────────────────────────

  readonly items = {
    list: async (f: ItemFilter = {}): Promise<ItemSummary[]> => {
      const d = await this.fresh();
      const vault = f.vault ? findVault(d, f.vault) : null;
      const cats = (f.categories ?? []).map(parseCategory);
      const search = f.search?.toLowerCase();
      return Object.values(d.items)
        .filter((i) => {
          if (vault && i.vaultId !== vault.id) return false;
          if (i.trashedAt && !f.includeDeleted) return false;
          if (!i.trashedAt && i.archivedAt && !f.includeArchived) return false;
          if (cats.length && !cats.includes(i.category)) return false;
          if (f.tags?.length && !f.tags.some((t) => itemHasTag(i, t))) return false;
          if (f.favorite && !i.favorite) return false;
          if (search && !`${i.title}\n${i.websites.map((w) => w.url).join("\n")}\n${i.tags.join("\n")}\n${itemSubtitle(i)}`.toLowerCase().includes(search)) return false;
          return true;
        })
        .sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: "base", numeric: true }) || a.id.localeCompare(b.id))
        .map((i) => this.summary(i));
    },

    /** The full item (decrypted), by id, title or website host; `{ vault, item }` narrows to a vault. */
    get: async (q: string | { vault?: string; item: string }): Promise<Item> => structuredClone(this.itemFor(await this.fresh(), q, true)),

    create: async (input: ItemInput): Promise<Item> => {
      const d = await this.fresh();
      const vault = defaultVault(d, input.vault, "pass `vault`");
      if (!vaultCan(vault, "create_items")) throw new OpenPasswordError("forbidden", `You can't add items to "${vault.name}" (needs "Create items").`);
      const item = newItem(parseCategory(input.category ?? "login"), vault.id, this.user.id);
      item.title = input.title ?? "";
      if (input.urls?.length) item.websites = input.urls.map((u) => (typeof u === "string" ? newWebsite(u) : { ...newWebsite(u.url), label: u.label ?? "website" }));
      item.tags = input.tags ?? [];
      item.notes = input.notes ?? "";
      item.favorite = !!input.favorite;
      await this.applyFields(item, input.fields ?? []);
      applySignInWith(item, this.signIns(input.signInWith), Object.values(d.items));
      if (input.generatePassword) Client.setPassword(item, input.generatePassword);
      Client.tidy(item);
      item.createdAt = item.updatedAt = Date.now();
      return structuredClone(await this.put(item, 0));
    },

    /**
     * Changes an item: give the changes, or a function that gets a copy of the current item and returns the new
     * one. The previous version goes into the item's history, as in the apps.
     */
    update: async (q: string | { vault?: string; item: string }, changes: ItemChanges | ((item: Item) => Item | Promise<Item>)): Promise<Item> => {
      const d = await this.fresh();
      const target = this.itemFor(d, q);
      const saved = await this.change(target.id, async (cur) => {
        let next: Item;
        if (typeof changes === "function") next = await changes(structuredClone(cur));
        else {
          next = structuredClone(cur);
          const c = changes;
          if (c.title !== undefined) next.title = c.title;
          if (c.urls) next.websites = c.urls.map((u) => (typeof u === "string" ? newWebsite(u) : { ...newWebsite(u.url), label: u.label ?? "website" }));
          if (c.tags) next.tags = c.tags;
          if (c.notes !== undefined) next.notes = c.notes;
          if (c.favorite !== undefined) next.favorite = c.favorite;
          await this.applyFields(next, c.fields ?? [], c.removeFields ?? []);
          for (const r of c.removeSignInWith ?? []) removeSignIn(next, parseSignInWith(r));
          applySignInWith(next, this.signIns(c.signInWith), Object.values(this.data.items));
          if (c.generatePassword) Client.setPassword(next, c.generatePassword);
        }
        if (next.id !== cur.id || next.vaultId !== cur.vaultId) throw invalid("An update can't change an item's id or vault.");
        Client.tidy(next);
        return withHistory(cur, { ...next, updatedBy: this.user.id }, this.user.id);
      });
      return structuredClone(saved);
    },

    /** Moves the item to Recently Deleted; `archive` archives it; `permanent` deletes it and its files for good. */
    delete: async (q: string | { vault?: string; item: string }, o: { archive?: boolean; permanent?: boolean } = {}): Promise<void> => {
      const d = await this.fresh();
      const item = this.itemFor(d, q, !!o.permanent);
      if (o.archive && o.permanent) throw invalid("Use either archive or permanent.");
      if (o.permanent) {
        const files = new Set([...allFields(item), ...item.history.flatMap((h) => h.snapshot.sections.flatMap((s) => s.fields))].map((f) => f.file?.fileId).filter((x): x is string => !!x));
        await this.call((api) => api.deleteItem(item.id));
        for (const id of files) await this.call((api) => api.deleteFile(id)).catch(() => {});
        delete this.data.items[item.id];
        if (this.records) this.records = { ...this.records, items: this.records.items.filter((i) => i.id !== item.id) };
        return;
      }
      const now = Date.now();
      await this.change(item.id, (cur) => (o.archive ? { ...cur, archivedAt: now, trashedAt: null } : { ...cur, trashedAt: now }));
    },

    /** Brings an archived or deleted item back. */
    restore: async (q: string | { vault?: string; item: string }): Promise<Item> => {
      const item = this.itemFor(await this.fresh(), q, true);
      return structuredClone(await this.change(item.id, (cur) => ({ ...cur, trashedAt: null, archivedAt: null })));
    },
  };

  // ───────────────────────────── secrets ─────────────────────────────

  readonly secrets = {
    /** The value an opw:// reference points to (file fields: their content as UTF-8). */
    resolve: async (ref: string): Promise<string> => {
      const v = await this.secrets.resolveBytes(ref);
      return typeof v === "string" ? v : new TextDecoder().decode(v);
    },
    /** Like resolve, but file fields come back as bytes. */
    resolveBytes: async (ref: string): Promise<string | Uint8Array> => {
      const parsed = parseRef(ref);
      return (await resolveRef({ data: await this.fresh(), readFile: (i, f) => this.download(i, f) }, parsed)).value;
    },
    /** Resolves every reference in an object: { DB_PASSWORD: "opw://…", … } → { DB_PASSWORD: "…", … }. */
    resolveAll: async <K extends string>(refs: Record<K, string>): Promise<Record<K, string>> => {
      await this.fresh();
      const out = {} as Record<K, string>;
      const ttl = this.ttl;
      this.ttl = Infinity; // one sync for the whole batch
      try {
        for (const [k, r] of Object.entries(refs) as [K, string][]) {
          try {
            out[k] = await this.secrets.resolve(r);
          } catch (e) {
            if (e instanceof Error) e.message = `${k}: ${e.message}`;
            throw e;
          }
        }
      } finally {
        this.ttl = ttl;
      }
      return out;
    },
    /** Replaces every {{ opw://… }} in a template. */
    inject: async (template: string, env?: Record<string, string | undefined>): Promise<string> => {
      const d = await this.fresh();
      const deps = { data: d, readFile: (i: Item, f: Field) => this.download(i, f) };
      return (await injectTemplate(template, async (r) => {
        const v = (await resolveRef(deps, parseRef(r))).value;
        return typeof v === "string" ? v : new TextDecoder().decode(v);
      }, env)).output;
    },
  };

  // ───────────────────────────── documents ─────────────────────────────

  readonly documents = {
    /** Document items (and with `all`, every item that has attachments). */
    list: async (f: { vault?: string; all?: boolean; includeArchived?: boolean } = {}): Promise<(ItemSummary & { files: { name: string; size: number; mime: string }[] })[]> => {
      const d = await this.fresh();
      const vault = f.vault ? findVault(d, f.vault) : null;
      return Object.values(d.items)
        .filter((i) => !i.trashedAt && (f.includeArchived || !i.archivedAt) && (!vault || i.vaultId === vault.id))
        .filter((i) => (f.all ? allFields(i).some((x) => x.file) : i.category === "DOCUMENT"))
        .sort((a, b) => a.title.localeCompare(b.title))
        .map((i) => ({ ...this.summary(i), files: allFields(i).filter((x) => x.file).map((x) => ({ name: x.file!.name, size: x.file!.size, mime: x.file!.mime })) }));
    },
    /** Downloads and decrypts a document (or an item's attachment, picked by file name). */
    get: async (q: string | { vault?: string; item: string }, o: { fileName?: string } = {}): Promise<Document> => {
      const item = this.itemFor(await this.fresh(), q);
      const files = allFields(item).filter((f) => f.file);
      const f = o.fileName ? files.find((x) => x.file!.name.toLowerCase() === o.fileName!.toLowerCase() || x.label.toLowerCase() === o.fileName!.toLowerCase()) : files.length === 1 ? files[0] : undefined;
      if (!f) throw files.length ? invalid(`"${item.title}" has ${files.length} files: pass fileName.`, files.map((x) => x.file!.name).join(", ")) : notFound(`"${item.title}" has no files.`);
      return { name: f.file!.name, mime: f.file!.mime, size: f.file!.size, data: await this.download(item, f) };
    },
    /** Encrypts and uploads a file as a new Document item. */
    create: async (input: { vault?: string; title?: string; fileName: string; data: Uint8Array; mime?: string; tags?: string[] }): Promise<Item> => {
      const d = await this.fresh();
      const vault = defaultVault(d, input.vault, "pass `vault`");
      const item = newItem("DOCUMENT", vault.id, this.user.id);
      const ref = await this.upload(vault.id, input.fileName, input.data, input.mime);
      const f = item.sections[0].fields.find((x) => x.type === "file")!;
      f.file = ref;
      f.value = ref.name;
      item.title = input.title?.trim() || ref.name;
      item.tags = input.tags ?? [];
      return structuredClone(await this.put(item, 0));
    },
    /** Replaces a document's file (the old one stays reachable from the item's history). */
    replace: async (q: string | { vault?: string; item: string }, input: { fileName: string; data: Uint8Array; mime?: string }): Promise<Item> => {
      const item = this.itemFor(await this.fresh(), q);
      const ref = await this.upload(item.vaultId, input.fileName, input.data, input.mime);
      return structuredClone(
        await this.change(item.id, (cur) => {
          const next = structuredClone(cur);
          let f = allFields(next).find((x) => x.type === "file");
          if (!f) {
            f = { id: newId(), type: "file", label: "document", value: "" };
            next.sections[0].fields.push(f);
          }
          f.file = ref;
          f.value = ref.name;
          return withHistory(cur, { ...next, updatedBy: this.user.id }, this.user.id);
        }),
      );
    },
  };

  /** A password from a recipe, like the apps' generator: "random,24", "letters,digits,32", "memorable,5", "pin,6". */
  generatePassword(recipe?: string): string {
    return coreGeneratePassword(parseRecipe(recipe ?? null));
  }

  /** Ends the server session (service accounts and credentials; a reused CLI session stays signed in). */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.signOutOnClose) await this.api.signout().catch(() => {});
    this.data = { vaults: [], items: {} };
    this.records = null;
  }
}

/**
 * Signs in and returns a client. Pass a service account token (or set OPENPASSWORD_SERVICE_ACCOUNT_TOKEN), a person's
 * credentials, or `cliSession: true` to reuse `opw signin`'s session.
 */
export async function createClient(o: ClientOptions = {}): Promise<Client> {
  const fetchOptions: FetchOptions = { headersTimeoutMs: o.timeoutMs, fetch: o.fetch, userAgent: "opw-sdk/0.1.0" };
  const deviceName = o.deviceName ?? "OpenPassword SDK";
  let s: UnlockedSession;
  let relogin: (() => Promise<UnlockedSession>) | null = null;
  let signOutOnClose = true;
  if (o.credentials) s = await signInWithCredentials(o.credentials, deviceName, fetchOptions);
  else if (o.cliSession) {
    s = await openCliSession(typeof o.cliSession === "object" ? o.cliSession : {});
    signOutOnClose = false;
  } else {
    const token = o.token ?? (typeof process !== "undefined" ? process.env.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN : undefined);
    if (!token) throw new OpenPasswordError("auth", "No credentials: pass a service account token (or set OPENPASSWORD_SERVICE_ACCOUNT_TOKEN), credentials, or cliSession: true.");
    relogin = () => signInWithToken(token, deviceName, fetchOptions);
    s = await relogin();
  }
  const client = new Client(s, { ttl: o.cacheTtlMs ?? 0, fetchOptions, signOutOnClose, relogin });
  try {
    await client.sync();
  } catch (e) {
    await client.close();
    throw e;
  }
  return client;
}
