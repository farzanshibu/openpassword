/** item list|get|create|edit|delete|restore|move|share|template */
import {
  CATEGORIES,
  CATEGORY_MAP,
  addShare,
  allFields,
  createShareSecret,
  decryptFile,
  encryptFile,
  encryptJSON,
  endShares,
  fieldByPurpose,
  generateEd25519,
  generatePassword,
  hostname,
  isTemplate,
  itemFromTemplate,
  itemHasTag,
  itemSubtitle,
  matchesQuery,
  newId,
  newItem,
  newWebsite,
  normalizeUrl,
  parseOtp,
  shareStatus,
  signInMethods,
  socialProvider,
  totp,
  withHistory,
  type Field,
  type FileRef,
  type Item,
  type ShareMeta,
  vaultCan,
} from "@openpassword/core";
import fs from "node:fs";
import type { Invocation } from "../args.ts";
import { applySignInWith, applyAssignments, parseAssignment, parseSignInWith, providerOfItem, removeSignIn, signInFromItem, templateAssignments, templateFor, templateSignIns, type Assignment, type ItemTemplate, type SignInSpec } from "../assign.ts";
import { categoryName, categorySlug, parseCategory } from "../categories.ts";
import { formatDuration, parseDuration } from "../duration.ts";
import { CliError, EXIT, notFoundError, usageError } from "../errors.ts";
import { readStdin, writeOutputFile } from "../files.ts";
import { defaultVault, findItem, findVault } from "../lookup.ts";
import { dim, fmtTime, info, isJson, isoTime, out, outJson, relTime, table } from "../output.ts";
import { parseRecipe } from "../recipe.ts";
import { fieldJson, isConcealed, itemJson, itemSummaryJson, itemText, passkeysOf } from "../render.ts";
import { formatAddress } from "../refs.ts";
import type { Ctx } from "../session.ts";
import { usageFieldOf } from "@openpassword/sdk/usage";
import { currentPolicies, flagBool, flagList, flagStr, lookupItem, openCtx, uploadAttachment } from "./common.ts";

// ───────────────────────────── list ─────────────────────────────

export async function itemListCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const vq = flagStr(inv, "vault");
  const vault = vq ? findVault(ctx, vq) : null;
  const cats = flagList(inv, "categories").map(parseCategory);
  const tags = flagList(inv, "tags");
  const fav = !!inv.flags.favorite;
  const archived = !!inv.flags["include-archive"];
  const trashed = !!inv.flags["include-deleted"];
  const search = flagStr(inv, "search")?.toLowerCase();
  const query = flagStr(inv, "query");
  const nameOf = (id: string) => ctx.vaults.find((v) => v.id === id)?.name;
  let items = Object.values(ctx.items).filter((i) => {
    if (vault && i.vaultId !== vault.id) return false;
    if (isTemplate(i) !== !!inv.flags.templates) return false;
    if (i.trashedAt && !trashed) return false;
    if (!i.trashedAt && i.archivedAt && !archived) return false;
    if (cats.length && !cats.includes(i.category)) return false;
    if (tags.length && !tags.some((t) => itemHasTag(i, t))) return false;
    if (fav && !i.favorite) return false;
    if (search && !`${i.title}\n${i.websites.map((w) => w.url).join("\n")}\n${i.tags.join("\n")}\n${itemSubtitle(i)}`.toLowerCase().includes(search)) return false;
    if (query && !matchesQuery(i, query, nameOf)) return false;
    return true;
  });
  items = items.sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: "base", numeric: true }) || a.id.localeCompare(b.id));
  if (isJson()) return outJson(items.map((i) => itemSummaryJson(ctx, i)));
  if (!items.length) return info(inv.flags.templates ? "No templates. Save an item as a template in one of the apps." : "No items.");
  const vaultName = (id: string) => nameOf(id) ?? id;
  out(
    table(
      ["ID", "TITLE", "VAULT", "CATEGORY", "DETAILS", "EDITED"],
      items.map((i) => {
        const pk = passkeysOf(i);
        const si = signInMethods(i, ctx.items);
        const detail = [itemSubtitle(i), si.length ? `sign in with ${si.map((m) => m.provider.name).join(", ")}` : "", pk.length ? `passkey: ${pk.map((p) => p.rpId).join(", ")}` : ""].filter(Boolean).join(" · ");
        const flags = `${i.favorite ? "★ " : ""}${i.trashedAt ? dim("(deleted) ") : i.archivedAt ? dim("(archived) ") : ""}`;
        return [i.id, flags + i.title, vaultName(i.vaultId), categoryName(i.category), detail.length > 48 ? detail.slice(0, 47) + "…" : detail, relTime(i.updatedAt)];
      }),
    ),
  );
}

// ───────────────────────────── get ─────────────────────────────

interface FieldSel {
  kind: "label" | "type" | "id";
  value: string;
}

function parseFieldSelectors(list: string[]): FieldSel[] {
  return list.map((s) => {
    const m = /^(label|type|id)=(.*)$/i.exec(s);
    return m ? { kind: m[1].toLowerCase() as FieldSel["kind"], value: m[2] } : { kind: "label", value: s };
  });
}

/** Fields picked by --fields, in the order asked. "Section.label" narrows to a section. */
function selectFields(item: Item, sels: FieldSel[]): { field: Field; section: Item["sections"][number] }[] {
  const out: { field: Field; section: Item["sections"][number] }[] = [];
  const pairs = item.sections.flatMap((s) => s.fields.map((f) => ({ field: f, section: s })));
  const eq = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();
  for (const sel of sels) {
    let hits: typeof pairs;
    if (sel.kind === "id") hits = pairs.filter((p) => p.field.id === sel.value);
    else if (sel.kind === "type") hits = pairs.filter((p) => eq(p.field.type, sel.value) || (eq(sel.value, "password") && p.field.type === "concealed"));
    else {
      hits = pairs.filter((p) => eq(p.field.label, sel.value));
      if (!hits.length) {
        const dot = sel.value.indexOf(".");
        if (dot > 0) hits = pairs.filter((p) => eq(p.section.title, sel.value.slice(0, dot)) && eq(p.field.label, sel.value.slice(dot + 1)));
      }
      if (!hits.length && /^(username|password)$/i.test(sel.value)) {
        const f = fieldByPurpose(item, sel.value.toUpperCase() as "USERNAME" | "PASSWORD");
        if (f) hits = pairs.filter((p) => p.field === f);
      }
      if (hits.length > 1) hits = [hits.find((p) => p.section === item.sections[0]) ?? hits[0]];
    }
    if (!hits.length) throw notFoundError(`No field ${sel.kind === "label" ? `"${sel.value}"` : `with ${sel.kind} ${sel.value}`} in "${item.title}"`, `Fields: ${allFields(item).map((f) => f.label).join(", ")}`);
    for (const h of hits) if (!out.includes(h)) out.push(h);
  }
  return out;
}

const csvCell = (s: string) => (/[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);

export async function itemGetCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookupItem(ctx, inv, inv.args[0], { includeTrashed: true });
  const reveal = !!inv.flags.reveal;
  // "View and copy passwords" is honoured by the apps (the vault key decrypts everything): see docs/vault-permissions.md
  if (reveal && !vaultCan(ctx.vaults.find((v) => v.id === item.vaultId), "view_and_copy_passwords")) {
    throw new CliError(`Your permissions in this vault don't include viewing and copying passwords (needs "View and copy passwords").`, { exit: EXIT.CONFLICT, code: "forbidden" });
  }
  if (inv.flags.otp) {
    await printOtp(item);
    return ctx.used(item, "reveal", "otp");
  }
  const sels = flagList(inv, "fields");
  if (sels.length) {
    const picked = selectFields(item, parseFieldSelectors(sels));
    const hidden = picked.filter((p) => isConcealed(p.field) && p.field.value && !reveal);
    if (hidden.length && !isJson()) {
      throw usageError(`"${hidden[0].field.label}" is concealed. Add --reveal to print it.`, `Or read it with: opw read "${(await fieldJson(ctx, item, hidden[0].section, hidden[0].field, { reveal: false })).reference}"`);
    }
    for (const p of picked) {
      if (reveal && isConcealed(p.field) && p.field.value) ctx.used(item, "reveal", usageFieldOf(p.field));
      else ctx.used(item, "open");
    }
    if (isJson()) {
      const list = await Promise.all(picked.map((p) => fieldJson(ctx, item, p.section, p.field, { reveal })));
      return outJson(list.length === 1 ? list[0] : list);
    }
    const values = picked.map((p) => (p.field.type === "address" ? formatAddress(p.field) : p.field.type === "file" ? (p.field.file?.name ?? "") : p.field.type === "passkey" ? (p.field.passkey?.rpId ?? "") : p.field.value));
    return out(values.length === 1 ? values[0] : values.map(csvCell).join(","));
  }
  ctx.used(item, reveal ? "reveal" : "open");
  if (isJson()) return outJson(await itemJson(ctx, item, { reveal }));
  out(await itemText(ctx, item, { reveal }));
}

export async function printOtp(item: Item) {
  const f = allFields(item).find((x) => x.type === "otp" && x.value) ?? allFields(item).find((x) => x.value && /^otpauth:\/\//i.test(x.value));
  const p = f ? parseOtp(f.value) : null;
  if (!f || !p) throw new CliError(`"${item.title}" has no one-time password.`, { exit: EXIT.NOT_FOUND, code: "no_otp" });
  const t = await totp(p);
  if (isJson()) return outJson({ item: item.id, field: f.label, code: t.code, remaining: t.remaining, period: p.period, digits: p.digits });
  out(t.code);
}

// ───────────────────────────── create / edit ─────────────────────────────

async function readTemplate(src: string): Promise<ItemTemplate> {
  let text: string;
  try {
    text = src === "-" ? (await readStdin()).toString("utf8") : fs.readFileSync(src, "utf8");
  } catch {
    throw new CliError(`Can't read the template "${src}".`, { exit: EXIT.NOT_FOUND, code: "no_file" });
  }
  try {
    const t = JSON.parse(text);
    if (!t || typeof t !== "object" || Array.isArray(t)) throw new Error();
    return t as ItemTemplate;
  } catch {
    throw usageError(`The template "${src}" isn't a JSON object.`, 'Start from "opw item template get <category>".');
  }
}

export function hooksFor(ctx: Ctx, vaultId: () => string) {
  return {
    uploadFile: (p: string) => uploadAttachment(ctx, vaultId(), p),
    resolveReference: (q: string) => {
      const it = findItem(ctx, q, { includeArchived: true });
      return { id: it.id, title: it.title };
    },
  };
}

function generatedPassword(inv: Invocation): { value: string; recipe: ReturnType<typeof parseRecipe> } | null {
  const g = inv.flags["generate-password"];
  if (g === undefined || g === false) return null;
  const recipe = parseRecipe(typeof g === "string" ? g : null);
  return { value: generatePassword(recipe), recipe };
}

/** Puts a generated password in the item's password field (creating one if the category has none). */
function setGeneratedPassword(item: Item, gen: NonNullable<ReturnType<typeof generatedPassword>>) {
  let f = fieldByPurpose(item, "PASSWORD") ?? allFields(item).find((x) => x.type === "concealed" && /password/i.test(x.label)) ?? allFields(item).find((x) => x.type === "concealed" && !x.value);
  if (!f) {
    f = { id: newId(), type: "concealed", label: "password", value: "" };
    item.sections[0].fields.push(f);
  }
  f.value = gen.value;
  f.recipe = gen.recipe;
}

export function tidy(item: Item) {
  const def = CATEGORY_MAP[item.category];
  item.websites = item.websites.filter((w) => w.url.trim()).map((w) => ({ ...w, url: normalizeUrl(w.url) }));
  item.sections = item.sections.filter((s, i) => i === 0 || s.fields.length || s.title.trim());
  item.tags = [...new Set(item.tags.map((t) => t.trim()).filter(Boolean))];
  item.title = item.title.trim() || (item.websites[0]?.url ? hostname(item.websites[0].url) : "") || `Untitled ${def.name}`;
}

/** --sign-in-with, --sign-in-with-item and a template's "signInWith", as sign-in methods. */
function signInSpecs(ctx: Ctx, inv: Invocation, tpl: ItemTemplate | null): SignInSpec[] {
  const specs: SignInSpec[] = [];
  for (const t of tpl ? templateSignIns(tpl) : []) {
    if (!t.item) specs.push(t);
    else {
      const target = findItem(ctx, t.item, { includeArchived: true });
      const linked = signInFromItem(target, t.provider);
      specs.push({ ...linked, account: t.account ?? linked.account });
    }
  }
  const flags = ((inv.flags["sign-in-with"] as string[] | undefined) ?? []).map(parseSignInWith);
  specs.push(...flags);
  const single = flags.length === 1 ? flags[0].provider : undefined;
  for (const q of (inv.flags["sign-in-with-item"] as string[] | undefined) ?? []) {
    const target = findItem(ctx, q, { includeArchived: true });
    specs.push(signInFromItem(target, providerOfItem(target) ?? single));
  }
  return specs;
}

/** Adds sign-in methods, linking provider account items, and suggests links it couldn't make on its own. */
function addSignIns(ctx: Ctx, item: Item, specs: SignInSpec[]) {
  if (!specs.length) return;
  for (const r of applySignInWith(item, specs, Object.values(ctx.items).filter((i) => !isTemplate(i)))) {
    if (r.candidates.length) {
      const name = socialProvider(r.spec.provider).name;
      info(dim(`Tip: link the ${name} account this item signs in with: --sign-in-with-item "${r.candidates[0].title}"${r.candidates.length > 1 ? ` (or ${r.candidates.slice(1, 4).map((c) => `"${c.title}"`).join(", ")})` : ""}`));
    }
  }
}

/** The item template for --template-item, without the secrets this account may not see. */
function templateItem(ctx: Ctx, q: string): Item {
  const tpl = findItem(ctx, q, { templates: true, includeArchived: true });
  if (vaultCan(ctx.vaults.find((v) => v.id === tpl.vaultId), "view_and_copy_passwords")) return tpl;
  return { ...tpl, sections: tpl.sections.map((s) => ({ ...s, fields: s.fields.map((f) => (isConcealed(f) ? { ...f, value: "" } : f)) })) };
}

export async function itemCreateCmd(inv: Invocation) {
  if (flagStr(inv, "template-item") && (flagStr(inv, "template") || flagStr(inv, "category"))) throw usageError("--template-item sets the category and fields: leave out --template and --category.");
  const ctx = await openCtx(inv);
  const from = flagStr(inv, "template-item") ? templateItem(ctx, flagStr(inv, "template-item")!) : null;
  const tplSrc = flagStr(inv, "template");
  const tpl = tplSrc ? await readTemplate(tplSrc) : null;
  const catArg = from?.category ?? flagStr(inv, "category") ?? tpl?.category;
  if (!catArg) throw usageError("Choose a category with --category (or use --template or --template-item).", `Categories: ${CATEGORIES.map((c) => categorySlug(c.id)).join(", ")}`);
  const category = parseCategory(catArg);
  const tplVault = typeof tpl?.vault === "string" ? tpl.vault : (tpl?.vault?.id ?? tpl?.vault?.name);
  const vault = defaultVault(ctx, flagStr(inv, "vault") ?? tplVault, "use --vault");
  if (!vaultCan(vault, "create_items")) throw new CliError(`You can't add items to "${vault.name}" (needs "Create items").`, { exit: EXIT.CONFLICT, code: "forbidden" });
  const assignments: Assignment[] = [...(tpl ? templateAssignments(tpl) : []), ...inv.args.map(parseAssignment)];
  const dryRun = !!inv.flags["dry-run"];
  if (!dryRun) ctx.requireOnline();

  const item = from ? itemFromTemplate(from, vault.id, ctx.user.id) : newItem(category, vault.id, ctx.user.id);
  item.title = flagStr(inv, "title") ?? tpl?.title ?? "";
  const urls = [...(tpl?.urls ?? []).map((u) => (typeof u === "string" ? { url: u, label: "website" } : { url: u.url, label: u.label ?? "website" })), ...flagList(inv, "url").map((u) => ({ url: u, label: "website" }))];
  if (urls.length) item.websites = urls.map((u) => ({ ...newWebsite(u.url), label: u.label }));
  item.tags = [...(tpl?.tags ?? from?.tags ?? []), ...flagList(inv, "tags")];
  item.favorite = flagBool(inv, "favorite") ?? tpl?.favorite ?? false;
  item.notes = flagStr(inv, "notes") ?? tpl?.notes ?? from?.notes ?? "";
  await applyAssignments(item, assignments, dryRun ? { resolveReference: hooksFor(ctx, () => vault.id).resolveReference } : hooksFor(ctx, () => vault.id));
  addSignIns(ctx, item, signInSpecs(ctx, inv, tpl));
  const gen = generatedPassword(inv);
  if (gen) setGeneratedPassword(item, gen);
  if (inv.flags["ssh-generate-key"]) {
    const { privateKey } = await generateEd25519(item.title || "opw");
    const f = allFields(item).find((x) => x.type === "sshKey") ?? (item.sections[0].fields.push({ id: newId(), type: "sshKey", label: "private key", value: "" }), allFields(item).find((x) => x.type === "sshKey")!);
    f.value = privateKey;
  }
  tidy(item);
  item.createdAt = item.updatedAt = Date.now();
  if (dryRun) {
    if (isJson()) return outJson(await itemJson(ctx, item, { reveal: !!inv.flags.reveal }));
    info(dim("Dry run: nothing was saved."));
    return out(await itemText(ctx, item, { reveal: !!inv.flags.reveal }));
  }
  const saved = await ctx.putItem(item, 0);
  if (isJson()) return outJson(await itemJson(ctx, saved, { reveal: !!inv.flags.reveal }));
  info(`Created "${saved.title}" in ${vault.name}.`);
  out(await itemText(ctx, saved, { reveal: !!inv.flags.reveal }));
}

export async function itemEditCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const target = lookupItem(ctx, inv, inv.args[0]);
  const assignments = inv.args.slice(1).map(parseAssignment);
  const tplSrc = flagStr(inv, "template");
  const tpl = tplSrc ? await readTemplate(tplSrc) : null;
  if (tpl) assignments.unshift(...templateAssignments(tpl));
  const title = flagStr(inv, "title") ?? tpl?.title;
  const urls = inv.flags.url !== undefined ? flagList(inv, "url") : undefined;
  const tags = inv.flags.tags !== undefined ? flagList(inv, "tags") : undefined;
  const fav = flagBool(inv, "favorite");
  const notes = flagStr(inv, "notes");
  const gen = generatedPassword(inv);
  const signIns = signInSpecs(ctx, inv, tpl);
  const removeSignIns = ((inv.flags["remove-sign-in-with"] as string[] | undefined) ?? []).map(parseSignInWith);
  if (!assignments.length && title === undefined && !urls && !tags && fav === undefined && notes === undefined && !gen && !signIns.length && !removeSignIns.length) {
    throw usageError("Nothing to change.", "Give field assignments (field=value) or --title, --url, --tags, --[no-]favorite, --notes, --generate-password, --sign-in-with, --template.");
  }
  const dryRun = !!inv.flags["dry-run"];
  if (!dryRun) ctx.requireOnline();
  const edit = async (cur: Item): Promise<Item> => {
    const next = structuredClone(cur);
    if (title !== undefined) next.title = title;
    if (urls) {
      // keep autofill settings for URLs that stay
      next.websites = urls.map((u) => cur.websites.find((w) => w.url === normalizeUrl(u)) ?? newWebsite(u));
    }
    if (tags) next.tags = tags;
    if (fav !== undefined) next.favorite = fav;
    if (notes !== undefined) next.notes = notes;
    await applyAssignments(next, assignments, hooksFor(ctx, () => next.vaultId));
    for (const r of removeSignIns) removeSignIn(next, r);
    addSignIns(ctx, next, signIns);
    if (gen) setGeneratedPassword(next, gen);
    tidy(next);
    return withHistory(cur, { ...next, updatedBy: ctx.user.id }, ctx.user.id);
  };
  if (dryRun) {
    const preview = await edit(structuredClone(target));
    if (isJson()) return outJson(await itemJson(ctx, preview, { reveal: !!inv.flags.reveal }));
    info(dim("Dry run: nothing was saved."));
    return out(await itemText(ctx, preview, { reveal: !!inv.flags.reveal }));
  }
  const saved = await ctx.updateItem(target.id, edit);
  if (isJson()) return outJson(await itemJson(ctx, saved, { reveal: !!inv.flags.reveal }));
  info(`Updated "${saved.title}".`);
  out(await itemText(ctx, saved, { reveal: !!inv.flags.reveal }));
}

// ───────────────────────────── delete / restore ─────────────────────────────

const filesOf = (i: Pick<Item, "sections">): FileRef[] => i.sections.flatMap((s) => s.fields.map((f) => f.file).filter((f): f is FileRef => !!f));

export async function itemDeleteCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookupItem(ctx, inv, inv.args[0], { includeTrashed: !!inv.flags.permanent });
  const archive = !!inv.flags.archive;
  const permanent = !!inv.flags.permanent;
  if (archive && permanent) throw usageError("Use either --archive or --permanent.");
  if (permanent) {
    const fileIds = new Set([...filesOf(item), ...item.history.flatMap((h) => filesOf(h.snapshot))].map((f) => f.fileId));
    await ctx.call((api) => api.deleteItem(item.id));
    for (const id of fileIds) await ctx.call((api) => api.deleteFile(id)).catch(() => {});
    ctx.forget(item.id);
    if (isJson()) return outJson({ id: item.id, title: item.title, state: "permanently deleted" });
    return info(`Permanently deleted "${item.title}".`);
  }
  const now = Date.now();
  const saved = await ctx.updateItem(item.id, (cur) => (archive ? { ...cur, archivedAt: now, trashedAt: null } : { ...cur, trashedAt: now }));
  if (isJson()) return outJson({ id: saved.id, title: saved.title, state: archive ? "archived" : "deleted" });
  info(archive ? `Archived "${saved.title}".` : `Moved "${saved.title}" to Recently Deleted. Restore it with: opw item restore ${saved.id}`);
}

export async function itemRestoreCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookupItem(ctx, inv, inv.args[0], { includeTrashed: true });
  if (!item.trashedAt && !item.archivedAt) {
    if (isJson()) return outJson({ id: item.id, title: item.title, state: "active" });
    return info(`"${item.title}" isn't archived or deleted.`);
  }
  const saved = await ctx.updateItem(item.id, (cur) => ({ ...cur, trashedAt: null, archivedAt: null }));
  if (isJson()) return outJson({ id: saved.id, title: saved.title, state: "active" });
  info(`Restored "${saved.title}".`);
}

// ───────────────────────────── move ─────────────────────────────

export async function itemMoveCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookupItem(ctx, inv, inv.args[0]);
  const dest = findVault(ctx, flagStr(inv, "destination-vault")!);
  const copy = !!inv.flags.copy;
  if (dest.id === item.vaultId && !copy) {
    if (isJson()) return outJson(await itemJson(ctx, item, { reveal: false }));
    return info(`"${item.title}" is already in ${dest.name}.`);
  }
  if (!vaultCan(dest, "create_items")) throw new CliError(`You can't add items to "${dest.name}" (needs "Create items").`, { exit: EXIT.CONFLICT, code: "forbidden" });
  const source = ctx.vaults.find((v) => v.id === item.vaultId);
  const outNeed = copy ? "copy_and_share_items" : "delete_items";
  if (!vaultCan(source, outNeed)) throw new CliError(`You can't ${copy ? "copy" : "move"} items out of "${source?.name ?? "their vault"}" (needs "${copy ? "Copy and share items" : "Delete items"}").`, { exit: EXIT.CONFLICT, code: "forbidden" });
  ctx.requireOnline();
  const fromKey = ctx.vaultKey(item.vaultId);
  const toKey = ctx.vaultKey(dest.id);
  // attachments are encrypted with the vault key: re-encrypt them for the destination vault
  const uploaded: string[] = [];
  const sections = [];
  for (const s of item.sections) {
    const fields = [];
    for (const f of s.fields) {
      if (!f.file) {
        fields.push(f);
        continue;
      }
      const bytes = await decryptFile(fromKey, await ctx.call((api) => api.downloadFile(f.file!.fileId)), f.file!);
      const enc = await encryptFile(toKey, bytes);
      const up = await ctx.call((api) => api.uploadFile(dest.id, enc));
      uploaded.push(up.id);
      fields.push({ ...f, file: { ...f.file, fileId: up.id } });
    }
    sections.push({ ...s, fields });
  }
  const now = Date.now();
  let saved: Item;
  if (copy) {
    saved = await ctx.putItem({ ...structuredClone(item), sections, id: newId(), vaultId: dest.id, version: 0, history: [], shares: [], createdAt: now, updatedAt: now, createdBy: ctx.user.id, updatedBy: ctx.user.id }, 0);
  } else {
    // same item id, new vault: the server moves it (and keeps its id, so references by id keep working)
    saved = await ctx.putItem({ ...item, sections, vaultId: dest.id, updatedAt: now, updatedBy: ctx.user.id }, item.version);
    for (const f of filesOf(item)) await ctx.call((api) => api.deleteFile(f.fileId)).catch(() => {});
  }
  if (isJson()) return outJson(await itemJson(ctx, saved, { reveal: false }));
  info(`${copy ? "Copied" : "Moved"} "${saved.title}" to ${dest.name}.`);
  out(saved.id);
}

// ───────────────────────────── share ─────────────────────────────

/** Format 2 (retrieval token): /share#{secret}; older links (format 1): /share/{id}#{key}. */
const shareUrl = (server: string, m: Pick<ShareMeta, "id" | "key" | "v">) => (m.v === 2 ? `${server}/share#${m.key}` : `${server}/share/${m.id}#${m.key}`);

export async function itemShareCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookupItem(ctx, inv, inv.args[0]);
  const reveal = !!inv.flags.reveal;
  if (inv.flags.history) {
    const states = new Map<string, { id: string; views: number; revoked: boolean }>();
    if (!ctx.offline) for (const s of await ctx.call((api) => api.myShares()).catch(() => [])) states.set(s.id, s);
    // the link itself only while it can still be opened
    const rows = (item.shares ?? []).map((s) => ({ s, status: shareStatus(s, states.get(s.id)), views: states.get(s.id)?.views ?? null }));
    const link = (r: (typeof rows)[number]) => (reveal && r.status === "active" ? shareUrl(ctx.server, r.s) : null);
    if (isJson())
      return outJson(rows.map((r) => ({ id: r.s.id, status: r.status, createdAt: isoTime(r.s.createdAt), expiresAt: isoTime(r.s.expiresAt), oneTime: r.s.oneTime, emails: r.s.emails, views: r.views, url: link(r) })));
    if (!rows.length) return info(`"${item.title}" hasn't been shared with a link.`);
    out(table(["ID", "STATUS", "CREATED", "EXPIRES", "VIEW ONCE", "VIEWS", "RECIPIENTS", ...(reveal ? ["LINK"] : [])], rows.map((r) => [r.s.id, r.status, fmtTime(r.s.createdAt), r.status === "deleted" ? "" : fmtTime(r.s.expiresAt), r.s.oneTime ? "yes" : "no", String(r.views ?? "?"), r.s.emails.join(", ") || "anyone with the link", ...(reveal ? [link(r) ?? ""] : [])])));
    return;
  }
  if (inv.flags.list) {
    const active = (item.shares ?? []).filter((s) => s.expiresAt > Date.now());
    const views = new Map<string, { views: number; revoked: boolean }>();
    if (!ctx.offline) for (const s of await ctx.call((api) => api.myShares()).catch(() => [])) views.set(s.id, s);
    const rows = active.filter((s) => !views.get(s.id)?.revoked);
    if (isJson())
      return outJson(rows.map((s) => ({ id: s.id, expiresAt: isoTime(s.expiresAt), oneTime: s.oneTime, emails: s.emails, views: views.get(s.id)?.views ?? null, url: reveal ? shareUrl(ctx.server, s) : null })));
    if (!rows.length) return info(`"${item.title}" has no active share links.`);
    out(table(["ID", "EXPIRES", "VIEW ONCE", "VIEWS", "RECIPIENTS", ...(reveal ? ["LINK"] : [])], rows.map((s) => [s.id, relTime(s.expiresAt), s.oneTime ? "yes" : "no", String(views.get(s.id)?.views ?? "?"), s.emails.join(", ") || "anyone with the link", ...(reveal ? [shareUrl(ctx.server, s)] : [])])));
    if (!reveal) info(dim("Add --reveal to show the links."));
    return;
  }
  const revoke = flagStr(inv, "revoke");
  if (revoke) {
    const ids = revoke === "all" ? (item.shares ?? []).filter((s) => s.key && s.expiresAt > Date.now()).map((s) => s.id) : [revoke];
    if (revoke !== "all" && !(item.shares ?? []).some((s) => s.id === revoke)) throw notFoundError(`"${item.title}" has no share link ${revoke}.`);
    for (const id of ids) await ctx.call((api) => api.revokeShare(id)).catch((e) => (e instanceof CliError && e.exitCode === EXIT.NOT_FOUND ? undefined : Promise.reject(e)));
    await ctx.updateItem(item.id, (cur) => ({ ...cur, shares: endShares(cur.shares, ids) }));
    if (isJson()) return outJson({ revoked: ids });
    return info(`Revoked ${ids.length} share link${ids.length === 1 ? "" : "s"} for "${item.title}".`);
  }
  const policies = await currentPolicies(ctx);
  if (policies && !policies.allowItemSharing) throw new CliError("Your administrator has turned off item sharing for this account.", { exit: EXIT.CONFLICT, code: "sharing_off" });
  const maxMs = (policies?.maxShareDays ?? 30) * 864e5;
  const expiresInMs = parseDuration(flagStr(inv, "expires-in") ?? "7d", "h");
  if (expiresInMs > maxMs) throw usageError(`Links can last at most ${formatDuration(maxMs)} in this account.`);
  const emails = flagList(inv, "emails").map((e) => e.toLowerCase());
  for (const e of emails) if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) throw usageError(`"${e}" isn't a valid email address.`);
  const oneTime = !!inv.flags["view-once"];
  // one secret in the link's fragment gives the share id, its retrieval token and the key (see deriveShareSecret)
  const share = await createShareSecret();
  // the snapshot never includes attachments, linked items or passkeys
  const snapshot = {
    title: item.title,
    category: item.category,
    sections: item.sections.map((s) => ({ ...s, fields: s.fields.filter((f) => f.type !== "file" && f.type !== "reference" && f.type !== "passkey") })),
    websites: item.websites,
    notes: item.notes,
  };
  const { id } = share;
  const expiresAt = Date.now() + expiresInMs;
  await ctx.call(async (api) => api.createShare({ id, vaultId: item.vaultId, itemId: item.id, enc: await encryptJSON(share.key, snapshot, `share:${id}`), expiresAt, oneTime, emails, tokenHash: share.tokenHash }));
  const meta: ShareMeta = { id, createdAt: Date.now(), expiresAt, oneTime, key: share.secret, emails, v: 2 };
  await ctx.updateItem(item.id, (cur) => ({ ...cur, shares: addShare(cur.shares, meta) }));
  ctx.used(item, "share");
  const url = shareUrl(ctx.server, meta);
  if (isJson()) return outJson({ id, url, expiresAt: isoTime(expiresAt), oneTime, emails });
  out(url);
  info(dim(`Expires ${fmtTime(expiresAt)}${oneTime ? " · can be viewed once" : ""}${emails.length ? ` · only for ${emails.join(", ")}` : " · anyone with the link"}`));
}

// ───────────────────────────── templates ─────────────────────────────

export async function templateListCmd() {
  if (isJson()) return outJson(CATEGORIES.map((c) => ({ id: c.id, slug: categorySlug(c.id), name: c.name, fields: c.fields.length + c.sections.reduce((n, s) => n + s.fields.length, 0), sections: c.sections.map((s) => s.title) })));
  out(table(["CATEGORY", "NAME", "FIELDS", "SECTIONS"], CATEGORIES.map((c) => [categorySlug(c.id), c.name, String(c.fields.length + c.sections.reduce((n, s) => n + s.fields.length, 0)), c.sections.map((s) => s.title).join(", ")])));
}

export async function templateGetCmd(inv: Invocation) {
  const cat = parseCategory(inv.args[0]);
  const t = templateFor(cat);
  const json = JSON.stringify(t, null, 2) + "\n";
  const file = flagStr(inv, "out-file");
  if (file) {
    if (!writeOutputFile(file, json, { force: !!inv.flags.force, mode: 0o600 })) throw usageError(`"${file}" already exists.`, "Add --force to overwrite it.");
    return info(`Wrote the ${categoryName(cat)} template to ${file}. Fill it in, then: opw item create --template ${file}`);
  }
  process.stdout.write(json);
}

