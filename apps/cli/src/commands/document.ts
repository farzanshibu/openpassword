/** document list|get|create|edit|delete — encrypted files (Document items, and attachments on any item) */
import { allFields, isTemplate, newId, newItem, vaultCan, withHistory, type Field, type Item } from "@openpassword/core";
import type { Invocation } from "../args.ts";
import { CliError, EXIT, notFoundError, usageError } from "../errors.ts";
import { parseFileMode, writeOutputFile } from "../files.ts";
import { defaultVault, findVault } from "../lookup.ts";
import { fmtBytes, info, isJson, isoTime, out, outJson, outRaw, relTime, table } from "../output.ts";
import { itemJson } from "../render.ts";
import { downloadAttachment, flagBool, flagList, flagStr, lookupItem, openCtx, uploadAttachment } from "./common.ts";
import { itemDeleteCmd } from "./item.ts";

const fileFields = (i: Item) => allFields(i).filter((f) => f.type === "file" && f.file);

export async function documentListCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const vq = flagStr(inv, "vault");
  const vault = vq ? findVault(ctx, vq) : null;
  const archived = !!inv.flags["include-archive"];
  const all = !!inv.flags.all;
  const docs = Object.values(ctx.items)
    .filter((i) => !i.trashedAt && !isTemplate(i) && (archived || !i.archivedAt) && (!vault || i.vaultId === vault.id))
    .filter((i) => (all ? fileFields(i).length > 0 : i.category === "DOCUMENT"))
    .sort((a, b) => a.title.localeCompare(b.title));
  const rows = docs.flatMap((i) => (fileFields(i).length ? fileFields(i) : [null]).map((f) => ({ i, f })));
  const vaultName = (id: string) => ctx.vaults.find((v) => v.id === id)?.name ?? id;
  if (isJson())
    return outJson(
      rows.map(({ i, f }) => ({
        id: i.id,
        title: i.title,
        vault: { id: i.vaultId, name: vaultName(i.vaultId) },
        file: f?.file ? { id: f.file.fileId, name: f.file.name, size: f.file.size, mime: f.file.mime, field: f.label } : null,
        updatedAt: isoTime(i.updatedAt),
      })),
    );
  if (!rows.length) return info(all ? "No items with attachments." : "No documents.");
  out(table(["ID", "TITLE", "VAULT", "FILE", "SIZE", "EDITED"], rows.map(({ i, f }) => [i.id, i.title, vaultName(i.vaultId), f?.file?.name ?? "—", f?.file ? fmtBytes(f.file.size) : "", relTime(i.updatedAt)])));
}

function pickFile(item: Item, name: string | undefined): Field {
  const files = fileFields(item);
  if (!files.length) throw notFoundError(`"${item.title}" has no files.`);
  if (name) {
    const n = name.toLowerCase();
    const f = files.find((x) => x.file!.name.toLowerCase() === n || x.label.toLowerCase() === n || x.file!.fileId === name || x.id === name);
    if (!f) throw notFoundError(`"${item.title}" has no file "${name}".`, `Files: ${files.map((x) => x.file!.name).join(", ")}`);
    return f;
  }
  if (files.length > 1) throw new CliError(`"${item.title}" has ${files.length} files.`, { exit: EXIT.USAGE, code: "usage", hint: `Pick one with --file-name: ${files.map((x) => x.file!.name).join(", ")}` });
  return files[0];
}

export async function documentGetCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookupItem(ctx, inv, inv.args[0]);
  const field = pickFile(item, flagStr(inv, "file-name"));
  const bytes = await downloadAttachment(ctx, item, field);
  ctx.used(item, "reveal", "other");
  const file = flagStr(inv, "out-file");
  if (file) {
    let mode: number;
    try {
      mode = parseFileMode(flagStr(inv, "file-mode"));
    } catch (e) {
      throw usageError((e as Error).message);
    }
    if (!writeOutputFile(file, bytes, { force: !!inv.flags.force, mode })) throw usageError(`"${file}" already exists.`, "Add --force to overwrite it.");
    if (isJson()) return outJson({ id: item.id, file: field.file!.name, size: bytes.length, path: file });
    return info(`Saved ${field.file!.name} (${fmtBytes(bytes.length)}) to ${file}.`);
  }
  if (process.stdout.isTTY && !/^text\/|json|xml|yaml|pem/.test(field.file!.mime)) {
    throw usageError(`${field.file!.name} looks like a binary file: write it with --out-file, or pipe the output.`);
  }
  await outRaw(bytes);
}

export async function documentCreateCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const vault = defaultVault(ctx, flagStr(inv, "vault"), "use --vault");
  if (!vaultCan(vault, "create_items")) throw new CliError(`You can't add items to "${vault.name}" (needs "Create items").`, { exit: EXIT.CONFLICT, code: "forbidden" });
  const ref = await uploadAttachment(ctx, vault.id, inv.args[0], flagStr(inv, "file-name"));
  const item = newItem("DOCUMENT", vault.id, ctx.user.id);
  const f = item.sections[0].fields.find((x) => x.type === "file")!;
  f.file = ref;
  f.value = ref.name;
  item.title = flagStr(inv, "title")?.trim() || ref.name;
  item.tags = flagList(inv, "tags");
  item.favorite = flagBool(inv, "favorite") ?? false;
  const saved = await ctx.putItem(item, 0);
  if (isJson()) return outJson(await itemJson(ctx, saved, { reveal: false }));
  info(`Saved ${ref.name} (${fmtBytes(ref.size)}) as "${saved.title}" in ${vault.name}.`);
  out(saved.id);
}

export async function documentEditCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookupItem(ctx, inv, inv.args[0]);
  const files = fileFields(item);
  const name = flagStr(inv, "file-name");
  const target = files.length ? pickFile(item, files.length > 1 ? name : undefined) : null;
  const ref = await uploadAttachment(ctx, item.vaultId, inv.args[1], name ?? (inv.args[1] === "-" ? target?.file?.name : undefined));
  const title = flagStr(inv, "title");
  const saved = await ctx.updateItem(item.id, (cur) => {
    const next = structuredClone(cur);
    let f = target ? allFields(next).find((x) => x.id === target.id) : undefined;
    if (!f) {
      f = { id: newId(), type: "file", label: "document", value: "" };
      next.sections[0].fields.push(f);
    }
    f.file = ref;
    f.value = ref.name;
    if (title?.trim()) next.title = title.trim();
    // the previous file stays: the item's history still points to it
    return withHistory(cur, { ...next, updatedBy: ctx.user.id }, ctx.user.id);
  });
  if (isJson()) return outJson(await itemJson(ctx, saved, { reveal: false }));
  info(`Replaced the file in "${saved.title}" with ${ref.name} (${fmtBytes(ref.size)}).`);
}

export const documentDeleteCmd = itemDeleteCmd;
