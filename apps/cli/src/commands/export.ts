/** export — the encrypted OpenPassword export (.opwex), CXF, CSV or JSON */
import { ENCRYPTED_EXTENSION, createEncryptedExport, decryptFile, exportCsv, exportCxf, exportFileRefs, isTemplate, plainJsonExport, vaultCan, type ExportData, type ExportVault, type FileRef, type Item } from "@openpassword/core";
import type { Invocation } from "../args.ts";
import { CliError, EXIT, usageError } from "../errors.ts";
import { parseFileMode, writeOutputFile } from "../files.ts";
import { findVault } from "../lookup.ts";
import { info, isJson, outJson, outRaw, plural, warn } from "../output.ts";
import { ask, confirm, interactive } from "../prompt.ts";
import type { Ctx } from "../session.ts";
import { currentPolicies, flagBool, flagStr, openCtx } from "./common.ts";

export const EXPORT_FORMATS = ["openpassword", "cxf", "csv", "json"];
const MIN_PASSPHRASE = 10;

async function newPassphrase(): Promise<string> {
  const env = process.env.OPENPASSWORD_EXPORT_PASSPHRASE;
  const p = env ?? (await ask("Passphrase for the export: ", { hidden: true, what: "the export passphrase" }));
  if (p.length < MIN_PASSPHRASE) throw usageError(`The passphrase needs at least ${MIN_PASSPHRASE} characters.`);
  if (!env && interactive()) {
    const again = await ask("Passphrase again: ", { hidden: true });
    if (again !== p) throw usageError("The passphrases don't match.");
  }
  return p;
}

async function downloadFiles(ctx: Ctx, items: Item[]): Promise<{ files: Map<string, { ref: FileRef; data: Uint8Array<ArrayBuffer> }>; missing: string[] }> {
  const vaultOf = new Map<string, string>();
  for (const i of items) for (const ref of exportFileRefs([i])) if (!vaultOf.has(ref.fileId)) vaultOf.set(ref.fileId, i.vaultId);
  const files = new Map<string, { ref: FileRef; data: Uint8Array<ArrayBuffer> }>();
  const missing: string[] = [];
  const refs = exportFileRefs(items);
  let n = 0;
  for (const ref of refs) {
    try {
      const enc = await ctx.call((api) => api.downloadFile(ref.fileId));
      files.set(ref.fileId, { ref, data: await decryptFile(ctx.vaultKey(vaultOf.get(ref.fileId)!), enc, ref) });
    } catch (e) {
      if (e instanceof CliError && (e.exitCode === EXIT.OFFLINE || e.exitCode === EXIT.AUTH)) throw e;
      missing.push(ref.name);
    }
    if (process.stderr.isTTY && !isJson()) process.stderr.write(`\rDownloading attachments… ${++n}/${refs.length}`);
  }
  if (process.stderr.isTTY && !isJson() && refs.length) process.stderr.write("\r\x1b[K");
  return { files, missing };
}

export async function exportCmd(inv: Invocation) {
  const format = flagStr(inv, "format") ?? "openpassword";
  const outFile = flagStr(inv, "out-file");
  const ctx = await openCtx(inv);
  const policies = await currentPolicies(ctx);
  if (policies && !policies.allowExport) throw new CliError("Your administrator has turned off exporting data for this account.", { exit: EXIT.CONFLICT, code: "forbidden" });
  const vq = flagStr(inv, "vault");
  const vault = vq ? findVault(ctx, vq) : null;
  if (vault && !vaultCan(vault, "export_items")) throw new CliError(`You can't export from "${vault.name}" (needs "Export items").`, { exit: EXIT.CONFLICT, code: "forbidden" });
  // only vaults where I have the Export items permission
  const allowed = ctx.vaults.filter((v) => vaultCan(v, "export_items") && (!vault || v.id === vault.id));
  const ids = new Set(allowed.map((v) => v.id));
  // other apps have no templates: they would come back as ordinary items
  const templates = format === "openpassword" || format === "json";
  const items = Object.values(ctx.items).filter((i) => !i.trashedAt && ids.has(i.vaultId) && (templates || !isTemplate(i)));
  const vaults: ExportVault[] = allowed.map(({ id, name, description, icon, color, type }) => ({ id, name, description, icon, color, type }));
  const binary = format === "openpassword";
  if (!outFile && process.stdout.isTTY) throw usageError(binary ? "The encrypted export is a binary file: write it with --out-file (or pipe it)." : "Write the export to a file with --out-file (or pipe it).");
  let mode: number;
  try {
    mode = parseFileMode(flagStr(inv, "file-mode"));
  } catch (e) {
    throw usageError((e as Error).message);
  }
  if (!binary) {
    warn("This export isn't encrypted: anyone with the file can read your passwords.");
    if (!flagBool(inv, "yes")) {
      if (!interactive()) throw usageError("Plain exports aren't encrypted.", "Add --yes to confirm, or use --format openpassword for an encrypted export.");
      if (!(await confirm("Export without encryption?"))) throw new CliError("Canceled.", { exit: EXIT.CANCELED, code: "canceled" });
    }
  }

  let data: string | Uint8Array<ArrayBuffer>;
  const notes: { title: string; message: string }[] = [];
  let attachments = 0;
  if (format === "openpassword") {
    const pass = await newPassphrase();
    const { files, missing } = await downloadFiles(ctx, items);
    for (const m of missing) notes.push({ title: m, message: "couldn't be downloaded and isn't in the export" });
    attachments = files.size;
    const all: ExportData = { account: { name: ctx.user.name, email: ctx.user.email }, vaults, items, files };
    if (process.stderr.isTTY && !isJson()) process.stderr.write("Encrypting…");
    data = await createEncryptedExport(all, pass);
    if (process.stderr.isTTY && !isJson()) process.stderr.write("\r\x1b[K");
  } else if (format === "cxf") {
    const { header, warnings } = await exportCxf(items, { account: { id: ctx.user.id, name: ctx.user.name, email: ctx.user.email }, vaults });
    notes.push(...warnings);
    data = JSON.stringify(header, null, 2) + "\n";
  } else if (format === "csv") data = exportCsv(items);
  else data = plainJsonExport({ account: { name: ctx.user.name, email: ctx.user.email }, vaults, items }) + "\n";

  if (outFile) {
    if (!writeOutputFile(outFile, data, { force: !!flagBool(inv, "force"), mode })) throw usageError(`"${outFile}" already exists.`, "Add --force to overwrite it.");
  } else await outRaw(data);
  for (const item of items) ctx.used(item, "export");
  for (const n of notes) warn(`${n.title}: ${n.message}`);
  const name = outFile ?? "stdout";
  if (isJson()) {
    if (outFile) outJson({ format, items: items.length, attachments, path: outFile, notes });
    return;
  }
  info(`Exported ${plural(items.length, "item")}${attachments ? ` and ${plural(attachments, "attachment")}` : ""} to ${name}${binary ? ` (encrypted${outFile && !outFile.endsWith(ENCRYPTED_EXTENSION) ? `; ${ENCRYPTED_EXTENSION} is the usual extension` : ""})` : ""}.`);
}
