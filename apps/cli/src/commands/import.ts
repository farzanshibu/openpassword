/** import — bring items in from another password manager, a browser, CXF or an OpenPassword export */
import fs from "node:fs";
import path from "node:path";
import {
  CATEGORY_MAP,
  FORMAT_NAMES,
  IMPORTERS,
  ImportError,
  applyImport,
  encryptFile,
  fileDigest,
  findDuplicates,
  importFile,
  importStats,
  isTemplate,
  isEncryptedExport,
  newVaultAttrs,
  newVaultRecord,
  type CategoryId,
  type ImportFormatId,
  type ImportPlan,
  type ImportResult,
  type ImportSink,
  type VaultTarget,
  vaultCan,
} from "@openpassword/core";
import type { Invocation } from "../args.ts";
import { CliError, EXIT, usageError } from "../errors.ts";
import { defaultVault } from "../lookup.ts";
import { info, isJson, out, outJson, plural, table, warn } from "../output.ts";
import { ask, confirm, interactive } from "../prompt.ts";
import type { Ctx } from "../session.ts";
import { flagBool, flagStr, openCtx } from "./common.ts";
import { trustedRecoveryKey } from "../keytrust.ts";

export const IMPORT_FORMATS = ["auto", ...(Object.keys(IMPORTERS) as ImportFormatId[])];
const MAX_IMPORT_BYTES = 1024 * 1024 * 1024;

function readImportFile(p: string): { name: string; bytes: Uint8Array<ArrayBuffer> } {
  let st: fs.Stats;
  try {
    st = fs.statSync(p);
  } catch {
    throw new CliError(`Can't read "${p}": no such file.`, { exit: EXIT.NOT_FOUND, code: "no_file" });
  }
  if (!st.isFile()) throw usageError(`"${p}" isn't a file.`);
  if (st.size > MAX_IMPORT_BYTES) throw usageError("The file is too large to import (over 1 GB).");
  const buf = fs.readFileSync(p);
  const bytes = new Uint8Array(buf.byteLength);
  bytes.set(buf);
  return { name: path.basename(p), bytes };
}

async function passphrase(): Promise<string> {
  const env = process.env.OPENPASSWORD_EXPORT_PASSPHRASE;
  if (env) return env;
  const p = await ask("Export passphrase: ", { hidden: true, what: "the export passphrase" });
  if (!p) throw usageError("No passphrase given.");
  return p;
}

/** Saves through the session: vaults and files encrypted with the vault keys, items with putItem. */
export function ctxSink(ctx: Ctx, inv: Invocation): ImportSink {
  return {
    async createVault(attrs) {
      ctx.requireOnline();
      const rp = await trustedRecoveryKey(ctx, inv);
      const { key, record } = await newVaultRecord(attrs, "shared", ctx.keys.publicKey, rp);
      await ctx.call((api) => api.createVault(record));
      ctx.ring.vaultKeys.set(record.id, key);
      return record.id;
    },
    async uploadFile(vaultId, f) {
      if (f.data.length > 50 * 1024 * 1024) throw new Error("files can be up to 50 MB");
      const enc = await encryptFile(ctx.vaultKey(vaultId), f.data);
      const { id } = await ctx.call((api) => api.uploadFile(vaultId, enc));
      return { fileId: id, name: f.name, size: f.data.length, mime: f.mime, sha256: await fileDigest(f.data) };
    },
    async saveItem(item) {
      await ctx.putItem(item, 0, { import: true });
    },
  };
}

const catSummary = (by: Partial<Record<CategoryId, number>>) =>
  (Object.entries(by) as [CategoryId, number][])
    .sort((a, b) => b[1] - a[1])
    .map(([c, n]) => `${n} ${n === 1 ? CATEGORY_MAP[c].name : CATEGORY_MAP[c].plural}`)
    .join(", ");

export async function importCmd(inv: Invocation) {
  const file = readImportFile(inv.args[0]);
  const format = (flagStr(inv, "format") ?? "auto") as ImportFormatId | "auto";
  const dryRun = !!flagBool(inv, "dry-run");
  const ctx = await openCtx(inv);
  if (!dryRun) ctx.requireOnline();

  let result: ImportResult;
  const pass = isEncryptedExport(file.bytes) ? await passphrase() : undefined;
  try {
    result = await importFile(file, { format, passphrase: pass, userId: ctx.user.id });
  } catch (e) {
    if (e instanceof ImportError) throw new CliError(e.message, { exit: e.code === "passphrase" ? EXIT.AUTH : EXIT.ERROR, code: `import_${e.code}`, hint: e.code === "format" && format === "auto" ? `Name the format with --format (${IMPORT_FORMATS.slice(1).join(", ")}).` : undefined });
    throw e;
  }

  const target = defaultVault(ctx, flagStr(inv, "vault"), "use --vault");
  if (!vaultCan(target, "import_items")) throw new CliError(`You can't import into "${target.name}" (needs "Import items").`, { exit: EXIT.CONFLICT, code: "forbidden" });
  const recreate = !!flagBool(inv, "create-vaults") && result.vaults.length > 0;
  const dupes = flagBool(inv, "include-duplicates") ? new Map<number, string>() : findDuplicates(result, Object.values(ctx.items).filter((i) => !isTemplate(i)));
  const skip = new Set(dupes.keys());
  const stats = importStats(result, skip);
  const plan: ImportPlan = { vaults: { "": target.id }, skip };
  const creating: string[] = [];
  result.vaults.forEach((v, i) => {
    let t: VaultTarget = target.id;
    if (recreate && !v.personal) {
      const existing = ctx.vaults.find((x) => x.name.toLowerCase() === v.name.toLowerCase() && vaultCan(x, "import_items"));
      if (existing) t = existing.id;
      else if (result.items.some((x, idx) => x.vault === v.key && !skip.has(idx))) {
        t = { create: newVaultAttrs(v.name, v.description, i) };
        creating.push(v.name);
      }
    }
    plan.vaults[v.key] = t;
  });

  const preview = {
    file: file.name,
    format: result.format,
    formatName: result.formatName,
    items: stats.total,
    byCategory: stats.byCategory,
    attachments: stats.files,
    duplicates: dupes.size,
    vault: { id: target.id, name: target.name },
    sourceVaults: result.vaults.map((v) => ({ name: v.name, into: typeof plan.vaults[v.key] === "string" ? (ctx.vaults.find((x) => x.id === plan.vaults[v.key])?.name ?? target.name) : `${v.name} (new)` })),
    skipped: result.skipped,
    warnings: result.warnings,
  };

  if (dryRun) {
    if (isJson()) return outJson({ dryRun: true, ...preview });
    info(`${file.name}: ${FORMAT_NAMES[result.format]} — ${plural(stats.total, "item")} to import${dupes.size ? ` (${plural(dupes.size, "duplicate")} skipped)` : ""}.`);
    if (stats.total) out(table(["CATEGORY", "ITEMS"], (Object.entries(stats.byCategory) as [CategoryId, number][]).map(([c, n]) => [CATEGORY_MAP[c].plural, String(n)])));
    if (result.vaults.length) info(`Vaults: ${preview.sourceVaults.map((v) => `${v.name} → ${v.into}`).join(", ")}`);
    for (const s of result.skipped) info(`Not imported: ${s.title} — ${s.message}`);
    for (const w of result.warnings) info(`Note: ${w.title} — ${w.message}`);
    info("Dry run: nothing was saved.");
    return;
  }

  if (!stats.total) {
    if (isJson()) return outJson({ imported: 0, ...preview });
    return info(dupes.size ? `Nothing to import: all ${plural(dupes.size, "item")} are already in your vaults.` : "Nothing to import.");
  }
  if (creating.length && !flagBool(inv, "yes")) {
    if (!interactive()) throw usageError(`This import creates ${plural(creating.length, "vault")} (${creating.join(", ")}).`, "Add --yes to confirm.");
    if (!(await confirm(`Create ${plural(creating.length, "new vault")}: ${creating.join(", ")}?`))) throw new CliError("Canceled.", { exit: EXIT.CANCELED, code: "canceled" });
  }

  const tty = !!process.stderr.isTTY && !isJson();
  const summary = await applyImport(result, plan, ctxSink(ctx, inv), (p) => {
    if (tty && (p.done % 10 === 0 || p.done === p.total)) process.stderr.write(`\rImporting… ${p.done}/${p.total}`);
  });
  if (tty) process.stderr.write("\r\x1b[K");
  if (summary.vaultsCreated.length) {
    await ctx.sync(false);
    await ctx.decrypt();
  }
  if (isJson()) return outJson({ ...preview, imported: summary.imported, byCategory: summary.byCategory, attachments: summary.files, vaultsCreated: summary.vaultsCreated, failed: summary.failed });
  info(`Imported ${plural(summary.imported, "item")} from ${file.name} (${catSummary(summary.byCategory)})${summary.files ? `, ${plural(summary.files, "attachment")}` : ""}.`);
  if (dupes.size) info(`${plural(dupes.size, "duplicate")} skipped (use --include-duplicates to import them anyway).`);
  if (summary.vaultsCreated.length) info(`Created ${plural(summary.vaultsCreated.length, "vault")}: ${summary.vaultsCreated.map((v) => v.name).join(", ")}.`);
  for (const s of result.skipped) warn(`Not imported: ${s.title} — ${s.message}`);
  for (const w of result.warnings) info(`Note: ${w.title} — ${w.message}`);
  for (const f of summary.failed) warn(`${f.title}: ${f.message}`);
  if (result.format !== "openpassword-encrypted") info(`${file.name} isn't encrypted: delete it now that your items are in OpenPassword.`);
  if (summary.failed.length) return EXIT.ERROR;
}
