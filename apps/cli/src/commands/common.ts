/** Helpers shared by the commands. */
import { decryptFile, encryptFile, fileDigest, type Field, type FileRef, type Item } from "@openpassword/core";
import fs from "node:fs";
import path from "node:path";
import type { Invocation } from "../args.ts";
import { CliError, EXIT, usageError } from "../errors.ts";
import { readStdin } from "../files.ts";
import { findItem, findVault, type Data } from "../lookup.ts";
import { open, type Ctx, type GlobalOptions, type OpenOptions } from "../session.ts";

export function globals(inv: Invocation): GlobalOptions {
  return { account: inv.flags.account as string | undefined, offline: !!inv.flags.offline };
}

export const openCtx = (inv: Invocation, o?: OpenOptions) => open(globals(inv), o);

export const flagStr = (inv: Invocation, name: string) => inv.flags[name] as string | undefined;
export const flagList = (inv: Invocation, name: string) => (inv.flags[name] as string[] | undefined) ?? [];
export const flagBool = (inv: Invocation, name: string) => inv.flags[name] as boolean | undefined;

export const MAX_FILE_BYTES = 50 * 1024 * 1024;

const MIME: Record<string, string> = {
  pdf: "application/pdf",
  txt: "text/plain",
  md: "text/markdown",
  csv: "text/csv",
  json: "application/json",
  xml: "application/xml",
  html: "text/html",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  svg: "image/svg+xml",
  heic: "image/heic",
  zip: "application/zip",
  gz: "application/gzip",
  tar: "application/x-tar",
  doc: "application/msword",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  pem: "application/x-pem-file",
  key: "application/octet-stream",
  env: "text/plain",
  yaml: "application/yaml",
  yml: "application/yaml",
};

export const mimeOf = (name: string) => MIME[path.extname(name).slice(1).toLowerCase()] ?? "application/octet-stream";

/** Reads a file to attach ("-" = stdin), checking the 50 MB limit. */
export async function readAttachment(p: string, nameOverride?: string): Promise<{ bytes: Uint8Array<ArrayBuffer>; name: string }> {
  let buf: Buffer;
  if (p === "-") {
    if (!nameOverride) throw usageError("Reading a file from stdin needs --file-name.");
    buf = await readStdin();
  } else {
    let st: fs.Stats;
    try {
      st = fs.statSync(p);
    } catch {
      throw new CliError(`Can't read "${p}": no such file.`, { exit: EXIT.NOT_FOUND, code: "no_file" });
    }
    if (!st.isFile()) throw usageError(`"${p}" isn't a file.`);
    if (st.size > MAX_FILE_BYTES) throw usageError("Files can be up to 50 MB.");
    buf = fs.readFileSync(p);
  }
  if (buf.length > MAX_FILE_BYTES) throw usageError("Files can be up to 50 MB.");
  if (buf.length === 0) throw usageError("The file is empty.");
  const bytes = new Uint8Array(buf.byteLength);
  bytes.set(buf);
  return { bytes, name: nameOverride || path.basename(p) };
}

/** Encrypts a file with the vault key and uploads it. */
export async function uploadAttachment(ctx: Ctx, vaultId: string, p: string, nameOverride?: string): Promise<FileRef> {
  ctx.requireOnline();
  const { bytes, name } = await readAttachment(p, nameOverride);
  const key = ctx.vaultKey(vaultId);
  const enc = await encryptFile(key, bytes);
  const { id } = await ctx.call((api) => api.uploadFile(vaultId, enc));
  return { fileId: id, name, size: bytes.length, mime: mimeOf(name), sha256: await fileDigest(bytes) };
}

/** Downloads and decrypts an attachment (needs the server: files aren't part of the offline copy). */
export async function downloadAttachment(ctx: Ctx, item: Item, field: Field): Promise<Uint8Array> {
  if (!field.file) throw new CliError(`"${field.label}" has no file attached.`, { exit: EXIT.NOT_FOUND, code: "no_file" });
  if (ctx.offline || !ctx.api) throw new CliError("Attachments aren't kept in the offline copy: reading this file needs the server.", { exit: EXIT.OFFLINE, code: "offline" });
  const enc = await ctx.call((api) => api.downloadFile(field.file!.fileId));
  return decryptFile(ctx.vaultKey(item.vaultId), enc, field.file!);
}

/** Item lookup honoring --vault and the archive/trash flags. */
export function lookupItem(ctx: Data, inv: Invocation, q: string, o: { includeTrashed?: boolean } = {}): Item {
  const vq = flagStr(inv, "vault");
  return findItem(ctx, q, { vault: vq ? findVault(ctx, vq) : null, includeArchived: true, includeTrashed: o.includeTrashed });
}

/**
 * The account's policies as they are now: the copy in the context dates from sign-in, and an administrator may
 * have turned exporting or sharing off since. Offline, the saved copy is all there is.
 */
export async function currentPolicies(ctx: Ctx) {
  return ctx.offline ? ctx.policies : (await ctx.call((api) => api.me())).policies;
}
