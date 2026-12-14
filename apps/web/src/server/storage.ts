import "server-only";
import fs from "node:fs";
import path from "node:path";
import { OWNER_OBJECT, createS3, ownerMarker, s3ConfigFromEnv, type S3Client } from "../../../../scripts/lib/s3.mjs";
import { FILES_DIR } from "./db";
import { HttpError, serverSecret } from "./http";
import { logger } from "./log";
import { msg } from "@openpassword/core";

/**
 * Where attachment blobs (already end-to-end encrypted) are kept: the data directory's files/ folder, or — with
 * ATTACHMENT_STORAGE=s3 — a bucket (scripts/lib/s3.mjs). Objects are named by their file id and never change;
 * rows, links and quotas stay in the database either way.
 */

const FILE_ID = /^[a-z0-9]{10,40}$/;

export const isFileId = (s: unknown): s is string => typeof s === "string" && FILE_ID.test(s);

const g = globalThis as unknown as { __opwStore?: { s3: S3Client | null }; __opwBucketWarned?: boolean };

function s3(): S3Client | null {
  if (!g.__opwStore) {
    const config = s3ConfigFromEnv();
    g.__opwStore = { s3: config && createS3(config) };
  }
  return g.__opwStore.s3;
}

/** Reads the configuration (throws when it's incomplete) and says where attachments go. */
export function describeStorage(): string {
  const store = s3();
  return store ? `s3 (${store.describe()}, prefix "${store.config.prefix}")` : "disk";
}

function unavailable(e: unknown): never {
  logger.error("attachment storage failed", { error: (e as Error).message });
  throw new HttpError(503, "storage_unavailable", msg("Attachment storage isn't reachable right now. Try again in a moment."));
}

const localPath = (id: string) => path.join(FILES_DIR, id);

export async function putBlob(id: string, bytes: Uint8Array): Promise<void> {
  const store = s3();
  if (!store) return fs.writeFileSync(localPath(id), bytes);
  await store.put(id, bytes).catch(unavailable);
}

/** The stored file (streamed from S3), or null when there is none. */
export async function openBlob(id: string): Promise<{ body: BodyInit; size: number } | null> {
  const store = s3();
  if (!store) {
    if (!fs.existsSync(localPath(id))) return null;
    const bytes = fs.readFileSync(localPath(id));
    return { body: bytes, size: bytes.length };
  }
  return store.get(id).catch(unavailable);
}

/**
 * Removes stored files, once their rows are gone. S3 deletions run in the background: one that fails leaves an
 * object without a row, which the hourly sweep removes.
 */
export function removeBlobs(ids: string[]): void {
  const safe = ids.filter(isFileId);
  // With S3 too: copies left in the data directory by a migration must not outlive the attachment.
  for (const id of safe) fs.rmSync(localPath(id), { force: true });
  const store = s3();
  if (!store || !safe.length) return;
  void (async () => {
    for (const id of safe) {
      try {
        await store.delete(id);
      } catch (e) {
        logger.warn("couldn't delete an attachment from storage; the next clean-up retries", { id, error: (e as Error).message });
      }
    }
  })();
}

/**
 * The sweep deletes objects the database doesn't know, so a server that was pointed at another installation's bucket
 * would wipe it. An owner object (derived from server.secret, which backups carry) guards against that.
 */
async function ownsBucket(store: S3Client): Promise<boolean> {
  const mine = ownerMarker(serverSecret());
  const found = await store.get(OWNER_OBJECT);
  if (!found) {
    await store.put(OWNER_OBJECT, Buffer.from(mine));
    return true;
  }
  if ((await new Response(found.body).text()).trim() === mine) return true;
  if (!g.__opwBucketWarned) {
    g.__opwBucketWarned = true;
    logger.warn("this bucket prefix belongs to another OpenPassword installation (different server.secret): leftover objects are not cleaned up", {
      storage: describeStorage(),
      hint: `use a bucket or S3_PREFIX of its own; if this prefix really is this server's, delete the object "${store.config.prefix}${OWNER_OBJECT}"`,
    });
  }
  return false;
}

/** Removes stored files without a database row that are older than `before`. Returns how many. */
export async function sweepBlobs(before: number, known: (id: string) => boolean): Promise<number> {
  let n = 0;
  // the data directory (in S3 mode: whatever a migration left there)
  try {
    for (const name of fs.readdirSync(FILES_DIR)) {
      if (!isFileId(name)) continue;
      const p = localPath(name);
      try {
        if (fs.statSync(p).mtimeMs > before) continue;
      } catch {
        continue;
      }
      if (known(name)) continue;
      fs.rmSync(p, { force: true });
      n++;
    }
  } catch {
    /* no files directory yet */
  }
  const store = s3();
  if (!store || !(await ownsBucket(store))) return n;
  for await (const o of store.list()) {
    if (!isFileId(o.name) || !(o.lastModified < before) || known(o.name)) continue;
    await store.delete(o.name);
    n++;
  }
  return n;
}

/** S3 mode: attachments that are still only in the data directory (not migrated yet). */
export async function unmigratedBlobs(ids: string[]): Promise<number> {
  const store = s3();
  if (!store) return 0;
  const local = ids.filter((id) => isFileId(id) && fs.existsSync(localPath(id)));
  if (!local.length) return 0;
  const remote = new Set<string>();
  for await (const o of store.list()) remote.add(o.name);
  return local.filter((id) => !remote.has(id)).length;
}
