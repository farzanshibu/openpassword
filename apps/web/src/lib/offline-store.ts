"use client";
import { OFFLINE_COPY_VERSION, OUTBOX_VERSION, type OfflineCopy, type Outbox, type OutboxEntry } from "@openpassword/core";

/**
 * What this device keeps for its accounts, in IndexedDB (one record per user id, in two stores):
 *  - `copies`: offline copies — only ciphertext, see OfflineCopy in @openpassword/core;
 *  - `outbox`: changes made offline that the server doesn't have yet — items encrypted with their vault keys, see
 *    Outbox in @openpassword/core.
 * Reading and deleting are best-effort: if storage is unavailable (private windows, quota), the app keeps working
 * online and just can't unlock without the server. Queueing a change is not: it fails loudly, so a change is never
 * shown as saved when it isn't kept anywhere.
 */
const DB_NAME = "opw-offline";
const STORE = "copies";
const OUTBOX = "outbox";
type StoreName = typeof STORE | typeof OUTBOX;

let dbPromise: Promise<IDBDatabase> | null = null;

function open(): Promise<IDBDatabase> {
  dbPromise ??= new Promise<IDBDatabase>((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 2);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: "userId" });
      if (!db.objectStoreNames.contains(OUTBOX)) db.createObjectStore(OUTBOX, { keyPath: "userId" });
    };
    req.onsuccess = () => {
      const db = req.result;
      db.onversionchange = () => {
        db.close();
        dbPromise = null;
      };
      resolve(db);
    };
    req.onerror = () => {
      dbPromise = null;
      reject(req.error);
    };
  });
  return dbPromise;
}

async function run<T>(store: StoreName, mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T> | void): Promise<T | undefined> {
  const db = await open();
  return new Promise<T | undefined>((resolve, reject) => {
    const t = db.transaction(store, mode);
    const req = fn(t.objectStore(store));
    t.oncomplete = () => resolve(req ? req.result : undefined);
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error);
  });
}

export async function loadCopy(userId: string): Promise<OfflineCopy | null> {
  try {
    const c = await run<OfflineCopy>(STORE, "readonly", (s) => s.get(userId));
    return c && c.version === OFFLINE_COPY_VERSION ? c : null;
  } catch {
    return null;
  }
}

export async function saveCopy(copy: OfflineCopy): Promise<void> {
  try {
    await run(STORE, "readwrite", (s) => {
      s.put(copy);
    });
  } catch (e) {
    console.warn("OpenPassword: couldn't save the offline copy", e);
  }
}

export async function deleteCopy(userId: string): Promise<void> {
  try {
    await run(STORE, "readwrite", (s) => {
      s.delete(userId);
    });
  } catch {
    /* nothing stored */
  }
}

/** Deletes every offline copy on this device. Changes waiting to sync stay until they're sent (or the account is signed out). */
export async function deleteAllCopies(): Promise<void> {
  try {
    await run(STORE, "readwrite", (s) => {
      s.clear();
    });
  } catch {
    /* nothing stored */
  }
}

// ───────────────────────────── changes waiting to sync ─────────────────────────────

/** The account's queued changes, oldest first ([] when there are none or storage is unavailable). */
export async function loadOutbox(userId: string): Promise<OutboxEntry[]> {
  try {
    const o = await run<Outbox>(OUTBOX, "readonly", (s) => s.get(userId));
    return o && o.version === OUTBOX_VERSION && Array.isArray(o.entries) ? o.entries : [];
  } catch {
    return [];
  }
}

/**
 * Changes the account's queue in one transaction (so two tabs can't overwrite each other's changes): `fn` gets the
 * stored entries and returns the new ones. Throws when storage is unavailable.
 */
export async function updateOutbox(userId: string, fn: (entries: OutboxEntry[]) => OutboxEntry[]): Promise<OutboxEntry[]> {
  const db = await open();
  return new Promise<OutboxEntry[]>((resolve, reject) => {
    const t = db.transaction(OUTBOX, "readwrite");
    const s = t.objectStore(OUTBOX);
    let next: OutboxEntry[] = [];
    const req = s.get(userId);
    req.onsuccess = () => {
      const o = req.result as Outbox | undefined;
      try {
        next = fn(o && o.version === OUTBOX_VERSION && Array.isArray(o.entries) ? o.entries : []);
      } catch (e) {
        t.abort();
        reject(e);
        return;
      }
      if (next.length) s.put({ version: OUTBOX_VERSION, userId, entries: next } satisfies Outbox);
      else s.delete(userId);
    };
    t.oncomplete = () => resolve(next);
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error ?? new Error("aborted"));
  });
}

export async function deleteOutbox(userId: string): Promise<void> {
  try {
    await run(OUTBOX, "readwrite", (s) => {
      s.delete(userId);
    });
  } catch {
    /* nothing stored */
  }
}
