"use client";
import { OFFLINE_COPY_VERSION, type OfflineCopy } from "@openpassword/core";

/**
 * Offline copies of accounts on this device, in IndexedDB (one record per user id). Only ciphertext goes in —
 * see OfflineCopy in @openpassword/core. Every operation is best-effort: if storage is unavailable (private windows,
 * quota), the app keeps working online and just can't unlock without the server.
 */
const DB_NAME = "opw-offline";
const STORE = "copies";

let dbPromise: Promise<IDBDatabase> | null = null;

function open(): Promise<IDBDatabase> {
  dbPromise ??= new Promise<IDBDatabase>((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE, { keyPath: "userId" });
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

async function run<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T> | void): Promise<T | undefined> {
  const db = await open();
  return new Promise<T | undefined>((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    t.oncomplete = () => resolve(req ? req.result : undefined);
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error);
  });
}

export async function loadCopy(userId: string): Promise<OfflineCopy | null> {
  try {
    const c = await run<OfflineCopy>("readonly", (s) => s.get(userId));
    return c && c.version === OFFLINE_COPY_VERSION ? c : null;
  } catch {
    return null;
  }
}

export async function saveCopy(copy: OfflineCopy): Promise<void> {
  try {
    await run("readwrite", (s) => {
      s.put(copy);
    });
  } catch (e) {
    console.warn("OpenPassword: couldn't save the offline copy", e);
  }
}

export async function deleteCopy(userId: string): Promise<void> {
  try {
    await run("readwrite", (s) => {
      s.delete(userId);
    });
  } catch {
    /* nothing stored */
  }
}

export async function deleteAllCopies(): Promise<void> {
  try {
    await run("readwrite", (s) => {
      s.clear();
    });
  } catch {
    /* nothing stored */
  }
}
