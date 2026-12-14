/**
 * Trusted-device keys for single sign-on accounts (the extension's side of the web app's device record).
 *
 * The key that wraps the account key on this device is a non-extractable CryptoKey in the extension's IndexedDB:
 * content scripts can't reach it (they can read chrome.storage.local), and it can't be exported. It is deleted on
 * sign-out, when the device is removed, and when another account signs in.
 */
export interface DeviceRecord {
  /** `${serverUrl}\n${userId}` */
  id: string;
  /** this browser is trusted as `deviceId`; `key` opens the account key the server keeps wrapped for it */
  deviceId?: string;
  key?: CryptoKey;
  /** a request waiting for approval */
  pendingId?: string;
}

export const recordId = (serverUrl: string, userId: string) => `${serverUrl}\n${userId}`;

const STORE = "devices";

function run<T>(mode: IDBTransactionMode, op: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("openpassword-sso", 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE, { keyPath: "id" });
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction(STORE, mode);
      const req = op(tx.objectStore(STORE));
      tx.oncomplete = () => (db.close(), resolve(req.result));
      tx.onabort = tx.onerror = () => (db.close(), reject(tx.error));
    };
  });
}

export const getDevice = (id: string) => run<DeviceRecord | undefined>("readonly", (s) => s.get(id) as IDBRequest<DeviceRecord | undefined>);
export const putDevice = (r: DeviceRecord) => run("readwrite", (s) => s.put(r));
export const deleteDevice = (id: string) => run("readwrite", (s) => s.delete(id));
/** Forgets every device key (the extension holds one account at a time). */
export const wipeDevices = () => run("readwrite", (s) => s.clear()).catch((e) => console.error("OpenPassword: couldn't delete the device key", e));
