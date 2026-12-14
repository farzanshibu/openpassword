/**
 * The entries behind quick unlock (unlock-keys.json) and the Windows Hello flows over them. No Electron here: the
 * file and the Hello helper are passed in, so it runs in unit tests.
 */
import { HelloError, helloOpen, helloSeal, helloSignature, newInstall, type HelloInstall, type HelloRunner, type HelloSealed } from "./hello.ts";

export interface UnlockEntry {
  origin: string;
  userId: string;
  createdAt: number;
  /** Touch ID (macOS): base64 safeStorage ciphertext of the base64 account key */
  data?: string;
  /** Windows Hello: the account key encrypted under a key derived from a Hello signature */
  hello?: HelloSealed;
}

export interface UnlockFile {
  version: 1;
  entries: UnlockEntry[];
  /** Windows Hello: this installation's credential name and challenge */
  install?: HelloInstall;
}

export interface UnlockStore {
  read(): unknown;
  write(file: UnlockFile): void;
}

export function readUnlockFile(store: UnlockStore): UnlockFile {
  const raw = store.read() as Partial<UnlockFile> | null;
  if (raw?.version !== 1 || !Array.isArray(raw.entries)) return { version: 1, entries: [] };
  const entries = raw.entries.filter((e) => e && typeof e.origin === "string" && typeof e.userId === "string" && (typeof e.data === "string" || typeof e.hello?.data === "string"));
  const i = raw.install;
  return { version: 1, entries, ...(i && typeof i.name === "string" && typeof i.challenge === "string" ? { install: i } : {}) };
}

export const findEntry = (f: UnlockFile, origin: string, userId: string) => f.entries.find((e) => e.origin === origin && e.userId === userId) ?? null;
const without = (f: UnlockFile, origin: string, userId: string) => f.entries.filter((e) => !(e.origin === origin && e.userId === userId));

export const putEntry = (store: UnlockStore, entry: UnlockEntry) => {
  const f = readUnlockFile(store);
  store.write({ ...f, entries: [...without(f, entry.origin, entry.userId), entry] });
};

/** Removes an account's entry; with the last Hello entry, the Hello credential and challenge go too. */
export function removeEntry(store: UnlockStore, origin: string, userId: string, run?: HelloRunner): Promise<unknown> {
  const f = readUnlockFile(store);
  const entries = without(f, origin, userId);
  if (entries.length === f.entries.length) return Promise.resolve();
  const drop = f.install && !entries.some((e) => e.hello) ? f.install : null;
  store.write({ version: 1, entries, ...(drop || !f.install ? {} : { install: f.install }) });
  return drop && run ? run({ op: "delete", name: drop.name }) : Promise.resolve();
}

/** Turns Windows Hello unlock on for an account (prompts). */
export async function helloEnable(store: UnlockStore, run: HelloRunner, origin: string, userId: string, secret: string): Promise<void> {
  const current = readUnlockFile(store);
  // the other accounts' entries depend on the existing credential: reuse it while it still works
  let install = current.entries.some((e) => e.hello) ? current.install : undefined;
  let signature: Buffer | null = null;
  if (install) {
    signature = await helloSignature(run, "sign", install).catch((e) => {
      if (e instanceof HelloError && e.status === "NotFound") return null;
      throw e;
    });
  }
  if (!signature) {
    install = newInstall();
    signature = await helloSignature(run, "enroll", install);
  }
  const hello = helloSeal(signature, origin, userId, secret);
  signature.fill(0);
  const f = readUnlockFile(store);
  // a new credential: entries made with an older one can never open again
  const kept = without(f, origin, userId).filter((e) => !e.hello || f.install?.name === install!.name);
  store.write({ version: 1, entries: [...kept, { origin, userId, createdAt: Date.now(), hello }], install });
}

/** Prompts and returns the account key; null when cancelled. An entry that can't open any more is removed. */
export async function helloUnlock(store: UnlockStore, run: HelloRunner, origin: string, userId: string): Promise<string | null> {
  const f = readUnlockFile(store);
  const e = findEntry(f, origin, userId);
  if (!e?.hello || !f.install) return null;
  let signature: Buffer;
  try {
    signature = await helloSignature(run, "sign", f.install);
  } catch (err) {
    if (err instanceof HelloError && err.status === "NotFound") await removeEntry(store, origin, userId, run);
    return null;
  }
  try {
    return helloOpen(signature, origin, userId, e.hello);
  } catch {
    await removeEntry(store, origin, userId, run);
    return null;
  } finally {
    signature.fill(0);
  }
}
