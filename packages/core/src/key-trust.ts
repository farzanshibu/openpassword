/**
 * Public key verification. The server hands out everyone's public keys, so a dishonest one could hand out its own and
 * receive whatever is wrapped to it. Two defences, both on the client:
 *
 *  - a fingerprint of each key, which two people can compare over a channel the server doesn't control, and then mark
 *    as verified;
 *  - pins: the first key seen for a person (group, account recovery) is remembered, and a different one later has to
 *    be confirmed by the person before anything is wrapped to it (trust on first use).
 *
 * Pins are kept on this device, encrypted with the account symmetric key, so the server can't read, change or reset
 * them. They don't sync: each device and browser remembers what it has seen and what was verified there.
 */
import { decryptJSON, encryptJSON, sha256, type EncBlob } from "./crypto.ts";
import { toHex, utf8 } from "./encoding.ts";
import { publicKeyBytes, publicKeyJwkOf, type PublicKeyJwk } from "./kem.ts";
import { t } from "./i18n/index.ts";

/** 128 bits of the key's JWK thumbprint, as 8 groups of 4 hex digits. */
export async function publicKeyFingerprint(publicKey: PublicKeyJwk): Promise<string> {
  const { alg, kty, pub } = publicKeyJwkOf(publicKeyBytes(publicKey));
  const hex = toHex(await sha256(utf8(JSON.stringify({ alg, kty, pub })))).toUpperCase();
  return hex.slice(0, 32).match(/.{4}/g)!.join(" ");
}

export interface KeyPin {
  fingerprint: string;
  /** the person compared the fingerprint and marked it */
  verified: boolean;
  updatedAt: number;
}

export interface KeyStatus {
  /** "new": never seen on this device; "changed": not the key that was remembered */
  state: "new" | "same" | "changed";
  fingerprint: string;
  verified: boolean;
  /** what was remembered, when it changed */
  previous?: KeyPin;
}

/** Where one account's encrypted pins live on this device. */
export interface PinStorage {
  read(): string | null | Promise<string | null>;
  write(value: string): void | Promise<void>;
}

/** Whose key: a person, a group, or the account's recovery key. */
export const pinSubject = {
  user: (id: string) => `user:${id}`,
  group: (id: string) => `group:${id}`,
  recovery: (accountId: string) => `recovery:${accountId}`,
};

/** A changed key that the person didn't accept. */
export class KeyChangedError extends Error {
  constructor(name: string) {
    super(t("The public key of {name} changed, so nothing was shared with it.", { name }));
    this.name = "KeyChangedError";
  }
}

export interface KeyChange {
  name: string;
  fingerprint: string;
  previous: KeyPin;
}

export class KeyTrust {
  #storage: PinStorage;
  #key: CryptoKey;
  #aad: string;
  #queue: Promise<unknown> = Promise.resolve();

  constructor(storage: PinStorage, symKey: CryptoKey, userId: string) {
    this.#storage = storage;
    this.#key = symKey;
    this.#aad = `OPW-KEY-PINS:${userId}`;
  }

  async #load(): Promise<Record<string, KeyPin>> {
    const raw = await this.#storage.read();
    if (!raw) return {};
    try {
      return await decryptJSON<Record<string, KeyPin>>(this.#key, JSON.parse(raw) as EncBlob, this.#aad);
    } catch {
      // another account key (after a reset) or a damaged file: start over
      return {};
    }
  }

  async #status(subject: string, publicKey: PublicKeyJwk, pins: Record<string, KeyPin>): Promise<KeyStatus> {
    const fingerprint = await publicKeyFingerprint(publicKey);
    const pin = pins[subject];
    if (!pin) return { state: "new", fingerprint, verified: false };
    if (pin.fingerprint !== fingerprint) return { state: "changed", fingerprint, verified: false, previous: pin };
    return { state: "same", fingerprint, verified: pin.verified };
  }

  async status(subject: string, publicKey: PublicKeyJwk): Promise<KeyStatus> {
    return this.#status(subject, publicKey, await this.#load());
  }

  /** Remember this key for the subject, replacing whatever was there. */
  set(subject: string, publicKey: PublicKeyJwk, verified: boolean): Promise<void> {
    const run = this.#queue.then(async () => {
      const pins = await this.#load();
      pins[subject] = { fingerprint: await publicKeyFingerprint(publicKey), verified, updatedAt: Date.now() };
      await this.#storage.write(JSON.stringify(await encryptJSON(this.#key, pins, this.#aad)));
    });
    this.#queue = run.catch(() => {});
    return run;
  }

  /**
   * Call before wrapping anything to someone's public key. Remembers a key seen for the first time; for a changed key
   * asks `confirm`, and throws KeyChangedError unless it says yes.
   */
  async require(subject: string, name: string, publicKey: PublicKeyJwk, confirm: (change: KeyChange) => Promise<boolean>): Promise<void> {
    const s = await this.status(subject, publicKey);
    if (s.state === "same") return;
    if (s.state === "changed" && !(await confirm({ name, fingerprint: s.fingerprint, previous: s.previous! }))) throw new KeyChangedError(name);
    await this.set(subject, publicKey, false);
  }
}
