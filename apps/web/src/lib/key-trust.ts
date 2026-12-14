"use client";

import { KeyTrust, importPublicKey, type KeyChange, type PublicKeyJwk, type UnlockedKeyset, msg } from "@openpassword/core";
import { confirmDialog } from "@/components/ui/modal";
import { t } from "@openpassword/core";

/*
 * Public key verification in the web app (packages/core/src/key-trust.ts): pins live in this browser's localStorage,
 * encrypted with the account key. Everything that wraps a key to someone else's public key goes through
 * `trustedPublicKey`, which stops and asks when that key isn't the one remembered.
 */

/** Who is doing the wrapping. */
export interface Truster {
  userId: string;
  keys: Pick<UnlockedKeyset, "symKey">;
}

const storageKey = (userId: string) => `opw.keypins.${userId}`;
const cache = new WeakMap<CryptoKey, KeyTrust>();
const listeners = new Set<() => void>();

/** Called after a pin changes, so fingerprints on screen catch up. */
export function onPinsChanged(listener: () => void): () => void {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

export function keyTrust({ userId, keys }: Truster): KeyTrust {
  let t_ = cache.get(keys.symKey);
  if (!t_) {
    const storage = {
      read: () => localStorage.getItem(storageKey(userId)),
      write: (v: string) => {
        localStorage.setItem(storageKey(userId), v);
        for (const l of listeners) l();
      },
    };
    cache.set(keys.symKey, (t_ = new KeyTrust(storage, keys.symKey, userId)));
  }
  return t_;
}

const CHANGED_KEY_TEXT = [
  msg("This isn't the key this browser has marked as verified. Keys change after an account recovery or reset, or when a service account token is rotated. They can also change because someone who controls the server is trying to receive what you share. Ask them for their fingerprint some other way (in person or by phone) before continuing. Now: {now}. Before: {before}."),
  msg("This isn't the key this browser saw before. Keys change after an account recovery or reset, or when a service account token is rotated. They can also change because someone who controls the server is trying to receive what you share. Ask them for their fingerprint some other way (in person or by phone) before continuing. Now: {now}. Before: {before}."),
] as const;

const askAboutChange = (c: KeyChange) =>
  confirmDialog({
    title: t("{name}'s public key changed", { name: c.name }),
    message:
      t(CHANGED_KEY_TEXT[c.previous.verified ? 0 : 1], { now: c.fingerprint, before: c.previous.fingerprint }),
      confirmLabel: t("The fingerprint matches, continue"),
    danger: true,
  });

// one question at a time: there's one dialog
let queue: Promise<unknown> = Promise.resolve();

/**
 * The key to wrap to: `subject` from `pinSubject`, `name` as shown to the person. Throws KeyChangedError when the key
 * changed and the person doesn't confirm it.
 */
export function trustedPublicKey(who: Truster, subject: string, name: string, publicKey: PublicKeyJwk): Promise<CryptoKey> {
  const run = queue.then(async () => {
    await keyTrust(who).require(subject, name, publicKey, askAboutChange);
    return importPublicKey(publicKey);
  });
  queue = run.catch(() => {});
  return run;
}
