"use client";
import { estimateBits, strengthFromBits, type Strength } from "@openpassword/core";

type Zxcvbn = (pw: string) => { guessesLog10: number; sequence: { pattern: string }[] };
let zx: Zxcvbn | null = null;
let loading: Promise<void> | null = null;
const listeners = new Set<() => void>();
const cache = new Map<string, Strength>();

/** Loads zxcvbn (≈1 MB of dictionaries) on first use; falls back to a fast estimator until ready. */
export function loadZxcvbn(): Promise<void> {
  loading ??= (async () => {
    const [{ ZxcvbnFactory }, common, en] = await Promise.all([
      import("@zxcvbn-ts/core"),
      import("@zxcvbn-ts/language-common"),
      import("@zxcvbn-ts/language-en"),
    ]);
    const factory = new ZxcvbnFactory({
      graphs: common.adjacencyGraphs,
      dictionary: { ...common.dictionary, ...en.dictionary },
      translations: en.translations,
    });
    zx = (pw) => factory.check(pw);
    cache.clear();
    listeners.forEach((l) => l());
  })();
  return loading;
}

export function onStrengthReady(cb: () => void) {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

export function strengthOf(pw: string): Strength {
  const hit = cache.get(pw);
  if (hit) return hit;
  let bits: number;
  if (zx && pw.length <= 100) {
    const r = zx(pw);
    bits = r.guessesLog10 * Math.log2(10);
    // zxcvbn caps brute-force estimates; for strings with no dictionary/pattern matches
    // (i.e. generated passwords) the character-pool entropy is the better estimate.
    if (r.sequence.every((m) => m.pattern === "bruteforce")) bits = Math.max(bits, estimateBits(pw));
  } else bits = estimateBits(pw);
  const s = strengthFromBits(bits);
  if (cache.size > 2000) cache.clear();
  cache.set(pw, s);
  return s;
}
