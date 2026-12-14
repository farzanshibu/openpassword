import { randomInt } from "./crypto.ts";
import type { GeneratorOptions, WordSeparator } from "./types.ts";
import { WORDLIST } from "./wordlist.ts";

export const DEFAULT_GENERATOR: GeneratorOptions = {
  mode: "random",
  length: 20,
  digits: true,
  symbols: true,
  words: 4,
  separator: "hyphen",
  capitalize: true,
  fullWords: true,
};

const LOWER = "abcdefghijkmnopqrstuvwxyz";
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS = "0123456789";
const SYMBOLS = "!@#$%^&*.-_=+?";

const pick = (s: string | readonly string[]) => s[randomInt(s.length)];

function shuffle<T>(a: T[]): T[] {
  for (let i = a.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

function randomPassword(o: GeneratorOptions): string {
  const len = Math.min(100, Math.max(8, o.length));
  const pools = [LOWER + UPPER];
  if (o.digits) pools.push(DIGITS);
  if (o.symbols) pools.push(SYMBOLS);
  const all = pools.join("");
  // Guarantee at least one of each requested class, at a random position.
  const chars = [pick(LOWER), pick(UPPER)];
  if (o.digits) chars.push(pick(DIGITS));
  if (o.symbols) chars.push(pick(SYMBOLS));
  while (chars.length < len) chars.push(pick(all));
  // Start with a letter so the password is friendlier to type and to forms.
  const out = shuffle(chars);
  const firstLetter = out.findIndex((c) => /[A-Za-z]/.test(c));
  if (firstLetter > 0) [out[0], out[firstLetter]] = [out[firstLetter], out[0]];
  return out.join("");
}

const CONSONANTS = "bcdfghjklmnprstvwxz";
const VOWELS = "aeiouy";

function syllableWord(): string {
  const n = 2 + randomInt(2);
  let w = "";
  for (let i = 0; i < n; i++) w += pick(CONSONANTS) + pick(VOWELS) + (randomInt(3) === 0 ? pick(CONSONANTS) : "");
  return w;
}

function separator(sep: WordSeparator): string {
  switch (sep) {
    case "hyphen":
      return "-";
    case "space":
      return " ";
    case "period":
      return ".";
    case "comma":
      return ",";
    case "underscore":
      return "_";
    case "digits":
      return pick(DIGITS);
    case "digitsSymbols":
      return randomInt(2) ? pick(DIGITS) : pick(SYMBOLS);
  }
}

function memorablePassword(o: GeneratorOptions): string {
  const count = Math.min(15, Math.max(3, o.words));
  const words = Array.from({ length: count }, () => (o.fullWords ? pick(WORDLIST) : syllableWord()));
  if (o.capitalize) {
    // capitalize one random word, like the familiar "correct-Horse-battery" style
    const i = randomInt(words.length);
    words[i] = words[i].toUpperCase();
  }
  let out = words[0];
  for (let i = 1; i < words.length; i++) out += separator(o.separator) + words[i];
  return out;
}

function pin(o: GeneratorOptions): string {
  const len = Math.min(12, Math.max(3, o.length));
  return Array.from({ length: len }, () => pick(DIGITS)).join("");
}

export function generatePassword(o: GeneratorOptions = DEFAULT_GENERATOR): string {
  if (o.mode === "memorable") return memorablePassword(o);
  if (o.mode === "pin") return pin(o);
  return randomPassword(o);
}

/** Theoretical entropy of the recipe in bits (used for the strength label of generated values). */
export function recipeEntropy(o: GeneratorOptions): number {
  if (o.mode === "pin") return Math.min(12, Math.max(3, o.length)) * Math.log2(10);
  if (o.mode === "memorable") {
    const per = o.fullWords ? Math.log2(WORDLIST.length) : 2.5 * Math.log2(CONSONANTS.length * VOWELS.length);
    const sep = o.separator === "digits" ? Math.log2(10) : o.separator === "digitsSymbols" ? Math.log2(24) + 1 : 0;
    return Math.min(15, Math.max(3, o.words)) * per + (Math.max(3, o.words) - 1) * sep + (o.capitalize ? Math.log2(o.words) : 0);
  }
  const pool = LOWER.length + UPPER.length + (o.digits ? DIGITS.length : 0) + (o.symbols ? SYMBOLS.length : 0);
  return Math.min(100, Math.max(8, o.length)) * Math.log2(pool);
}

/** Answers for "Security Questions": unpronounceable-by-design but speakable, e.g. "mental tide flake". */
export function securityAnswer(): string {
  return Array.from({ length: 3 }, () => pick(WORDLIST)).join(" ");
}
