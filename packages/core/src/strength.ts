import { msg } from "./i18n/index.ts";

export type StrengthLabel = "Terrible" | "Weak" | "Fair" | "Good" | "Very Good" | "Excellent" | "Fantastic";

export interface Strength {
  bits: number;
  label: StrengthLabel;
  /** 0 (terrible) … 6 (fantastic) */
  level: number;
  /** 0–100, for the meter */
  percent: number;
}

const LEVELS: [number, StrengthLabel][] = [
  [28, msg("Terrible")],
  [36, msg("Weak")],
  [60, msg("Fair")],
  [80, msg("Good")],
  [100, msg("Very Good")],
  [128, msg("Excellent")],
  [Infinity, msg("Fantastic")],
];

export function strengthFromBits(bits: number): Strength {
  const level = LEVELS.findIndex(([max]) => bits < max);
  return { bits, label: LEVELS[level][1], level, percent: Math.max(4, Math.min(100, (bits / 128) * 100)) };
}

/**
 * Lightweight estimator used where zxcvbn is too heavy (CLI, extension) and as a sync fallback.
 * Character-pool entropy with penalties for repetition, sequences and very common patterns.
 */
export function estimateBits(pw: string): number {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  const unique = new Set(pw).size;
  let effective = Math.min(pw.length, unique * 1.5 + Math.max(0, pw.length - unique) * 0.3);
  if (/^(?:password|qwerty|letmein|welcome|admin|iloveyou|monkey|dragon|abc123|123456)/i.test(pw)) effective *= 0.3;
  let seq = 0;
  for (let i = 2; i < pw.length; i++) {
    const a = pw.charCodeAt(i - 2), b = pw.charCodeAt(i - 1), c = pw.charCodeAt(i);
    if (b - a === c - b && Math.abs(c - b) === 1) seq++;
  }
  effective = Math.max(1, effective - seq * 0.7);
  return effective * Math.log2(Math.max(pool, 2));
}

export const STRENGTH_COLORS: Record<StrengthLabel, string> = {
  Terrible: "#e5484d",
  Weak: "#f76b15",
  Fair: "#f5c518",
  Good: "#a3d156",
  "Very Good": "#46a758",
  Excellent: "#30a46c",
  Fantastic: "#1f9e60",
};
