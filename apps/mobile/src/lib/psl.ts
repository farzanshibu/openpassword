/**
 * Public Suffix List matcher (full list: ICANN + private domains such as github.io, wildcard and exception rules),
 * the same algorithm as OpwPsl.kt and OpwShared.swift. Rules come from scripts/gen-psl.mjs (punycode).
 */
import { PSL_RULES } from "./psl-rules";

let rules: Set<string> | null = null;
const set = () => (rules ??= new Set(PSL_RULES.split("\n")));
const isIp = (h: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(":");

/** Number of labels in the public suffix of `host` (the implicit "*" rule makes every TLD a suffix). */
function suffixLabels(labels: string[]): number {
  const r = set();
  const n = labels.length;
  for (let i = 0; i < n; i++) if (r.has("!" + labels.slice(i).join("."))) return n - i - 1;
  let best = 1;
  for (let i = 0; i < n; i++) {
    const rest = labels.slice(i).join(".");
    const wild = i + 1 < n ? "*." + labels.slice(i + 1).join(".") : "*";
    // "+": hosts shared by unrelated customers, such as auth0.com (scripts/gen-psl.mjs)
    if (r.has(rest) || r.has("+" + rest) || (i + 1 < n && (r.has(wild) || r.has("+" + wild)))) best = Math.max(best, n - i);
  }
  return best;
}

const clean = (host: string) => host.trim().toLowerCase().replace(/\.$/, "");

export function publicSuffix(host: string): string {
  const h = clean(host);
  if (!h || isIp(h) || h === "localhost") return h;
  const labels = h.split(".");
  return labels.slice(labels.length - suffixLabels(labels)).join(".");
}

export function isPublicSuffix(host: string): boolean {
  const h = clean(host);
  if (!h || isIp(h) || h === "localhost" || h.endsWith(".localhost")) return false;
  return publicSuffix(h) === h;
}

/** eTLD+1 ("login.example.co.uk" → "example.co.uk"); the host itself for IPs / localhost; null for a bare suffix. */
export function registrableDomain(host: string): string | null {
  const h = clean(host);
  if (!h) return null;
  if (isIp(h) || h === "localhost") return h;
  if (h.endsWith(".localhost")) return "localhost";
  const labels = h.split(".");
  const n = suffixLabels(labels);
  if (labels.length <= n) return null;
  return labels.slice(labels.length - n - 1).join(".");
}
