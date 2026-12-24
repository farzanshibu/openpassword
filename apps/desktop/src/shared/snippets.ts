/**
 * Text snippets (macOS): what main and the helper that watches for shortcuts (native/macos/Snippets) say to each other,
 * and the text that's typed in the end. The threat model is in README → "Text snippets"; in short, the helper knows the
 * shortcuts but none of the texts, and never tells what was typed: only which shortcut it saw.
 *
 * One JSON object per line:
 *   app    → { op: "set", shortcuts: [";sig"], exclude: ["com.apple.Terminal"] }
 *   helper → { op: "ready" } | { op: "denied" }        (no Accessibility permission: it ends)
 *   helper → { op: "match", id: 1, shortcut: ";sig" }
 *   app    → { op: "type", id: 1, text: "…" } | { op: "cancel", id: 1 }
 */
import { shortcutProblem } from "@openpassword/core/snippets";

/** What the vault page says about a shortcut (apps/web/src/lib/desktop.ts, DesktopSnippet). */
export interface SnippetInfo {
  itemId: string;
  fieldId: string | null;
  shortcut: string;
  title: string;
  label: string;
  vault: string;
  problem?: "shared" | "empty" | "fill-only" | "clash";
}

const PROBLEMS = ["shared", "empty", "fill-only", "clash"] as const;
const text = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");

/** The page's answer, checked: only shortcuts that follow the rules ever reach the helper. */
export function readSnippets(raw: unknown): SnippetInfo[] {
  if (!Array.isArray(raw)) return [];
  return raw.slice(0, 1000).flatMap((r: Partial<SnippetInfo> | null) => {
    if (!r || typeof r.itemId !== "string" || !(r.fieldId === null || typeof r.fieldId === "string") || typeof r.shortcut !== "string") return [];
    const problem = shortcutProblem(r.shortcut) ? "clash" : PROBLEMS.find((p) => p === r.problem);
    return [{ itemId: r.itemId, fieldId: r.fieldId, shortcut: r.shortcut.slice(0, 64), title: text(r.title, 200), label: text(r.label, 200), vault: text(r.vault, 200), ...(problem ? { problem } : {}) }];
  });
}

export type HelperMessage = { op: "ready" } | { op: "denied" } | { op: "match"; id: number; shortcut: string };

export function readHelperLine(line: string): HelperMessage | null {
  try {
    const r = JSON.parse(line) as Record<string, unknown>;
    if (r.op === "ready" || r.op === "denied") return { op: r.op };
    if (r.op === "match" && Number.isSafeInteger(r.id) && typeof r.shortcut === "string") return { op: "match", id: r.id as number, shortcut: r.shortcut };
  } catch {
    /* not one of its messages */
  }
  return null;
}

export const MAX_SNIPPET = 20_000;

/**
 * The text to type: {date}, {time} and {clipboard} filled in, once (what's on the clipboard isn't looked at for more of
 * them), line ends made the same, and no other control characters, which would press keys. A concealed value is typed as
 * it is: a password may well contain "{date}".
 */
export function expandSnippet(raw: string, concealed: boolean, fill: { date: string; time: string; clipboard: string }): string {
  const s = concealed ? raw : raw.replace(/\{(date|time|clipboard)\}/g, (_, k: keyof typeof fill) => fill[k]);
  // eslint-disable-next-line no-control-regex
  return s.replace(/\r\n?|[\u2028\u2029]/g, "\n").replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "").slice(0, MAX_SNIPPET);
}

/** An app the person doesn't want snippets in. */
export interface SnippetApp {
  /** macOS bundle identifier */
  id: string;
  name: string;
}

const BUNDLE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,200}$/;
export const isBundleId = (v: unknown): v is string => typeof v === "string" && BUNDLE.test(v);

export function readSnippetApps(raw: unknown): SnippetApp[] {
  if (!Array.isArray(raw)) return [];
  const out = new Map<string, SnippetApp>();
  for (const a of raw as (Partial<SnippetApp> | null)[]) if (a && isBundleId(a.id)) out.set(a.id, { id: a.id, name: text(a.name, 100) || a.id });
  return [...out.values()].slice(0, 100);
}

/** Never watched: password managers, and the system's own password windows. */
export const ALWAYS_EXCLUDED = [
  "org.openpassword.desktop",
  "com.apple.Passwords",
  "com.apple.keychainaccess",
  "com.apple.loginwindow",
  "com.apple.SecurityAgent",
  "com.apple.LocalAuthentication.UIAgent",
  "com.1password.1password",
  "com.agilebits.onepassword7",
  "com.bitwarden.desktop",
  "com.dashlane.Dashlane",
  "com.lastpass.LastPass",
  "org.keepassxc.keepassxc",
  "me.proton.pass.electron",
];
