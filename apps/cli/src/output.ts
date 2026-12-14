/**
 * Output helpers. Results go to stdout (human-readable by default, JSON with --format json); prompts,
 * progress, warnings and errors go to stderr, so `eval $(opw signin)` and pipes only ever see results.
 */
export type Format = "human" | "json";

const state = { format: "human" as Format, color: false };

export function configureOutput(o: { format: Format; color: boolean }) {
  state.format = o.format;
  state.color = o.color;
}

export const isJson = () => state.format === "json";

/** stdout went away (e.g. `opw item list | head`): stop quietly */
for (const s of [process.stdout, process.stderr]) {
  s.on("error", (e: NodeJS.ErrnoException) => {
    if (e.code === "EPIPE") process.exit(0);
    throw e;
  });
}

export function out(text = "") {
  process.stdout.write(text.endsWith("\n") ? text : text + "\n");
}

/** Raw output (documents, secrets). Resolves once this chunk has been written, so large files aren't cut short. */
export function outRaw(data: string | Uint8Array): Promise<void> {
  return new Promise((resolve, reject) => {
    process.stdout.write(data, (err) => (err ? reject(err) : resolve()));
  });
}

/**
 * Waits until everything written to stdout has left the process. Exiting right after a write callback isn't
 * enough everywhere: in Bun-compiled binaries the callback of an empty write can fire while earlier data is
 * still buffered, which truncated large piped output.
 */
export async function drainStdout(maxMs = 15_000): Promise<void> {
  const deadline = Date.now() + maxMs;
  while ((process.stdout.writableLength ?? 0) > 0 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 5));
  await new Promise<void>((resolve) => process.stdout.write("", () => resolve()));
}

export function outJson(value: unknown) {
  process.stdout.write(JSON.stringify(value, null, 2) + "\n");
}

/** Human status line on stderr (suppressed in JSON mode, where stdout is for data only and stderr for errors). */
export function info(text: string) {
  if (state.format === "json") return;
  process.stderr.write(text + "\n");
}

export function warn(text: string) {
  process.stderr.write(`${paint("yellow", "[WARN]")} ${text}\n`);
}

export function errorLine(text: string, hint?: string) {
  if (state.format === "json") {
    process.stderr.write(JSON.stringify({ error: { message: text, hint } }) + "\n");
    return;
  }
  process.stderr.write(`${paint("red", "[ERROR]")} ${text}\n`);
  if (hint) process.stderr.write(`        ${hint}\n`);
}

const CODES = { bold: [1, 22], dim: [2, 22], red: [31, 39], green: [32, 39], yellow: [33, 39], blue: [34, 39], cyan: [36, 39], gray: [90, 39] } as const;
export type Color = keyof typeof CODES;

export function paint(color: Color, text: string): string {
  if (!state.color) return text;
  const [a, b] = CODES[color];
  return `\x1b[${a}m${text}\x1b[${b}m`;
}

export const bold = (t: string) => paint("bold", t);
export const dim = (t: string) => paint("dim", t);

const ANSI = /\x1b\[[0-9;]*m/g;
const width = (s: string) => [...s.replace(ANSI, "")].length;

/** Aligned columns; the last column isn't padded. */
export function table(headers: string[], rows: string[][]): string {
  const all = [headers, ...rows];
  const widths = headers.map((_, i) => Math.max(...all.map((r) => width(r[i] ?? ""))));
  const line = (r: string[], head = false) =>
    r
      .map((cell, i) => {
        const c = cell ?? "";
        const padded = i === r.length - 1 ? c : c + " ".repeat(widths[i] - width(c));
        return head ? paint("dim", padded) : padded;
      })
      .join("   ")
      .trimEnd();
  return [line(headers, true), ...rows.map((r) => line(r))].join("\n");
}

/** "Label:   value" blocks with aligned values. */
export function details(pairs: [string, string][], indent = ""): string {
  const w = Math.max(0, ...pairs.map(([k]) => width(k))) + 1;
  return pairs.map(([k, v]) => `${indent}${paint("dim", (k + ":").padEnd(w + 1))} ${v}`).join("\n");
}

export function relTime(ms: number | null | undefined, now = Date.now()): string {
  if (!ms) return "never";
  const d = now - ms;
  const abs = Math.abs(d);
  const fmt = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;
  let s: string;
  if (abs < 45_000) return d >= 0 ? "just now" : "in a moment";
  if (abs < 3_600_000) s = fmt(Math.round(abs / 60_000), "minute");
  else if (abs < 86_400_000) s = fmt(Math.round(abs / 3_600_000), "hour");
  else if (abs < 30 * 86_400_000) s = fmt(Math.round(abs / 86_400_000), "day");
  else if (abs < 365 * 86_400_000) s = fmt(Math.round(abs / (30 * 86_400_000)), "month");
  else s = fmt(Math.round(abs / (365 * 86_400_000)), "year");
  return d >= 0 ? `${s} ago` : `in ${s}`;
}

export function isoTime(ms: number | null | undefined): string | null {
  return ms ? new Date(ms).toISOString() : null;
}

export function fmtTime(ms: number | null | undefined): string {
  if (!ms) return "—";
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())} (${relTime(ms)})`;
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function plural(n: number, one: string, many = one + "s") {
  return `${n} ${n === 1 ? one : many}`;
}
