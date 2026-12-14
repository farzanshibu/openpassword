/**
 * .env files for `opw run --env-file`:
 *
 *   # comment
 *   KEY=value                  unquoted: trimmed, " #…" starts a comment
 *   export KEY=value           "export " is ignored
 *   KEY="a \"quoted\"\nvalue"  double quotes: \n \r \t \" \\ escapes, may span lines
 *   KEY='literal $value'       single quotes: taken literally, may span lines
 *   KEY=                       empty
 */
import { usageError } from "./errors.ts";

export function parseEnvFile(text: string, name = ".env"): Record<string, string> {
  const out: Record<string, string> = {};
  const src = text.replace(/^﻿/, "").replace(/\r\n?/g, "\n");
  let i = 0;
  let line = 1;
  const fail = (msg: string) => usageError(`${name}:${line}: ${msg}`);
  while (i < src.length) {
    // skip blank lines and comments
    const nl = src.indexOf("\n", i);
    const end = nl === -1 ? src.length : nl;
    const rawLine = src.slice(i, end);
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      i = end + 1;
      line++;
      continue;
    }
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*/.exec(rawLine);
    if (!m) throw fail(`expected KEY=value, got "${trimmed.slice(0, 40)}"`);
    const key = m[1];
    let j = i + m[0].length;
    const q = src[j];
    if (q === '"' || q === "'") {
      j++;
      let value = "";
      for (;;) {
        if (j >= src.length) throw fail(`unterminated ${q === '"' ? "double" : "single"}-quoted value for ${key}`);
        const ch = src[j];
        if (ch === q) {
          j++;
          break;
        }
        if (ch === "\n") line++;
        if (q === '"' && ch === "\\" && j + 1 < src.length) {
          const n = src[j + 1];
          value += n === "n" ? "\n" : n === "r" ? "\r" : n === "t" ? "\t" : n;
          j += 2;
          continue;
        }
        value += ch;
        j++;
      }
      // rest of the line may only hold a comment
      const lineEnd = src.indexOf("\n", j);
      const tail = src.slice(j, lineEnd === -1 ? src.length : lineEnd).trim();
      if (tail && !tail.startsWith("#")) throw fail(`unexpected text after the quoted value of ${key}`);
      out[key] = value;
      i = lineEnd === -1 ? src.length : lineEnd + 1;
      line++;
      continue;
    }
    let value = src.slice(j, end);
    const hash = value.search(/\s#/);
    if (hash !== -1) value = value.slice(0, hash);
    out[key] = value.trim();
    i = end + 1;
    line++;
  }
  return out;
}
