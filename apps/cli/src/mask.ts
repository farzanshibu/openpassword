/**
 * Masks secrets in a child process's output (opw run). Streaming-safe: a secret split across two chunks is
 * still caught, because text that could be the start of a secret is held back until the next chunk shows
 * whether it is one (or a short idle timeout passes). Best effort: secrets shorter than MIN_SECRET_LENGTH
 * aren't masked (they would garble ordinary output), and output is treated as UTF-8 text.
 */
import { StringDecoder } from "node:string_decoder";

export const MASK = "<concealed by OpenPassword>";
export const MIN_SECRET_LENGTH = 3;

export class Masker {
  private secrets: string[];
  private held = "";
  private decoder = new StringDecoder("utf8");
  private timer: NodeJS.Timeout | null = null;
  private write: (s: string) => void;
  private idleMs: number;

  constructor(secrets: string[], write: (s: string) => void, idleMs = 150) {
    const variants = new Set<string>();
    for (const s of secrets) {
      if (s.length < MIN_SECRET_LENGTH) continue;
      variants.add(s);
      // multi-line secrets (keys, certificates) are often printed line by line
      for (const l of s.split(/\r?\n/)) if (l.trim().length >= 8) variants.add(l);
    }
    this.secrets = [...variants].sort((a, b) => b.length - a.length);
    this.write = write;
    this.idleMs = idleMs;
  }

  private mask(s: string): string {
    let out = s;
    for (const sec of this.secrets) if (out.includes(sec)) out = out.split(sec).join(MASK);
    return out;
  }

  /** length of the longest suffix of `s` that is a proper prefix of some secret */
  private pendingTail(s: string): number {
    let best = 0;
    for (const sec of this.secrets) {
      const max = Math.min(sec.length - 1, s.length);
      for (let n = max; n > best; n--) {
        if (s.endsWith(sec.slice(0, n))) {
          best = n;
          break;
        }
      }
    }
    return best;
  }

  push(chunk: Buffer | string) {
    const text = typeof chunk === "string" ? chunk : this.decoder.write(chunk);
    if (!this.secrets.length) {
      if (text) this.write(text);
      return;
    }
    const masked = this.mask(this.held + text);
    const keep = this.pendingTail(masked);
    const emit = masked.slice(0, masked.length - keep);
    this.held = masked.slice(masked.length - keep);
    if (emit) this.write(emit);
    if (this.timer) clearTimeout(this.timer);
    this.timer = this.held ? setTimeout(() => this.flush(false), this.idleMs) : null;
  }

  /** Writes what is held back (end of stream, or nothing more arrived for a while). */
  flush(end = true) {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    const rest = this.held + (end ? this.decoder.end() : "");
    this.held = "";
    if (rest) this.write(this.mask(rest));
  }
}
