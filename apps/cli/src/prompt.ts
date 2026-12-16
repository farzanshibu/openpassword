/**
 * Prompts. On a terminal they read from it (hidden input for secrets, nothing echoed); prompts are written
 * to stderr so `eval $(opw signin)` works. When stdin isn't a terminal, each prompt reads the next line of
 * stdin instead, so scripts can pipe answers in:  printf '%s\n' "$PASSWORD" | opw signin --account me
 */
import { canceledError, usageError } from "./errors.ts";

const lines: string[] = [];
let buffered = "";
let ended = false;
let waiting: (() => void) | null = null;
let listening = false;

function listen() {
  if (listening) return;
  listening = true;
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk: string) => {
    buffered += chunk;
    const parts = buffered.split(/\r?\n/);
    buffered = parts.pop() ?? "";
    lines.push(...parts);
    waiting?.();
  });
  process.stdin.on("end", () => {
    ended = true;
    if (buffered) lines.push(buffered);
    buffered = "";
    waiting?.();
  });
}

async function nextPipedLine(what: string): Promise<string> {
  listen();
  for (;;) {
    if (lines.length) {
      const l = lines.shift()!;
      if (!lines.length && !buffered && !ended) process.stdin.pause();
      return l;
    }
    if (ended) throw usageError(`Can't ask for ${what}: stdin isn't a terminal and has no more input.`, "Run the command in a terminal, or pipe each answer on its own line.");
    process.stdin.resume();
    await new Promise<void>((r) => (waiting = r));
    waiting = null;
  }
}

export const interactive = () => !!process.stdin.isTTY;

/**
 * Reads one line from the terminal in raw mode. Visible input is echoed by us (so backspace works); hidden input
 * isn't echoed at all. Raw mode is set before the prompt is shown, so nothing typed early is echoed by the
 * terminal either. (readline isn't used: an interface that was closed can keep echoing keystrokes.)
 */
function readLine(question: string, hidden: boolean): Promise<string> {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    stdin.setRawMode(true);
    stdin.setEncoding("utf8");
    process.stderr.write(question);
    stdin.resume();
    let value = "";
    const done = (err?: Error) => {
      stdin.removeListener("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stderr.write("\n");
      if (err) reject(err);
      else resolve(value);
    };
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") return done();
        if (ch === "\u0003") return done(canceledError()); // Ctrl-C
        if (ch === "\u0004") {
          if (!value) return done(canceledError()); // Ctrl-D on empty input
          continue;
        }
        if (ch === "\u007f" || ch === "\b") {
          if (value && !hidden) process.stderr.write("\b \b");
          value = [...value].slice(0, -1).join("");
        } else if (ch === "\u0015") {
          if (!hidden) process.stderr.write("\b \b".repeat([...value].length));
          value = ""; // Ctrl-U
        } else if (ch === "\u001b") {
          continue; // escape sequences (arrow keys) aren't supported: ignore the ESC
        } else if (ch >= " ") {
          value += ch;
          if (!hidden) process.stderr.write(ch);
        }
      }
    };
    stdin.on("data", onData);
  });
}

export async function ask(question: string, opts: { hidden?: boolean; what?: string } = {}): Promise<string> {
  if (!interactive()) return nextPipedLine(opts.what ?? question.replace(/[:?]\s*$/, "").toLowerCase());
  return readLine(question, !!opts.hidden);
}

export async function askRequired(question: string, opts: { hidden?: boolean; what?: string } = {}): Promise<string> {
  for (let i = 0; i < 3; i++) {
    const a = (await ask(question, opts)).trim();
    if (a) return a;
    if (!interactive()) break;
  }
  throw usageError(`No ${opts.what ?? "answer"} given.`);
}

export async function confirm(question: string, def = false): Promise<boolean> {
  if (!interactive()) return def;
  const a = (await readLine(`${question} ${def ? "[Y/n]" : "[y/N]"} `, false)).trim().toLowerCase();
  return a ? a === "y" || a === "yes" : def;
}
