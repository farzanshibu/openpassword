import { OpenPasswordError } from "@openpassword/sdk/errors";

/** Exit codes. Documented in README.md; scripts can rely on them. */
export const EXIT = {
  OK: 0,
  /** anything else that went wrong */
  ERROR: 1,
  /** bad command line: unknown command or flag, missing argument, invalid value */
  USAGE: 2,
  /** not signed in, session expired or ended, wrong password or two-factor code */
  AUTH: 3,
  /** the vault, item, field or file doesn't exist (or is ambiguous) */
  NOT_FOUND: 4,
  /** the server can't be reached and the command needs it (all changes, or reads without an offline copy) */
  OFFLINE: 5,
  /** the item changed on another device while saving, or permission denied by the server */
  CONFLICT: 6,
  /** interrupted (Ctrl-C at a prompt) */
  CANCELED: 130,
} as const;

export class CliError extends Error {
  exitCode: number;
  code: string;
  hint?: string;
  constructor(message: string, opts: { exit?: number; code?: string; hint?: string } = {}) {
    super(message);
    this.exitCode = opts.exit ?? EXIT.ERROR;
    this.code = opts.code ?? "error";
    this.hint = opts.hint;
  }
}

export const usageError = (message: string, hint?: string) => new CliError(message, { exit: EXIT.USAGE, code: "usage", hint });
export const notFoundError = (message: string, hint?: string) => new CliError(message, { exit: EXIT.NOT_FOUND, code: "not_found", hint });
export const authError = (message: string, hint?: string, code = "auth") => new CliError(message, { exit: EXIT.AUTH, code, hint });
export const offlineError = (message: string, hint?: string) => new CliError(message, { exit: EXIT.OFFLINE, code: "offline", hint });
export const canceledError = () => new CliError("Canceled.", { exit: EXIT.CANCELED, code: "canceled" });

const EXIT_FOR: Record<OpenPasswordError["code"], number> = {
  invalid: EXIT.USAGE,
  not_found: EXIT.NOT_FOUND,
  ambiguous: EXIT.NOT_FOUND,
  auth: EXIT.AUTH,
  offline: EXIT.OFFLINE,
  forbidden: EXIT.CONFLICT,
  conflict: EXIT.CONFLICT,
  error: EXIT.ERROR,
};

/** SDK errors (shared logic: references, lookups, assignments…) as CLI errors with the matching exit code. */
export function toCliError(e: unknown): CliError | null {
  if (e instanceof CliError) return e;
  if (!(e instanceof OpenPasswordError)) return null;
  const code = e.code === "invalid" ? "usage" : e.code === "ambiguous" || e.code === "not_found" ? e.code : (e.serverCode ?? e.code);
  const c = new CliError(e.message, { exit: EXIT_FOR[e.code], code, hint: e.hint });
  c.stack = e.stack;
  return c;
}
