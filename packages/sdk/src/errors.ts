/**
 * Every error the SDK throws on purpose is a OpenPasswordError with a stable `code`:
 *
 *   invalid     bad input: a malformed secret reference, field assignment, recipe or option
 *   not_found   no such vault, item, field or file
 *   ambiguous   a name matches more than one vault or item (use the id)
 *   auth        not signed in, the token was rejected, wrong password or two-factor code, session expired
 *   offline     the server can't be reached (nothing was saved)
 *   forbidden   not allowed: a view-only vault, an account policy
 *   conflict    the item changed elsewhere and the change couldn't be applied again
 *   error       anything else the server refused
 */
export type OpenPasswordErrorCode = "invalid" | "not_found" | "ambiguous" | "auth" | "offline" | "forbidden" | "conflict" | "error";

export class OpenPasswordError extends Error {
  code: OpenPasswordErrorCode;
  /** what to do about it, when there's something useful to say */
  hint?: string;
  /** HTTP status, for errors from the server */
  status?: number;
  /** the server's own error code, when it sent one */
  serverCode?: string;
  constructor(code: OpenPasswordErrorCode, message: string, opts: { hint?: string; status?: number; serverCode?: string; cause?: unknown } = {}) {
    super(message, opts.cause !== undefined ? { cause: opts.cause } : undefined);
    this.name = "OpenPasswordError";
    this.code = code;
    this.hint = opts.hint;
    this.status = opts.status;
    this.serverCode = opts.serverCode;
  }
}

export const invalid = (message: string, hint?: string) => new OpenPasswordError("invalid", message, { hint });
export const notFound = (message: string, hint?: string) => new OpenPasswordError("not_found", message, { hint });
export const ambiguous = (message: string, hint?: string) => new OpenPasswordError("ambiguous", message, { hint });
