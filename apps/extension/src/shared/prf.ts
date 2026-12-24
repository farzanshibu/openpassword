/**
 * The WebAuthn PRF extension as pages use it (WebAuthn L3 §10.1.4): reading a site's `extensions.prf` with the checks
 * a browser makes, and the shape of the results. The computation is in @openpassword/core (passkey.ts). The page
 * script uses this file too, so it imports nothing at run time.
 */
import type { PrfValues } from "@openpassword/core";

export interface PrfOptionsJSON {
  eval?: PrfValues;
  /** sign-in only: by credential id, base64url */
  evalByCredential?: Record<string, PrfValues>;
}

export interface PrfResultJSON {
  enabled?: boolean;
  results?: PrfValues;
}

/** What the page's promise is rejected with: a DOMException of that name, or a TypeError. */
export class PrfError extends Error {
  constructor(name: "NotSupportedError" | "SyntaxError" | "TypeError", message: string) {
    super(message);
    this.name = name;
  }
}

const isBytes = (v: unknown): v is BufferSource => v instanceof ArrayBuffer || ArrayBuffer.isView(v) || Object.prototype.toString.call(v) === "[object ArrayBuffer]";
const isObject = (v: unknown): v is Record<string, unknown> => (typeof v === "object" && v !== null) || typeof v === "function";

function values(v: unknown, toB64: (b: BufferSource) => string): PrfValues {
  if (v !== null && v !== undefined && !isObject(v)) throw new PrfError("TypeError", "The provided value is not of type 'AuthenticationExtensionsPRFValues'.");
  const { first, second } = (v ?? {}) as { first?: unknown; second?: unknown };
  if (!isBytes(first)) throw new PrfError("TypeError", "Failed to read the 'first' property from 'AuthenticationExtensionsPRFValues': it must be an ArrayBuffer or a view of one.");
  if (second !== undefined && !isBytes(second)) throw new PrfError("TypeError", "Failed to read the 'second' property from 'AuthenticationExtensionsPRFValues': it must be an ArrayBuffer or a view of one.");
  return { first: toB64(first), ...(second !== undefined ? { second: toB64(second) } : {}) };
}

/** `extensions.prf` of a request, with its inputs as base64url. `allow`: the ids of a sign-in's allowCredentials; null for a registration. */
export function prfOptions(prf: unknown, allow: string[] | null, toB64: (b: BufferSource) => string): PrfOptionsJSON | undefined {
  if (prf === undefined || prf === null) return undefined;
  if (!isObject(prf)) throw new PrfError("TypeError", "The provided value is not of type 'AuthenticationExtensionsPRFInputs'.");
  const out: PrfOptionsJSON = {};
  if (prf.eval !== undefined) out.eval = values(prf.eval, toB64);
  if (prf.evalByCredential !== undefined) {
    if (!isObject(prf.evalByCredential)) throw new PrfError("TypeError", "'evalByCredential' must be an object.");
    const entries = Object.entries(prf.evalByCredential).map(([id, v]) => [id, values(v, toB64)] as const);
    if (!allow) throw new PrfError("NotSupportedError", "The 'evalByCredential' field cannot be set when creating a credential.");
    if (entries.length && !allow.length) throw new PrfError("NotSupportedError", "The 'evalByCredential' field needs a non-empty allowCredentials list.");
    for (const [id] of entries) {
      const canonical = /^[A-Za-z0-9_-]+$/.test(id) && id.length % 4 !== 1;
      if (!canonical || !allow.includes(id)) throw new PrfError("SyntaxError", "The keys of 'evalByCredential' must be base64url ids from allowCredentials.");
    }
    // no prototype: a site-chosen key like "__proto__" is only a key
    out.evalByCredential = Object.assign(Object.create(null) as Record<string, PrfValues>, Object.fromEntries(entries));
  }
  return out;
}

/** getClientExtensionResults(): the same as the JSON, with the PRF outputs as ArrayBuffers. */
export function extensionResults<T extends { prf?: PrfResultJSON }>(json: T, toBuf: (s: string) => ArrayBuffer): Record<string, unknown> {
  const out = JSON.parse(JSON.stringify(json)) as Record<string, unknown>;
  const r = json.prf?.results;
  if (r) out.prf = { ...json.prf, results: { first: toBuf(r.first), ...(r.second !== undefined ? { second: toBuf(r.second) } : {}) } };
  return out;
}
