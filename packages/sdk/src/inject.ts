/**
 * Templates: every `{{ opw://… }}` is replaced with the secret it points to (opw inject, opw run, the SDK's
 * secrets.inject). Whitespace inside the braces is optional; references may contain spaces (vault and item
 * names). `$VAR`/`${VAR}` inside a reference come from the environment.
 */
import { REF_SCHEME, expandEnv } from "./refs.ts";

const TEMPLATE = /\{\{\s*(opw:\/\/[^\r\n]*?)\s*\}\}/g;

type Env = Record<string, string | undefined>;
const defaultEnv = (): Env => (typeof process !== "undefined" ? process.env : {});

export function findReferences(text: string): string[] {
  return [...text.matchAll(TEMPLATE)].map((m) => m[1]);
}

/**
 * Replaces each `{{ opw://… }}` with `resolve(reference)`. Each distinct reference is resolved once. Errors are
 * prefixed with the reference (never a secret value).
 */
export async function injectTemplate(text: string, resolve: (ref: string) => Promise<string>, env: Env = defaultEnv()): Promise<{ output: string; secrets: string[] }> {
  const refs = [...new Set(findReferences(text))];
  const values = new Map<string, string>();
  for (const r of refs) {
    try {
      values.set(r, await resolve(expandEnv(r, env)));
    } catch (e) {
      if (e instanceof Error && !e.message.includes(r)) e.message = `${r}: ${e.message}`;
      throw e;
    }
  }
  const output = text.replace(TEMPLATE, (_m, r: string) => values.get(r) ?? "");
  return { output, secrets: [...values.values()] };
}

/** An environment value that is a secret reference: the whole value, or {{ }} templates inside it. */
export function isReferenceValue(v: string): boolean {
  return v.trim().startsWith(REF_SCHEME) || findReferences(v).length > 0;
}

export async function resolveEnvValue(v: string, resolve: (ref: string) => Promise<string>, env: Env = defaultEnv()): Promise<{ value: string; secrets: string[] }> {
  if (v.trim().startsWith(REF_SCHEME)) {
    const value = await resolve(expandEnv(v.trim(), env));
    return { value, secrets: [value] };
  }
  const r = await injectTemplate(v, resolve, env);
  return { value: r.output, secrets: r.secrets };
}
