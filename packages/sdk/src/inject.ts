/**
 * Templates: every `{{ opw://… }}` is replaced with the secret it points to (opw inject, opw run, the SDK's
 * secrets.inject). Whitespace inside the braces is optional; references may contain spaces (vault and item
 * names). `$VAR`/`${VAR}` inside a reference come from the environment.
 */
import { invalid } from "./errors.ts";
import { REF_SCHEME, expandEnv } from "./refs.ts";

const TEMPLATE = /\{\{\s*(opw:\/\/[^\r\n]*?)\s*\}\}/g;

type Env = Record<string, string | undefined>;
const defaultEnv = (): Env => (typeof process !== "undefined" ? process.env : {});

export function findReferences(text: string): string[] {
  return [...text.matchAll(TEMPLATE)].map((m) => m[1]);
}

/** `strict`: what in a value could break out of a quoted string or a line of a config file (null: nothing) */
function unsafeIn(value: string): string | null {
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\u0085\u2028\u2029]/.test(value)) return "a line break or control character";
  const m = /["'`\\$]/.exec(value);
  return m ? `the character ${m[0]}` : null;
}

/**
 * Replaces each `{{ opw://… }}` with `resolve(reference)`. Each distinct reference is resolved once. Errors are
 * prefixed with the reference (never a secret value). `unsafe` lists the references whose value could change what the
 * rest of the file means; `strict` makes that an error.
 */
export async function injectTemplate(text: string, resolve: (ref: string) => Promise<string>, env: Env = defaultEnv(), opts: { strict?: boolean } = {}): Promise<{ output: string; secrets: string[]; unsafe: string[] }> {
  const refs = [...new Set(findReferences(text))];
  const values = new Map<string, string>();
  const unsafe: string[] = [];
  for (const r of refs) {
    try {
      const value = await resolve(expandEnv(r, env));
      const bad = unsafeIn(value);
      if (bad) unsafe.push(r);
      if (bad && opts.strict) throw invalid(`the value has ${bad}, which could change what the rest of the file means`, "Escape it in the template's own format, or leave out --strict.");
      values.set(r, value);
    } catch (e) {
      if (e instanceof Error && !e.message.includes(r)) e.message = `${r}: ${e.message}`;
      throw e;
    }
  }
  const output = text.replace(TEMPLATE, (_m, r: string) => values.get(r) ?? "");
  return { output, secrets: [...values.values()], unsafe };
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
