/**
 * The action: sign in with the service account token, read environments and opw:// references, mask every secret,
 * then export them to later steps (GITHUB_ENV) and as step outputs (GITHUB_OUTPUT).
 *
 * Order matters. Each secret is registered with ::add-mask:: as soon as it is decrypted, before anything else is
 * printed, and nothing is written unless every value could be loaded and every name is allowed.
 */
import { appendFileSync } from "node:fs";
import { createClient, parseRef, parseServiceToken, OpenPasswordError, type Client } from "../../../packages/sdk/src/index.ts";
import { isReferenceValue, resolveEnvValue } from "../../../packages/sdk/src/inject.ts";
import { blockedName, booleanInput, escapeData, fileEntry, input, logSafe, looksSecret, maskCommand, maskVariants, parseEnvironmentList, type Env, type EnvironmentSpec } from "./github.ts";

/** ?attribute= values that describe a field instead of revealing it: not worth masking ("concealed", "password"). */
const PUBLIC_ATTRIBUTES = new Set(["type", "id", "label", "public-key", "fingerprint"]);

export const RETRY_DELAYS = [5_000, 15_000, 30_000, 30_000];

/** Sign-ins are rate limited per account, and a build matrix starts many at once: wait and try again. */
export async function withRetry<T>(fn: () => Promise<T>, onWait: (seconds: number) => void, delays = RETRY_DELAYS, sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))): Promise<T> {
  for (let i = 0; ; i++) {
    try {
      return await fn();
    } catch (e) {
      if (!(e instanceof OpenPasswordError && e.status === 429) || i >= delays.length) throw e;
      onWait(delays[i] / 1000);
      await sleep(delays[i]);
    }
  }
}

export async function run(env: Env, write: (line: string) => void = (l) => void process.stdout.write(`${l}\n`)): Promise<number> {
  const token = input(env, "service-account-token") || (env.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN ?? "").trim();
  if (token) write(maskCommand(token));
  const scrub = (s: string) => (token ? s.split(token).join("***") : s);
  const log = (s: string) => write(logSafe(scrub(s)));
  const warn = (s: string) => write(`::warning::${escapeData(scrub(s))}`);
  const masked = new Set<string>();
  const mask = (value: string) => {
    for (const v of maskVariants(value)) {
      if (masked.has(v)) continue;
      masked.add(v);
      write(maskCommand(v));
    }
  };
  let client: Client | null = null;
  try {
    const exportEnv = booleanInput(env, "export-env", true);
    const exportOutputs = booleanInput(env, "export-outputs", true);
    const specs = parseEnvironmentList([input(env, "environment"), input(env, "environments")].join("\n"), input(env, "vault") || null);
    const references = booleanInput(env, "resolve-env", true) ? referenceVariables(env) : [];

    if (!token) throw new Error("No service account token: set the service-account-token input. (Workflows started by pull requests from forks don't get secrets.)");
    if (!specs.length && !references.length) throw new Error("Nothing to load: name an environment in the environments input, or set env variables to opw:// references on this step.");
    if (!exportEnv && !exportOutputs) throw new Error("Both export-env and export-outputs are false, so the secrets would go nowhere.");
    const envFile = exportEnv ? required(env, "GITHUB_ENV") : null;
    const outputFile = exportOutputs ? required(env, "GITHUB_OUTPUT") : null;
    // a name the workflow itself chose: fail before signing in
    if (exportEnv) checkNames(references);

    const { url } = parseServiceToken(token);
    if (/^http:\/\//i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])([:/]|$)/i.test(url)) {
      warn("The server address in this service account token is http://, so the connection isn't encrypted. Use https.");
    }
    client = await withRetry(
      () => createClient({ token, cacheTtlMs: 10 * 60_000, deviceName: "GitHub Actions" }),
      (s) => log(`The server is limiting sign-ins; trying again in ${s} s.`),
    );

    const values = new Map<string, string>();
    if (specs.length) await loadEnvironments(client, specs, values, mask, warn);

    for (const name of references) {
      try {
        const { value } = await resolveEnvValue(env[name]!, (ref) => readReference(client!, ref, mask), env);
        // text around {{ }} templates is part of the value: mask the result as a whole too
        if (!env[name]!.trim().startsWith("opw://")) mask(value);
        values.set(name, value);
      } catch (e) {
        if (e instanceof Error) e.message = `${name}: ${e.message}`;
        throw e;
      }
    }

    if (exportEnv) checkNames([...values.keys()]);
    for (const [name, value] of values) if (value.includes("\0")) throw new Error(`${name} contains a NUL byte, which an environment variable can't hold.`);
    const content = [...values].map(([name, value]) => fileEntry(name, value)).join("");
    if (envFile) appendFileSync(envFile, content);
    if (outputFile) appendFileSync(outputFile, content);
    const where = [exportEnv && "environment variables for later steps", exportOutputs && "step outputs"].filter(Boolean).join(" and ");
    log(`Loaded ${values.size} secret${values.size === 1 ? "" : "s"} as ${where}: ${[...values.keys()].join(", ") || "none"}`);
    return 0;
  } catch (e) {
    const hint = e instanceof OpenPasswordError && e.hint ? `\n${e.hint}` : "";
    write(`::error::${escapeData(scrub(`${e instanceof Error ? e.message : String(e)}${hint}`))}`);
    return 1;
  } finally {
    await client?.close().catch(() => {});
  }
}

function required(env: Env, name: string): string {
  const v = env[name];
  if (!v) throw new Error(`${name} isn't set: this action only runs inside GitHub Actions.`);
  return v;
}

/** Environment variables of this step whose value is an opw:// reference or contains {{ opw://… }}. */
export const referenceVariables = (env: Env): string[] =>
  Object.keys(env)
    .filter((k) => !/^(INPUT_|STATE_)/.test(k) && env[k] !== undefined && isReferenceValue(env[k]!))
    .sort();

function checkNames(names: string[]) {
  const bad = names.map((n) => [n, blockedName(n)] as const).filter(([, why]) => why);
  if (bad.length) {
    throw new Error(`Refusing to export ${bad.map(([n, why]) => `${logSafe(n)} (${why})`).join(", ")}. Rename the variable, or set export-env: false and use the step output.`);
  }
}

/** Environments, looked up and permission-checked by the SDK like everywhere else; values are used as stored. */
async function loadEnvironments(client: Client, specs: EnvironmentSpec[], values: Map<string, string>, mask: (v: string) => void, warn: (s: string) => void) {
  for (const spec of specs) {
    const environment = await client.environments.get({ vault: spec.vault ?? undefined, environment: spec.environment });
    for (const v of environment.variables) if (v.secret || looksSecret(v.value)) mask(v.value);
    for (const v of environment.variables) values.set(v.name, v.value);
    if (!environment.variables.length) warn(`The environment "${environment.name}" has no variables.`);
  }
}

async function readReference(client: Client, ref: string, mask: (v: string) => void): Promise<string> {
  const { attribute } = parseRef(ref);
  const raw = await client.secrets.resolveBytes(ref);
  let value: string;
  if (typeof raw === "string") value = raw;
  else {
    try {
      value = new TextDecoder("utf-8", { fatal: true }).decode(raw);
    } catch {
      throw new Error("that file isn't text, so it can't be an environment variable.");
    }
  }
  if (!PUBLIC_ATTRIBUTES.has(attribute)) mask(value);
  return value;
}
