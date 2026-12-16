/**
 * The small, fast models the password changer can ask when its rules don't know the next step: Google Gemini,
 * Anthropic Claude, or any OpenAI-compatible endpoint (Ollama, llama.cpp, LM Studio, vLLM…), all over fetch, and a
 * fake one for tests. What they receive is built in prompt.ts from a sanitized outline (outline.ts) and checked by
 * assertNoSecrets right before it is sent; their answer is parsed and validated in actions.ts.
 *
 *   --model gemini                      GEMINI_API_KEY (or GOOGLE_API_KEY)
 *   --model gemini:gemini-3.8-flash
 *   --model anthropic                   ANTHROPIC_API_KEY (alias: claude)
 *   --model openai:llama3.2 --model-url http://127.0.0.1:11434/v1      OPENAI_API_KEY if the endpoint needs one
 */
import { isLoopback } from "../mcp/signin/policy.ts";

export type ProviderName = "gemini" | "anthropic" | "openai";

/** Defaults: fast, inexpensive models. Change them with --model provider:model. */
export const DEFAULT_MODELS: Record<ProviderName, string | null> = {
  gemini: "gemini-3.5-flash-lite",
  anthropic: "claude-haiku-5-5",
  // a local endpoint serves whatever was pulled: the model must be named
  openai: null,
};

export const DEFAULT_OPENAI_URL = "http://127.0.0.1:11434/v1";

/** Where each provider's key comes from (the first that is set). */
export const KEY_VARIABLES: Record<ProviderName, string[]> = {
  gemini: ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
  anthropic: ["ANTHROPIC_API_KEY"],
  openai: ["OPENAI_API_KEY"],
};

export interface ModelSpec {
  provider: ProviderName;
  model: string;
  /** openai: the endpoint's base URL (…/v1) */
  baseUrl?: string;
}

export interface Prompt {
  system: string;
  user: string;
}

export interface ModelProvider {
  /** "provider:model", for messages */
  readonly label: string;
  /** the model's answer as text */
  ask(prompt: Prompt, signal: AbortSignal): Promise<string>;
}

const ALIASES: Record<string, ProviderName> = { gemini: "gemini", google: "gemini", anthropic: "anthropic", claude: "anthropic", openai: "openai", ollama: "openai", local: "openai" };

/** "provider[:model]" as given to --model; `baseUrl` for OpenAI-compatible endpoints. */
export function parseModelSpec(raw: string, baseUrl?: string): ModelSpec {
  const s = raw.trim();
  const colon = s.indexOf(":");
  const name = (colon === -1 ? s : s.slice(0, colon)).toLowerCase();
  const provider = ALIASES[name];
  if (!provider) throw new Error(`"${s.slice(0, 80)}" isn't a model: use gemini[:model], anthropic[:model] or openai:<model> (any OpenAI-compatible endpoint, with --model-url).`);
  const model = colon === -1 ? DEFAULT_MODELS[provider] : s.slice(colon + 1).trim();
  if (!model) throw new Error(`Name the model to use at the OpenAI-compatible endpoint, e.g. --model openai:llama3.2.`);
  if (!/^[\w.\-:/@]{1,120}$/.test(model)) throw new Error(`"${model.slice(0, 80)}" isn't a model name.`);
  if (provider !== "openai") {
    if (baseUrl) throw new Error("--model-url is for OpenAI-compatible endpoints (--model openai:<model>).");
    return { provider, model };
  }
  return { provider, model, baseUrl: checkBaseUrl(baseUrl ?? DEFAULT_OPENAI_URL) };
}

/** An OpenAI-compatible base URL: https anywhere, plain http only on this machine (page outlines travel over it). */
export function checkBaseUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new Error(`"${raw.slice(0, 120)}" isn't a URL.`);
  }
  if (u.username || u.password) throw new Error("The model URL can't contain a user name or password: use OPENAI_API_KEY.");
  if (u.protocol !== "https:" && !(u.protocol === "http:" && isLoopback(u.hostname))) throw new Error(`The model URL ${u.host} must use https (plain http only on this machine).`);
  return u.href.replace(/\/+$/, "");
}

export interface HttpRequest {
  url: string;
  headers: Record<string, string>;
  body: string;
}

/** The HTTP request for one question: pure, so tests can check exactly what would be sent. */
export function buildRequest(spec: ModelSpec, prompt: Prompt, key: string | null): HttpRequest {
  const json = { "content-type": "application/json" };
  switch (spec.provider) {
    case "gemini":
      return {
        url: `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(spec.model)}:generateContent`,
        // the key in a header, never in the URL (which ends up in logs)
        headers: { ...json, "x-goog-api-key": key ?? "" },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: prompt.system }] },
          contents: [{ role: "user", parts: [{ text: prompt.user }] }],
          generationConfig: { responseMimeType: "application/json", maxOutputTokens: 2048 },
        }),
      };
    case "anthropic":
      return {
        url: "https://api.anthropic.com/v1/messages",
        headers: { ...json, "x-api-key": key ?? "", "anthropic-version": "2023-06-01" },
        body: JSON.stringify({ model: spec.model, max_tokens: 1024, system: prompt.system, messages: [{ role: "user", content: prompt.user }] }),
      };
    case "openai":
      return {
        url: `${spec.baseUrl ?? DEFAULT_OPENAI_URL}/chat/completions`,
        headers: { ...json, ...(key ? { authorization: `Bearer ${key}` } : {}) },
        body: JSON.stringify({
          model: spec.model,
          messages: [
            { role: "system", content: prompt.system },
            { role: "user", content: prompt.user },
          ],
          stream: false,
        }),
      };
  }
}

/** A value inside parsed JSON, by path (no `any`). */
function at(v: unknown, ...path: (string | number)[]): unknown {
  let cur = v;
  for (const k of path) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string | number, unknown>)[k];
  }
  return cur;
}
const texts = (parts: unknown, keep: (p: unknown) => boolean = () => true) =>
  (Array.isArray(parts) ? parts : [])
    .filter(keep)
    .map((p) => at(p, "text"))
    .filter((t): t is string => typeof t === "string")
    .join("");

/** The text of a provider's answer. */
export function answerText(spec: ModelSpec, body: unknown): string {
  const text =
    spec.provider === "gemini"
      ? texts(at(body, "candidates", 0, "content", "parts"))
      : spec.provider === "anthropic"
        ? texts(at(body, "content"), (p) => at(p, "type") === "text")
        : at(body, "choices", 0, "message", "content");
  if (typeof text !== "string" || !text.trim()) throw new Error(`${spec.provider} returned no answer.`);
  return text;
}

/** A provider's error message, short, with anything that looks like a key removed. */
function errorDetail(body: unknown): string {
  const msg = at(body, "error", "message") ?? at(body, "error") ?? at(body, "message") ?? "";
  return String(typeof msg === "string" ? msg : JSON.stringify(msg))
    .replace(/(key|token)[=:]\s*\S+/gi, "$1=…")
    .replace(/[\u0000-\u001f]/g, " ")
    .slice(0, 200);
}

export type Fetch = typeof fetch;

export function makeProvider(spec: ModelSpec, key: string | null, fetchImpl: Fetch = fetch, timeoutMs = 60_000): ModelProvider {
  if (spec.provider !== "openai" && !key) throw new Error(`Set ${KEY_VARIABLES[spec.provider][0]} to use ${spec.provider}.`);
  const label = `${spec.provider}:${spec.model}`;
  return {
    label,
    async ask(prompt, signal) {
      const req = buildRequest(spec, prompt, key);
      let res: Response;
      try {
        res = await fetchImpl(req.url, { method: "POST", headers: req.headers, body: req.body, redirect: "error", signal: AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]) });
      } catch (e) {
        if (signal.aborted) throw e;
        throw new Error(`Couldn't reach ${label}${spec.baseUrl ? ` at ${new URL(spec.baseUrl).host}` : ""}: ${(e as Error).name === "TimeoutError" ? "it didn't answer in time" : "network error"}.`);
      }
      let body: unknown = null;
      try {
        body = await res.json();
      } catch {
        /* not JSON */
      }
      if (!res.ok) {
        const why = res.status === 401 || res.status === 403 ? "the API key was refused" : errorDetail(body) || "request failed";
        throw new Error(`${label} answered HTTP ${res.status}: ${why}`);
      }
      return answerText(spec, body);
    },
  };
}

/** A deterministic provider for tests: answers with `decide`, and keeps every prompt it was given. */
export class FakeProvider implements ModelProvider {
  readonly label = "fake:test";
  readonly prompts: Prompt[] = [];
  private decide: (prompt: Prompt, n: number) => string | object;
  constructor(decide: (prompt: Prompt, n: number) => string | object) {
    this.decide = decide;
  }
  async ask(prompt: Prompt): Promise<string> {
    this.prompts.push(prompt);
    const a = this.decide(prompt, this.prompts.length);
    return typeof a === "string" ? a : JSON.stringify(a);
  }
}
