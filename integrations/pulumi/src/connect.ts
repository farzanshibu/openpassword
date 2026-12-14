/**
 * The few Connect reads the Pulumi helpers need (docs/connect.md). No cryptography happens here: Connect decrypts,
 * this asks over HTTP. Error messages never contain the access token or values.
 */
import * as http from "node:http";
import * as https from "node:https";

export interface ConnectOptions {
  /** default: OPENPASSWORD_CONNECT_URL, else http://127.0.0.1:8484 */
  url?: string;
  /** an opwc_… access token or a trusted OIDC ID token; default: OPENPASSWORD_CONNECT_TOKEN */
  token?: string;
  /** allow plain HTTP to another machine; default: OPENPASSWORD_CONNECT_ALLOW_HTTP */
  allowInsecureHttp?: boolean;
  timeoutMs?: number;
}

export class ConnectError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(message: string, status = 0, code = "error") {
    super(message);
    this.name = "ConnectError";
    this.status = status;
    this.code = code;
  }
}

const TOKEN = /^(opwc_[A-Za-z0-9_-]+|[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/;
const LOOPBACK = /^(localhost|127(\.\d{1,3}){3}|\[::1\])$/i;

function settings(o: ConnectOptions) {
  const raw = (o.url || process.env.OPENPASSWORD_CONNECT_URL || "http://127.0.0.1:8484").trim();
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    // not echoed: a URL can contain credentials
    throw new ConnectError("The Connect URL must look like http://127.0.0.1:8484 or https://connect.example.com", 0, "invalid");
  }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password || url.search || url.hash) {
    throw new ConnectError("The Connect URL must be http or https, without credentials, a query or a fragment.", 0, "invalid");
  }
  const allow = o.allowInsecureHttp ?? /^(1|true|yes|on)$/i.test(process.env.OPENPASSWORD_CONNECT_ALLOW_HTTP ?? "");
  if (url.protocol === "http:" && !allow && !LOOPBACK.test(url.hostname)) {
    throw new ConnectError(`Refusing to send the access token to ${url.hostname} over plain HTTP. Use https, or allowInsecureHttp on a network you trust.`, 0, "invalid");
  }
  const token = (o.token || process.env.OPENPASSWORD_CONNECT_TOKEN || "").trim();
  if (!token) throw new ConnectError("No Connect access token: pass token or set OPENPASSWORD_CONNECT_TOKEN.", 401, "unauthorized");
  if (!TOKEN.test(token)) throw new ConnectError("That isn't a Connect access token (opwc_…) or an OIDC ID token.", 401, "unauthorized");
  return { base: url.origin + url.pathname.replace(/\/+$/, ""), token, timeoutMs: o.timeoutMs ?? 30_000 };
}

async function request(o: ConnectOptions, method: "GET" | "POST", path: string, body?: unknown): Promise<any> {
  const { base, token, timeoutMs } = settings(o);
  const url = new URL(base + path);
  const lib = url.protocol === "https:" ? https : http;
  const data = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
  const { status, text } = await new Promise<{ status: number; text: string }>((resolve, reject) => {
    const fail = (e: Error & { code?: string }) => reject(new ConnectError(`Can't reach Connect at ${base}: ${e.code ?? e.message}`, 0, "unreachable"));
    const req = lib.request(
      url,
      {
        method,
        // an own agent: no proxy from the environment, which would see a plain-HTTP token
        agent: false,
        signal: AbortSignal.timeout(timeoutMs),
        headers: { authorization: `Bearer ${token}`, accept: "application/json", ...(data ? { "content-type": "application/json", "content-length": data.length } : {}) },
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (c) => (text += c));
        res.on("error", fail);
        res.on("end", () => resolve({ status: res.statusCode ?? 0, text }));
      },
    );
    req.on("error", fail);
    req.end(data);
  });
  let parsed: any;
  try {
    parsed = JSON.parse(text);
  } catch {
    // the parser's message would quote the body
    parsed = undefined;
  }
  if (status >= 200 && status < 300 && parsed && typeof parsed === "object") return parsed;
  const error = status >= 300 ? parsed?.error : undefined;
  if (error && typeof error.message === "string") throw new ConnectError(error.message.split(token).join("***"), status, String(error.code ?? "error"));
  throw new ConnectError(`${base} didn't answer like a Connect server (HTTP ${status}).`, status, "invalid_response");
}

// not echoed: passing a value instead of a reference is an easy mistake
function checkReference(ref: string) {
  if (typeof ref !== "string" || !ref.trim().startsWith("opw://")) throw new ConnectError("Secret references look like opw://vault/item/field", 0, "invalid");
}

const text = (v: unknown): string => {
  if (typeof v !== "string") throw new ConnectError("Connect's answer has an unexpected shape.", 200, "invalid_response");
  return v;
};

export async function readSecret(reference: string, o: ConnectOptions = {}): Promise<string> {
  checkReference(reference);
  return text((await request(o, "GET", `/v1/secrets?ref=${encodeURIComponent(reference)}`)).value);
}

export async function readSecrets<K extends string>(references: Record<K, string>, o: ConnectOptions = {}): Promise<Record<K, string>> {
  const names = Object.keys(references) as K[];
  names.forEach((n) => checkReference(references[n]));
  if (!names.length) return {} as Record<K, string>;
  const { values } = await request(o, "POST", "/v1/secrets", { references });
  return Object.fromEntries(names.map((n) => [n, text(values?.[n])])) as Record<K, string>;
}

export async function readEnvironment(environment: string, o: ConnectOptions & { vault?: string } = {}): Promise<Record<string, string>> {
  // "." and ".." would be resolved away as path segments
  if (!environment || environment === "." || environment === "..") throw new ConnectError("Name the environment, or use its id.", 0, "invalid");
  const query = o.vault ? `?vault=${encodeURIComponent(o.vault)}` : "";
  const { values } = await request(o, "GET", `/v1/environments/${encodeURIComponent(environment)}${query}`);
  if (!values || typeof values !== "object") text(values);
  return Object.fromEntries(Object.entries(values as Record<string, unknown>).map(([k, v]) => [k, text(v)]));
}
