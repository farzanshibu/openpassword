// A small S3 client for attachment storage: AWS Signature Version 4 with node:crypto, no dependencies.
// Shared by the web app (apps/web/src/server/storage.ts) and the backup, restore and migration scripts, so it is
// plain Node ESM (types in s3.d.mts). Works with AWS S3 and S3-compatible stores (MinIO, R2, B2, Garage, …).

import crypto from "node:crypto";
import fs from "node:fs";

const sha256Hex = (data) => crypto.createHash("sha256").update(data).digest("hex");
const hmac = (key, data) => crypto.createHmac("sha256", key).update(data).digest();
const EMPTY_SHA256 = sha256Hex("");

/** RFC 3986 encoding, as SigV4 wants it (encodeURIComponent leaves !'()* alone). */
export const uriEncode = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());

/** Name of the object that says which installation a bucket prefix belongs to (see storage.ts). */
export const OWNER_OBJECT = ".openpassword-owner";

export const ownerMarker = (serverSecret) => hmac(serverSecret, "openpassword attachment storage owner").toString("hex");

/**
 * The storage configured in the environment: null for local disk (the default), else the S3 settings.
 * Throws with a plain message when ATTACHMENT_STORAGE=s3 is incomplete or a value is invalid.
 */
export function s3ConfigFromEnv(env = process.env) {
  const kind = (env.ATTACHMENT_STORAGE ?? "").trim().toLowerCase();
  if (kind === "" || kind === "disk") return null;
  if (kind !== "s3") throw new Error(`ATTACHMENT_STORAGE must be "disk" or "s3" (got "${env.ATTACHMENT_STORAGE}").`);
  const value = (name) => env[name]?.trim() || undefined;
  const region = value("S3_REGION") ?? "us-east-1";
  const custom = value("S3_ENDPOINT");
  const secretFile = value("S3_SECRET_ACCESS_KEY_FILE");
  const secretAccessKey = secretFile ? fs.readFileSync(/*turbopackIgnore: true*/ secretFile, "utf8").trim() : value("S3_SECRET_ACCESS_KEY");
  const accessKeyId = value("S3_ACCESS_KEY_ID");
  const bucket = value("S3_BUCKET");
  const missing = [!bucket && "S3_BUCKET", !accessKeyId && "S3_ACCESS_KEY_ID", !secretAccessKey && "S3_SECRET_ACCESS_KEY"].filter(Boolean);
  if (missing.length) throw new Error(`ATTACHMENT_STORAGE=s3 needs ${missing.join(", ")}.`);
  if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)) throw new Error(`S3_BUCKET "${bucket}" isn't a valid bucket name.`);

  let endpoint;
  try {
    endpoint = new URL(custom ?? `https://s3.${region}.amazonaws.com`);
  } catch {
    throw new Error(`S3_ENDPOINT "${custom}" isn't a URL (e.g. https://s3.example.com or http://minio:9000).`);
  }
  if (!/^https?:$/.test(endpoint.protocol) || endpoint.username || endpoint.search || endpoint.hash) {
    throw new Error("S3_ENDPOINT must be a plain http(s) URL, without credentials or a query.");
  }
  const style = value("S3_PATH_STYLE")?.toLowerCase();
  if (style && style !== "true" && style !== "false") throw new Error('S3_PATH_STYLE must be "true" or "false".');
  // Self-hosted stores (MinIO, Garage…) usually have no wildcard DNS, so a custom endpoint means path style.
  const pathStyle = style ? style === "true" : !!custom;

  let prefix = env.S3_PREFIX === undefined ? "attachments/" : env.S3_PREFIX.trim().replace(/^\/+/, "");
  if (prefix && !prefix.endsWith("/")) prefix += "/";
  if (!/^([A-Za-z0-9._-]+\/)*$/.test(prefix) || /(^|\/)\.\.?\//.test(prefix)) throw new Error(`S3_PREFIX "${env.S3_PREFIX}" may only use letters, digits, ".", "_", "-" and "/".`);
  return { endpoint: endpoint.href.replace(/\/$/, ""), bucket, region, accessKeyId, secretAccessKey, pathStyle, prefix };
}

/**
 * Signature Version 4. `headers` are extra headers to sign (lower-case names); `payloadHash` is the hex SHA-256 of
 * the body. Returns the headers to send (Host is left to fetch, which derives the same value from the URL).
 */
export function signRequest({ method, url, headers = {}, payloadHash, accessKeyId, secretAccessKey, region, service = "s3", date = new Date() }) {
  const amzDate = date.toISOString().replace(/[-:]|\.\d{3}/g, "");
  const day = amzDate.slice(0, 8);
  const all = { ...headers, host: url.host, "x-amz-content-sha256": payloadHash, "x-amz-date": amzDate };
  const names = Object.keys(all).sort();
  const query = [...url.searchParams]
    .map(([k, v]) => [uriEncode(k), uriEncode(v)])
    .sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
  const canonical = [
    method,
    url.pathname, // already encoded segment by segment (objectUrl); S3 doesn't normalise or re-encode it
    query,
    names.map((n) => `${n}:${String(all[n]).trim()}\n`).join(""),
    names.join(";"),
    payloadHash,
  ].join("\n");
  const scope = `${day}/${region}/${service}/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256Hex(canonical)].join("\n");
  const key = hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, day), region), service), "aws4_request");
  const signature = hmac(key, toSign).toString("hex");
  const { host: _host, ...send } = all;
  return { ...send, authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}` };
}

export class S3Error extends Error {
  constructor(message, status, code) {
    super(message);
    this.name = "S3Error";
    this.status = status;
    this.code = code;
  }
}

const xmlText = (xml, tag) => new RegExp(`<${tag}>([^<]*)</${tag}>`).exec(xml)?.[1];
const unescapeXml = (s) => s.replace(/&(lt|gt|quot|apos|amp);/g, (_, e) => ({ lt: "<", gt: ">", quot: '"', apos: "'", amp: "&" })[e]);

const ATTEMPTS = 3;
const TIMEOUT_MS = 120_000;

/** Operations on the objects under the configured prefix; `name` never includes the prefix. */
export function createS3(config) {
  const base = new URL(config.endpoint);
  const basePath = base.pathname.replace(/\/$/, "");
  const origin = config.pathStyle ? base.origin : `${base.protocol}//${config.bucket}.${base.host}`;
  const bucketPath = config.pathStyle ? `${basePath}/${uriEncode(config.bucket)}` : basePath;
  const objectUrl = (name) => new URL(origin + bucketPath + "/" + (config.prefix + name).split("/").map(uriEncode).join("/"));
  const describe = () => `bucket "${config.bucket}" at ${base.host}`;

  /** One signed request with retries (every operation here is safe to repeat). Resolves once headers arrived. */
  async function send(method, url, { body, headers = {}, ok = [200], missing = false } = {}) {
    const payloadHash = body ? sha256Hex(body) : EMPTY_SHA256;
    let lastError;
    for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
      if (attempt > 1) await new Promise((r) => setTimeout(r, 200 * 4 ** (attempt - 2)));
      const abort = new AbortController();
      const timer = setTimeout(() => abort.abort(new Error("timed out")), TIMEOUT_MS);
      let res;
      try {
        res = await fetch(url, {
          method,
          body,
          redirect: "manual",
          signal: abort.signal,
          headers: { ...signRequest({ method, url, headers, payloadHash, ...config }), "accept-encoding": "identity" },
        });
      } catch (e) {
        lastError = new S3Error(`Can't reach ${describe()}: ${e.cause?.message ?? e.message}`, 0, "network");
        continue;
      } finally {
        clearTimeout(timer); // the body of a download may take longer
      }
      if (ok.includes(res.status)) return res;
      const text = method === "HEAD" ? "" : await res.text().catch(() => "");
      const code = xmlText(text, "Code");
      // a missing object is an answer; a missing bucket is a misconfiguration
      if (missing && res.status === 404 && code !== "NoSuchBucket") return null;
      const detail = code ? `${code}${xmlText(text, "Message") ? `: ${unescapeXml(xmlText(text, "Message"))}` : ""}` : `HTTP ${res.status}`;
      lastError = new S3Error(`${method} on ${describe()} failed: ${detail}`, res.status, code ?? String(res.status));
      if (res.status < 500 && res.status !== 429) break;
    }
    throw lastError;
  }

  const sizeOf = (res) => Number(res.headers.get("content-length") ?? NaN);

  return {
    config,
    describe,
    async put(name, body) {
      await (await send("PUT", objectUrl(name), { body })).arrayBuffer();
    },
    /** The object as a stream, or null when there is none. */
    async get(name) {
      const res = await send("GET", objectUrl(name), { missing: true });
      return res && { size: sizeOf(res), body: res.body };
    },
    async head(name) {
      const res = await send("HEAD", objectUrl(name), { missing: true });
      return res && { size: sizeOf(res) };
    },
    async delete(name) {
      const res = await send("DELETE", objectUrl(name), { ok: [200, 204], missing: true });
      await res?.arrayBuffer();
    },
    /** Every object under the prefix (ListObjectsV2, all pages). */
    async *list() {
      let token;
      do {
        const url = new URL(origin + (bucketPath || "/"));
        url.searchParams.set("list-type", "2");
        url.searchParams.set("encoding-type", "url");
        url.searchParams.set("prefix", config.prefix);
        if (token) url.searchParams.set("continuation-token", token);
        // URLSearchParams writes spaces as "+"; the signature (and S3) want %20
        url.search = [...url.searchParams].map(([k, v]) => `${uriEncode(k)}=${uriEncode(v)}`).join("&");
        const xml = await (await send("GET", url)).text();
        for (const [, entry] of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
          const key = decodeURIComponent(unescapeXml(xmlText(entry, "Key") ?? "").replace(/\+/g, " "));
          if (!key.startsWith(config.prefix)) continue;
          yield { name: key.slice(config.prefix.length), size: Number(xmlText(entry, "Size")), lastModified: Date.parse(xmlText(entry, "LastModified") ?? "") };
        }
        token = xmlText(xml, "IsTruncated") === "true" ? unescapeXml(xmlText(xml, "NextContinuationToken") ?? "") : undefined;
      } while (token);
    },
  };
}
