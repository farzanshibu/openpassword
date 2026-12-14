/**
 * Likely hardcoded secrets: well-known token formats, private keys, passwords in URLs, and values assigned to
 * names like `password` or `api_key`. Everything happens on this computer; results carry offsets, never the text.
 */
export interface Finding {
  start: number;
  end: number;
  kind: string;
}

const MAX_TEXT = 1_000_000;
const MAX_LINE = 2_000;

const TOKENS: [string, RegExp][] = [
  ["AWS access key ID", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["GitHub token", /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g],
  ["GitLab token", /\bglpat-[A-Za-z0-9_-]{20,}/g],
  ["Slack token", /\bxox[abprs]-[A-Za-z0-9-]{10,}/g],
  ["Stripe live key", /\b[sr]k_live_[A-Za-z0-9]{16,}/g],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{35}/g],
  ["Anthropic API key", /\bsk-ant-[A-Za-z0-9_-]{20,}/g],
  ["OpenAI API key", /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{32,}/g],
  ["npm token", /\bnpm_[A-Za-z0-9]{36}\b/g],
  ["OpenPassword token", /\bopw(?:_sa_|c_)[A-Za-z0-9._-]{20,}/g],
  ["JSON web token", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g],
];

const NAME = String.raw`(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,60}?(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[A-Za-z0-9_.-]{0,60}`;
/** name = "value", "name": "value", name := 'value' */
const QUOTED = new RegExp(`${NAME}["']?\\s*(?::=|=>|=|:)\\s*(["'\`])((?:(?!\\1)[^\\\\]){8,200})\\1`, "gid");
/** NAME=value in .env, properties, ini and YAML files */
const BARE = new RegExp(`^\\s*(?:-\\s+)?(?:export\\s+)?${NAME}\\s*(?:=|:\\s)\\s*([^\\s#"'\`][^\\s#]{7,199})\\s*(?:#.*)?$`, "id");
const URL_PASSWORD = /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s/:@"'`]{0,100}:([^\s/@"'`]{3,200})@/gid;

const PLACEHOLDER = /^(?:change[_-]?(?:me|this)|your[_ -]|my[_-]|example|sample|dummy|placeholder|replace|insert|todo|fixme|redacted|x{4,}|\*+$|\.{3}|<.*>$|\$|%[A-Za-z_]+%$|\{\{|\$\{|process\.env|os\.environ|env[.(]|(?:password|secret|token|none|null|undefined|true|false)$)/i;

/** Is this the kind of thing a secret looks like? (not a placeholder, a reference, a URL, a path or a word) */
function plausible(v: string): boolean {
  if (PLACEHOLDER.test(v) || v.startsWith("opw://") || /\s/.test(v)) return false;
  if (/^(?:https?|file):\/\/[^@]*$/i.test(v) || /^(?:\.{0,2}\/|[A-Za-z]:\\)/.test(v)) return false;
  if (new Set(v).size < 5) return false;
  // words and identifiers (tokenEndpoint: "authorizationCode") aren't flagged
  return /[0-9]/.test(v) || /[^A-Za-z0-9_.-]/.test(v);
}

/** Files where unquoted values are data rather than code. */
export const isConfigFile = (fileName: string, languageId: string) => /(?:^|[\\/])\.env[^\\/]*$|\.(?:env|ini|cfg|conf|properties|ya?ml|toml)$/i.test(fileName) || ["dotenv", "properties", "ini", "yaml", "toml"].includes(languageId);

export function findSecrets(text: string, o: { config?: boolean } = {}): Finding[] {
  if (text.length > MAX_TEXT) return [];
  const found: Finding[] = [];
  const add = (start: number, end: number, kind: string) => {
    if (!found.some((f) => start < f.end && end > f.start)) found.push({ start, end, kind });
  };
  const ignored = (at: number) => {
    const from = text.lastIndexOf("\n", at) + 1;
    const to = text.indexOf("\n", at);
    return text.slice(from, to === -1 ? text.length : to).includes("opw:ignore");
  };

  const keys = /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/g;
  for (let m; (m = keys.exec(text)); ) {
    if (ignored(m.index)) continue;
    const close = /-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/g;
    close.lastIndex = keys.lastIndex;
    add(m.index, close.exec(text) ? close.lastIndex : keys.lastIndex, "private key");
  }

  let offset = 0;
  for (const line of text.split("\n")) {
    if (line.length <= MAX_LINE && !line.includes("opw:ignore")) {
      for (const [kind, re] of TOKENS) for (const m of line.matchAll(re)) add(offset + m.index, offset + m.index + m[0].length, kind);
      const group = (m: RegExpExecArray, n: number, kind: string) => {
        const [from, to] = (m as RegExpExecArray & { indices: [number, number][] }).indices[n];
        if (plausible(m[n])) add(offset + from, offset + to, kind);
      };
      for (const m of line.matchAll(URL_PASSWORD)) group(m as RegExpExecArray, 1, "password in a URL");
      for (const m of line.matchAll(QUOTED)) group(m as RegExpExecArray, 2, "hardcoded secret");
      const bare = o.config ? BARE.exec(line.replace(/\r$/, "")) : null;
      if (bare) group(bare, 1, "hardcoded secret");
    }
    offset += line.length + 1;
  }
  return found.sort((a, b) => a.start - b.start);
}
