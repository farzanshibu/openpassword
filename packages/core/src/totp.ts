import { fromBase32 } from "./encoding.ts";

export interface OtpParams {
  secret: string; // base32
  algorithm: "SHA-1" | "SHA-256" | "SHA-512";
  digits: number;
  period: number;
  issuer?: string;
  account?: string;
  /** Steam Guard: five characters of Steam's own alphabet instead of digits */
  steam?: boolean;
}

const STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY";

/** Accepts an otpauth://totp/... URI, a steam://SECRET one (Steam Guard) or a bare base32 secret. */
export function parseOtp(input: string): OtpParams | null {
  const raw = input.trim();
  if (!raw) return null;
  if (raw.toLowerCase().startsWith("steam://")) {
    const p = parseOtp(raw.slice("steam://".length).replace(/\/$/, ""));
    return p && !raw.slice(8).includes("://") ? { ...p, digits: 5, issuer: "Steam", steam: true } : null;
  }
  if (raw.toLowerCase().startsWith("otpauth://")) {
    try {
      const u = new URL(raw);
      if (u.host.toLowerCase() !== "totp") return null;
      const secret = u.searchParams.get("secret");
      if (!secret) return null;
      const alg = (u.searchParams.get("algorithm") || "SHA1").toUpperCase().replace("-", "");
      const label = decodeURIComponent(u.pathname.replace(/^\//, ""));
      const [labelIssuer, account] = label.includes(":") ? label.split(":", 2) : [undefined, label];
      fromBase32(secret); // validate
      const issuer = u.searchParams.get("issuer") || labelIssuer || undefined;
      // Steam's own setup links say nothing but the issuer; other apps add encoder=steam
      const steam = u.searchParams.get("encoder")?.toLowerCase() === "steam" || issuer?.toLowerCase() === "steam";
      return {
        secret: secret.toUpperCase().replace(/\s/g, ""),
        algorithm: alg === "SHA256" ? "SHA-256" : alg === "SHA512" ? "SHA-512" : "SHA-1",
        digits: steam ? 5 : Number(u.searchParams.get("digits")) || 6,
        period: Number(u.searchParams.get("period")) || 30,
        issuer,
        account: account?.trim() || undefined,
        ...(steam ? { steam } : {}),
      };
    } catch {
      return null;
    }
  }
  try {
    const secret = raw.toUpperCase().replace(/[\s-]/g, "");
    if (fromBase32(secret).length < 5) return null;
    return { secret, algorithm: "SHA-1", digits: 6, period: 30 };
  } catch {
    return null;
  }
}

export async function totp(params: OtpParams, now = Date.now()): Promise<{ code: string; remaining: number }> {
  const counter = Math.floor(now / 1000 / params.period);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const key = await crypto.subtle.importKey(
    "raw",
    fromBase32(params.secret),
    { name: "HMAC", hash: params.algorithm },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const off = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[off] & 0x7f) << 24) | ((mac[off + 1] & 0xff) << 16) | ((mac[off + 2] & 0xff) << 8) | (mac[off + 3] & 0xff);
  if (params.steam) {
    let left = bin;
    let steam = "";
    for (let i = 0; i < 5; i++) {
      steam += STEAM_ALPHABET[left % STEAM_ALPHABET.length];
      left = Math.floor(left / STEAM_ALPHABET.length);
    }
    return { code: steam, remaining: params.period - (Math.floor(now / 1000) % params.period) };
  }
  const code = String(bin % 10 ** params.digits).padStart(params.digits, "0");
  const remaining = params.period - (Math.floor(now / 1000) % params.period);
  return { code, remaining };
}

export function formatOtp(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

export function buildOtpUri(p: OtpParams): string {
  const label = encodeURIComponent([p.issuer, p.account].filter(Boolean).join(":") || "OpenPassword");
  const q = new URLSearchParams({ secret: p.secret });
  if (p.issuer) q.set("issuer", p.issuer);
  if (p.algorithm !== "SHA-1") q.set("algorithm", p.algorithm.replace("-", ""));
  if (p.steam) q.set("encoder", "steam");
  else if (p.digits !== 6) q.set("digits", String(p.digits));
  if (p.period !== 30) q.set("period", String(p.period));
  return `otpauth://totp/${label}?${q}`;
}
