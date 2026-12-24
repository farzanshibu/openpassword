/** What some values are, for showing more than their text: JSON Web Tokens, Wi-Fi networks, secret references. */
import { allFields, fieldByLabel } from "./items.ts";
import type { Field, Item } from "./types.ts";

export interface JwtInfo {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  /** ms, when the token says so */
  expiresAt: number | null;
}

function jsonPart(part: string): Record<string, unknown> | null {
  try {
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const bytes = Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0));
    const v: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** The readable parts of a signed JSON Web Token (its signature isn't checked); null for anything else. */
export function decodeJwt(value: string): JwtInfo | null {
  const m = /^(eyJ[A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*$/.exec(value.trim());
  if (!m || value.length > 20_000) return null;
  const header = jsonPart(m[1]);
  const payload = jsonPart(m[2]);
  if (!header || !payload || typeof header.alg !== "string") return null;
  return { header, payload, expiresAt: typeof payload.exp === "number" && Number.isFinite(payload.exp) ? payload.exp * 1000 : null };
}

/** The text of a QR code that joins a Wireless Router item's network ("WIFI:T:WPA;S:…;P:…;;"); null without a name. */
export function wifiQrText(item: Pick<Item, "category" | "sections">): string | null {
  if (item.category !== "WIRELESS_ROUTER") return null;
  const value = (label: string) => fieldByLabel(item, label)?.value ?? "";
  const ssid = value("network name");
  if (!ssid) return null;
  const password = value("wireless network password");
  const security = value("wireless security");
  if (/enterprise/i.test(security)) return null; // needs a user name and certificate too
  const esc = (s: string) => s.replace(/([\\;,:"])/g, "\\$1");
  return password ? `WIFI:T:${/wep/i.test(security) ? "WEP" : "WPA"};S:${esc(ssid)};P:${esc(password)};;` : `WIFI:T:nopass;S:${esc(ssid)};;`;
}

/**
 * The secret reference of a field (opw://<vault>/<item>/<field>, see packages/sdk/src/refs.ts), with names where
 * they're unambiguous and ids where not.
 */
export function secretReference(item: Item, field: Field, vaults: { id: string; name: string }[], items: Iterable<Item>): string {
  const same = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();
  const segment = (s: string) => s.replace(/[%/?${}\r\n]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")}`);
  const name = (value: string, id: string, unique: boolean) => segment(value.trim() && value === value.trim() && unique ? value : id);
  const vault = vaults.find((v) => v.id === item.vaultId);
  let titles = 0;
  for (const i of items) if (i.vaultId === item.vaultId && same(i.title, item.title)) titles++;
  return `opw://${name(vault?.name ?? "", item.vaultId, vaults.filter((v) => same(v.name, vault?.name ?? "")).length === 1)}/${name(item.title, item.id, titles <= 1)}/${name(field.label, field.id, allFields(item).filter((f) => same(f.label, field.label)).length === 1)}`;
}
