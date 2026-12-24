/** How items, fields and vaults look on stdout: human-readable, and the JSON shape (documented in README). */
import {
  allFields,
  cardLast4,
  formatOtp,
  inspectSshKey,
  isAkpJwk,
  isTemplate,
  itemExpiry,
  itemSubtitle,
  parseOtp,
  totp,
  signInMethods,
  socialProvider,
  type Field,
  type Item,
  type PasskeyData,
  type Section,
  type Vault,
  permissionNames,
  vaultPermissions,
} from "@openpassword/core";
import { categoryName } from "./categories.ts";
import { bold, details, dim, fmtBytes, fmtTime, isoTime, paint } from "./output.ts";
import { fieldReference, formatAddress } from "./refs.ts";
export { fieldReference };
import type { Data } from "./lookup.ts";

/** field types whose value is hidden unless --reveal */
export const CONCEALED_TYPES = new Set<Field["type"]>(["concealed", "otp", "sshKey", "creditCardNumber"]);
export const isConcealed = (f: Field) => CONCEALED_TYPES.has(f.type);

/** the kind of signature a passkey makes; ML-DSA is post-quantum */
export function passkeyAlgorithm(p: PasskeyData): string {
  const jwk: unknown = p.privateKeyJwk;
  return isAkpJwk(jwk) ? jwk.alg : "ES256";
}

export function passkeySummary(p: PasskeyData) {
  return { algorithm: passkeyAlgorithm(p), rpId: p.rpId, rpName: p.rpName, userName: p.userName, userDisplayName: p.userDisplayName, credentialId: p.credentialId, createdAt: isoTime(p.createdAt), lastUsedAt: isoTime(p.lastUsedAt ?? null) };
}

export const passkeysOf = (item: Item) => allFields(item).filter((f) => f.type === "passkey" && f.passkey).map((f) => f.passkey!);

/** "Sign in with …" methods (social login), with the linked provider account item when there is one. */
export function signInJson(d: Data, item: Item) {
  return signInMethods(item, d.items).map((m) => ({
    provider: { id: m.provider.id, name: m.provider.name },
    account: m.account ?? null,
    item: m.ref ? { id: m.ref, title: d.items[m.ref]?.title ?? null } : null,
    fieldId: m.fieldId,
  }));
}

export function signInText(d: Data, m: ReturnType<typeof signInMethods>[number]): string {
  const target = m.ref ? d.items[m.ref] : undefined;
  return `${m.provider.name}${m.account ? ` · ${m.account}` : ""}${m.ref ? dim(` (account item: ${target?.title ?? "?"}, ${m.ref})`) : ""}`;
}

const stateOf = (i: Item) => (i.trashedAt ? "deleted" : i.archivedAt ? "archived" : "active");

export interface RenderOptions {
  reveal: boolean;
}

export async function fieldJson(d: Data, item: Item, section: Section, f: Field, o: RenderOptions) {
  const base: Record<string, unknown> = {
    id: f.id,
    section: { id: section.id, label: section.title },
    label: f.label,
    type: f.type,
  };
  if (f.purpose) base.purpose = f.purpose;
  if (f.alertDays !== undefined) base.alertDays = f.alertDays;
  if (f.type === "passkey") {
    base.value = null;
    base.passkey = f.passkey ? passkeySummary(f.passkey) : null;
    return base;
  }
  base.reference = fieldReference(d, item, section, f);
  if (f.type === "file") {
    base.value = null;
    base.file = f.file ? { id: f.file.fileId, name: f.file.name, size: f.file.size, mime: f.file.mime } : null;
    return base;
  }
  if (f.type === "address") {
    base.value = formatAddress(f);
    base.address = f.address ?? null;
    return base;
  }
  if (f.type === "reference") {
    const target = f.ref ? d.items[f.ref] : undefined;
    base.value = f.ref ?? "";
    base.ref = f.ref ? { id: f.ref, title: target?.title ?? (f.signIn ? null : f.value) ?? null } : null;
    if (f.signIn) base.signIn = { provider: socialProvider(f.signIn.provider).id, account: f.signIn.account ?? null };
    return base;
  }
  if (f.options?.length) base.options = f.options;
  if (f.type === "otp") {
    const p = parseOtp(f.value);
    if (p) {
      const t = await totp(p);
      base.totp = t.code;
      base.totpRemaining = t.remaining;
    }
  }
  if (f.type === "sshKey" && f.value) {
    const info = await inspectSshKey(f.value).catch(() => null);
    if (info) base.ssh = { keyType: info.keyType, publicKey: info.publicKey, fingerprint: info.fingerprint, encrypted: info.encrypted };
  }
  if (isConcealed(f)) {
    base.concealed = true;
    base.value = o.reveal ? f.value : null;
  } else base.value = f.value;
  return base;
}

export async function itemJson(d: Data, item: Item, o: RenderOptions) {
  const vault = d.vaults.find((v) => v.id === item.vaultId);
  const fields = [];
  for (const s of item.sections) for (const f of s.fields) fields.push(await fieldJson(d, item, s, f, o));
  const expiry = itemExpiry(item);
  return {
    id: item.id,
    title: item.title,
    category: item.category,
    ...(isTemplate(item) ? { template: true } : {}),
    vault: { id: item.vaultId, name: vault?.name ?? null },
    state: stateOf(item),
    favorite: item.favorite,
    tags: item.tags,
    // the first date that has passed or that the item warns about by now
    expiry: expiry ? { field: expiry.label, at: isoTime(expiry.at), status: expiry.status } : null,
    locations: (item.locations ?? []).map((l) => ({ id: l.id, name: l.name, lat: l.lat, lng: l.lng })),
    version: item.version,
    createdAt: isoTime(item.createdAt),
    updatedAt: isoTime(item.updatedAt),
    urls: item.websites.filter((w) => w.url).map((w, i) => ({ label: w.label, url: w.url, primary: i === 0, autofill: w.autofill })),
    sections: item.sections.map((s) => ({ id: s.id, label: s.title })),
    fields,
    notes: item.notes,
    files: allFields(item)
      .filter((f) => f.type === "file" && f.file)
      .map((f) => ({ id: f.file!.fileId, name: f.file!.name, size: f.file!.size, mime: f.file!.mime, field: f.label })),
    passkeys: passkeysOf(item).map(passkeySummary),
    signInWith: signInJson(d, item),
    shares: (item.shares ?? []).filter((s) => s.expiresAt > Date.now()).length,
  };
}

export function itemSummaryJson(d: Data, item: Item) {
  const vault = d.vaults.find((v) => v.id === item.vaultId);
  return {
    id: item.id,
    title: item.title,
    category: item.category,
    ...(isTemplate(item) ? { template: true } : {}),
    vault: { id: item.vaultId, name: vault?.name ?? null },
    state: stateOf(item),
    favorite: item.favorite,
    tags: item.tags,
    subtitle: itemSubtitle(item),
    urls: item.websites.filter((w) => w.url).map((w) => w.url),
    passkeys: passkeysOf(item).map((p) => ({ rpId: p.rpId, userName: p.userName, createdAt: isoTime(p.createdAt) })),
    signInWith: signInMethods(item, d.items).map((m) => ({ provider: m.provider.id, account: m.account ?? null })),
    version: item.version,
    createdAt: isoTime(item.createdAt),
    updatedAt: isoTime(item.updatedAt),
  };
}

const HIDDEN = () => paint("gray", "[concealed]");

export async function fieldText(d: Data, f: Field, o: RenderOptions): Promise<string> {
  switch (f.type) {
    case "otp": {
      const p = parseOtp(f.value);
      if (!p) return f.value ? (o.reveal ? f.value : HIDDEN()) : "";
      const t = await totp(p);
      return `${bold(formatOtp(t.code))} ${dim(`(${t.remaining}s left)`)}${o.reveal ? `\n${f.value}` : ""}`;
    }
    case "sshKey": {
      if (!f.value) return "";
      const info = await inspectSshKey(f.value).catch(() => null);
      const meta = info ? `${info.keyType}, ${info.fingerprint}${info.encrypted ? ", passphrase-protected" : ""}` : "SSH key";
      return o.reveal ? `${meta}\n${f.value.trimEnd()}` : `${HIDDEN()} ${dim(meta)}${info ? `\npublic key: ${info.publicKey}` : ""}`;
    }
    case "creditCardNumber":
      return f.value ? (o.reveal ? f.value : `${HIDDEN()} ${dim(`•••• ${cardLast4(f.value)}`)}`) : "";
    case "concealed":
      return f.value ? (o.reveal ? f.value : HIDDEN()) : "";
    case "address":
      return formatAddress(f);
    case "file":
      return f.file ? `${f.file.name} ${dim(`(${fmtBytes(f.file.size)}, file id ${f.file.fileId})`)}` : "";
    case "reference": {
      const t = f.ref ? d.items[f.ref] : undefined;
      return f.ref ? `${t?.title ?? f.value ?? "?"} ${dim(`(item ${f.ref})`)}` : "";
    }
    case "passkey": {
      const p = f.passkey;
      return p ? `${p.rpId} — ${p.userName || p.userDisplayName || "(no user name)"} ${dim(`${passkeyAlgorithm(p)}, created ${fmtTime(p.createdAt)}`)}` : "";
    }
    case "date":
    case "monthYear":
      return f.value && f.alertDays !== undefined ? `${f.value} ${dim(f.alertDays > 0 ? `(alert ${f.alertDays} days before)` : "(no alert)")}` : f.value;
    default:
      return f.value;
  }
}

const indentMore = (s: string, n: number) => s.replace(/\n/g, "\n" + " ".repeat(n));

export async function itemText(d: Data, item: Item, o: RenderOptions): Promise<string> {
  const vault = d.vaults.find((v) => v.id === item.vaultId);
  const out: string[] = [];
  const head: [string, string][] = [
    ["ID", item.id],
    ["Title", bold(item.title || "(untitled)")],
    ["Vault", `${vault?.name ?? "?"} ${dim(`(${item.vaultId})`)}`],
    ["Category", categoryName(item.category)],
  ];
  if (isTemplate(item)) head.push(["Template", "yes (a starting point for new items)"]);
  if (item.trashedAt) head.push(["State", paint("yellow", `deleted ${fmtTime(item.trashedAt)}`)]);
  else if (item.archivedAt) head.push(["State", paint("yellow", "archived")]);
  if (item.favorite) head.push(["Favorite", "yes"]);
  const expiry = itemExpiry(item);
  if (expiry) head.push(["Expiry", paint("yellow", `${expiry.label}: ${expiry.status === "expired" ? "expired" : "expires"} ${new Date(expiry.at).toLocaleDateString("en-CA")}`)]);
  if (item.tags.length) head.push(["Tags", item.tags.join(", ")]);
  head.push(["Created", fmtTime(item.createdAt)], ["Updated", fmtTime(item.updatedAt)]);
  out.push(details(head));
  const urls = item.websites.filter((w) => w.url);
  if (urls.length) out.push("", bold("Websites"), details(urls.map((w, i) => [w.label || "website", `${w.url}${i === 0 && urls.length > 1 ? dim(" (primary)") : ""}`]), "  "));
  let concealed = false;
  const passkeys: Field[] = [];
  const methods = signInMethods(item, d.items);
  const methodFields = new Set(methods.map((m) => m.fieldId));
  for (const s of item.sections) {
    const rows: [string, string][] = [];
    for (const f of s.fields) {
      if (f.type === "passkey") {
        passkeys.push(f);
        continue;
      }
      if (methodFields.has(f.id)) continue;
      const text = await fieldText(d, f, o);
      if (!text && f.type !== "concealed") continue;
      if (isConcealed(f) && f.value && !o.reveal && f.type !== "otp") concealed = true;
      rows.push([f.label || "(no label)", text]);
    }
    if (!rows.length) continue;
    const w = Math.max(...rows.map(([k]) => k.length)) + 4;
    out.push("", bold(s.title || "Fields"), details(rows.map(([k, v]) => [k, indentMore(v, w)]), "  "));
  }
  if (methods.length) out.push("", bold("Sign in with"), ...methods.map((m) => `  ${signInText(d, m)}`));
  if (passkeys.length) out.push("", bold("Passkeys"), ...(await Promise.all(passkeys.map(async (f) => `  ${await fieldText(d, f, o)}`))));
  if (item.locations?.length) out.push("", bold("Locations"), ...item.locations.map((l) => `  ${l.name ? `${l.name}  ` : ""}${l.lat}, ${l.lng}`));
  if (item.notes) out.push("", bold("Notes"), item.notes.replace(/^/gm, "  "));
  const shares = (item.shares ?? []).filter((s) => s.expiresAt > Date.now());
  if (shares.length) out.push("", dim(`Shared: ${shares.length} active link${shares.length === 1 ? "" : "s"} ("opw item share ${item.id} --history")`));
  if (concealed) out.push("", dim("Concealed values are hidden. Add --reveal to show them."));
  return out.join("\n");
}

export function vaultJson(v: Vault, itemCount: number) {
  return {
    id: v.id,
    name: v.name,
    description: v.description,
    type: v.type,
    permission: v.permission,
    // the 12 vault permissions (see docs/vault-permissions.md)
    permissions: permissionNames(vaultPermissions(v)),
    icon: v.icon,
    color: v.color,
    items: itemCount,
    members: v.memberCount,
    travelSafe: v.travelSafe,
    createdAt: isoTime(v.createdAt),
    updatedAt: isoTime(v.updatedAt),
  };
}
