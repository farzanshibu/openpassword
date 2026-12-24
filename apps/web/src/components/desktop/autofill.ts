"use client";
import {
  allFields,
  decryptBytes,
  decryptJSON,
  encryptBytes,
  encryptJSON,
  getOtpField,
  getPassword,
  getUsername,
  importAesKey,
  isAkpJwk,
  isTemplate,
  newId,
  newItem,
  newWebsite,
  normalizeUrl,
  randomBytes,
  type Field,
  type Item,
  type PasskeyData,
  type Vault,
  vaultCan,
} from "@openpassword/core";
import { api } from "@/lib/client";
import { desktopBridge, type AutofillHeader } from "@/lib/desktop";
import { defaultVault } from "@/lib/account-prefs";
import { activeKnown, saveItem, unlockMaterial, useVault } from "@/lib/vault";
import { can, reportUsage } from "@/lib/vault-model";
import { t } from "@openpassword/core";

/**
 * macOS AutoFill (desktop app): keeps the encrypted index the credential provider extension reads up to date,
 * and saves what the extension created (passkeys). Format: apps/desktop/src/shared/autofill.ts.
 *
 *   index       AES-256-GCM under the autofill key K (random, per account and computer)
 *   wrappedKey  K under the account's symmetric key — so only an unlocked vault (or the account password, in the
 *               extension) can open it
 */
const AAD = { index: "OPW-AUTOFILL-INDEX", key: "OPW-AUTOFILL-KEY", pending: "OPW-AUTOFILL-PENDING" };

export interface AutofillIndex {
  v: 1;
  logins: {
    id: string;
    vaultId: string;
    title: string;
    username: string;
    password: string;
    urls: string[];
    /** those of `urls` set to "exact host" */
    exact?: string[];
    otp: string;
    /** the vault doesn't allow "View and copy passwords": AutoFill may fill it but must never show it */
    fillOnly?: boolean;
  }[];
  passkeys: IndexPasskey[];
  /** ML-DSA passkeys, apart: an extension from before them would fail to read `passkeys` with one in it */
  pqPasskeys: IndexPasskey[];
}

interface IndexPasskey {
  itemId: string;
  vaultId: string;
  title: string;
  rpId: string;
  credentialId: string;
  userHandle: string;
  userName: string;
  userDisplayName: string;
  /** P-256, or an ML-DSA seed (core/mldsa.ts), which the extension can use on macOS 26 and later */
  privateKeyJwk: { kty: "EC"; crv: "P-256"; x: string; y: string; d: string } | { kty: "AKP"; alg: string; pub: string; priv: string };
  signCount: number;
  /** WebAuthn PRF secrets, for the passkeys that have them (PasskeyData.hmac) */
  hmac?: { uv: string; noUv: string };
}

/** K for the unlocked account (null: AutoFill isn't on, or locked). */
let session: { userId: string; symKey: CryptoKey; key: CryptoKey; header: AutofillHeader } | null = null;
let writeTimer: ReturnType<typeof setTimeout> | null = null;

const bridge = () => desktopBridge()?.autofill ?? null;

function indexKey(p: PasskeyData): IndexPasskey["privateKeyJwk"] | null {
  const jwk: unknown = p.privateKeyJwk;
  if (isAkpJwk(jwk)) return { kty: "AKP", alg: jwk.alg, pub: jwk.pub, priv: jwk.priv };
  const { x, y, d } = p.privateKeyJwk ?? {};
  return x && y && d ? { kty: "EC", crv: "P-256", x, y, d } : null;
}

/**
 * What AutoFill may offer, by the same rules as Quick Access (docs/vault-permissions.md): only vaults I can open
 * and, with Travel Mode on, only vaults marked safe for travel. Filling is allowed without "View and copy
 * passwords" (rule 1), so those logins are included but marked fillOnly — the extension never shows values anyway.
 */
export function buildIndex(items: Item[], vaults: Pick<Vault, "id" | "travelSafe" | "permissions" | "permission">[], travelMode: boolean): AutofillIndex {
  const logins: AutofillIndex["logins"] = [];
  const passkeys: IndexPasskey[] = [];
  const pqPasskeys: IndexPasskey[] = [];
  const byId = new Map(vaults.map((v) => [v.id, v]));
  for (const it of items) {
    const v = byId.get(it.vaultId);
    if (it.trashedAt || it.archivedAt || isTemplate(it) || !v || (travelMode && !v.travelSafe)) continue;
    const fillOnly = !vaultCan(v, "view_and_copy_passwords");
    if (it.category === "LOGIN" || it.category === "PASSWORD") {
      const username = getUsername(it);
      const password = getPassword(it);
      const otp = getOtpField(it)?.value ?? "";
      const sites = it.websites.filter((w) => w.url && w.autofill !== "never");
      const urls = sites.map((w) => normalizeUrl(w.url));
      const exact = sites.filter((w) => w.autofill === "exact").map((w) => normalizeUrl(w.url));
      if (username || password || otp) logins.push({ id: it.id, vaultId: it.vaultId, title: it.title, username, password, urls, ...(exact.length ? { exact } : {}), otp, ...(fillOnly ? { fillOnly } : {}) });
    }
    for (const f of allFields(it)) {
      const p = f.type === "passkey" ? f.passkey : undefined;
      const key = p && indexKey(p);
      if (!p || !key) continue;
      (key.kty === "AKP" ? pqPasskeys : passkeys).push({
        itemId: it.id,
        vaultId: it.vaultId,
        title: it.title,
        rpId: p.rpId,
        credentialId: p.credentialId,
        userHandle: p.userHandle,
        userName: p.userName,
        userDisplayName: p.userDisplayName,
        privateKeyJwk: key,
        signCount: p.signCount ?? 0,
        ...(p.hmac ? { hmac: { uv: p.hmac.uv, noUv: p.hmac.noUv } } : {}),
      });
    }
  }
  return { v: 1, logins, passkeys, pqPasskeys };
}

/** Key-derivation parameters and the encrypted account key, for the extension's password unlock. */
async function material(email: string) {
  const m = unlockMaterial();
  if (m) return { kdf: m.kdf, encSymKey: m.keyset.encSymKey };
  const [me, st] = await Promise.all([api.me(), api.srpStart(email)]);
  return { kdf: { salt: st.salt, iterations: st.iterations }, encSymKey: me.keyset.encSymKey };
}

async function writeIndex() {
  const b = bridge();
  const s = session;
  const v = useVault.getState();
  if (!b || !s || v.phase !== "unlocked" || v.keys?.symKey !== s.symKey) return;
  const k = activeKnown();
  if (!k) return;
  const m = await material(k.email).catch(() => null);
  const header: AutofillHeader = m ? { ...s.header, ...m, email: k.email, secretKey: k.secretKey } : s.header;
  const index = await encryptJSON(s.key, buildIndex(Object.values(v.items), v.vaults, v.travelMode), AAD.index);
  if (session !== s) return;
  await b.write({ ...header, index, updatedAt: Date.now() });
  s.header = header;
}

export function scheduleIndexWrite(delay = 1500) {
  if (!session) return;
  if (writeTimer) clearTimeout(writeTimer);
  writeTimer = setTimeout(() => {
    writeTimer = null;
    void writeIndex().catch((e) => console.warn("OpenPassword: couldn't update AutoFill", e));
  }, delay);
}

/** Turns AutoFill on for the unlocked account: a new autofill key, wrapped with the account key, and a first index. */
export async function enableAutofill(): Promise<void> {
  const b = bridge();
  const v = useVault.getState();
  const k = activeKnown();
  if (!b || !k || !v.me || !v.keys || v.phase !== "unlocked") throw new Error(t("Unlock OpenPassword first."));
  if (v.me.authMethod === "sso") throw new Error(t("AutoFill in other apps isn't available for single sign-on accounts yet."));
  const raw = randomBytes(32);
  const key = await importAesKey(raw);
  const wrappedKey = await encryptBytes(v.keys.symKey, raw, AAD.key);
  raw.fill(0);
  const m = await material(k.email);
  const header: AutofillHeader = { version: 1, server: window.location.origin, userId: v.me.id, email: k.email, secretKey: k.secretKey, kdf: m.kdf, encSymKey: m.encSymKey, wrappedKey };
  session = { userId: v.me.id, symKey: v.keys.symKey, key, header };
  await writeIndex();
}

export async function disableAutofill(): Promise<void> {
  const userId = useVault.getState().me?.id;
  session = null;
  if (userId) await bridge()?.clear(userId);
}

/** After unlocking: recover K from the shared file (if AutoFill is on), save queued items, refresh the index. */
export async function resumeAutofill(): Promise<void> {
  const b = bridge();
  const v = useVault.getState();
  if (!b || !v.me || !v.keys || v.phase !== "unlocked") return;
  if (session?.symKey === v.keys.symKey) return;
  session = null;
  const header = await b.read(v.me.id).catch(() => null);
  if (!header) return;
  let raw: Uint8Array<ArrayBuffer>;
  try {
    raw = await decryptBytes(v.keys.symKey, header.wrappedKey, AAD.key);
  } catch {
    await b.clear(v.me.id); // made with other account keys (e.g. before account recovery): start over when turned on again
    return;
  }
  const key = await importAesKey(raw);
  raw.fill(0);
  const { updatedAt: _u, ...h } = header;
  void _u;
  session = { userId: v.me.id, symKey: v.keys.symKey, key, header: h };
  await processPending();
  scheduleIndexWrite(200);
}

export function endAutofillSession() {
  session = null;
  if (writeTimer) clearTimeout(writeTimer);
  writeTimer = null;
}

export const autofillActive = () => !!session;

interface PendingPasskey {
  type: "passkey";
  passkey: PasskeyData;
  /** e.g. "https://example.com" */
  origin?: string;
}

/** The extension filled something: reported as item usage (ids and field kind only). */
interface PendingUsage {
  type: "usage";
  itemId: string;
  vaultId: string;
  action: "fill";
  field?: "username" | "password" | "otp" | "other";
  at?: number;
}

const USAGE_FIELDS = new Set(["username", "password", "otp", "other"]);

function validPasskey(p: PasskeyData | undefined): p is PasskeyData {
  const j = p?.privateKeyJwk;
  return !!p && typeof p.rpId === "string" && !!p.rpId && typeof p.credentialId === "string" && typeof p.userHandle === "string" && (isAkpJwk(j) || (!!j?.d && !!j.x && !!j.y && j.crv === "P-256"));
}

/** Saves what the extension queued (new passkeys) into the vault, then removes it from the queue. */
export async function processPending(): Promise<number> {
  const b = bridge();
  const s = session;
  if (!b || !s || useVault.getState().offline) return 0;
  let saved = 0;
  const done: string[] = [];
  for (const p of await b.pending()) {
    let entry: PendingPasskey | PendingUsage;
    try {
      entry = await decryptJSON<PendingPasskey | PendingUsage>(s.key, p.blob, AAD.pending);
    } catch {
      done.push(p.id); // not for this account / autofill key
      continue;
    }
    if (entry.type === "usage") {
      const it = useVault.getState().items[entry.itemId];
      if (it && it.vaultId === entry.vaultId && entry.action === "fill") reportUsage(it, "fill", entry.field && USAGE_FIELDS.has(entry.field) ? entry.field : undefined);
      done.push(p.id);
      continue;
    }
    if (entry.type !== "passkey" || !validPasskey(entry.passkey)) {
      done.push(p.id);
      continue;
    }
    try {
      await savePasskey(entry);
      saved++;
      done.push(p.id);
    } catch (e) {
      console.warn("OpenPassword: couldn't save a passkey from AutoFill", e);
    }
  }
  if (done.length) await b.ack(done);
  if (saved) scheduleIndexWrite(200);
  return saved;
}

async function savePasskey(entry: PendingPasskey) {
  const pk = entry.passkey;
  const field: Field = { id: newId(), type: "passkey", label: "passkey", value: pk.userName || pk.rpId, passkey: pk };
  const items = Object.values(useVault.getState().items);
  // the same account on the same site: add the passkey to that login (replacing one for the same user)
  const host = (u: string) => {
    try {
      return new URL(normalizeUrl(u)).hostname.replace(/^www\./, "");
    } catch {
      return "";
    }
  };
  const { vaults, travelMode } = useVault.getState();
  const visible = (vaultId: string) => {
    const v = vaults.find((x) => x.id === vaultId);
    return !!v && (!travelMode || !!v.travelSafe);
  };
  // adding to an existing login needs "Edit items" there
  const target = items.find(
    (i) =>
      i.category === "LOGIN" &&
      !i.trashedAt &&
      !isTemplate(i) &&
      visible(i.vaultId) &&
      can(i.vaultId, "edit_items") &&
      i.websites.some((w) => {
        const h = host(w.url);
        return h === pk.rpId || h.endsWith(`.${pk.rpId}`);
      }) &&
      (!pk.userName || getUsername(i) === pk.userName),
  );
  if (target) {
    const next = structuredClone(target);
    const main = next.sections[0];
    const i = main.fields.findIndex((f) => f.type === "passkey" && f.passkey?.rpId === pk.rpId && f.passkey.userHandle === pk.userHandle);
    if (i >= 0) main.fields[i] = { ...field, id: main.fields[i].id };
    else main.fields.push(field);
    await saveItem({ ...next, updatedAt: Date.now() });
    return;
  }
  // a new login: the default vault when I can add to it, else the first vault with "Create items"
  const usual = defaultVault();
  const vault = usual && visible(usual.id) && can(usual.id, "create_items") ? usual : vaults.find((v) => visible(v.id) && can(v.id, "create_items"));
  if (!vault) throw new Error(t("None of your vaults lets you add items; the passkey stays queued."));
  const item = newItem("LOGIN", vault.id, useVault.getState().me?.id);
  item.title = pk.rpName && pk.rpName !== pk.rpId ? pk.rpName : pk.rpId;
  const uf = item.sections[0].fields.find((f) => f.purpose === "USERNAME");
  if (uf) uf.value = pk.userName;
  item.sections[0].fields.push(field);
  item.websites = [{ ...newWebsite(entry.origin && /^https:\/\//.test(entry.origin) ? entry.origin : `https://${pk.rpId}`), label: "website" }];
  await saveItem(item);
}
