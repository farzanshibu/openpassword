/**
 * KeePass 2.x XML export (KeePass, KeePassXC "Export to XML"): <KeePassFile><Meta>…</Meta><Root><Group>…</Group></Root>.
 *
 *  - Entries: <String><Key>Title|UserName|Password|URL|Notes|…</Key><Value>…</Value></String>, <Times>, <Tags>,
 *    <Binary><Key>name</Key><Value Ref="n"/></Binary>, <History><Entry>…</Entry></History>
 *  - Attachments: <Meta><Binaries><Binary ID="n" Compressed="True">base64(gzip)</Binary></Binaries>
 *  - TOTP: KeePassXC's "otp" (otpauth URI) or the older "TOTP Seed" + "TOTP Settings" ("30;6")
 *  - Groups become tags (Group/Sub); the recycle bin is skipped.
 */
import type { Item, ItemVersion } from "../types.ts";
import { ResultBuilder, addField, addOtp, addUrls, b64Bytes, mimeOf, setPassword, setTags, setTimes, setUsername, textOf, toMillis, truthy } from "./build.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { parseXml, xmlChild, xmlChildren, xmlText, type XmlElement } from "./xml.ts";
import { gunzip } from "./zip.ts";
import { t } from "../i18n/index.ts";

const STANDARD = new Set(["title", "username", "password", "url", "notes"]);
const SKIP_KEYS = new Set(["otp", "totp seed", "totp settings", "timeotp-secret-base32", "timeotp-secret", "timeotp-period", "timeotp-length", "timeotp-algorithm", "keepassxc-browser settings", "kpex_passkey_credential_id", "kpex_passkey_private_key_pem", "kpex_passkey_relying_party", "kpex_passkey_user_handle", "kpex_passkey_username"]);

export async function importKeePassXml(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  let doc: XmlElement;
  try {
    doc = parseXml(textOf(file.bytes));
  } catch (e) {
    throw new ImportError(t("This KeePass XML file couldn't be read: {message}", { message: (e as Error).message }));
  }
  const kp = xmlChild(doc, "KeePassFile");
  if (!kp) throw new ImportError(t("This doesn't look like a KeePass XML export (no <KeePassFile>)."));
  const b = new ResultBuilder("keepass-xml", "KeePass or KeePassXC (XML)", opts);
  const meta = xmlChild(kp, "Meta");
  const recycleBin = xmlText(meta, "RecycleBinUUID");
  // attachments pool
  const pool = new Map<string, { data: string; compressed: boolean }>();
  for (const bin of xmlChildren(xmlChild(meta, "Binaries"), "Binary")) pool.set(bin.attrs.ID ?? "", { data: bin.text, compressed: truthy(bin.attrs.Compressed) });
  const readBinary = (ref: string) => async () => {
    const p = pool.get(ref);
    const raw = p ? b64Bytes(p.data) : null;
    if (!raw) throw new Error("attachment data missing");
    return p!.compressed ? gunzip(raw) : raw;
  };
  const sizeOf = (ref: string) => {
    const p = pool.get(ref);
    return p ? Math.floor((p.data.replace(/\s/g, "").length * 3) / 4) : 0;
  };
  const root = xmlChild(kp, "Root");
  const walk = (g: XmlElement, path: string[], isRoot: boolean) => {
    const name = xmlText(g, "Name");
    if (recycleBin && xmlText(g, "UUID") === recycleBin) {
      const n = countEntries(g);
      if (n) b.skip(name || "Recycle Bin", t("{n} item(s) in the recycle bin weren't imported.", { n }));
      return;
    }
    const here = isRoot ? path : [...path, name];
    for (const e of xmlChildren(g, "Entry")) {
      try {
        const item = convertEntry(b, e, here, readBinary, sizeOf);
        if (item) b.add(item);
      } catch (err) {
        b.skip(entryTitle(e) || "Untitled", t("Couldn't be read: {message}", { message: (err as Error).message }));
      }
    }
    for (const sub of xmlChildren(g, "Group")) walk(sub, here, false);
  };
  for (const g of xmlChildren(root, "Group")) walk(g, [], true);
  return b.result();
}

function countEntries(g: XmlElement): number {
  return xmlChildren(g, "Entry").length + xmlChildren(g, "Group").reduce((n, s) => n + countEntries(s), 0);
}

function strings(e: XmlElement): { key: string; value: string; protected: boolean }[] {
  return xmlChildren(e, "String").map((s) => {
    const v = xmlChild(s, "Value");
    return { key: xmlText(s, "Key"), value: v?.text ?? "", protected: truthy(v?.attrs.Protected ?? v?.attrs.ProtectInMemory) };
  });
}

const entryTitle = (e: XmlElement) => strings(e).find((s) => s.key === "Title")?.value ?? "";

function legacyTotp(seed: string, settings: string): string {
  const s = seed.trim().replace(/\s/g, "");
  if (!s) return "";
  const [period, digits] = settings.split(";");
  const p = parseInt(period, 10) || 30;
  const d = /^\d+$/.test(digits ?? "") ? parseInt(digits, 10) : 6;
  if (digits === "S") return `steam://${s}`;
  return p === 30 && d === 6 ? s : `otpauth://totp/?secret=${encodeURIComponent(s)}&period=${p}&digits=${d}`;
}

function convertEntry(b: ResultBuilder, e: XmlElement, path: string[], readBinary: (ref: string) => () => Promise<Uint8Array<ArrayBuffer>>, sizeOf: (ref: string) => number, inHistory = false): Item | null {
  const ss = strings(e);
  const get = (k: string) => ss.find((s) => s.key.toLowerCase() === k)?.value ?? "";
  const title = get("title");
  const username = get("username");
  const password = get("password");
  const url = get("url");
  const isEmpty = !title && !username && !password && !url && !get("notes") && ss.every((s) => !s.value);
  if (isEmpty) return null;
  const login = !!(username || password || url || get("otp") || get("totp seed"));
  const item = b.item(login ? "LOGIN" : "SECURE_NOTE", title || (url ? url.replace(/^https?:\/\//, "").split("/")[0] : "Untitled"));
  if (login) {
    setUsername(item, username);
    setPassword(item, password);
    item.websites = item.websites.filter((w) => w.url);
    addUrls(item, [url]);
  }
  item.notes = get("notes");
  addOtp(item, get("otp") || legacyTotp(get("totp seed"), get("totp settings")));
  // custom strings; KeePassXC/KP2A additional URLs (KP2A_URL, KP2A_URL_1…)
  for (const s of ss) {
    const k = s.key.toLowerCase();
    if (STANDARD.has(k) || SKIP_KEYS.has(k) || !s.value) continue;
    if (/^kp2a_url(_\d+)?$/.test(k) || /^url_\d+$/.test(k)) {
      addUrls(item, [s.value]);
      continue;
    }
    addField(item, { label: s.key, value: s.value, type: s.protected ? "concealed" : undefined, section: "Custom fields" });
  }
  if (get("kpex_passkey_private_key_pem") && !inHistory) b.warn(item.title, t("Has a KeePassXC passkey: passkeys aren't imported from KeePass XML; create a new one on the website after importing."));
  // attachments
  for (const bin of inHistory ? [] : xmlChildren(e, "Binary")) {
    const name = xmlText(bin, "Key") || "attachment";
    const ref = xmlChild(bin, "Value")?.attrs.Ref;
    if (ref === undefined) continue;
    addField(item, { label: name, value: name, type: "file", file: b.file(name, sizeOf(ref), readBinary(ref), mimeOf(name)) });
  }
  // tags: the KeePass tags + the group path
  setTags(item, [...xmlText(e, "Tags").split(/[;,]/), path.join("/")]);
  const times = xmlChild(e, "Times");
  setTimes(item, toMillis(xmlText(times, "CreationTime")), toMillis(xmlText(times, "LastModificationTime")));
  if (truthy(xmlText(times, "Expires"))) {
    const exp = xmlText(times, "ExpiryTime");
    if (exp) addField(item, { label: "expires", value: exp.slice(0, 10), type: "date" });
  }
  // history: older versions of the entry (oldest first in KeePass) → item history, newest first
  const hist = xmlChildren(xmlChild(e, "History"), "Entry");
  if (hist.length) {
    const versions: ItemVersion[] = [];
    for (const h of hist) {
      const old = convertEntry(b, h, path, readBinary, sizeOf, true);
      if (!old) continue;
      const { history: _h, shares: _s, id: _i, vaultId: _v, version: _ver, ...snap } = old;
      void [_h, _s, _i, _v, _ver];
      versions.push({ savedAt: old.updatedAt, snapshot: snap });
    }
    item.history = versions.sort((x, y) => y.savedAt - x.savedAt).slice(0, 30);
  }
  return item;
}
