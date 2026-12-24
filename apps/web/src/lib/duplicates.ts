/** Logins that are copies of each other (the same website, username and password), as Watchtower's "Duplicate Items" finds them. */
import { allFields, getPassword, getUsername, hostname, isEmptyField, primaryUrl, type Field, type Item } from "@openpassword/core";

const siteOf = (i: Item) => hostname(primaryUrl(i)).toLowerCase();

/** The other copies of a login. */
export function copiesOf(item: Item, items: Iterable<Item>): Item[] {
  const password = getPassword(item);
  if (item.category !== "LOGIN" || !password || !primaryUrl(item)) return [];
  const [site, user] = [siteOf(item), getUsername(item).trim().toLowerCase()];
  return [...items].filter(
    (i) => i.id !== item.id && i.category === "LOGIN" && !i.trashedAt && !i.archivedAt && !i.template && getPassword(i) === password && !!primaryUrl(i) && siteOf(i) === site && getUsername(i).trim().toLowerCase() === user,
  );
}

export type Difference = { kind: "field"; label: string } | { kind: "notes" | "websites" | "tags" | "locations" | "passkey" };

const content = (f: Field) => JSON.stringify([f.value, f.address ?? null, f.file ? [f.file.name, f.file.sha256] : null, f.ref ?? null]);

/** What `copy` has that `kept` doesn't, so would only be found in Recently Deleted. */
export function onlyIn(copy: Item, kept: Item): Difference[] {
  const out: Difference[] = [];
  const have = new Set(allFields(kept).map((f) => `${f.label.trim().toLowerCase()}\n${content(f)}`));
  const passkeys = new Set(allFields(kept).map((f) => f.passkey?.credentialId));
  const labels = new Set<string>();
  for (const f of allFields(copy)) {
    if (f.purpose || isEmptyField(f)) continue; // username and password are the same
    if (f.passkey) {
      if (!passkeys.has(f.passkey.credentialId) && !out.some((d) => d.kind === "passkey")) out.push({ kind: "passkey" });
    } else if (!have.has(`${f.label.trim().toLowerCase()}\n${content(f)}`) && !labels.has(f.label)) {
      labels.add(f.label);
      out.push({ kind: "field", label: f.label });
    }
  }
  if (copy.notes.trim() && copy.notes.trim() !== kept.notes.trim()) out.push({ kind: "notes" });
  const missing = <T,>(a: T[], b: T[]) => a.some((x) => !b.includes(x));
  const urls = (i: Item) => i.websites.map((w) => w.url.replace(/\/$/, "").replace(/^(https?:\/\/)www\./i, "$1").toLowerCase()).filter(Boolean);
  if (missing(urls(copy), urls(kept))) out.push({ kind: "websites" });
  if (missing(copy.tags, kept.tags)) out.push({ kind: "tags" });
  const places = (i: Item) => (i.locations ?? []).map((l) => `${l.lat},${l.lng}`);
  if (missing(places(copy), places(kept))) out.push({ kind: "locations" });
  return out;
}
