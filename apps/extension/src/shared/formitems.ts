/**
 * Credit Card and Identity items ↔ the data filled into / captured from forms. Uses the field templates
 * of @openpassword/core's categories (labels such as "cardholder name", "expiry date" (YYYY-MM), "address"), so
 * items saved here look exactly like items made in the web, desktop and mobile apps.
 */
import { allFields, cardLast4, detectCardType, isTemplate, itemState, newId, type Field, type Item, type Section } from "@openpassword/core";
import { digits, emptyIdentity, fullName, parseExpiry, type CardData, type IdentityData } from "./formfields.ts";
import { normText, sameCountry, sameRegion } from "./geo.ts";
import { msg } from "@openpassword/core/i18n/index";

const byLabel = (item: Pick<Item, "sections">, ...labels: string[]): Field | undefined => {
  const fields = allFields(item);
  for (const l of labels) {
    const f = fields.find((x) => x.label.toLowerCase() === l);
    if (f) return f;
  }
  return undefined;
};
const val = (f: Field | undefined) => (f?.value ?? "").trim();

// ───────────────────────────── cards ─────────────────────────────

function cardFields(item: Pick<Item, "sections">) {
  const fields = allFields(item);
  return {
    name: byLabel(item, "cardholder name", "name on card", "cardholder", "name"),
    number: fields.find((f) => f.type === "creditCardNumber") ?? byLabel(item, "number", "card number"),
    type: fields.find((f) => f.type === "creditCardType") ?? byLabel(item, "type"),
    csc: byLabel(item, "verification number", "cvv", "cvc", "security code", "csc"),
    expiry: byLabel(item, "expiry date", "expiration date", "expires", "expiry") ?? fields.find((f) => f.type === "monthYear" && f.label.toLowerCase() !== "valid from"),
  };
}

export function cardFromItem(item: Item): CardData {
  const f = cardFields(item);
  const exp = parseExpiry(val(f.expiry));
  const number = digits(val(f.number));
  return { name: val(f.name), number, expMonth: exp.month, expYear: exp.year, csc: val(f.csc), type: val(f.type) || detectCardType(number) || "" };
}

const CARD_TYPE_NAMES: [RegExp, string][] = [
  [/visa/i, "Visa"],
  [/master ?card|^mc$/i, "Mastercard"],
  [/amex|american express/i, "American Express"],
  [/discover/i, "Discover"],
  [/diners/i, "Diners Club"],
  [/jcb/i, "JCB"],
  [/union ?pay/i, "UnionPay"],
  [/maestro/i, "Maestro"],
  [/rupay/i, "RuPay"],
];
/** "MASTERCARD" / "mc" from a form → the template's option "Mastercard" */
export function cardTypeName(s: string): string {
  for (const [re, name] of CARD_TYPE_NAMES) if (re.test(s.trim())) return name;
  return "";
}

export const isCard = (i: Item) => i.category === "CREDIT_CARD" && itemState(i) === "active" && !isTemplate(i);
export const isIdentity = (i: Item) => i.category === "IDENTITY" && itemState(i) === "active" && !isTemplate(i);

/** "Visa •••• 1111 · 07/29" */
export function cardSubtitle(item: Item): string {
  const c = cardFromItem(item);
  const parts = [c.number ? `${c.type ? c.type + " " : ""}•••• ${cardLast4(c.number)}` : c.type, c.expMonth && c.expYear ? `${c.expMonth}/${c.expYear.slice(-2)}` : ""];
  return parts.filter(Boolean).join(" · ") || "Credit card";
}

function setField(item: Item, field: Field | undefined, value: string, fallback: { label: string; type: Field["type"]; section?: string }) {
  if (field) {
    field.value = value;
    return;
  }
  if (!value) return;
  const sec: Section = (fallback.section && item.sections.find((s) => s.title === fallback.section)) || item.sections[0];
  sec.fields.push({ id: newId(), type: fallback.type, label: fallback.label, value });
}

/** Writes a captured card into a (new or existing) Credit Card item; empty values never erase anything. */
export function applyCard(item: Item, c: CardData): Item {
  const f = cardFields(item);
  if (c.name) setField(item, f.name, c.name, { label: "cardholder name", type: "text" });
  if (c.number) setField(item, f.number, digits(c.number), { label: "number", type: "creditCardNumber" });
  const type = cardTypeName(c.type) || (val(f.type) ? "" : detectCardType(c.number) ?? "");
  if (type) setField(item, f.type, type, { label: "type", type: "creditCardType" });
  if (c.csc) setField(item, f.csc, c.csc, { label: "verification number", type: "concealed" });
  if (c.expMonth && c.expYear) setField(item, f.expiry, `${c.expYear}-${c.expMonth}`, { label: "expiry date", type: "monthYear" });
  if (!item.title) item.title = `${type || cardTypeName(val(f.type)) || "Card"} •••• ${cardLast4(c.number)}`;
  return item;
}

/** what a captured card would change in a saved one (labels to show), empty when nothing */
export function cardChanges(item: Item, c: CardData): string[] {
  const cur = cardFromItem(item);
  const out: string[] = [];
  if (c.expMonth && c.expYear && (c.expMonth !== cur.expMonth || c.expYear !== cur.expYear)) out.push(msg("expiry date"));
  if (c.name && normText(c.name) !== normText(cur.name)) out.push(msg("cardholder name"));
  if (c.csc && c.csc !== cur.csc) out.push(msg("verification number"));
  if (c.type && !cur.type && cardTypeName(c.type)) out.push(msg("type"));
  return out;
}

export const sameCardNumber = (item: Item, number: string) => {
  const n = digits(number);
  return !!n && cardFromItem(item).number === n;
};

// ───────────────────────────── identities ─────────────────────────────

function idFields(item: Pick<Item, "sections">) {
  const fields = allFields(item);
  return {
    first: byLabel(item, "first name"),
    middle: byLabel(item, "initial", "middle name"),
    last: byLabel(item, "last name"),
    birth: byLabel(item, "birth date", "date of birth"),
    company: byLabel(item, "company"),
    jobTitle: byLabel(item, "job title", "occupation"),
    address: fields.find((f) => f.type === "address"),
    phone: [byLabel(item, "default phone"), byLabel(item, "cell"), byLabel(item, "home"), byLabel(item, "business"), fields.find((f) => f.type === "phone")],
    email: byLabel(item, "email") ?? fields.find((f) => f.type === "email"),
  };
}

export function identityFromItem(item: Item): IdentityData {
  const f = idFields(item);
  const a = f.address?.address;
  return {
    ...emptyIdentity(),
    firstName: val(f.first),
    middleName: val(f.middle),
    lastName: val(f.last),
    email: val(f.email),
    phone: f.phone.map(val).find(Boolean) ?? "",
    company: val(f.company),
    jobTitle: val(f.jobTitle),
    street: a?.street.trim() ?? "",
    city: a?.city.trim() ?? "",
    region: a?.state.trim() ?? "",
    postcode: a?.zip.trim() ?? "",
    country: a?.country.trim() ?? "",
    birthDate: /^\d{4}-\d{2}-\d{2}$/.test(val(f.birth)) ? val(f.birth) : "",
  };
}

/** "Alice Example · 1 Market St, San Francisco" */
export function identitySubtitle(item: Item): string {
  const d = identityFromItem(item);
  const place = [d.street.split("\n")[0], d.city].filter(Boolean).join(", ");
  return [fullName(d), place].filter(Boolean).join(" · ") || d.email || "Identity";
}

/** Writes a captured address into a (new or existing) Identity item; empty values never erase anything. */
export function applyIdentity(item: Item, d: IdentityData): Item {
  const f = idFields(item);
  const ident = "Identification";
  if (d.firstName) setField(item, f.first, d.firstName, { label: "first name", type: "text", section: ident });
  if (d.middleName) setField(item, f.middle, d.middleName, { label: "initial", type: "text", section: ident });
  if (d.lastName) setField(item, f.last, d.lastName, { label: "last name", type: "text", section: ident });
  if (d.birthDate) setField(item, f.birth, d.birthDate, { label: "birth date", type: "date", section: ident });
  if (d.company) setField(item, f.company, d.company, { label: "company", type: "text", section: ident });
  if (d.jobTitle) setField(item, f.jobTitle, d.jobTitle, { label: "job title", type: "text", section: ident });
  if (d.street || d.city || d.region || d.postcode || d.country) {
    let addr = f.address;
    if (!addr) {
      addr = { id: newId(), type: "address", label: "address", value: "" };
      const sec = item.sections.find((s) => s.title === "Address") ?? item.sections[0];
      sec.fields.unshift(addr);
    }
    const cur = addr.address ?? { street: "", city: "", state: "", zip: "", country: "" };
    addr.address = {
      street: d.street || cur.street,
      city: d.city || cur.city,
      state: d.region || cur.state,
      zip: d.postcode || cur.zip,
      country: d.country || cur.country,
    };
  }
  if (d.phone) setField(item, f.phone.find((p) => p && !val(p)) ?? f.phone.find(Boolean), d.phone, { label: "default phone", type: "phone", section: "Address" });
  if (d.email) setField(item, f.email, d.email, { label: "email", type: "email", section: "Internet Details" });
  if (!item.title) item.title = fullName(d) || d.street.split("\n")[0] || "Address";
  return item;
}

const sameText = (a: string, b: string) => normText(a) === normText(b);
const firstLine = (s: string) => s.split("\n")[0] ?? "";

/** A saved identity is the same address when the first street line and the postcode (or city) agree. */
export function sameAddress(item: Item, d: IdentityData): boolean {
  const cur = identityFromItem(item);
  if (!d.street || !cur.street || !sameText(firstLine(d.street), firstLine(cur.street))) return false;
  if (d.postcode && cur.postcode) return sameText(d.postcode, cur.postcode);
  return sameText(d.city, cur.city);
}

/** what a captured address would change or add in a saved identity (labels to show), empty when nothing */
export function identityChanges(item: Item, d: IdentityData): string[] {
  const cur = identityFromItem(item);
  const out: string[] = [];
  const differs = (a: string, b: string) => !!a && !sameText(a, b);
  if (differs(d.firstName, cur.firstName) || differs(d.lastName, cur.lastName)) out.push(msg("name"));
  if (differs(d.street, cur.street)) out.push(msg("street"));
  if (differs(d.city, cur.city)) out.push(msg("city"));
  if (d.region && !sameRegion(d.region, cur.region) && !sameText(d.region, cur.region)) out.push(msg("state / province"));
  if (differs(d.postcode, cur.postcode)) out.push(msg("postcode"));
  if (d.country && !sameCountry(d.country, cur.country) && !sameText(d.country, cur.country)) out.push(msg("country"));
  // contact details that differ are often on purpose (a work email for one shop): only fill gaps
  if (d.phone && !cur.phone) out.push(msg("phone"));
  if (d.email && !cur.email) out.push(msg("email"));
  if (d.company && !cur.company) out.push(msg("company"));
  if (d.birthDate && !cur.birthDate) out.push(msg("birth date"));
  return out;
}
