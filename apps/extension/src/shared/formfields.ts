/**
 * Credit-card and address/identity form detection, and the values to fill or capture — pure functions
 * over field descriptions (no DOM), so they run in unit tests. The content script turns real elements
 * into `FieldDesc`s (src/content/forms.ts).
 *
 * Detection order: the `autocomplete` attribute (HTML autofill tokens) when present, then the field's
 * name / id / label / placeholder / aria-label / title against keyword rules (English plus common German,
 * French, Spanish and Italian words), then the options of a <select> (months, years, countries, card
 * brands), then the neighbourhood: split card-number boxes, a bare "Name" next to the card number, weak
 * words ("security code", "MM") that only count when the form has a card number.
 */
import { countryCode, countryName, normText, sameCountry, sameRegion } from "./geo.ts";

export type CardPart = "cc-name" | "cc-given-name" | "cc-family-name" | "cc-number" | "cc-exp" | "cc-exp-month" | "cc-exp-year" | "cc-csc" | "cc-type";
export type IdentityPart =
  | "name"
  | "given-name"
  | "additional-name"
  | "family-name"
  | "email"
  | "tel"
  | "tel-country-code"
  | "organization"
  | "organization-title"
  | "street-address"
  | "address-line1"
  | "address-line2"
  | "address-line3"
  | "address-level2"
  | "address-level1"
  | "postal-code"
  | "country"
  | "bday"
  | "bday-day"
  | "bday-month"
  | "bday-year";
export type FormPart = CardPart | IdentityPart;
export type FormKind = "card" | "identity";

export interface OptionDesc {
  value: string;
  text: string;
}

/** What the content script knows about one form control. */
export interface FieldDesc {
  tag: "input" | "select" | "textarea";
  /** input type, lowercased ("text" when missing) */
  type: string;
  name: string;
  id: string;
  autocomplete: string;
  placeholder: string;
  ariaLabel: string;
  title: string;
  /** text of its <label>s / aria-labelledby, or the text right before it */
  label: string;
  /** -1 when not set */
  maxLength: number;
  options: OptionDesc[];
  /** current value (for a select: the selected option's value) */
  value: string;
  /** a select's selected option text */
  selectedText?: string;
}

export const CARD_PARTS = new Set<FormPart>(["cc-name", "cc-given-name", "cc-family-name", "cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc", "cc-type"]);
export const kindOf = (p: FormPart): FormKind => (CARD_PARTS.has(p) ? "card" : "identity");

// ───────────────────────────── text normalisation ─────────────────────────────

/** "billingAddress_line1" → "billing address line1"; glued card words are split ("ccexpmonth" → "cc exp month") */
export function words(s: string): string {
  let w = s
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .replace(/[_\-.[\]:#*()$/\\|,;+="'<>?!{}]+/g, " ");
  for (let i = 0; i < 2; i++)
    w = w.replace(/(^|\s|cc|card|credit|debit)(cc|card|exp|expiry|expiration|credit|debit)(number|num|no|name|holder|month|year|date|mm|yy|yyyy|type|code|cvc|cvv|csc|exp|expiry|card)(?=\s|$|\d)/g, "$1$2 $3");
  return w.replace(/\s+/g, " ").trim();
}

/** each hint source is tested on its own, so words from different attributes never combine */
function sources(f: FieldDesc): string[] {
  return [f.name, f.id, f.placeholder, f.ariaLabel, f.title, f.label].filter(Boolean).map((s) => words(s.slice(0, 160)));
}
const any = (srcs: string[], re: RegExp) => srcs.some((s) => re.test(s));

// ───────────────────────────── autocomplete tokens ─────────────────────────────

const AC_PARTS: Record<string, FormPart> = {
  "cc-name": "cc-name",
  "cc-given-name": "cc-given-name",
  "cc-family-name": "cc-family-name",
  "cc-number": "cc-number",
  "cc-exp": "cc-exp",
  "cc-exp-month": "cc-exp-month",
  "cc-exp-year": "cc-exp-year",
  "cc-csc": "cc-csc",
  "cc-type": "cc-type",
  name: "name",
  "given-name": "given-name",
  "additional-name": "additional-name",
  "family-name": "family-name",
  email: "email",
  tel: "tel",
  "tel-national": "tel",
  "tel-country-code": "tel-country-code",
  organization: "organization",
  "organization-title": "organization-title",
  "street-address": "street-address",
  "address-line1": "address-line1",
  "address-line2": "address-line2",
  "address-line3": "address-line3",
  "address-level2": "address-level2",
  "address-level1": "address-level1",
  "postal-code": "postal-code",
  country: "country",
  "country-name": "country",
  bday: "bday",
  "bday-day": "bday-day",
  "bday-month": "bday-month",
  "bday-year": "bday-year",
};

/** the field name token of an autocomplete attribute ("section-x shipping address-line1" → "address-line1") */
export function autocompleteToken(ac: string): string {
  const toks = ac.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const t = toks.filter((x) => x !== "webauthn");
  return t[t.length - 1] ?? "";
}

/** "shipping" / "billing" / "section-foo" part of the autocomplete attribute */
export function autocompleteSection(ac: string): string {
  return ac
    .toLowerCase()
    .split(/\s+/)
    .filter((x) => x.startsWith("section-") || x === "shipping" || x === "billing")
    .join(" ");
}

// ───────────────────────────── keyword rules ─────────────────────────────

const NOT_FORM = /\b(search|query|coupon|promo( code)?|voucher|gift ?cards?|discount|captcha|referral|newsletter|comments?|message|quantity|qty|loyalty|member(ship)?|library|rewards?|bonus|club ?card|frequent ?(flyer|traveller|guest)|treue\w*|kundenkarte|fidelidad|(id|identity|insurance|health|medicare|student|sim|access|fuel) ?card|subject)\b|\bfid[eé]lit[eé]|\bfedelt[aà]/;
const NOT_NAME = /\b(user ?name|login|nick ?name|screen ?name|company|business|organi[sz]ation|file|bank|product|group|team|pet|street|city|domain|site|account|card|holder|event|project|store|shop|item|campaign|list)\b/;
const NOT_ADDRESS = /\b(e ?mail|ip|web|mac|wallet|bitcoin|btc|eth|crypto|server|url|website)( ?address)?\b|\bemail\b/;

const R = {
  ccNumber:
    /\b(card ?(number|num|no|nr|#)|cc ?(number|num|no|nr)|ccnum(ber)?|cardnum(ber)?|credit card( (number|num|no))?|debit card( (number|num|no))?|creditcard|kartennummer|num[eé]ro (de )?(la )?carte|n[uú]mero (de )?(la )?tarjeta|numero (della )?carta|pan)\b/,
  ccCscStrong: /\b(cvc2?|cvv2?|cvn|csc|ccv|cvd|card ?code|card (verification|security)( (code|number|value))?|kartenpr[uü]fnummer|pr[uü]fnummer|cryptogramme( visuel)?|c[oó]digo de seguridad|codice di sicurezza)\b/,
  ccCscWeak: /\b(security ?(code|number|no)|sec ?code|verification ?(number|value|code)|cid)\b/,
  ccType: /\b(card ?type|cc ?type|card ?brand|type of card|card ?network|kartentyp|kartenart|tipo de tarjeta|type de carte)\b/,
  ccName:
    /\b(card ?holder( ?name)?|name on (the )?card|cc ?name|card ?name|holder ?name|name ?on ?card|account ?holder|karteninhaber|inhaber|titular( de la tarjeta)?|nom du titulaire|nom sur la carte|intestatario)\b/,
  ccExp: /\b(expir\w*|exp ?date|exp|valid (thru|through|until|till|to)|good (thru|through)|g[uü]ltig bis|ablauf\w*|date d'expiration|date d expiration|fecha de (vencimiento|caducidad)|vencimiento|caducidad|scadenza)\b/,
  ccExpFormat: /\b(mm ?\/? ?(yy|yyyy|aa|jj)|mmyy|mmyyyy)\b/,
  month: /\b(month|mon|mo|mm|monat|mois|mes|mese)\b/,
  year: /\b(year|yr|yy|yyyy|jahr|jj|ann[eé]e|a[nñ]o|aa|anno)\b/,
  day: /\b(day|dd|tag|jour|d[ií]a|giorno)\b/,

  email: /\b(e ?mail( address)?|courriel|correo( electr[oó]nico)?)\b/,
  telCountry: /\b(country ?(calling )?code|dial(l?ing)? ?code|phone ?(prefix|country( code)?)|calling ?code|international ?code)\b/,
  tel: /\b(phone( number)?|telephone|tel|mobile( number)?|cell( ?phone)?|handy|telefon\w*|t[eé]l[eé]phone|tel[eé]fono|contact number)\b/,
  organization: /\b(company( name)?|organi[sz]ation( name)?|business( name)?|employer|firma|firmenname|entreprise|soci[eé]t[eé]|empresa|azienda)\b/,
  orgTitle: /\b(job ?title|occupation|profession)\b/,
  line3: /\b(address ?(line)? ?3|addr ?3|street ?3|line ?3)\b/,
  line2:
    /\b(address ?(line)? ?2|addr ?2|street ?2|line ?2|apartment|apt|suite|unit|flat|floor|building|bldg|address (additional|complement|supplement)|adresszusatz|compl[eé]ment( d'adresse)?)\b/,
  line1:
    /\b(address ?(line)? ?1|addr ?1|street ?1|line ?1|street( address)?|street ?name|address|addr|strasse|stra[sß]e|rue|calle|direcci[oó]n|adresse|indirizzo|house ?(number|no|nr)|hausnummer)\b/,
  city: /\b(city|town|locality|suburb|municipality|stadt|ort|ville|ciudad|citt[aà]|localit[eé]|address level ?2)\b/,
  region: /\b(state|province|region|county|prefecture|territory|bundesland|provinz|provincia|r[eé]gion|[eé]tat|estado|address level ?1)\b/,
  postal: /\b(zip( ?code)?|zipcode|postal( ?code)?|postalcode|post ?code|postcode|plz|postleitzahl|code postal|c[oó]digo postal|eircode)\b/,
  country: /\b(country( name| code)?|pays|pa[ií]s|nazione)\b/,
  bday: /\b(birth ?(date|day)|date of birth|dob|bday|birthdate|birthday|geburts\w*|date de naissance|fecha de nacimiento|data (di nascita|de nascimento|urodzenia)|geboortedatum|f[øo]dselsda(to|g)|f[öo]delsedatum)\b|生年月日|出生日期/,
  given: /\b(first ?name|given ?name|fname|forename|first|vorname|pr[eé]nom|nombre( de pila)?|nome)\b/,
  middle: /\b(middle ?(name|initial)|mname|initial)\b/,
  family: /\b(last ?name|surname|family ?name|lname|nachname|familienname|apellidos?|nom( de famille)?|cognome|last)\b/,
  name: /\b(full ?name|your ?name|name|contact ?name|recipient( name)?|addressee|nombre completo|nom complet|vollst[aä]ndiger name)\b/,
};

const SKIP_TYPES = new Set(["hidden", "submit", "button", "reset", "image", "checkbox", "radio", "file", "range", "color", "password", "search"]);

interface Guess {
  part: FormPart;
  /** from autocomplete or unambiguous words; weak guesses need a card number in the same form */
  strong: boolean;
}

// ───────────────────────────── select options ─────────────────────────────

const MONTHS_EN = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];

/** 1–12 for an option that names a month ("01", "1", "Jan", "01 - January"), else 0 */
export function optionMonth(o: OptionDesc): number {
  for (const s of [o.value, o.text]) {
    const t = s.trim().toLowerCase();
    if (/^\d{1,2}$/.test(t)) {
      const n = Number(t);
      if (n >= 1 && n <= 12) return n;
    }
    const lead = /^(\d{1,2})\s*[-–./:)]?\s*[a-z]/.exec(t);
    if (lead && Number(lead[1]) >= 1 && Number(lead[1]) <= 12) return Number(lead[1]);
    const name = MONTHS_EN.findIndex((m) => t === m || t.startsWith(m.slice(0, 3)) || t.endsWith(m));
    if (name >= 0 && /^[a-z]/.test(t.replace(/^\d+\s*[-–./:)]?\s*/, ""))) return name + 1;
  }
  return 0;
}

/** the 4-digit year an option stands for ("2027", "27"), else 0 */
export function optionYear(o: OptionDesc): number {
  for (const s of [o.value, o.text]) {
    const t = s.trim();
    if (/^\d{4}$/.test(t)) return Number(t);
    if (/^\d{2}$/.test(t) && o.value.trim() === o.text.trim()) return 2000 + Number(t);
  }
  const v = o.value.trim();
  if (/^\d{2}$/.test(v) && /^\d{4}$/.test(o.text.trim())) return Number(o.text.trim());
  return 0;
}

const CARD_BRANDS = /visa|master ?card|amex|american express|discover|diners|jcb|unionpay|maestro|rupay/i;

type OptionsKind = "months" | "future-years" | "past-years" | "days" | "countries" | "card-brands" | null;

function optionsKind(options: OptionDesc[], now = new Date()): OptionsKind {
  const real = options.filter((o) => o.value.trim() || o.text.trim());
  if (real.length < 2) return null;
  if (real.filter((o) => CARD_BRANDS.test(o.text) || CARD_BRANDS.test(o.value)).length >= 2) return "card-brands";
  const months = new Set(real.map(optionMonth).filter(Boolean));
  if (months.size === 12 && real.length <= 14) return "months";
  const years = real.map(optionYear).filter(Boolean);
  if (years.length >= 3 && years.length >= real.length - 2) {
    const y = now.getFullYear();
    const max = Math.max(...years);
    const min = Math.min(...years);
    // (a list may start a year or more from now)
    if (min >= y - 1 && max >= y + 2) return "future-years";
    if (max <= y && years.length >= 4) return "past-years";
  }
  const days = real.filter((o) => /^\d{1,2}$/.test(o.value.trim() || o.text.trim()) && Number(o.value.trim() || o.text.trim()) <= 31);
  if (days.length >= 28 && real.length <= 33) return "days";
  if (real.length >= 20 && real.filter((o) => countryCode(o.text) || countryCode(o.value)).length >= real.length * 0.6) return "countries";
  return null;
}

// ───────────────────────────── classification ─────────────────────────────

function classifyOne(f: FieldDesc): Guess | null {
  if (f.tag === "input" && SKIP_TYPES.has(f.type)) return null;
  const tok = autocompleteToken(f.autocomplete);
  if (tok === "off" || tok === "on" || !tok) {
    /* fall through to heuristics */
  } else if (AC_PARTS[tok]) return { part: AC_PARTS[tok], strong: true };
  else if (["username", "current-password", "new-password", "one-time-code", "nickname", "url", "photo", "sex", "language"].includes(tok)) return null;

  const srcs = sources(f);
  if (any(srcs, NOT_FORM)) return null;
  const opts = f.tag === "select" ? optionsKind(f.options) : null;

  // ── card ──
  if (any(srcs, R.ccCscStrong)) return { part: "cc-csc", strong: true };
  if (any(srcs, R.ccType) || opts === "card-brands") return { part: "cc-type", strong: true };
  const exp = any(srcs, R.ccExp) || any(srcs, R.ccExpFormat);
  if (exp && !any(srcs, R.bday)) {
    const m = any(srcs, R.month) || opts === "months";
    const y = any(srcs, R.year) || opts === "future-years";
    const fmt = any(srcs, R.ccExpFormat);
    if (fmt || (m && y && f.tag !== "select")) return { part: "cc-exp", strong: true };
    if (m) return { part: "cc-exp-month", strong: true };
    if (y) return { part: "cc-exp-year", strong: true };
    if (f.type === "month") return { part: "cc-exp", strong: true };
    return { part: "cc-exp", strong: true };
  }
  if (any(srcs, R.ccName)) return { part: "cc-name", strong: true };
  if (any(srcs, R.ccNumber)) return { part: "cc-number", strong: true };
  if (any(srcs, R.ccCscWeak) && f.tag === "input") return { part: "cc-csc", strong: false };

  // ── identity ──
  if (f.type === "email" || any(srcs, R.email)) return { part: "email", strong: true };
  if (any(srcs, R.telCountry)) return { part: "tel-country-code", strong: true };
  if (any(srcs, R.bday) || (f.type === "date" && any(srcs, /\bborn\b/))) {
    const d = any(srcs, R.day) && !any(srcs, R.month);
    const m = (any(srcs, R.month) && !any(srcs, R.day)) || opts === "months";
    const y = (any(srcs, R.year) && !any(srcs, R.month)) || opts === "past-years";
    if (f.tag === "select" || f.maxLength === 2 || f.maxLength === 4) {
      if (opts === "days" || d) return { part: "bday-day", strong: true };
      if (m) return { part: "bday-month", strong: true };
      if (y) return { part: "bday-year", strong: true };
    }
    return { part: "bday", strong: true };
  }
  if (any(srcs, R.organization)) return { part: "organization", strong: true };
  if (any(srcs, R.orgTitle)) return { part: "organization-title", strong: true };
  const notAddr = any(srcs, NOT_ADDRESS);
  if (any(srcs, R.line3) && !notAddr) return { part: "address-line3", strong: true };
  if (any(srcs, R.line2) && !notAddr) return { part: "address-line2", strong: true };
  if (any(srcs, R.postal)) return { part: "postal-code", strong: true };
  if (any(srcs, R.city)) return { part: "address-level2", strong: true };
  if (any(srcs, R.country) || opts === "countries" || (f.tag === "select" && any(srcs, /\b(land|staat)\b/))) return { part: "country", strong: true };
  if (any(srcs, R.region)) return { part: "address-level1", strong: true };
  if (any(srcs, R.line1) && !notAddr) return { part: f.tag === "textarea" ? "street-address" : "address-line1", strong: true };
  if (any(srcs, R.middle)) return { part: "additional-name", strong: true };
  if (any(srcs, R.given)) return { part: "given-name", strong: true };
  if (any(srcs, R.family)) return { part: "family-name", strong: true };
  if (any(srcs, R.name) && !any(srcs, NOT_NAME)) return { part: "name", strong: true };
  if (any(srcs, R.tel) || f.type === "tel") return { part: "tel", strong: any(srcs, R.tel) };
  if (opts === "months") return { part: "cc-exp-month", strong: false };
  if (opts === "future-years") return { part: "cc-exp-year", strong: false };
  return null;
}

const NUMBER_LIKE = new Set(["text", "tel", "number", ""]);

/**
 * Classifies the fields of one form (in document order). Weak guesses are dropped unless the form has a
 * card number; split card-number boxes become `cc-number` (see `numberGroups`).
 */
export function classifyFields(fields: FieldDesc[]): (FormPart | null)[] {
  const guesses = fields.map(classifyOne);
  const hasCard = guesses.some((g) => g?.strong && (g.part === "cc-number" || g.part === "cc-csc"));
  const out: (FormPart | null)[] = guesses.map((g) => (g && (g.strong || hasCard) ? g.part : null));
  if (!hasCard) {
    // weak tel guesses (type=tel without words) are fine outside card forms
    guesses.forEach((g, i) => {
      if (g && !g.strong && g.part === "tel") out[i] = "tel";
    });
  }

  // split card number: a short card-number box followed by unlabelled boxes of the same kind
  for (let i = 0; i < fields.length; i++) {
    if (out[i] !== "cc-number") continue;
    const ml = fields[i].maxLength;
    if (!(ml >= 3 && ml <= 6)) continue;
    let j = i + 1;
    let n = 1;
    while (j < fields.length && n < 4) {
      const f = fields[j];
      const shortBox = f.tag === "input" && NUMBER_LIKE.has(f.type) && f.maxLength >= 3 && f.maxLength <= 6;
      if (out[j] === "cc-number" || (shortBox && (out[j] === null || out[j] === "tel"))) {
        out[j] = "cc-number";
        j++;
        n++;
      } else break;
    }
    i = j - 1;
  }

  // a type=tel box right after the card number in a card form is part of the card, not a phone number
  if (hasCard) {
    for (let i = 0; i < fields.length; i++) {
      if (out[i] === "tel" && !guesses[i]?.strong) out[i] = null;
    }
    // "Name" right next to card fields (and no address in this form) is the cardholder
    const hasAddress = out.some((p) => p === "address-line1" || p === "street-address" || p === "postal-code" || p === "address-level2");
    if (!hasAddress && !out.includes("cc-name")) {
      for (let i = 0; i < out.length; i++) {
        if (out[i] !== "name") continue;
        const near = [out[i - 2], out[i - 1], out[i + 1], out[i + 2]].some((p) => p && CARD_PARTS.has(p));
        if (near) out[i] = "cc-name";
      }
    }
    // a card form's lone "Month" / "Year" selects
    for (let i = 0; i < fields.length; i++) {
      if (out[i] || fields[i].tag !== "select") continue;
      const k = optionsKind(fields[i].options);
      if (k === "months") out[i] = "cc-exp-month";
      else if (k === "future-years") out[i] = "cc-exp-year";
    }
  }
  // bday-month followed by an unlabelled year select / input
  for (let i = 0; i < fields.length; i++) {
    if (out[i] === "bday-month" || out[i] === "bday-day") {
      for (let j = i + 1; j < Math.min(fields.length, i + 3); j++) {
        if (out[j]) continue;
        const k = fields[j].tag === "select" ? optionsKind(fields[j].options) : null;
        if (k === "past-years" || (fields[j].maxLength === 4 && /^y/i.test(fields[j].placeholder))) out[j] = "bday-year";
        else if (k === "months") out[j] = "bday-month";
        else if (k === "days") out[j] = "bday-day";
      }
    }
  }
  return out;
}

/** groups of consecutive cc-number fields (split boxes); single fields are groups of one */
export function numberGroups(parts: (FormPart | null)[]): number[][] {
  const groups: number[][] = [];
  let cur: number[] = [];
  parts.forEach((p, i) => {
    if (p === "cc-number" && (cur.length === 0 || cur[cur.length - 1] === i - 1)) cur.push(i);
    else {
      if (cur.length) groups.push(cur);
      cur = p === "cc-number" ? [i] : [];
    }
  });
  if (cur.length) groups.push(cur);
  return groups;
}

/** how many fields of each kind a form has */
export function formSummary(parts: (FormPart | null)[]): { card: number; identity: number; cardNumber: boolean; address: boolean } {
  const kinds = new Set<FormPart>();
  for (const p of parts) if (p) kinds.add(p);
  const card = [...kinds].filter((p) => CARD_PARTS.has(p)).length;
  const identity = kinds.size - card;
  const address = ["address-line1", "street-address", "address-level2", "postal-code"].filter((p) => kinds.has(p as FormPart)).length >= 2;
  return { card, identity, cardNumber: kinds.has("cc-number"), address };
}

// ───────────────────────────── data ─────────────────────────────

export interface CardData {
  name: string;
  number: string;
  /** "01"–"12" or "" */
  expMonth: string;
  /** 4-digit year or "" */
  expYear: string;
  csc: string;
  type: string;
}

export interface IdentityData {
  firstName: string;
  middleName: string;
  lastName: string;
  email: string;
  phone: string;
  company: string;
  jobTitle: string;
  /** may have several lines */
  street: string;
  city: string;
  region: string;
  postcode: string;
  country: string;
  /** YYYY-MM-DD or "" */
  birthDate: string;
}

export const emptyIdentity = (): IdentityData => ({
  firstName: "",
  middleName: "",
  lastName: "",
  email: "",
  phone: "",
  company: "",
  jobTitle: "",
  street: "",
  city: "",
  region: "",
  postcode: "",
  country: "",
  birthDate: "",
});

export const fullName = (d: Pick<IdentityData, "firstName" | "middleName" | "lastName">) => [d.firstName, d.middleName, d.lastName].filter(Boolean).join(" ");

export function splitName(full: string): { first: string; last: string } {
  const p = full.trim().split(/\s+/).filter(Boolean);
  if (p.length < 2) return { first: p[0] ?? "", last: "" };
  return { first: p.slice(0, -1).join(" "), last: p[p.length - 1] };
}

/** street lines: an explicit newline, otherwise everything after the first comma goes to line 2 */
export function streetLines(street: string): [string, string, string] {
  const lines = street
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length >= 2) return [lines[0], lines[1], lines.slice(2).join(", ")];
  return [lines[0] ?? "", "", ""];
}

export const digits = (s: string) => s.replace(/\D/g, "");

export function luhn(num: string): boolean {
  const d = digits(num);
  if (d.length < 12 || d.length > 19) return false;
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = Number(d[d.length - 1 - i]);
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
  }
  return sum % 10 === 0;
}

/** "YYYY-MM", "MM/YYYY", "MM/YY", "MMYY" → { month: "MM", year: "YYYY" } */
export function parseExpiry(v: string): { month: string; year: string } {
  const s = v.trim();
  let m: RegExpExecArray | null;
  if ((m = /^(\d{4})-(\d{1,2})/.exec(s))) return { month: m[2].padStart(2, "0"), year: m[1] };
  if ((m = /^(\d{1,2})\s*[/\-. ]\s*(\d{4}|\d{2})$/.exec(s))) return { month: m[1].padStart(2, "0"), year: m[2].length === 2 ? `20${m[2]}` : m[2] };
  if ((m = /^(\d{2})(\d{2})$/.exec(s))) return { month: m[1], year: `20${m[2]}` };
  if ((m = /^(\d{2})(\d{4})$/.exec(s))) return { month: m[1], year: m[2] };
  return { month: "", year: "" };
}

// ───────────────────────────── values to fill ─────────────────────────────

/** what to put in a field: a text value, or the index of the option to select */
export type FillValue = { text: string } | { option: number };

function pickOption(f: FieldDesc, test: (o: OptionDesc) => boolean): FillValue | null {
  const i = f.options.findIndex((o) => (o.value.trim() || o.text.trim()) && test(o));
  return i >= 0 ? { option: i } : null;
}

const optEq = (o: OptionDesc, s: string) => {
  const n = normText(s);
  return !!n && (normText(o.value) === n || normText(o.text) === n);
};

/** "MM/YY" style, from the placeholder / label / maxlength */
export function expiryFormat(f: FieldDesc): { sep: string; yearLen: 2 | 4; monthFirst: boolean } {
  const hint = [f.placeholder, f.label, f.ariaLabel, f.title].join(" ");
  const m = /\b(mm|MM|Mm)(\s*[/\-.]?\s*)(yyyy|YYYY|yy|YY|jj|JJ|aa|AA|jjjj|aaaa)\b/.exec(hint);
  if (m) return { sep: m[2], yearLen: m[3].length === 4 ? 4 : 2, monthFirst: true };
  const y = /\b(yyyy|YYYY|yy|YY)(\s*[/\-.]?\s*)(mm|MM)\b/.exec(hint);
  if (y) return { sep: y[2], yearLen: y[1].length === 4 ? 4 : 2, monthFirst: false };
  if (f.maxLength === 4) return { sep: "", yearLen: 2, monthFirst: true };
  if (f.maxLength === 6) return { sep: "", yearLen: 4, monthFirst: true };
  if (f.maxLength === 7) return { sep: "/", yearLen: 4, monthFirst: true };
  return { sep: "/", yearLen: 2, monthFirst: true };
}

function formatExpiry(f: FieldDesc, month: string, year: string): string {
  if (f.type === "month") return `${year}-${month}`;
  const fmt = expiryFormat(f);
  const y = fmt.yearLen === 2 ? year.slice(-2) : year;
  return fmt.monthFirst ? `${month}${fmt.sep}${y}` : `${y}${fmt.sep}${month}`;
}

function monthValue(f: FieldDesc, month: string): FillValue | null {
  const n = Number(month);
  if (!n) return null;
  if (f.tag === "select") return pickOption(f, (o) => optionMonth(o) === n);
  return { text: f.maxLength === 1 ? String(n) : month.padStart(2, "0") };
}

function yearValue(f: FieldDesc, year: string): FillValue | null {
  const n = Number(year);
  if (!n) return null;
  if (f.tag === "select") return pickOption(f, (o) => optionYear(o) === n);
  const two = f.maxLength === 2 || /^\s*(yy|jj|aa)\s*$/i.test(f.placeholder);
  return { text: two ? year.slice(-2) : year };
}

/** card-number chunk sizes for split boxes (their maxlengths; 4 when unknown, the rest in the last box) */
export function splitNumber(number: string, maxLengths: number[]): string[] {
  const d = digits(number);
  const out: string[] = [];
  let pos = 0;
  maxLengths.forEach((ml, i) => {
    const last = i === maxLengths.length - 1;
    const size = last ? Math.max(ml > 0 ? ml : d.length - pos, 0) : ml > 0 ? ml : 4;
    out.push(d.slice(pos, pos + size));
    pos += size;
  });
  return out;
}

function brandMatches(o: OptionDesc, type: string): boolean {
  const t = normText(type);
  if (!t) return false;
  const txt = `${normText(o.text)} ${normText(o.value)}`;
  const alias: Record<string, RegExp> = {
    visa: /\bvisa\b/,
    mastercard: /\bmaster ?card\b|\bmc\b/,
    "american express": /\bamerican express\b|\bamex\b/,
    discover: /\bdiscover\b/,
    "diners club": /\bdiners\b/,
    jcb: /\bjcb\b/,
    unionpay: /\bunion ?pay\b|\bcup\b/,
    maestro: /\bmaestro\b/,
    rupay: /\brupay\b/,
  };
  return (alias[t] ?? new RegExp(`\\b${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`)).test(txt);
}

/**
 * The value for one card field. `chunk` is this box's part of a split card number.
 */
export function cardValue(part: CardPart, f: FieldDesc, d: CardData, chunk?: string): FillValue | null {
  switch (part) {
    case "cc-number": {
      const num = chunk ?? digits(d.number);
      if (!num) return null;
      if (f.tag === "select") return null;
      // formatted boxes keep their own spacing; too-short boxes get digits only
      return { text: num };
    }
    case "cc-name":
      return d.name ? (f.tag === "select" ? null : { text: d.name }) : null;
    case "cc-given-name":
      return d.name ? { text: splitName(d.name).first } : null;
    case "cc-family-name":
      return d.name ? { text: splitName(d.name).last } : null;
    case "cc-csc":
      return d.csc && f.tag !== "select" ? { text: d.csc } : null;
    case "cc-exp":
      if (!d.expMonth || !d.expYear) return null;
      if (f.tag === "select") return pickOption(f, (o) => normText(o.text) === normText(`${d.expMonth}/${d.expYear.slice(-2)}`) || normText(o.value) === normText(`${d.expMonth}/${d.expYear.slice(-2)}`));
      return { text: formatExpiry(f, d.expMonth, d.expYear) };
    case "cc-exp-month":
      return monthValue(f, d.expMonth);
    case "cc-exp-year":
      return yearValue(f, d.expYear);
    case "cc-type":
      if (!d.type) return null;
      if (f.tag === "select") return pickOption(f, (o) => brandMatches(o, d.type));
      return { text: d.type };
  }
}

function dateParts(iso: string): { y: string; m: string; d: string } | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso.trim());
  return m ? { y: m[1], m: m[2], d: m[3] } : null;
}

function formatDate(f: FieldDesc, iso: string, lang: string): string {
  const p = dateParts(iso);
  if (!p) return "";
  if (f.type === "date") return iso;
  const shown = [f.placeholder, f.label, f.ariaLabel, f.title].map(dateOrder).find(Boolean);
  if (shown) return shown.map((x) => (typeof x === "string" ? x : x.part === "y" ? p.y.slice(-x.length) : p[x.part])).join("");
  const l = lang.toLowerCase();
  if (!l || /^en-us\b/.test(l)) return `${p.m}/${p.d}/${p.y}`;
  if (/^(ja|zh)\b/.test(l)) return `${p.y}/${p.m}/${p.d}`;
  if (/^(sv|lt|hu|ko|en-ca|fr-ca)\b/.test(l)) return `${p.y}-${p.m}-${p.d}`;
  return `${p.d}/${p.m}/${p.y}`;
}

type DatePart = { part: "y" | "m" | "d"; length: number };

/**
 * The order a date field shows: "DD/MM/YYYY", "TT.MM.JJJJ", "jj/mm/aaaa", "gg-mm-aaaa", "yyyymmdd", or an example
 * with an unmistakable day ("31.12.1990"). Parts and the separators between them.
 */
export function dateOrder(text: string): (DatePart | string)[] | null {
  const s = text.toLowerCase();
  const m =
    /(?<![\p{L}\d])([dtjgд]{1,2}|m{1,2}|м{1,2}|[yjaårг]{4}|yy|jj|aa)([^\p{L}\d]{1,3})([dtjgд]{1,2}|m{1,2}|м{1,2})([^\p{L}\d]{1,3})([dtjgд]{1,2}|m{1,2}|м{1,2}|[yjaårг]{4}|yy|jj|aa)(?![\p{L}\d])/u.exec(s) ??
    /(?<![\p{L}\d])(dd|tt|mm|yyyy|jjjj)()(mm|dd|tt)()(dd|tt|mm|yyyy|jjjj|yy)(?![\p{L}\d])/u.exec(s);
  if (m) {
    const toks = [m[1], m[3], m[5]];
    // "jj" is the day in French (jj/mm/aaaa) and the year in German and Dutch (TT.MM.JJ)
    const day = toks.some((x) => /^[dtgд]/.test(x) && x.length <= 2);
    const parts = toks.map((x): DatePart => ({ part: /^[mм]/.test(x) ? "m" : x.length === 4 || /^[yaår]/.test(x) || (/^j/.test(x) && day) ? "y" : "d", length: x.length === 4 ? 4 : 2 }));
    if (new Set(parts.map((x) => x.part)).size === 3) return [parts[0], m[2], parts[1], m[4], parts[2]];
  }
  const ex = /(?<!\d)(\d{4}|\d{1,2})([./\- ]{1,3})(\d{1,2})([./\- ]{1,3})(\d{4}|\d{1,2})(?!\d)/.exec(s);
  if (!ex) return null;
  const [a, b, c] = [ex[1], ex[3], ex[5]];
  const at = (part: DatePart["part"], x = ""): DatePart => ({ part, length: x.length || 2 });
  if (a.length === 4 && c.length <= 2 && Number(b) <= 12) return [at("y", a), ex[2], at("m"), ex[4], at("d")];
  if (c.length !== 4) return null;
  if (Number(a) > 12 && Number(b) <= 12) return [at("d"), ex[2], at("m"), ex[4], at("y", c)];
  if (Number(b) > 12 && Number(a) <= 12) return [at("m"), ex[2], at("d"), ex[4], at("y", c)];
  return null;
}

/** The value for one identity field. `lang` is the page's language (for date order). */
export function identityValue(part: IdentityPart, f: FieldDesc, d: IdentityData, lang = ""): FillValue | null {
  const text = (v: string): FillValue | null => {
    if (!v) return null;
    if (f.tag === "select") return pickOption(f, (o) => optEq(o, v));
    return { text: v };
  };
  const [l1, l2, l3] = streetLines(d.street);
  switch (part) {
    case "name":
      return text(fullName(d));
    case "given-name":
      return text(d.firstName);
    case "additional-name":
      return text(f.maxLength === 1 ? d.middleName.slice(0, 1) : d.middleName);
    case "family-name":
      return text(d.lastName);
    case "email":
      return text(d.email);
    case "tel": {
      if (!d.phone) return null;
      const v = f.maxLength > 0 && d.phone.length > f.maxLength ? digits(d.phone).slice(-f.maxLength) : d.phone;
      return { text: v };
    }
    case "tel-country-code":
      return null;
    case "organization":
      return text(d.company);
    case "organization-title":
      return text(d.jobTitle);
    case "street-address":
      return f.tag === "textarea" ? text(d.street) : text(streetLines(d.street).filter(Boolean).join(", "));
    case "address-line1":
      return text(l1);
    case "address-line2":
      return text(l2);
    case "address-line3":
      return text(l3);
    case "address-level2":
      return text(d.city);
    case "address-level1":
      if (!d.region) return null;
      if (f.tag === "select") return pickOption(f, (o) => sameRegion(o.value, d.region) || sameRegion(o.text, d.region));
      return { text: d.region };
    case "postal-code":
      return text(d.postcode);
    case "country": {
      if (!d.country) return null;
      if (f.tag === "select") return pickOption(f, (o) => sameCountry(o.value, d.country) || sameCountry(o.text, d.country));
      if (f.maxLength === 2) return { text: countryCode(d.country) ?? d.country };
      return { text: countryName(d.country) };
    }
    case "bday": {
      if (!d.birthDate) return null;
      return { text: formatDate(f, d.birthDate, lang) };
    }
    case "bday-day": {
      const p = dateParts(d.birthDate);
      if (!p) return null;
      if (f.tag === "select") return pickOption(f, (o) => Number(o.value || o.text) === Number(p.d));
      return { text: p.d };
    }
    case "bday-month": {
      const p = dateParts(d.birthDate);
      return p ? monthValue(f, p.m) : null;
    }
    case "bday-year": {
      const p = dateParts(d.birthDate);
      return p ? yearValue(f, p.y) : null;
    }
  }
}

// ───────────────────────────── capture (save prompts) ─────────────────────────────

/** a field's typed or chosen value; a select still showing its "Select…" placeholder counts as empty */
function selectedText(f: FieldDesc): string {
  if (f.tag !== "select") return f.value.trim();
  const t = (f.selectedText ?? "").trim();
  if (!f.value.trim() || /^(-+|—|select\b|choose\b|please\b|pick\b)/i.test(t)) return "";
  return t;
}

/** A card typed into a form: needs a number that passes the Luhn check. */
export function extractCard(fields: FieldDesc[], parts: (FormPart | null)[]): CardData | null {
  const d: CardData = { name: "", number: "", expMonth: "", expYear: "", csc: "", type: "" };
  for (const g of numberGroups(parts)) {
    const n = g.map((i) => digits(fields[i].value)).join("");
    if (luhn(n)) {
      d.number = n;
      break;
    }
  }
  if (!d.number) return null;
  let given = "";
  let family = "";
  parts.forEach((p, i) => {
    const f = fields[i];
    const v = f.value.trim();
    if (!p || !v) return;
    switch (p) {
      case "cc-name":
        d.name ||= v;
        break;
      case "cc-given-name":
        given ||= v;
        break;
      case "cc-family-name":
        family ||= v;
        break;
      case "cc-csc":
        if (/^\d{3,4}$/.test(v)) d.csc ||= v;
        break;
      case "cc-exp": {
        const e = f.tag === "select" ? parseExpiry(selectedText(f)) : parseExpiry(v.replace(/\s+/g, ""));
        if (e.month) {
          d.expMonth ||= e.month;
          d.expYear ||= e.year;
        }
        break;
      }
      case "cc-exp-month": {
        const n = f.tag === "select" ? optionMonth({ value: f.value, text: selectedText(f) }) : Number(v);
        if (n >= 1 && n <= 12) d.expMonth ||= String(n).padStart(2, "0");
        break;
      }
      case "cc-exp-year": {
        const n = f.tag === "select" ? optionYear({ value: f.value, text: selectedText(f) }) : /^\d{2}$/.test(v) ? 2000 + Number(v) : Number(v);
        if (n >= 2000 && n < 2200) d.expYear ||= String(n);
        break;
      }
      case "cc-type":
        d.type ||= selectedText(f);
        break;
    }
  });
  if (!d.name && (given || family)) d.name = [given, family].filter(Boolean).join(" ");
  return d;
}

/** An address typed into a form: needs a street and a city or postcode. */
export function extractIdentity(fields: FieldDesc[], parts: (FormPart | null)[]): IdentityData | null {
  const d = emptyIdentity();
  const lines: string[] = ["", "", ""];
  let full = "";
  let bday = { y: "", m: "", d: "" };
  parts.forEach((p, i) => {
    if (!p || CARD_PARTS.has(p)) return;
    const f = fields[i];
    const v = selectedText(f);
    if (!v) return;
    switch (p as IdentityPart) {
      case "name":
        full ||= v;
        break;
      case "given-name":
        d.firstName ||= v;
        break;
      case "additional-name":
        d.middleName ||= v;
        break;
      case "family-name":
        d.lastName ||= v;
        break;
      case "email":
        if (/^[^\s@]+@[^\s@]+$/.test(v)) d.email ||= v;
        break;
      case "tel":
        if (digits(v).length >= 5) d.phone ||= v;
        break;
      case "organization":
        d.company ||= v;
        break;
      case "organization-title":
        d.jobTitle ||= v;
        break;
      case "street-address":
        if (!lines[0]) {
          const ls = v.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
          lines[0] = ls[0] ?? "";
          lines[1] = ls.slice(1).join(", ");
        }
        break;
      case "address-line1":
        lines[0] ||= v;
        break;
      case "address-line2":
        lines[1] ||= v;
        break;
      case "address-line3":
        lines[2] ||= v;
        break;
      case "address-level2":
        d.city ||= v;
        break;
      case "address-level1":
        d.region ||= v;
        break;
      case "postal-code":
        d.postcode ||= v;
        break;
      case "country":
        d.country ||= countryName(v);
        break;
      case "bday": {
        const iso = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
        if (iso) bday = { y: iso[1], m: iso[2], d: iso[3] };
        break;
      }
      case "bday-day":
        bday.d ||= v.padStart(2, "0");
        break;
      case "bday-month": {
        const n = f.tag === "select" ? optionMonth({ value: f.value, text: v }) : Number(v);
        if (n) bday.m ||= String(n).padStart(2, "0");
        break;
      }
      case "bday-year":
        bday.y ||= v;
        break;
    }
  });
  if (!d.firstName && !d.lastName && full) {
    const s = splitName(full);
    d.firstName = s.first;
    d.lastName = s.last;
  }
  d.street = lines.filter(Boolean).join("\n");
  if (/^\d{4}$/.test(bday.y) && /^\d{2}$/.test(bday.m) && /^\d{2}$/.test(bday.d)) d.birthDate = `${bday.y}-${bday.m}-${bday.d}`;
  if (!d.street || !(d.city || d.postcode)) return null;
  return d;
}
