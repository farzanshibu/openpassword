/**
 * Country and region matching for address forms: a saved address says "United States" / "California"
 * while a form's <select> may use "US" / "CA" (or the other way round). Country names come from
 * Intl.DisplayNames (English plus the page's language), so no country list is shipped.
 */

const norm = (s: string) =>
  s
    .normalize("NFD")
    .replace(/[̀-ͯ]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();

/** common names that aren't what Intl.DisplayNames returns */
const COUNTRY_ALIASES: Record<string, string> = {
  usa: "US",
  "u s a": "US",
  "u s": "US",
  us: "US",
  america: "US",
  "united states of america": "US",
  uk: "GB",
  "u k": "GB",
  "great britain": "GB",
  britain: "GB",
  england: "GB",
  scotland: "GB",
  wales: "GB",
  "northern ireland": "GB",
  holland: "NL",
  "the netherlands": "NL",
  "south korea": "KR",
  "republic of korea": "KR",
  korea: "KR",
  "north korea": "KP",
  russia: "RU",
  "russian federation": "RU",
  "czech republic": "CZ",
  czechia: "CZ",
  uae: "AE",
  "u a e": "AE",
  emirates: "AE",
  "ivory coast": "CI",
  "viet nam": "VN",
  vietnam: "VN",
  "hong kong": "HK",
  macau: "MO",
  macao: "MO",
  burma: "MM",
  turkey: "TR",
  turkiye: "TR",
  deutschland: "DE",
  espana: "ES",
  "espana spain": "ES",
  italia: "IT",
  schweiz: "CH",
  suisse: "CH",
  osterreich: "AT",
  nederland: "NL",
  belgique: "BE",
  belgie: "BE",
  brasil: "BR",
  mexico: "MX",
  nippon: "JP",
  "people s republic of china": "CN",
  prc: "CN",
};

let nameIndex: Map<string, string> | null = null;
let indexedLangs = "";

function languages(): string[] {
  const langs = new Set<string>(["en"]);
  try {
    if (typeof document !== "undefined" && document.documentElement?.lang) langs.add(document.documentElement.lang);
    if (typeof navigator !== "undefined" && navigator.language) langs.add(navigator.language);
  } catch {
    /* not in a browser */
  }
  return [...langs];
}

/** normalized country name (in English and the page's / browser's language) → ISO 3166 alpha-2 */
function countryNames(): Map<string, string> {
  const langs = languages();
  const key = langs.join(",");
  if (nameIndex && indexedLangs === key) return nameIndex;
  const m = new Map<string, string>();
  const A = "A".charCodeAt(0);
  for (const lang of langs) {
    let dn: Intl.DisplayNames;
    try {
      dn = new Intl.DisplayNames([lang], { type: "region", fallback: "none" });
    } catch {
      continue;
    }
    for (let i = 0; i < 26; i++)
      for (let j = 0; j < 26; j++) {
        const code = String.fromCharCode(A + i, A + j);
        let name: string | undefined;
        try {
          name = dn.of(code);
        } catch {
          name = undefined;
        }
        if (name && name !== code && !m.has(norm(name))) m.set(norm(name), code);
      }
  }
  nameIndex = m;
  indexedLangs = key;
  return m;
}

/** "United States", "USA", "us", "Deutschland" → "US"/"DE"; null when unknown */
export function countryCode(s: string): string | null {
  const n = norm(s);
  if (!n) return null;
  if (COUNTRY_ALIASES[n]) return COUNTRY_ALIASES[n];
  const byName = countryNames().get(n);
  if (byName) return byName;
  if (/^[a-z]{2}$/.test(n)) {
    const code = n.toUpperCase();
    // only real region codes
    try {
      const name = new Intl.DisplayNames(["en"], { type: "region", fallback: "none" }).of(code);
      if (name && name !== code) return code;
    } catch {
      /* ignore */
    }
  }
  if (/^[a-z]{3}$/.test(n)) return ALPHA3[n] ?? null;
  return null;
}

/** a few alpha-3 codes that forms use as option values */
const ALPHA3: Record<string, string> = {
  usa: "US",
  gbr: "GB",
  can: "CA",
  aus: "AU",
  deu: "DE",
  fra: "FR",
  esp: "ES",
  ita: "IT",
  nld: "NL",
  bel: "BE",
  che: "CH",
  aut: "AT",
  swe: "SE",
  nor: "NO",
  dnk: "DK",
  fin: "FI",
  irl: "IE",
  prt: "PT",
  pol: "PL",
  jpn: "JP",
  chn: "CN",
  ind: "IN",
  bra: "BR",
  mex: "MX",
  nzl: "NZ",
  zaf: "ZA",
  kor: "KR",
  sgp: "SG",
};

/** English name for a country code or name ("US" → "United States"); the input when unknown */
export function countryName(s: string): string {
  const code = countryCode(s);
  if (!code) return s.trim();
  try {
    return new Intl.DisplayNames(["en"], { type: "region" }).of(code) ?? s.trim();
  } catch {
    return s.trim();
  }
}

export const sameCountry = (a: string, b: string): boolean => {
  if (!a.trim() || !b.trim()) return false;
  const ca = countryCode(a);
  const cb = countryCode(b);
  return ca && cb ? ca === cb : norm(a) === norm(b);
};

// ───────────── regions (states / provinces) ─────────────

const REGIONS: Record<string, string> = {
  // United States
  AL: "Alabama", AK: "Alaska", AZ: "Arizona", AR: "Arkansas", CA: "California", CO: "Colorado", CT: "Connecticut",
  DE: "Delaware", DC: "District of Columbia", FL: "Florida", GA: "Georgia", HI: "Hawaii", ID: "Idaho", IL: "Illinois",
  IN: "Indiana", IA: "Iowa", KS: "Kansas", KY: "Kentucky", LA: "Louisiana", ME: "Maine", MD: "Maryland",
  MA: "Massachusetts", MI: "Michigan", MN: "Minnesota", MS: "Mississippi", MO: "Missouri", MT: "Montana",
  NE: "Nebraska", NV: "Nevada", NH: "New Hampshire", NJ: "New Jersey", NM: "New Mexico", NY: "New York",
  NC: "North Carolina", ND: "North Dakota", OH: "Ohio", OK: "Oklahoma", OR: "Oregon", PA: "Pennsylvania",
  RI: "Rhode Island", SC: "South Carolina", SD: "South Dakota", TN: "Tennessee", TX: "Texas", UT: "Utah",
  VT: "Vermont", VA: "Virginia", WA: "Washington", WV: "West Virginia", WI: "Wisconsin", WY: "Wyoming",
  PR: "Puerto Rico", GU: "Guam", VI: "U.S. Virgin Islands",
  // Canada
  AB: "Alberta", BC: "British Columbia", MB: "Manitoba", NB: "New Brunswick", NL: "Newfoundland and Labrador",
  NS: "Nova Scotia", NT: "Northwest Territories", NU: "Nunavut", ON: "Ontario", PE: "Prince Edward Island",
  QC: "Quebec", SK: "Saskatchewan", YT: "Yukon",
  // Australia
  ACT: "Australian Capital Territory", NSW: "New South Wales", QLD: "Queensland", SA: "South Australia",
  TAS: "Tasmania", VIC: "Victoria", WA_AU: "Western Australia",
};
const REGION_BY_NAME = new Map(Object.entries(REGIONS).map(([code, name]) => [norm(name), code.replace(/_AU$/, "")]));

/** "CA" / "California" / "california" → normalized key used to compare regions */
function regionKey(s: string): string {
  const n = norm(s);
  const code = REGION_BY_NAME.get(n);
  if (code) return code.toLowerCase();
  return n;
}

export const sameRegion = (a: string, b: string): boolean => !!a.trim() && !!b.trim() && regionKey(a) === regionKey(b);

export const normText = norm;
