import { newId } from "./crypto.ts";
import { msg, t } from "./i18n/index.ts";
import type { CategoryId, Field, FieldPurpose, FieldType, Section } from "./types.ts";

export interface FieldSpec {
  label: string;
  type: FieldType;
  purpose?: FieldPurpose;
  options?: string[];
}

export interface SectionSpec {
  title: string;
  fields: FieldSpec[];
}

export interface CategoryDef {
  id: CategoryId;
  name: string;
  plural: string;
  /** shown as one of the six large tiles in the New Item picker */
  featured: boolean;
  /** primary (untitled) section fields */
  fields: FieldSpec[];
  sections: SectionSpec[];
  /** whether the item gets a website row by default */
  website: boolean;
  /** labels tried in order to build the subtitle under the title in the item list */
  subtitle: string[];
}

const field = (label: string, type: FieldType = "text", extra: Partial<FieldSpec> = {}): FieldSpec => ({
  label,
  type,
  ...extra,
});

const CARD_TYPES = [
  "Visa",
  "Mastercard",
  "American Express",
  "Discover",
  "Diners Club",
  "JCB",
  "UnionPay",
  "Maestro",
  "RuPay",
  msg("Other"),
];

const SECURITY = [msg("None"), "SSL", "TLS"];
const AUTH = [msg("None"), msg("Password"), "MD5 Challenge-Response", "Kerberos v5", "NTLM"];

export const CATEGORIES: CategoryDef[] = [
  {
    id: "LOGIN",
    name: msg("Login"),
    plural: msg("Logins"),
    featured: true,
    fields: [field(msg("username"), "text", { purpose: "USERNAME" }), field(msg("password"), "concealed", { purpose: "PASSWORD" })],
    sections: [],
    website: true,
    subtitle: ["username"],
  },
  {
    id: "SECURE_NOTE",
    name: msg("Secure Note"),
    plural: msg("Secure Notes"),
    featured: true,
    fields: [],
    sections: [],
    website: false,
    subtitle: [],
  },
  {
    id: "CREDIT_CARD",
    name: msg("Credit Card"),
    plural: msg("Credit Cards"),
    featured: true,
    fields: [
      field(msg("cardholder name")),
      field(msg("type"), "creditCardType", { options: CARD_TYPES }),
      field(msg("number"), "creditCardNumber"),
      field(msg("verification number"), "concealed"),
      field(msg("expiry date"), "monthYear"),
      field(msg("valid from"), "monthYear"),
    ],
    sections: [
      {
        title: msg("Contact Information"),
        fields: [
          field(msg("issuing bank")),
          field(msg("phone (local)"), "phone"),
          field(msg("phone (toll free)"), "phone"),
          field(msg("phone (intl)"), "phone"),
          field(msg("website"), "url"),
        ],
      },
      {
        title: msg("Additional Details"),
        fields: [
          field(msg("PIN"), "concealed"),
          field(msg("credit limit")),
          field(msg("cash withdrawal limit")),
          field(msg("interest rate")),
          field(msg("issue number")),
        ],
      },
    ],
    website: false,
    subtitle: ["number"],
  },
  {
    id: "IDENTITY",
    name: msg("Identity"),
    plural: msg("Identities"),
    featured: true,
    fields: [],
    sections: [
      {
        title: msg("Identification"),
        fields: [
          field(msg("first name")),
          field(msg("initial")),
          field(msg("last name")),
          field(msg("sex"), "menu", { options: ["", msg("Female"), msg("Male"), msg("Non-binary"), msg("Other")] }),
          field(msg("birth date"), "date"),
          field(msg("occupation")),
          field(msg("company")),
          field(msg("department")),
          field(msg("job title")),
        ],
      },
      { title: msg("Address"), fields: [field(msg("address"), "address"), field(msg("default phone"), "phone"), field(msg("home"), "phone"), field(msg("cell"), "phone"), field(msg("business"), "phone")] },
      {
        title: msg("Internet Details"),
        fields: [field(msg("username")), field(msg("reminder question")), field(msg("reminder answer"), "concealed"), field(msg("email"), "email"), field(msg("website"), "url")],
      },
    ],
    website: false,
    subtitle: ["first name", "email"],
  },
  {
    id: "API_CREDENTIAL",
    name: msg("API Credentials"),
    plural: msg("API Credentials"),
    featured: true,
    fields: [
      field(msg("username")),
      field(msg("credential"), "concealed"),
      field(msg("type"), "menu", { options: ["", "bearer", "jwt", "oauth", msg("api key"), msg("basic"), msg("other")] }),
      field(msg("filename")),
      field(msg("valid from"), "date"),
      field(msg("expires"), "date"),
      field(msg("hostname")),
    ],
    sections: [],
    website: false,
    subtitle: ["username", "hostname"],
  },
  {
    id: "DOCUMENT",
    name: msg("Document"),
    plural: msg("Documents"),
    featured: true,
    fields: [field(msg("document"), "file")],
    sections: [],
    website: false,
    subtitle: ["document"],
  },
  {
    id: "BANK_ACCOUNT",
    name: msg("Bank Account"),
    plural: msg("Bank Accounts"),
    featured: false,
    fields: [
      field(msg("bank name")),
      field(msg("name on account")),
      field(msg("type"), "menu", { options: ["", msg("Checking"), msg("Savings"), msg("Line of Credit"), "ATM", msg("Money Market"), msg("Other")] }),
      field(msg("routing number")),
      field(msg("account number"), "concealed"),
      field(msg("SWIFT")),
      field(msg("IBAN"), "concealed"),
      field(msg("PIN"), "concealed"),
    ],
    sections: [{ title: msg("Branch Information"), fields: [field(msg("phone"), "phone"), field(msg("address"), "address")] }],
    website: false,
    subtitle: ["bank name", "name on account"],
  },
  {
    id: "CRYPTO_WALLET",
    name: msg("Crypto Wallet"),
    plural: msg("Crypto Wallets"),
    featured: false,
    fields: [field(msg("recovery phrase"), "concealed"), field(msg("password"), "concealed", { purpose: "PASSWORD" }), field(msg("wallet address"))],
    sections: [{ title: msg("Wallet"), fields: [field(msg("wallet type"), "menu", { options: ["", msg("Hardware"), msg("Software"), msg("Paper"), "Exchange"] }), field(msg("network"))] }],
    website: false,
    subtitle: ["wallet address"],
  },
  {
    id: "DATABASE",
    name: msg("Database"),
    plural: msg("Databases"),
    featured: false,
    fields: [
      field(msg("type"), "menu", {
        options: ["", "PostgreSQL", "MySQL", "MariaDB", "SQL Server", "Oracle", "SQLite", "MongoDB", "Redis", "DB2", "Sybase", msg("Other")],
      }),
      field(msg("server")),
      field(msg("port")),
      field(msg("database")),
      field(msg("username"), "text", { purpose: "USERNAME" }),
      field(msg("password"), "concealed", { purpose: "PASSWORD" }),
      field(msg("SID")),
      field(msg("alias")),
      field(msg("connection options")),
    ],
    sections: [],
    website: false,
    subtitle: ["server", "database"],
  },
  {
    id: "DRIVER_LICENSE",
    name: msg("Driver License"),
    plural: msg("Driver Licenses"),
    featured: false,
    fields: [
      field(msg("full name")),
      field(msg("address"), "address"),
      field(msg("date of birth"), "date"),
      field(msg("sex"), "menu", { options: ["", msg("Female"), msg("Male"), msg("Non-binary"), msg("Other")] }),
      field(msg("height")),
      field(msg("number")),
      field(msg("license class")),
      field(msg("conditions / restrictions")),
      field(msg("state")),
      field(msg("country")),
      field(msg("expiry date"), "monthYear"),
    ],
    sections: [],
    website: false,
    subtitle: ["full name"],
  },
  {
    id: "EMAIL_ACCOUNT",
    name: msg("Email"),
    plural: msg("Email Accounts"),
    featured: false,
    fields: [
      field(msg("type"), "menu", { options: ["", "IMAP", "POP3", "Exchange"] }),
      field(msg("username"), "text", { purpose: "USERNAME" }),
      field(msg("server")),
      field(msg("port number")),
      field(msg("password"), "concealed", { purpose: "PASSWORD" }),
      field(msg("security"), "menu", { options: SECURITY }),
      field(msg("auth method"), "menu", { options: AUTH }),
    ],
    sections: [
      {
        title: "SMTP",
        fields: [
          field(msg("SMTP server")),
          field(msg("port number")),
          field(msg("username")),
          field(msg("password"), "concealed"),
          field(msg("security"), "menu", { options: SECURITY }),
          field(msg("auth method"), "menu", { options: AUTH }),
        ],
      },
      {
        title: msg("Contact Information"),
        fields: [field(msg("provider")), field(msg("provider's website"), "url"), field(msg("phone (local)"), "phone"), field(msg("phone (toll free)"), "phone")],
      },
    ],
    website: false,
    subtitle: ["username"],
  },
  {
    id: "MEDICAL_RECORD",
    name: msg("Medical Record"),
    plural: msg("Medical Records"),
    featured: false,
    fields: [field(msg("date"), "date"), field(msg("location")), field(msg("healthcare professional")), field(msg("patient")), field(msg("reason for visit"), "multiline")],
    sections: [{ title: msg("Medication"), fields: [field(msg("medication")), field(msg("dosage")), field(msg("medication notes"), "multiline")] }],
    website: false,
    subtitle: ["patient", "healthcare professional"],
  },
  {
    id: "MEMBERSHIP",
    name: msg("Membership"),
    plural: msg("Memberships"),
    featured: false,
    fields: [
      field(msg("group")),
      field(msg("member name")),
      field(msg("member since"), "monthYear"),
      field(msg("expiry date"), "monthYear"),
      field(msg("member ID")),
      field(msg("PIN"), "concealed"),
      field(msg("telephone"), "phone"),
    ],
    sections: [],
    website: true,
    subtitle: ["member name", "member ID"],
  },
  {
    id: "OUTDOOR_LICENSE",
    name: msg("Outdoor License"),
    plural: msg("Outdoor Licenses"),
    featured: false,
    fields: [
      field(msg("full name")),
      field(msg("valid from"), "date"),
      field(msg("expires"), "date"),
      field(msg("approved wildlife")),
      field(msg("maximum quota")),
      field(msg("state")),
      field(msg("country")),
    ],
    sections: [],
    website: false,
    subtitle: ["full name"],
  },
  {
    id: "PASSPORT",
    name: msg("Passport"),
    plural: msg("Passports"),
    featured: false,
    fields: [
      field(msg("type")),
      field(msg("issuing country")),
      field(msg("number")),
      field(msg("full name")),
      field(msg("sex"), "menu", { options: ["", msg("Female"), msg("Male"), "X"] }),
      field(msg("nationality")),
      field(msg("issuing authority")),
      field(msg("date of birth"), "date"),
      field(msg("place of birth")),
      field(msg("issued on"), "date"),
      field(msg("expiry date"), "date"),
    ],
    sections: [],
    website: false,
    subtitle: ["full name", "number"],
  },
  {
    id: "PASSWORD",
    name: msg("Password"),
    plural: msg("Passwords"),
    featured: false,
    fields: [field(msg("password"), "concealed", { purpose: "PASSWORD" })],
    sections: [],
    website: false,
    subtitle: [],
  },
  {
    id: "REWARD_PROGRAM",
    name: msg("Rewards"),
    plural: msg("Reward Programs"),
    featured: false,
    fields: [field(msg("company name")), field(msg("member name")), field(msg("member ID")), field(msg("PIN"), "concealed")],
    sections: [
      {
        title: msg("More Information"),
        fields: [
          field(msg("member since"), "monthYear"),
          field(msg("customer service phone"), "phone"),
          field(msg("phone for reservations"), "phone"),
          field(msg("website"), "url"),
        ],
      },
    ],
    website: false,
    subtitle: ["company name", "member ID"],
  },
  {
    id: "SSH_KEY",
    name: msg("SSH Key"),
    plural: msg("SSH Keys"),
    featured: false,
    fields: [field(msg("private key"), "sshKey")],
    sections: [],
    website: false,
    subtitle: ["private key"],
  },
  {
    id: "SERVER",
    name: msg("Server"),
    plural: msg("Servers"),
    featured: false,
    fields: [field(msg("URL"), "url"), field(msg("username"), "text", { purpose: "USERNAME" }), field(msg("password"), "concealed", { purpose: "PASSWORD" })],
    sections: [
      { title: msg("Admin Console"), fields: [field(msg("admin console URL"), "url"), field(msg("admin console username")), field(msg("console password"), "concealed")] },
      {
        title: msg("Hosting Provider"),
        fields: [field(msg("name")), field(msg("website"), "url"), field(msg("support URL"), "url"), field(msg("support phone"), "phone")],
      },
    ],
    website: false,
    subtitle: ["URL", "username"],
  },
  {
    id: "SOCIAL_SECURITY_NUMBER",
    name: msg("Social Security Number"),
    plural: msg("Social Security Numbers"),
    featured: false,
    fields: [field(msg("name")), field(msg("number"), "concealed")],
    sections: [],
    website: false,
    subtitle: ["name"],
  },
  {
    id: "SOFTWARE_LICENSE",
    name: msg("Software License"),
    plural: msg("Software Licenses"),
    featured: false,
    fields: [field(msg("version")), field(msg("license key"), "multiline")],
    sections: [
      { title: msg("Customer"), fields: [field(msg("licensed to")), field(msg("registered email"), "email"), field(msg("company"))] },
      {
        title: msg("Publisher"),
        fields: [field(msg("download page"), "url"), field(msg("publisher")), field(msg("website"), "url"), field(msg("retail price")), field(msg("support email"), "email")],
      },
      { title: msg("Order"), fields: [field(msg("purchase date"), "date"), field(msg("order number")), field(msg("order total"))] },
    ],
    website: false,
    subtitle: ["version", "licensed to"],
  },
  {
    id: "WIRELESS_ROUTER",
    name: msg("Wireless Router"),
    plural: msg("Wireless Routers"),
    featured: false,
    fields: [
      field(msg("base station name")),
      field(msg("base station password"), "concealed", { purpose: "PASSWORD" }),
      field(msg("server / IP address")),
      field(msg("AirPort ID")),
      field(msg("network name")),
      field(msg("wireless security"), "menu", {
        options: ["", msg("None"), "WEP", "WPA", "WPA2 Personal", "WPA2 Enterprise", "WPA3 Personal", "WPA3 Enterprise"],
      }),
      field(msg("wireless network password"), "concealed"),
      field(msg("attached storage password"), "concealed"),
    ],
    sections: [],
    website: false,
    subtitle: ["network name", "base station name"],
  },
  {
    // named variables for programs (environments.ts): every field's label is a variable name
    id: "ENVIRONMENT",
    name: msg("Environment"),
    plural: msg("Environments"),
    featured: false,
    fields: [],
    sections: [],
    website: false,
    subtitle: [],
  },
];

export const CATEGORY_MAP = Object.fromEntries(CATEGORIES.map((c) => [c.id, c])) as Record<CategoryId, CategoryDef>;

/** Order shown in the New Item picker: six featured tiles, then the rest alphabetically. */
export const PICKER_ORDER: CategoryId[] = [
  ...CATEGORIES.filter((c) => c.featured).map((c) => c.id),
  ...CATEGORIES.filter((c) => !c.featured)
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((c) => c.id),
];

export function specToField(s: FieldSpec): Field {
  const f: Field = { id: newId(), type: s.type, label: s.label, value: "" };
  if (s.purpose) f.purpose = s.purpose;
  if (s.options) f.options = s.options;
  if (s.type === "address") f.address = { street: "", city: "", state: "", zip: "", country: "" };
  return f;
}

export function templateSections(category: CategoryId): Section[] {
  const def = CATEGORY_MAP[category];
  return [
    { id: "main", title: "", fields: def.fields.map(specToField) },
    ...def.sections.map((s) => ({ id: newId(), title: s.title, fields: s.fields.map(specToField) })),
  ];
}

// ───────────────────────────── display text ─────────────────────────────
// Items store the English field labels, section titles and menu values of their template. Those are data (other
// code looks fields up by them), so they're translated only where they're shown, and only the template ones: a
// label someone typed stays as typed.

const TEMPLATE_TEXT = new Set<string>(
  CATEGORIES.flatMap((c) => [
    ...c.fields.flatMap((f) => [f.label, ...(f.options ?? [])]),
    ...c.sections.flatMap((s) => [s.title, ...s.fields.flatMap((f) => [f.label, ...(f.options ?? [])])]),
  ]).filter(Boolean),
);
// labels the apps add to items themselves (websites, sign-in methods, related items, imported extras)
for (const label of [msg("website"), msg("sign in with"), msg("related item"), msg("one-time password"), msg("notes"), msg("password"), msg("username"), msg("email"), msg("passkey"), msg("sign-in address"), msg("Secret Key"), msg("Text snippet"), msg("shortcut")]) TEMPLATE_TEXT.add(label);

/** A field label, section title or menu value, in the display language if it came from a template. */
export const templateText = (text: string): string => (TEMPLATE_TEXT.has(text) ? t(text) : text);
export const categoryName = (def: Pick<CategoryDef, "name">): string => t(def.name);
export const categoryPlural = (def: Pick<CategoryDef, "plural">): string => t(def.plural);
