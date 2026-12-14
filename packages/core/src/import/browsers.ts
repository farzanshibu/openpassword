/**
 * Browser and simple CSV exports:
 *  - Chrome, Edge, Brave, Opera, Vivaldi: name,url,username,password[,note]
 *  - Firefox: url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged
 *  - Safari / Apple Passwords: Title,URL,Username,Password,Notes,OTPAuth
 *  - 1Password CSV (logins and passwords): Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes
 *  - any other CSV with recognisable column names (also OpenPassword's own CSV export)
 */
import { ResultBuilder, csvTable, hostTitle, loginFromRow, pick, textOf, toMillis, truthy } from "./build.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { t } from "../i18n/index.ts";

function table(file: ImportFile, need: string[], what: string) {
  const tbl = csvTable(textOf(file.bytes));
  if (!tbl.header.length || !need.every((n) => tbl.header.includes(n))) throw new ImportError(t("This doesn't look like a {what} CSV export (expected the columns {need}).", { what, need: need.join(", ") }));
  return tbl;
}

export async function importChromeCsv(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const tbl = table(file, ["name", "url", "username", "password"], "Chrome / Edge / Brave");
  const b = new ResultBuilder("chrome-csv", "Chrome, Edge or Brave (CSV)", opts);
  tbl.rows.forEach((r, i) => {
    const item = loginFromRow(b, { title: r.name, urls: [r.url], username: r.username, password: r.password, notes: pick(r, "note", "notes") });
    if (item) b.add(item);
    else b.skip(`Row ${i + 2}`, t("Empty row"));
  });
  return b.result();
}

export async function importFirefoxCsv(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const tbl = table(file, ["url", "username", "password"], "Firefox");
  const b = new ResultBuilder("firefox-csv", "Firefox (CSV)", opts);
  tbl.rows.forEach((r, i) => {
    if (/^chrome:\/\//i.test(r.url)) return b.skip(hostTitle(r.url) || `Row ${i + 2}`, t("Firefox's own sign-in data (not a website login)"));
    const urls = [r.url];
    if (r.formactionorigin && r.formactionorigin !== r.url && /^https?:/i.test(r.formactionorigin)) urls.push(r.formactionorigin);
    const item = loginFromRow(b, {
      title: hostTitle(r.url),
      urls,
      username: r.username,
      password: r.password,
      notes: r.httprealm ? `HTTP authentication realm: ${r.httprealm}` : "",
      created: toMillis(r.timecreated),
      updated: toMillis(r.timepasswordchanged) ?? toMillis(r.timecreated),
    });
    if (item) b.add(item);
    else b.skip(`Row ${i + 2}`, t("Empty row"));
  });
  return b.result();
}

export async function importSafariCsv(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const tbl = table(file, ["title", "url", "username", "password"], "Safari / Apple Passwords");
  const b = new ResultBuilder("safari-csv", "Safari or Apple Passwords (CSV)", opts);
  tbl.rows.forEach((r, i) => {
    const item = loginFromRow(b, { title: r.title, urls: [r.url], username: r.username, password: r.password, notes: pick(r, "notes"), otp: pick(r, "otpauth") });
    if (item) b.add(item);
    else b.skip(`Row ${i + 2}`, t("Empty row"));
  });
  return b.result();
}

export async function import1PasswordCsv(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const tbl = csvTable(textOf(file.bytes));
  if (!tbl.header.includes("title") || !tbl.header.some((h) => h === "password" || h === "username")) throw new ImportError(t("This doesn't look like a {app} CSV export (expected Title, Url, Username, Password… columns).", { app: "1Password" }));
  const b = new ResultBuilder("1password-csv", "1Password (CSV)", opts);
  tbl.rows.forEach((r, i) => {
    const item = loginFromRow(b, {
      title: r.title,
      urls: [pick(r, "url", "urls", "website", "login url")],
      username: pick(r, "username", "login username"),
      password: pick(r, "password", "login password"),
      otp: pick(r, "otpauth", "one-time password"),
      notes: pick(r, "notes", "notesplain"),
      tags: pick(r, "tags").split(/[;,]/),
      favorite: truthy(r.favorite),
      archived: truthy(r.archived),
    });
    if (item) b.add(item);
    else b.skip(`Row ${i + 2}`, t("Empty row"));
  });
  return b.result();
}

const COLS = {
  title: ["title", "name", "account", "item name", "item"],
  url: ["url", "website", "login_uri", "uri", "web site", "login url", "urls", "hostname"],
  username: ["username", "login_username", "user name", "login", "email", "user", "login name"],
  password: ["password", "login_password", "pass"],
  otp: ["otpauth", "otp", "totp", "login_totp", "one-time password", "2fa", "otp secret"],
  notes: ["notes", "note", "comments", "extra", "comment"],
  tags: ["tags", "folder", "grouping", "group"],
  favorite: ["favorite", "fav", "favourite"],
  archived: ["archived"],
};

/** Any CSV with a header row naming the usual columns. */
export async function importGenericCsv(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const tbl = csvTable(textOf(file.bytes));
  const col = (k: keyof typeof COLS) => COLS[k].find((n) => tbl.header.includes(n)) ?? "";
  if (!col("title") && !col("url") && !col("username") && !col("password")) throw new ImportError(t("This CSV file has no header row with columns like Title, URL, Username and Password."));
  const b = new ResultBuilder("generic-csv", "CSV", opts);
  const get = (r: Record<string, string>, k: keyof typeof COLS) => (col(k) ? (r[col(k)] ?? "") : "");
  tbl.rows.forEach((r, i) => {
    const item = loginFromRow(b, {
      title: get(r, "title"),
      urls: [get(r, "url")],
      username: get(r, "username"),
      password: get(r, "password"),
      otp: get(r, "otp"),
      notes: get(r, "notes"),
      tags: get(r, "tags").split(/[;,]/),
      favorite: truthy(get(r, "favorite")),
      archived: truthy(get(r, "archived")),
    });
    if (item) b.add(item);
    else b.skip(`Row ${i + 2}`, t("Empty row"));
  });
  return b.result();
}
