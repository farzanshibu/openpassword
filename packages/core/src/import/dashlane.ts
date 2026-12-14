/**
 * Dashlane CSV export: a ZIP of CSV files (or one of them on its own):
 *  - credentials.csv  username,username2,username3,title,password,note,url,category,otpSecret
 *  - securenotes.csv  title,note
 *  - payments.csv     type,account_name,account_holder,cc_number,code,expiration_month,expiration_year,
 *                     routing_number,account_number,country,issuing_bank
 *  - ids.csv          type,number,name,issue_date,expiration_date,place_of_issue,state
 *  - personalInfo.csv type,title,first_name,middle_name,last_name,login,date_of_birth,place_of_birth,email,
 *                     email_type,item_name,phone_number,address,country,state,city,zip,…,job_title,url
 */
import type { Item } from "../types.ts";
import { ResultBuilder, addField, cardTypeName, csvTable, loginFromRow, put, setAddress, setTags, textOf, toMonthYear, type CsvTable } from "./build.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { isZip, readZip } from "./zip.ts";
import { t } from "../i18n/index.ts";

type Kind = "credentials" | "securenotes" | "payments" | "ids" | "personalinfo";

function kindOf(name: string, header: string[]): Kind | null {
  const n = name.toLowerCase().replace(/^.*\//, "").replace(/\.csv$/, "");
  if (["credentials", "securenotes", "payments", "ids", "personalinfo"].includes(n)) return n as Kind;
  if (header.includes("username2") || header.includes("otpsecret")) return "credentials";
  if (header.includes("cc_number") || header.includes("account_holder")) return "payments";
  if (header.includes("place_of_issue")) return "ids";
  if (header.includes("first_name") && header.includes("item_name")) return "personalinfo";
  if (header.length <= 3 && header.includes("title") && header.includes("note")) return "securenotes";
  return null;
}

export function isDashlaneCsv(header: string[]): boolean {
  return kindOf("", header) !== null && kindOf("", header) !== "securenotes";
}

export async function importDashlane(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const tables: { kind: Kind; t: CsvTable }[] = [];
  if (isZip(file.bytes)) {
    for (const e of readZip(file.bytes)) {
      if (e.dir || !/\.csv$/i.test(e.name)) continue;
      const tbl = csvTable(await e.text());
      const kind = kindOf(e.name, tbl.header);
      if (kind) tables.push({ kind, t: tbl });
    }
    if (!tables.length) throw new ImportError(t("This ZIP file has none of Dashlane's CSV files (credentials.csv, securenotes.csv…)."));
  } else {
    const tbl = csvTable(textOf(file.bytes));
    const kind = kindOf(file.name, tbl.header);
    if (!kind) throw new ImportError(t("This doesn't look like one of Dashlane's CSV files (credentials.csv, securenotes.csv, payments.csv, ids.csv, personalInfo.csv)."));
    tables.push({ kind, t: tbl });
  }
  const b = new ResultBuilder("dashlane-csv", "Dashlane (CSV)", opts);
  for (const { kind, t: tbl } of tables) {
    tbl.rows.forEach((r, i) => {
      let item: Item | null = null;
      switch (kind) {
        case "credentials": {
          item = loginFromRow(b, { title: r.title, urls: [r.url], username: r.username || r.username2 || r.username3, password: r.password, otp: r.otpsecret, notes: r.note, tags: [r.category] });
          if (item && r.username && r.username2) addField(item, { label: "username 2", value: r.username2 });
          if (item && r.username3) addField(item, { label: "username 3", value: r.username3 });
          break;
        }
        case "securenotes":
          if (r.title || r.note) {
            item = b.item("SECURE_NOTE", r.title || "Secure Note");
            item.notes = r.note ?? "";
            setTags(item, [r.category]);
          }
          break;
        case "payments": {
          const type = (r.type || "").toLowerCase();
          if (type.includes("bank")) {
            item = b.item("BANK_ACCOUNT", r.account_name || r.issuing_bank || "Bank Account");
            put(item, "name on account", r.account_holder);
            put(item, "bank name", r.issuing_bank);
            put(item, "routing number", r.routing_number);
            put(item, "account number", r.account_number);
            if (r.country) addField(item, { label: "country", value: r.country });
          } else {
            item = b.item("CREDIT_CARD", r.account_name || "Credit Card");
            put(item, "cardholder name", r.account_holder);
            put(item, "number", r.cc_number);
            put(item, "type", cardTypeName("", r.cc_number));
            put(item, "verification number", r.code);
            put(item, "expiry date", toMonthYear(r.expiration_month, r.expiration_year));
            put(item, "issuing bank", r.issuing_bank);
          }
          if (r.note) item.notes = r.note;
          break;
        }
        case "ids": {
          const type = (r.type || "").toLowerCase();
          if (type.includes("passport")) {
            item = b.item("PASSPORT", r.name || "Passport");
            put(item, "full name", r.name);
            put(item, "number", r.number);
            put(item, "issued on", r.issue_date);
            put(item, "expiry date", r.expiration_date);
            put(item, "issuing authority", r.place_of_issue);
          } else if (type.includes("driver") || type.includes("license")) {
            item = b.item("DRIVER_LICENSE", r.name || "Driver License");
            put(item, "full name", r.name);
            put(item, "number", r.number);
            put(item, "expiry date", toMonthYear(r.expiration_date) || r.expiration_date);
            put(item, "state", r.state);
            if (r.issue_date) addField(item, { label: "issued on", value: r.issue_date, type: "date" });
          } else if (type.includes("social") || type.includes("ssn")) {
            item = b.item("SOCIAL_SECURITY_NUMBER", r.name || "Social Security Number");
            put(item, "name", r.name);
            put(item, "number", r.number);
          } else {
            item = b.item("IDENTITY", r.name || "ID card");
            addField(item, { label: "document type", value: r.type || "ID card", section: "Identity document" });
            addField(item, { label: "number", value: r.number, section: "Identity document" });
            addField(item, { label: "name", value: r.name, section: "Identity document" });
            if (r.issue_date) addField(item, { label: "issued on", value: r.issue_date, type: "date", section: "Identity document" });
            if (r.expiration_date) addField(item, { label: "expires", value: r.expiration_date, type: "date", section: "Identity document" });
          }
          break;
        }
        case "personalinfo": {
          item = b.item("IDENTITY", r.item_name || [r.first_name, r.last_name].filter(Boolean).join(" ") || r.title || "Identity");
          put(item, "first name", r.first_name);
          put(item, "initial", r.middle_name);
          put(item, "last name", r.last_name);
          put(item, "birth date", r.date_of_birth);
          put(item, "email", r.email);
          put(item, "default phone", r.phone_number);
          put(item, "username", r.login);
          put(item, "job title", r.job_title);
          put(item, "website", r.url);
          setAddress(item, "address", { street: [r.address, r.address_building, r.address_apartment].filter(Boolean).join(", "), city: r.city, state: r.state, zip: r.zip, country: r.country });
          if (r.place_of_birth) addField(item, { label: "place of birth", value: r.place_of_birth, section: "Identification" });
          break;
        }
      }
      if (item) b.add(item);
      else b.skip(`${kind}.csv row ${i + 2}`, t("Empty row"));
    });
  }
  return b.result();
}
