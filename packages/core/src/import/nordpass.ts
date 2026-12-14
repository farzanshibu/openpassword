/**
 * NordPass CSV export: name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,
 * expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields
 *
 * `type` is password | note | credit_card | identity | folder; additional_urls and custom_fields are JSON arrays.
 */
import type { Item } from "../types.ts";
import { ResultBuilder, addField, addUrls, cardTypeName, csvTable, loginFromRow, parseJson, put, setAddress, setTags, textOf, toMonthYear } from "./build.ts";
import { ImportError, type ImportFile, type ImportOptions, type ImportResult } from "./types.ts";
import { t } from "../i18n/index.ts";

export async function importNordPassCsv(file: ImportFile, opts: ImportOptions = {}): Promise<ImportResult> {
  const tbl = csvTable(textOf(file.bytes));
  if (!tbl.header.includes("cardholdername") || !tbl.header.includes("type")) throw new ImportError(t("This doesn't look like a NordPass CSV export (expected name, url, username, password, note, cardholdername… type columns)."));
  const b = new ResultBuilder("nordpass-csv", "NordPass (CSV)", opts);
  tbl.rows.forEach((r, i) => {
    const type = (r.type || "password").toLowerCase();
    let item: Item | null = null;
    if (type === "folder") return;
    if (type === "password" || type === "login") {
      const extra = parseJson(r.additional_urls || "[]");
      item = loginFromRow(b, { title: r.name, urls: [r.url, ...(Array.isArray(extra) ? extra.map(String) : [])], username: r.username || r.email, password: r.password, notes: r.note });
      if (item && r.username && r.email) addField(item, { label: "email", value: r.email, type: "email" });
    } else if (type === "note") {
      item = b.item("SECURE_NOTE", r.name || "Secure Note");
      item.notes = r.note ?? "";
    } else if (type === "credit_card") {
      item = b.item("CREDIT_CARD", r.name || "Credit Card");
      put(item, "cardholder name", r.cardholdername);
      put(item, "number", r.cardnumber);
      put(item, "type", cardTypeName("", r.cardnumber));
      put(item, "verification number", r.cvc);
      put(item, "PIN", r.pin);
      put(item, "expiry date", toMonthYear(r.expirydate));
      if (r.zipcode) addField(item, { label: "billing zip code", value: r.zipcode, section: "Additional Details" });
      item.notes = r.note ?? "";
    } else if (type === "identity") {
      item = b.item("IDENTITY", r.name || r.full_name || "Identity");
      const [first, ...rest] = (r.full_name || "").split(/\s+/);
      put(item, "first name", first);
      put(item, "last name", rest.join(" "));
      put(item, "email", r.email);
      put(item, "default phone", r.phone_number);
      setAddress(item, "address", { street: [r.address1, r.address2].filter(Boolean).join(", "), city: r.city, state: r.state, zip: r.zipcode, country: r.country });
      item.notes = r.note ?? "";
    } else {
      b.skip(r.name || `Row ${i + 2}`, t("NordPass item type \"{type}\" isn't supported.", { type }));
      return;
    }
    if (!item) return b.skip(`Row ${i + 2}`, t("Empty row"));
    const custom = parseJson(r.custom_fields || "[]");
    if (Array.isArray(custom)) {
      for (const c of custom as { label?: string; type?: string; value?: string }[]) {
        if (!c?.value) continue;
        addField(item, { label: c.label || "field", value: String(c.value), type: c.type === "hidden" ? "concealed" : c.type === "date" ? "date" : undefined, section: "Custom fields" });
      }
    }
    if (type !== "password" && r.url) addUrls(item, [r.url]);
    setTags(item, [r.folder]);
    b.add(item);
  });
  return b.result();
}
