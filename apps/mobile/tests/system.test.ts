/** What leaves the vault for the system: Spotlight, notifications, the watch (src/lib/spotlight.ts, expiry.ts, watch-payload.ts). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { newId, newItem, newLocation, PERM, type Field, type Item, type Vault } from "@openpassword/core";
import { alertDaysOf, buildAlerts, dateOf } from "../src/lib/expiry.ts";
import { spotlightEntries } from "../src/lib/spotlight.ts";
import { buildWatchPayload } from "../src/lib/watch-payload.ts";

const OTP = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";
const field = (item: Item, label: string) => item.sections.flatMap((s) => s.fields).find((f) => f.label === label)!;
function login(vaultId = "v1") {
  const it = newItem("LOGIN", vaultId);
  it.title = "Acme";
  field(it, "username").value = "alice";
  field(it, "password").value = "s3cret";
  it.notes = "private note";
  it.sections[0].fields.push({ id: "otp", type: "otp", label: "one-time password", value: OTP }, { id: "pk", type: "passkey", label: "passkey", value: "alice" });
  return it;
}
const date = (value: string, extra: Partial<Field> = {}): Field => ({ id: newId(), type: "date", label: "expires", value, ...extra });
const vault = (id: string, permission: "view" | "manage", permissions?: number) => ({ id, name: id, permission, permissions }) as unknown as Vault;

test("Spotlight gets titles and user names, nothing else", () => {
  const card = newItem("CREDIT_CARD", "v1");
  card.title = "Visa";
  field(card, "number").value = "4111111111111111";
  const note = newItem("SECURE_NOTE", "v1");
  note.notes = "secret text";
  const entries = spotlightEntries([login(), card, note]);
  assert.equal(entries.find((e) => e.title === "Acme")!.detail, "alice");
  assert.equal(entries.find((e) => e.title === "Visa")!.detail, "");
  assert.doesNotMatch(JSON.stringify(entries), /s3cret|private|4111|1111|secret text|JBSW/);
});

test("alert days: what was chosen, else core's default for the label", () => {
  assert.equal(alertDaysOf(date("2030-01-01")), 30);
  assert.equal(alertDaysOf(date("2030-01-01", { label: "valid from" })), 0);
  assert.equal(alertDaysOf(date("2030-01-01", { label: "valid from", alertDays: 14 })), 14);
  assert.equal(alertDaysOf(date("2030-01-01", { alertDays: 0 })), 0);
  assert.equal(new Date(dateOf(date("2030-02-15"))!).getDate(), 15);
  assert.equal(new Date(dateOf({ ...date("2030-02"), type: "monthYear" })!).getDate(), 28);
  assert.equal(dateOf(date("soon")), null);
});

test("notifications: at 9:00 when the warning starts and on the day; names only when allowed; no values", () => {
  const it = newItem("PASSPORT", "v1");
  it.title = "My passport";
  it.sections = [{ id: "main", title: "", fields: [date("2030-06-30", { alertDays: 60 }), date("2030-06-30", { alertDays: 0 })] }];
  const now = new Date(2030, 0, 1).getTime();
  const quiet = buildAlerts([it], "acc", { titles: false, now });
  assert.deepEqual(quiet.map((a) => new Date(a.at).toString().slice(0, 21)), ["Wed May 01 2030 09:00", "Sun Jun 30 2030 09:00"]);
  assert.doesNotMatch(quiet.map((a) => a.title + a.body).join(), /passport|2030/i);
  assert.match(quiet[0].body, /60 days/);
  assert.match(quiet[1].body, /today/);
  assert.equal(quiet[0].link, `openpassword://item?id=${it.id}&account=acc`);
  const named = buildAlerts([it], "acc", { titles: true, now });
  assert.equal(named[0].title, "My passport");
  // inside the period only the day itself is left, and nothing after it
  assert.equal(buildAlerts([it], "acc", { titles: false, now: new Date(2030, 5, 1).getTime() }).length, 1);
  assert.equal(buildAlerts([it], "acc", { titles: false, now: new Date(2030, 6, 1).getTime() }).length, 0);
  // iOS keeps 64 per app
  assert.equal(buildAlerts(Array.from({ length: 80 }, () => ({ ...it, id: newId() })), "acc", { titles: false, now }).length, 50);
});

test("the watch gets only marked items, with secrets only from vaults that allow viewing them", () => {
  const mine = login("v1");
  mine.locations = [newLocation("Office", { lat: 1, lng: 2 })];
  const fillOnly = login("v2");
  const other = login("v1");
  const vaults = [vault("v1", "manage"), vault("v2", "view", PERM.VIEW_ITEMS)];
  const out = buildWatchPayload([mine, fillOnly, other], [mine.id, fillOnly.id, "gone"], vaults);
  assert.deepEqual(out.map((i) => i.id).sort(), [mine.id, fillOnly.id].sort());
  const a = out.find((i) => i.id === mine.id)!;
  assert.deepEqual(a.fields.map((f) => [f.type, f.value]), [["text", "alice"], ["concealed", "s3cret"], ["otp", OTP], ["text", "private note"]]);
  assert.deepEqual(a.places, [{ name: "Office", lat: 1, lng: 2 }]);
  assert.deepEqual(out.find((i) => i.id === fillOnly.id)!.fields.map((f) => f.type), ["text", "text"]);
});
