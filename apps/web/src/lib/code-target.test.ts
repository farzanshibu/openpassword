import assert from "node:assert/strict";
import { test } from "node:test";
import { getOtpField, getUsername, newItem, newWebsite, type Item } from "@openpassword/core";
import { loginForCode, rankLogins, withCode } from "./code-target.ts";

const OTP = "otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme";
const login = (title: string, user = "", url = "", more: Partial<Item> = {}): Item => {
  const i = { ...newItem("LOGIN", "v1"), title, websites: url ? [newWebsite(url)] : [], ...more };
  i.sections[0].fields.find((f) => f.purpose === "USERNAME")!.value = user;
  return i;
};
const names = (r: ReturnType<typeof rankLogins>) => r.map((x) => `${x.item.title}${x.suggested ? "*" : ""}`);

test("logins of the code's site come first, the one with its account before the others", () => {
  const items = [login("Zoo"), login("Work", "bob", "https://login.acme.test"), login("Acme", "alice"), login("Bank")];
  const code = { issuer: "Acme", account: "alice" };
  assert.deepEqual(names(rankLogins(items, code, "", () => true)), ["Acme*", "Work*", "Bank", "Zoo"]);
  assert.deepEqual(names(rankLogins(items, code, "zoo", () => true)), ["Zoo"]);
  assert.deepEqual(names(rankLogins(items, {}, "", () => true)), ["Acme", "Bank", "Work", "Zoo"]);
});

test("templates, archived items, other categories and vaults that can't be edited aren't offered", () => {
  const items = [login("A", "", "", { template: true }), login("B", "", "", { archivedAt: 1 }), login("C", "", "", { trashedAt: 1 }), { ...newItem("SECURE_NOTE", "v1"), title: "D" }, login("E", "", "", { vaultId: "v2" }), login("F")];
  assert.deepEqual(names(rankLogins(items, {}, "", (v) => v === "v1")), ["F"]);
});

test("the code replaces the one there, else fills an empty field, else gets a field", () => {
  const plain = withCode(login("A"), OTP);
  assert.equal(getOtpField(plain)?.value, OTP);
  const again = withCode(plain, "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ");
  assert.equal(again.sections[0].fields.filter((f) => f.type === "otp").length, 1);
  assert.match(getOtpField(again)!.value, /GEZDGNBV/);
  const empty = login("B");
  empty.sections[0].fields.push({ id: "o", type: "otp", label: "code", value: "" });
  assert.deepEqual(withCode(empty, OTP).sections[0].fields.filter((f) => f.type === "otp"), [{ id: "o", type: "otp", label: "code", value: OTP }]);
  const fresh = loginForCode({ issuer: "Acme", account: "alice" }, OTP, "v1");
  assert.deepEqual([fresh.title, getUsername(fresh), getOtpField(fresh)?.value], ["Acme", "alice", OTP]);
});
