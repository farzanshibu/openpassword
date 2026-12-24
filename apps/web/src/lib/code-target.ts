/**
 * Where a one-time password from a link belongs (the desktop app opens otpauth: links): the logins that look like its
 * site first, and the item with the code in it. The mobile app's add-code screen works the same way.
 */
import { getOtpField, hostname, isTemplate, itemState, matchesQuery, newId, newItem, primaryUrl, type Item, type OtpParams } from "@openpassword/core";

const plain = (s: string) => s.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");

export function rankLogins(items: Iterable<Item>, code: Pick<OtpParams, "issuer" | "account">, query: string, editable: (vaultId: string) => boolean): { item: Item; suggested: boolean }[] {
  const site = plain(code.issuer ?? "");
  const account = (code.account ?? "").replace(/"/g, "");
  const fit = (i: Item) => (site && plain(`${i.title} ${hostname(primaryUrl(i))}`).includes(site) ? 2 + (account && matchesQuery(i, `"${account}"`) ? 1 : 0) : 0);
  return [...items]
    .filter((i) => i.category === "LOGIN" && itemState(i) === "active" && !isTemplate(i) && editable(i.vaultId) && matchesQuery(i, query))
    .map((item) => ({ item, n: fit(item) }))
    .sort((a, b) => b.n - a.n || a.item.title.localeCompare(b.item.title))
    .map(({ item, n }) => ({ item, suggested: n > 0 }));
}

/** The item with this code: in place of the one it has, in an empty one-time password field, or in a new one. */
export function withCode(item: Item, otp: string): Item {
  const at = getOtpField(item) ?? item.sections.flatMap((s) => s.fields).find((f) => f.type === "otp");
  if (at) return { ...item, sections: item.sections.map((s) => ({ ...s, fields: s.fields.map((f) => (f.id === at.id ? { ...f, value: otp } : f)) })) };
  return { ...item, sections: item.sections.map((s, n) => (n === 0 ? { ...s, fields: [...s.fields, { id: newId(), type: "otp", label: "one-time password", value: otp }] } : s)) };
}

export function loginForCode(code: Pick<OtpParams, "issuer" | "account">, otp: string, vaultId: string, userId?: string): Item {
  const item = newItem("LOGIN", vaultId, userId);
  item.title = code.issuer ?? "";
  const user = item.sections[0].fields.find((f) => f.purpose === "USERNAME");
  if (user) user.value = code.account ?? "";
  return withCode(item, otp);
}
