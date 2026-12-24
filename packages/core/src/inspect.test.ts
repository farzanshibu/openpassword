import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeJwt, secretReference, wifiQrText } from "./inspect.ts";
import { newItem } from "./items.ts";

const part = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");

test("JSON Web Tokens: header, payload and expiry; nothing for other text", () => {
  const jwt = `${part({ alg: "HS256", typ: "JWT" })}.${part({ sub: "zoë", exp: 1_700_000_000 })}.c2ln`;
  assert.deepEqual(decodeJwt(` ${jwt} `), { header: { alg: "HS256", typ: "JWT" }, payload: { sub: "zoë", exp: 1_700_000_000 }, expiresAt: 1_700_000_000_000 });
  assert.equal(decodeJwt(`${part({ alg: "none" })}.${part({ a: 1 })}.`)?.expiresAt, null);
  for (const no of ["", "a.b.c", "eyJhbGci.eyJub3Q.x", `${part({ typ: "JWT" })}.${part({})}.x`, "correct horse"]) assert.equal(decodeJwt(no), null, no);
});

test("Wi-Fi QR text escapes names and passwords", () => {
  const i = newItem("WIRELESS_ROUTER", "v");
  const set = (label: string, value: string) => (i.sections[0].fields.find((f) => f.label === label)!.value = value);
  assert.equal(wifiQrText(i), null);
  set("network name", "Café; 5G");
  assert.equal(wifiQrText(i), "WIFI:T:nopass;S:Café\\; 5G;;");
  set("wireless network password", 'a:b"c\\');
  assert.equal(wifiQrText(i), 'WIFI:T:WPA;S:Café\\; 5G;P:a\\:b\\"c\\\\;;');
  set("wireless security", "WPA2 Enterprise");
  assert.equal(wifiQrText(i), null);
  assert.equal(wifiQrText(newItem("LOGIN", "v")), null);
});

test("secret references use names when they're unambiguous, ids when not", () => {
  const a = { ...newItem("LOGIN", "v1"), title: "db / $prod" };
  const f = a.sections[0].fields[1];
  const vaults = [{ id: "v1", name: "Team A" }];
  assert.equal(secretReference(a, f, vaults, [a]), "opw://Team A/db %2F %24prod/password");
  const b = { ...newItem("LOGIN", "v1"), title: "DB / $prod" };
  assert.equal(secretReference(a, f, [...vaults, { id: "v2", name: "team a" }], [a, b]), `opw://v1/${a.id}/password`);
});
