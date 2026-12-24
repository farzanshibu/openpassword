/**
 * The QR encoder (src/lib/qr.ts). The hashes are of codes that were compared module by module with those of the
 * `qrcode` package (every length from 1 to 213 bytes, all masks), and one was read back with Core Image from a screenshot.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { newItem, wifiQrText } from "@openpassword/core";
import { qrModules } from "../src/lib/qr.ts";

const hash = (text: string) => createHash("sha256").update(qrModules(text)!.map((r) => r.map(Number).join("")).join("\n")).digest("hex").slice(0, 16);

test("known codes", () => {
  assert.equal(qrModules("a")!.length, 21);
  assert.equal(qrModules("x".repeat(213))!.length, 57);
  assert.equal(qrModules("x".repeat(214)), null, "longer than version 10 holds");
  assert.deepEqual([hash("a"), hash("WIFI:T:WPA;S:Home;P:correct horse;;"), hash("ä€😀".repeat(20))], ["e8ab680854e4019c", "87c73d039863ac1c", "48e1fcce0965115a"]);
});

test("a Wireless Router item's network fits", () => {
  const item = newItem("WIRELESS_ROUTER", "v");
  const set = (label: string, value: string) => (item.sections.flatMap((s) => s.fields).find((f) => f.label === label)!.value = value);
  set("network name", "x".repeat(32));
  set("wireless network password", "p".repeat(63));
  assert.ok(qrModules(wifiQrText(item)!));
});
