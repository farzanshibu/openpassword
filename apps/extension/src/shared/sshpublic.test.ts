import assert from "node:assert/strict";
import { test } from "node:test";
import { generateEd25519, newItem, type Item } from "@openpassword/core";
import { publicKeyOf } from "./sshpublic.ts";

async function keyItem(): Promise<Item> {
  const i = newItem("SSH_KEY", "v1");
  i.sections[0].fields.find((f) => f.type === "sshKey")!.value = (await generateEd25519("secret comment")).privateKey;
  return i;
}

test("only the public half, without the key's comment", async () => {
  const got = await publicKeyOf(await keyItem());
  assert.match(got!.publicKey, /^ssh-ed25519 [A-Za-z0-9+/=]+$/);
  assert.match(got!.fingerprint, /^SHA256:/);
  assert.ok(!JSON.stringify(got).includes("PRIVATE"));
});

test("deleted, archived and other items offer nothing", async () => {
  const item = await keyItem();
  assert.equal(await publicKeyOf({ ...item, trashedAt: 1 }), null);
  assert.equal(await publicKeyOf({ ...item, archivedAt: 1 }), null);
  assert.equal(await publicKeyOf({ ...item, category: "SECURE_NOTE" }), null);
  assert.equal(await publicKeyOf(newItem("SSH_KEY", "v1")), null);
});
