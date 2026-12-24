import assert from "node:assert/strict";
import { test } from "node:test";
import { PERM, newItem, presetMask, type Item, type Vault } from "@openpassword/core";
import { HIDDEN_VALUE } from "./messages.ts";
import { canEditIn, goneVaultIds, popupItem, prefsVaultOf, revokedForgets, saveVaultOf } from "./vaultrules.ts";

const vault = (id: string, type: Vault["type"], permissions?: number, permission: Vault["permission"] = "view") => ({ id, type, permissions, permission });

test("new items go to the first vault with Create items, Personal first", () => {
  const personal = vault("p", "personal", presetMask("manage"));
  const shared = vault("s", "shared", presetMask("edit"));
  assert.equal(saveVaultOf([personal, shared])?.id, "p");
  // a Personal vault never lacks Create items in practice, but the rule is the permission, not the type
  assert.equal(saveVaultOf([vault("p", "personal", PERM.VIEW_ITEMS), shared])?.id, "s");
});

test("a guest has no Personal vault: their one shared vault, if it allows creating items", () => {
  assert.equal(saveVaultOf([vault("g", "shared", presetMask("edit"))])?.id, "g");
  assert.equal(saveVaultOf([vault("g", "shared", presetMask("view"))]), null);
  assert.equal(saveVaultOf([vault("g", "shared", presetMask("view_hidden"))]), null);
  assert.equal(saveVaultOf([]), null);
  // custom grant: Create items without Edit items still takes new items
  assert.equal(saveVaultOf([vault("c", "shared", PERM.VIEW_ITEMS | PERM.CREATE_ITEMS)])?.id, "c");
});

test("older servers without `permissions`: the legacy level decides", () => {
  assert.equal(saveVaultOf([vault("v", "shared", undefined, "view")]), null);
  assert.equal(saveVaultOf([vault("e", "shared", undefined, "edit")])?.id, "e");
  assert.equal(canEditIn([vault("v", "shared", undefined, "view")], { vaultId: "v" }), false);
  assert.equal(canEditIn([vault("e", "shared", undefined, "edit")], { vaultId: "e" }), true);
});

test("updating needs Edit items: Create items alone isn't enough", () => {
  const vaults = [vault("c", "shared", PERM.VIEW_ITEMS | PERM.CREATE_ITEMS), vault("e", "shared", presetMask("edit")), vault("f", "shared", presetMask("view_hidden"))];
  assert.equal(canEditIn(vaults, { vaultId: "c" }), false);
  assert.equal(canEditIn(vaults, { vaultId: "e" }), true);
  assert.equal(canEditIn(vaults, { vaultId: "f" }), false);
  assert.equal(canEditIn(vaults, { vaultId: "gone" }), false);
});

test("private preferences: Personal vault, else the first (guests)", () => {
  assert.equal(prefsVaultOf([vault("s", "shared", 1), vault("p", "personal", presetMask("manage"))])?.id, "p");
  assert.equal(prefsVaultOf([vault("g", "shared", PERM.VIEW_ITEMS)])?.id, "g");
  assert.equal(prefsVaultOf([]), null);
});

function login(): Item {
  const i = newItem("LOGIN", "v", "u") as Item;
  i.id = "item1";
  i.title = "Example";
  for (const f of i.sections[0].fields) {
    if (f.purpose === "USERNAME") f.value = "me@example.com";
    if (f.purpose === "PASSWORD") f.value = "hunter2-very-secret";
  }
  i.sections[0].fields.push({ id: "otp", type: "otp", label: "one-time password", value: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP" });
  i.sections[0].fields.push({ id: "note", type: "text", label: "pin hint", value: "visible" });
  i.sections[0].fields.push({
    id: "pk",
    type: "passkey",
    label: "passkey",
    value: "me",
    passkey: {
      credentialId: "c",
      rpId: "example.com",
      rpName: "Example",
      userHandle: "h",
      userName: "me",
      userDisplayName: "Me",
      privateKeyJwk: { kty: "EC", d: "PRIVATE" },
      publicKeyCose: "pub",
      signCount: 0,
      createdAt: 1,
      hmac: { uv: "PRIVATE-UV", noUv: "PRIVATE-NOUV" },
    },
  });
  i.history = [{ version: 1, savedAt: 1, snapshot: { ...i } } as unknown as Item["history"][number]];
  return i;
}

test("the popup never gets history or passkey private keys", () => {
  const p = popupItem(login(), true);
  assert.deepEqual(p.history, []);
  const pk = p.sections[0].fields.find((f) => f.type === "passkey")!;
  assert.deepEqual(pk.passkey?.privateKeyJwk, {});
  assert.ok(!JSON.stringify(p).includes("PRIVATE"), "nor its PRF secrets");
  assert.equal(pk.passkey?.rpId, "example.com");
  assert.equal(p.sections[0].fields.find((f) => f.purpose === "PASSWORD")?.value, "hunter2-very-secret");
});

test("without View and copy passwords the popup gets no concealed values (filling is done by the background)", () => {
  const src = login();
  const p = popupItem(src, false);
  const json = JSON.stringify(p);
  assert.ok(!json.includes("hunter2"), "password value must not reach the popup");
  assert.ok(!json.includes("JBSWY3DPEHPK3PXP"), "one-time password secret must not reach the popup");
  assert.ok(!json.includes("PRIVATE"));
  assert.equal(p.sections[0].fields.find((f) => f.purpose === "PASSWORD")?.value, HIDDEN_VALUE);
  assert.equal(p.sections[0].fields.find((f) => f.type === "otp")?.value, HIDDEN_VALUE);
  assert.equal(p.sections[0].fields.find((f) => f.purpose === "USERNAME")?.value, "me@example.com");
  assert.equal(p.sections[0].fields.find((f) => f.id === "note")?.value, "visible");
  // the background's own copy is untouched
  assert.equal(src.sections[0].fields.find((f) => f.purpose === "PASSWORD")?.value, "hunter2-very-secret");
  // empty concealed fields stay empty (so the popup can leave them out)
  const empty = newItem("LOGIN", "v") as Item;
  assert.equal(popupItem(empty, false).sections[0].fields.find((f) => f.purpose === "PASSWORD")?.value, "");
});

test("cards: number and CVC hidden without View and copy passwords", () => {
  const card = newItem("CREDIT_CARD", "v") as Item;
  for (const f of card.sections.flatMap((s) => s.fields)) {
    if (f.type === "creditCardNumber") f.value = "4111111111111111";
    if (f.type === "concealed") f.value = "123";
    if (f.type === "text" && !f.value) f.value = "Jane Doe";
  }
  const json = JSON.stringify(popupItem(card, false));
  assert.ok(!json.includes("4111111111111111"));
  assert.ok(!json.includes('"123"'));
  assert.ok(json.includes("Jane Doe"));
});

test("vaults gone at a sync (Travel Mode, access removed)", () => {
  assert.deepEqual(goneVaultIds(["a", "b", "c", "b"], [{ id: "a" }, { id: "c" }, { id: "d" }]), ["b"]);
  assert.deepEqual(goneVaultIds([], [{ id: "a" }]), []);
  assert.deepEqual(goneVaultIds(["a"], []), ["a"]);
});

test("which ended sessions make the device forget the account's details", () => {
  const revoked = (reason: string, wipe = false) => ({ code: "session_revoked", data: { error: "x", code: "session_revoked", reason, wipe } });
  assert.equal(revokedForgets(revoked("secret_key_changed")), true);
  assert.equal(revokedForgets(revoked("recovered")), true);
  assert.equal(revokedForgets(revoked("device_removed", true)), true);
  assert.equal(revokedForgets(revoked("signed_out_elsewhere", true)), true, "wipe always forgets");
  assert.equal(revokedForgets(revoked("password_changed")), false);
  assert.equal(revokedForgets(revoked("signed_out_elsewhere")), false);
  assert.equal(revokedForgets(revoked("two_factor_reset")), false);
  assert.equal(revokedForgets({ code: "unauthorized", data: { reason: "secret_key_changed" } }), false, "only session_revoked carries a reason");
  assert.equal(revokedForgets({ code: "error" }), false);
});
