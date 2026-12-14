import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ALL_PERMISSIONS,
  PERM,
  PERMISSION_PRESETS,
  VAULT_PERMISSIONS,
  describePermissions,
  fromLegacyPermission,
  hasPermission,
  itemStateChange,
  legacyPermission,
  normalizePermissions,
  permissionNames,
  permissionsForChange,
  permissionsFromNames,
  presetMask,
  presetOf,
  togglePermission,
  vaultCan,
  vaultPermissions,
} from "./permissions.ts";
import { addRelatedItem, relatedItemIds, relatedLinks, removeRelatedItem } from "./related.ts";
import { collectionIncludes, decryptCollection, decryptCollections, encryptCollection, emptyCollection, setCollectionVault } from "./collections.ts";
import { itemFileIds } from "./events.ts";
import { generateAesKey } from "./crypto.ts";
import { newItem, withHistory } from "./items.ts";
import { signInMethods, signInWithField } from "./social-login.ts";
import { decryptItem, encryptItem } from "./session.ts";

test("twelve permissions with distinct bits and an enforcement label each", () => {
  assert.equal(VAULT_PERMISSIONS.length, 12);
  assert.equal(new Set(VAULT_PERMISSIONS.map((p) => p.bit)).size, 12);
  assert.equal(ALL_PERMISSIONS, 4095);
  for (const p of VAULT_PERMISSIONS) {
    assert.ok(["crypto", "server", "client"].includes(p.enforcement), p.name);
    assert.ok(p.enforcementNote.length > 20, p.name);
    if (p.name !== "view_items") assert.ok(p.requires.includes("view_items"), `${p.name} needs view_items`);
  }
  const by = Object.fromEntries(VAULT_PERMISSIONS.map((p) => [p.name, p.enforcement]));
  assert.equal(by.view_items, "crypto");
  for (const n of ["create_items", "edit_items", "archive_items", "delete_items", "import_items", "manage_vault"]) assert.equal(by[n], "server", n);
  for (const n of ["view_and_copy_passwords", "view_item_history", "export_items", "copy_and_share_items", "print_items"]) assert.equal(by[n], "client", n);
});

test("normalize adds requirements, drops unknown bits, keeps 0", () => {
  assert.equal(normalizePermissions(0), 0);
  assert.equal(normalizePermissions(-5), 0);
  assert.equal(normalizePermissions(1.5), 0);
  assert.equal(normalizePermissions(PERM.CREATE_ITEMS), PERM.CREATE_ITEMS | PERM.VIEW_ITEMS);
  // archive → edit → passwords → view
  assert.equal(normalizePermissions(PERM.ARCHIVE_ITEMS), PERM.ARCHIVE_ITEMS | PERM.EDIT_ITEMS | PERM.VIEW_AND_COPY_PASSWORDS | PERM.VIEW_ITEMS);
  // export → history → passwords → view
  assert.deepEqual(permissionNames(normalizePermissions(PERM.EXPORT_ITEMS)).sort(), ["export_items", "view_and_copy_passwords", "view_item_history", "view_items"].sort());
  assert.equal(normalizePermissions(1 << 20 | PERM.VIEW_ITEMS), PERM.VIEW_ITEMS);
  assert.equal(normalizePermissions(PERM.MANAGE_VAULT), PERM.MANAGE_VAULT | PERM.VIEW_ITEMS, "manage doesn't imply editing");
  assert.equal(permissionsFromNames(["import_items", "bogus"]), PERM.IMPORT_ITEMS | PERM.CREATE_ITEMS | PERM.VIEW_ITEMS);
});

test("toggle off removes dependents; toggle on adds requirements", () => {
  const all = ALL_PERMISSIONS;
  const noPw = togglePermission(all, "view_and_copy_passwords", false);
  for (const n of ["view_and_copy_passwords", "edit_items", "archive_items", "delete_items", "view_item_history", "export_items", "copy_and_share_items", "print_items"] as const) {
    assert.ok(!hasPermission(noPw, n), n);
  }
  for (const n of ["view_items", "create_items", "import_items", "manage_vault"] as const) assert.ok(hasPermission(noPw, n), n);
  assert.equal(togglePermission(all, "view_items", false), 0, "no View items: no access at all");
  assert.equal(togglePermission(0, "delete_items", true), normalizePermissions(PERM.DELETE_ITEMS));
});

test("presets, legacy levels and descriptions", () => {
  assert.equal(PERMISSION_PRESETS.length, 4);
  for (const p of PERMISSION_PRESETS) assert.equal(normalizePermissions(p.mask), p.mask, `${p.id} is closed under requirements`);
  assert.equal(fromLegacyPermission("view"), presetMask("view"));
  assert.equal(fromLegacyPermission("edit"), presetMask("edit"));
  assert.equal(fromLegacyPermission("manage"), ALL_PERMISSIONS);
  assert.equal(fromLegacyPermission(undefined), presetMask("view"));
  assert.equal(legacyPermission(presetMask("view")), "view");
  assert.equal(legacyPermission(presetMask("view_hidden")), "view");
  assert.equal(legacyPermission(presetMask("edit")), "edit");
  assert.equal(legacyPermission(normalizePermissions(PERM.CREATE_ITEMS)), "edit");
  assert.equal(legacyPermission(ALL_PERMISSIONS), "manage");
  for (const l of ["view", "edit", "manage"] as const) assert.equal(legacyPermission(fromLegacyPermission(l)), l, `${l} round-trips`);
  assert.equal(presetOf(presetMask("edit"))?.id, "edit");
  assert.equal(presetOf(normalizePermissions(PERM.CREATE_ITEMS)), null);
  assert.equal(describePermissions(ALL_PERMISSIONS), "Manage");
  assert.equal(describePermissions(normalizePermissions(PERM.CREATE_ITEMS)), "Custom (2 of 12)");
  // vaults from older servers carry only `permission`
  assert.equal(vaultPermissions({ permission: "edit" }), presetMask("edit"));
  assert.equal(vaultPermissions({ permission: "edit", permissions: PERM.VIEW_ITEMS }), PERM.VIEW_ITEMS);
  assert.ok(vaultCan({ permission: "manage" }, "manage_vault"));
  assert.ok(!vaultCan({ permission: "view" }, "create_items"));
  assert.ok(!vaultCan(null, "view_items"));
});

test("item changes map to the permissions the server checks", () => {
  assert.equal(itemStateChange("active", "active"), "edit");
  assert.equal(itemStateChange("active", "archived"), "archive");
  assert.equal(itemStateChange("archived", "active"), "unarchive");
  assert.equal(itemStateChange("active", "trashed"), "trash");
  assert.equal(itemStateChange("archived", "trashed"), "trash");
  assert.equal(itemStateChange("trashed", "active"), "restore");
  assert.equal(itemStateChange("trashed", "archived"), "restore");
  assert.deepEqual(permissionsForChange("trash"), ["edit_items", "delete_items"]);
  assert.deepEqual(permissionsForChange("import"), ["create_items", "import_items"]);
  assert.deepEqual(permissionsForChange("move_in"), ["create_items"]);
});

test("the server's item state wins over the encrypted copy", async () => {
  const key = await generateAesKey();
  const it = newItem("LOGIN", "v1");
  const e = await encryptItem(key, { ...it, archivedAt: Date.now() });
  // An editor without Archive items wrote archivedAt but the server kept the item active.
  const d = await decryptItem(key, { id: it.id, vaultId: "v1", enc: e.enc, state: "active", version: 2, updatedAt: 5, deleted: false });
  assert.equal(d.archivedAt, null);
  assert.equal(d.trashedAt, null);
  const t = await decryptItem(key, { id: it.id, vaultId: "v1", enc: (await encryptItem(key, it)).enc, state: "trashed", version: 3, updatedAt: 7, deleted: false });
  assert.equal(t.trashedAt, 7);
});

test("related items: links in both directions, not sign-in methods", () => {
  const a = newItem("LOGIN", "v");
  const b = newItem("SECURE_NOTE", "v");
  const c = newItem("LOGIN", "v");
  const a2 = addRelatedItem(a, b.id);
  assert.deepEqual(relatedItemIds(a2), [b.id]);
  assert.equal(addRelatedItem(a2, b.id), a2, "linking twice is a no-op");
  assert.equal(addRelatedItem(a2, a2.id), a2, "can't link to itself");
  assert.deepEqual(signInMethods(a2, { [b.id]: b }), [], "a related link isn't read as a sign-in method");
  const cSignIn = { ...c, sections: [{ ...c.sections[0], fields: [...c.sections[0].fields, signInWithField("google", "x@gmail.com", a.id)] }] };
  const items = { [a2.id]: a2, [b.id]: b, [cSignIn.id]: cSignIn };
  assert.deepEqual(relatedLinks(b, items), [{ itemId: a.id, direction: "from" }]);
  assert.deepEqual(relatedLinks(a2, items), [{ itemId: b.id, direction: "to" }, { itemId: c.id, direction: "from", signIn: true }]);
  const b2 = addRelatedItem(b, a.id);
  assert.deepEqual(relatedLinks(b2, { ...items, [b2.id]: b2 }), [{ itemId: a.id, direction: "both" }]);
  const a3 = removeRelatedItem(a2, b.id);
  assert.deepEqual(relatedItemIds(a3), []);
  assert.ok(!a3.sections.some((s) => s.title === "Related Items"), "empty section removed");
});

test("collections: encrypted with the account key, bound to their id", async () => {
  const key = await generateAesKey();
  const c = { ...emptyCollection("Work"), id: "c1", vaultIds: ["v1", "v1", "v2"] };
  const enc = await encryptCollection(key, c);
  const back = await decryptCollection(key, { id: "c1", enc, version: 1, updatedAt: 0 });
  assert.equal(back.name, "Work");
  assert.deepEqual(back.vaultIds, ["v1", "v2"]);
  await assert.rejects(decryptCollection(key, { id: "c2", enc, version: 1, updatedAt: 0 }), "swapped ids don't decrypt");
  assert.deepEqual((await decryptCollections(key, [{ id: "c2", enc, version: 1, updatedAt: 0 }, { id: "c1", enc, version: 1, updatedAt: 0 }])).map((x) => x.id), ["c1"]);
  assert.ok(collectionIncludes(back, "v1") && !collectionIncludes(back, "v3"));
  const auto = setCollectionVault({ ...back, includeNewVaults: true, excludedVaultIds: [] }, "v2", false);
  assert.ok(collectionIncludes(auto, "v9"), "new vaults are included");
  assert.ok(!collectionIncludes(auto, "v2"));
  assert.ok(collectionIncludes(setCollectionVault(auto, "v2", true), "v2"));
  assert.deepEqual(setCollectionVault(back, "v1", false).vaultIds, ["v2"]);
});

test("itemFileIds covers the current version and history", () => {
  const it = newItem("DOCUMENT", "v");
  const withFile = { ...it, sections: [{ ...it.sections[0], fields: [{ id: "f", type: "file" as const, label: "file", value: "a", file: { fileId: "file1", name: "a", size: 1, mime: "x", sha256: "" } }] }] };
  const edited = withHistory(withFile, { ...withFile, sections: [{ ...withFile.sections[0], fields: [{ id: "f", type: "file" as const, label: "file", value: "b", file: { fileId: "file2", name: "b", size: 1, mime: "x", sha256: "" } }] }] });
  assert.deepEqual(itemFileIds(edited).sort(), ["file1", "file2"]);
  assert.deepEqual(itemFileIds(it), []);
});
