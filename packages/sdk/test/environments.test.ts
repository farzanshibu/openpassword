import assert from "node:assert/strict";
import { test } from "node:test";
import { environmentVariables, newItem, permissionsFromNames, setEnvironmentVariables, type Item, type Vault, type VaultPermissionName } from "../../core/src/index.ts";
import { parseDuration } from "../src/duration.ts";
import { findEnvironment, listEnvironments, readableVariable, readableVariables, renameEnvironmentVariable, requireFreeEnvironmentName } from "../src/environments.ts";
import { OpenPasswordError } from "../src/errors.ts";
import { findItem } from "../src/lookup.ts";

const vault = (id: string, name: string, permissions: VaultPermissionName[]) => ({ id, name, type: "shared", permission: "view", permissions: permissionsFromNames(permissions) }) as unknown as Vault;
const env = (id: string, vaultId: string, title: string, extra: Partial<Item> = {}, vars: Parameters<typeof setEnvironmentVariables>[1] = [{ name: "A", value: "1" }]): Item => ({
  ...setEnvironmentVariables(newItem("ENVIRONMENT", vaultId, "u"), vars),
  id,
  title,
  ...extra,
});
const data = () => {
  const items = [
    env("e1", "v1", "Production"),
    env("e2", "v2", "production"),
    env("e3", "v1", "Old", { trashedAt: 1 }),
    env("e4", "v1", "Archived", { archivedAt: 1 }),
    env("e5", "v2", "Public", {}, [{ name: "LOG_LEVEL", value: "info", secret: false }]),
    { ...newItem("LOGIN", "v1", "u"), id: "l1", title: "Staging" },
  ];
  return { vaults: [vault("v1", "One", ["view_items", "view_and_copy_passwords"]), vault("v2", "Two", ["view_items"])], items: Object.fromEntries(items.map((i) => [i.id, i])) };
};
const code = (c: string) => (e: unknown) => e instanceof OpenPasswordError && e.code === c;

test("listEnvironments: environments only, not archived or deleted", () => {
  const d = data();
  assert.deepEqual(listEnvironments(d).map((i) => i.id), ["e1", "e2", "e5"]);
  assert.deepEqual(listEnvironments(d, d.vaults[1]).map((i) => i.id), ["e2", "e5"]);
});

test("findEnvironment: by id or name; other items and deleted ones don't count; ambiguous names need a vault", () => {
  const d = data();
  assert.equal(findEnvironment(d, "e2").id, "e2");
  assert.equal(findEnvironment(d, "PRODUCTION", d.vaults[0]).id, "e1");
  assert.equal(findEnvironment(d, "Archived").id, "e4");
  assert.throws(() => findEnvironment(d, "Production"), code("ambiguous"));
  for (const q of ["Staging", "l1", "Old", "e3", "nope"]) assert.throws(() => findEnvironment(d, q), code("not_found"), q);
});

test("readableVariables: secret values need View and copy passwords", () => {
  const d = data();
  assert.deepEqual(readableVariables(d, d.items.e1), [{ name: "A", value: "1", secret: true }]);
  assert.throws(() => readableVariables(d, d.items.e2), code("forbidden"));
  assert.deepEqual(readableVariables(d, d.items.e5), [{ name: "LOG_LEVEL", value: "info", secret: false }]);
});

test("parseDuration", () => {
  assert.equal(parseDuration("2", "h"), 7_200_000);
  assert.equal(parseDuration("1h30m"), 5_400_000);
  assert.equal(parseDuration("2w"), 14 * 86_400_000);
  for (const bad of ["", "soon", "1x", "-1h", "0m"]) assert.throws(() => parseDuration(bad), code("invalid"), bad);
});

test("readableVariable: only a secret one needs the permission; what isn't a name isn't echoed", () => {
  const d = data();
  assert.equal(readableVariable(d, d.items.e5, "LOG_LEVEL").value, "info");
  assert.throws(() => readableVariable(d, d.items.e2, "A"), code("forbidden"));
  assert.throws(() => readableVariable(d, d.items.e1, "NOPE"), (e: unknown) => code("not_found")(e) && /NOPE/.test((e as Error).message));
  assert.throws(() => readableVariable(d, d.items.e1, "p@ste d"), (e: unknown) => code("not_found")(e) && !/p@ste/.test((e as Error).message));
});

test("renameEnvironmentVariable: in place, keeping value and type; hidden duplicates don't come back", () => {
  const item = env("x", "v1", "X", {}, [{ name: "A", value: "1" }, { name: "B", value: "2", secret: false }, { name: "C", value: "3" }]);
  item.sections.push({ id: "s2", title: "", fields: [{ id: "dup", type: "concealed", label: "B", value: "old" }, { id: "f", type: "file", label: "B", value: "" }] });
  const next = renameEnvironmentVariable(item, "B", "Z");
  assert.deepEqual(environmentVariables(next), [{ name: "A", value: "1", secret: true }, { name: "Z", value: "2", secret: false }, { name: "C", value: "3", secret: true }]);
  assert.equal(next.sections[0].fields[1].id, item.sections[0].fields[1].id);
  assert.deepEqual(next.sections[1].fields.map((f) => f.id), ["f"], "a file with that name stays");
  assert.throws(() => renameEnvironmentVariable(item, "A", "C"), code("invalid"));
  assert.throws(() => renameEnvironmentVariable(item, "A", "1x"), code("invalid"));
  assert.throws(() => renameEnvironmentVariable(item, "N", "M"), code("not_found"));
});

test("requireFreeEnvironmentName: per vault, without case; itself and templates don't count", () => {
  const d = data();
  assert.throws(() => requireFreeEnvironmentName(d, d.vaults[0], "PRODUCTION"), code("invalid"));
  requireFreeEnvironmentName(d, d.vaults[0], "PRODUCTION", "e1");
  requireFreeEnvironmentName(d, d.vaults[0], "Public");
  d.items.e1.template = true;
  requireFreeEnvironmentName(d, d.vaults[0], "Production");
});

test("templates: not listed or found by name, but found by id, or by name among templates", () => {
  const d = data();
  d.items.l1.template = true;
  d.items.e5.template = true;
  assert.ok(!listEnvironments(d).some((i) => i.id === "e5"));
  assert.throws(() => findItem(d, "Staging"), code("not_found"));
  assert.equal(findItem(d, "l1").id, "l1");
  assert.equal(findItem(d, "staging", { templates: true }).id, "l1");
  assert.throws(() => findItem(d, "e1", { templates: true }), code("not_found"));
});
