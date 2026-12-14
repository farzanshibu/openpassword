import assert from "node:assert/strict";
import { test } from "node:test";
import { newItem, permissionsFromNames, setEnvironmentVariables, type Item, type Vault, type VaultPermissionName } from "../../core/src/index.ts";
import { parseDuration } from "../src/duration.ts";
import { findEnvironment, listEnvironments, readableVariables } from "../src/environments.ts";
import { OpenPasswordError } from "../src/errors.ts";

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
