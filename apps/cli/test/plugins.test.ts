import assert from "node:assert/strict";
import { test } from "node:test";
import { CATEGORY_MAP, newId, newItem } from "@openpassword/core";
import { PLUGINS, pluginById, pluginForCommand } from "../src/plugins.ts";
import { mapVars } from "../src/commands/plugin.ts";
import { toCliError } from "../src/errors.ts";

test("plugin registry: unique ids and commands, valid variable names, known categories", () => {
  const ids = PLUGINS.map((p) => p.id);
  assert.equal(new Set(ids).size, ids.length);
  const exes = PLUGINS.flatMap((p) => p.executables);
  assert.equal(new Set(exes).size, exes.length, "a command belongs to one plugin");
  for (const p of PLUGINS) {
    assert.ok(CATEGORY_MAP[p.category], p.id);
    assert.ok(p.vars.some((v) => !v.optional), `${p.id} needs at least one variable`);
    for (const v of p.vars) assert.match(v.env, /^[A-Za-z_][A-Za-z0-9_]*$/, v.env);
  }
  for (const id of ["gh", "glab", "aws", "gcloud", "stripe", "openai", "anthropic", "heroku", "doctl", "hcloud", "vercel", "npm", "yarn"]) assert.ok(pluginById(id), id);
});

test("circleci sets the current CLI's variable and the 0.1.x one", () => {
  const cred = newItem("API_CREDENTIAL", "v");
  cred.sections[0].fields.find((f) => f.label === "credential")!.value = "CCIPAT_1";
  assert.deepEqual(mapVars(pluginById("circleci")!, cred, {}).map((m) => m.env), ["CIRCLE_TOKEN", "CIRCLECI_CLI_TOKEN"]);
});

test("the plugin for a command", () => {
  assert.equal(pluginForCommand("gh")?.id, "gh");
  assert.equal(pluginForCommand("/usr/local/bin/aws")?.id, "aws");
  assert.equal(pluginForCommand("C:\\\\Tools\\\\stripe.exe")?.id, "stripe");
  assert.equal(pluginForCommand("pg_dump")?.id, "psql");
  assert.equal(pluginForCommand("fly")?.id, "flyctl");
  assert.equal(pluginForCommand("ls"), undefined);
});

const usage = (e: unknown) => toCliError(e)?.exitCode === 2;

test("mapping variables to fields: usual labels, password fallback, --map, optional variables", () => {
  const cred = newItem("API_CREDENTIAL", "v");
  cred.title = "GitHub";
  cred.sections[0].fields.find((f) => f.label === "credential")!.value = "ghp_1";
  assert.deepEqual(mapVars(pluginById("gh")!, cred, {}).map((m) => [m.env, m.label]), [["GH_TOKEN", "credential"]], "the empty hostname field isn't used for GH_HOST");
  cred.sections[0].fields.find((f) => f.label === "hostname")!.value = "ghe.corp";
  assert.deepEqual(mapVars(pluginById("gh")!, cred, {}).map((m) => m.env), ["GH_TOKEN", "GH_HOST"]);

  const login = newItem("LOGIN", "v");
  login.title = "Stripe";
  login.sections[0].fields[1].value = "pw";
  login.sections.push({ id: newId(), title: "Keys", fields: [{ id: newId(), type: "concealed", label: "restricted key", value: "rk_1" }] });
  assert.equal(mapVars(pluginById("stripe")!, login, {})[0].label, "password", "falls back to the password");
  const mapped = mapVars(pluginById("stripe")!, login, { STRIPE_API_KEY: "Keys.restricted key" });
  assert.deepEqual([mapped[0].label, mapped[0].section], ["restricted key", "Keys"]);
  assert.throws(() => mapVars(pluginById("stripe")!, login, { STRIPE_API_KEY: "nope" }), (e: unknown) => toCliError(e)?.exitCode === 4);

  const db = newItem("DATABASE", "v");
  for (const [l, v] of [["server", "db"], ["port", "5432"], ["database", "app"], ["username", "u"], ["password", "p"]]) db.sections[0].fields.find((f) => f.label === l)!.value = v;
  assert.deepEqual(mapVars(pluginById("psql")!, db, {}).map((m) => `${m.env}=${m.label}`), ["PGHOST=server", "PGPORT=port", "PGDATABASE=database", "PGUSER=username", "PGPASSWORD=password"]);

  const empty = newItem("SECURE_NOTE", "v");
  empty.title = "Notes";
  assert.throws(() => mapVars(pluginById("aws")!, empty, {}), (e: unknown) => usage(e) && /AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY/.test(String((e as Error).message)));
});
