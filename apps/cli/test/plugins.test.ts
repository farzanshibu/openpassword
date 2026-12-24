import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { CATEGORY_MAP, newId, newItem } from "@openpassword/core";
import { otherTarget, PLUGINS, pluginById, pluginForCommand } from "../src/plugins.ts";
import { mapVars, writeSecretFiles } from "../src/commands/plugin.ts";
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

test("credentials only go to the server they're saved for", () => {
  const argo = pluginById("argocd")!;
  const saved = "argo.example.com";
  assert.equal(otherTarget(argo, ["app", "list"], saved), null);
  assert.equal(otherTarget(argo, ["app", "list"], undefined), null);
  for (const a of [["--server", "argo.example.com"], ["--server=https://argo.example.com:443"], ["--server", "ARGO.example.com", "--argocd-context", "x"]]) assert.equal(otherTarget(argo, ["app", "list", ...a], saved), null, a.join(" "));
  for (const a of [["--server", "evil.example"], ["--server=evil.example"], ["--server", saved, "--server=evil.example"], ["--server=argo.example.com:8443"], ["--argocd-context", "staging"], ["--server"]]) assert.ok(otherTarget(argo, ["app", "list", ...a], saved), a.join(" "));
  assert.ok(otherTarget(argo, ["app", "list", "--server", "a.example"], undefined), "the item doesn't name its server");
  assert.ok(otherTarget(argo, ["app", "list"], saved, { ARGOCD_OPTS: "--grpc-web --server evil.example" }));
  assert.equal(otherTarget(argo, ["app", "create", "--dest-server", "https://kubernetes.default.svc"], saved), null);
  const vault = pluginById("vault")!;
  assert.ok(otherTarget(vault, ["read", "-address=https://evil.example:8200", "x"], "https://vault.example.com:8200"));
  assert.ok(otherTarget(vault, ["read", "-address=http://vault.example.com:8200", "x"], "https://vault.example.com:8200"), "https to http");
  assert.equal(otherTarget(vault, ["read", "-address", "https://vault.example.com:8200/", "x"], "https://vault.example.com:8200"), null);
  assert.equal(otherTarget(pluginById("gh")!, ["--server", "x"], undefined), null);
});

test("other servers: positional URLs, attached short flags, default ports", () => {
  const src = pluginById("sourcegraph")!;
  const sg = "https://sourcegraph.example.com";
  assert.ok(otherTarget(src, ["login", "https://evil.example"], sg));
  assert.ok(otherTarget(src, ["-endpoint=https://evil.example", "search", "x"], sg));
  assert.ok(otherTarget(src, ["-config=other.json", "search", "x"], sg));
  assert.equal(otherTarget(src, ["login", sg], sg), null);
  assert.equal(otherTarget(src, ["search", "https://elsewhere.example"], sg), null, "a search, not a server");
  const argo = pluginById("argo")!;
  assert.ok(otherTarget(argo, ["list", "-sevil.example:2746"], "argo.example.com:2746"));
  assert.equal(otherTarget(argo, ["list", "-s", "argo.example.com:2746"], "argo.example.com:2746"), null);
  assert.ok(otherTarget(argo, ["list", "--context", "prod"], "argo.example.com:2746"));
  const crdb = pluginById("cockroach")!;
  assert.equal(otherTarget(crdb, ["sql", "--host", "db.example.com:26257"], "db.example.com"), null);
  assert.equal(otherTarget(crdb, ["sql", "--url", "postgresql://root@db.example.com:26257/app"], "db.example.com"), null);
  assert.ok(otherTarget(crdb, ["sql", "--url=postgresql://root@evil.example/app"], "db.example.com"));
  assert.ok(otherTarget(pluginById("openbao")!, ["status", "-address", "https://evil.example"], "https://bao.example.com"));
  assert.ok(otherTarget(pluginById("octopus")!, ["project", "list", "--server=https://evil.example"], "https://octopus.example.com"));
  assert.ok(otherTarget(pluginById("octo")!, ["list-projects", "--server=https://evil.example"], "https://octopus.example.com"));
});

test("commands of the newer plugins", () => {
  for (const [cmd, id] of Object.entries({ bao: "openbao", loclx: "localxpose", src: "sourcegraph", tea: "gitea", spacectl: "spacelift", argo: "argo", argocd: "argocd", cockroach: "cockroach", exercism: "exercism" })) assert.equal(pluginForCommand(cmd)?.id, id);
});

test("credentials as files: the variable holds the file's path, or its folder", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opw-plugin-test-"));
  try {
    const env: NodeJS.ProcessEnv = {};
    const data = Buffer.from("{}");
    writeSecretFiles([{ env: "A", name: "edgerc", data }, { env: "B", name: "user.json", folder: true, data }], dir, env);
    assert.equal(env.A, path.join(dir, "A", "edgerc"));
    assert.equal(env.B, path.join(dir, "B"));
    if (process.platform !== "win32") assert.equal(fs.statSync(path.join(env.B!, "user.json")).mode & 0o777, 0o600);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const item = newItem("API_CREDENTIAL", "v");
  item.sections.push({ id: newId(), title: "", fields: [{ id: newId(), type: "multiline", label: ".edgerc", value: "[default]" }] });
  assert.deepEqual(mapVars(pluginById("akamai")!, item, {}).map((m) => `${m.env}=${m.label}`), ["AKAMAI_EDGERC=.edgerc"]);
});
