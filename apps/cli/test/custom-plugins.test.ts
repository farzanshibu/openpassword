/** Your own shell plugins (strict definitions, trusted files) and the lookups of the admin commands. */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { newItem, type GroupInfo, type MemberInfo } from "@openpassword/core";
import { findGroup, findPerson } from "../src/commands/admin-keys.ts";
import { mapVars } from "../src/commands/plugin.ts";
import { COMMAND_NAME, definitionFile, definitionJson, loadCustomPlugins, parseDefinition, readTrustedFile, reservedVariable, PLUGIN_DIR } from "../src/custom-plugins.ts";
import { toCliError } from "../src/errors.ts";
import { PLUGINS, pluginForCommand } from "../src/plugins.ts";

const posix = process.platform !== "win32";
const good = { version: 1, id: "acme", name: "Acme CLI", executables: ["acme"], vars: [{ env: "ACME_TOKEN", labels: ["token"] }] };
const parse = (change: object) => parseDefinition(JSON.stringify({ ...good, ...change }));
const refused = (change: object, why: RegExp) => assert.throws(() => parse(change), why, JSON.stringify(change));
const variable = (v: object) => ({ vars: [{ env: "ACME_TOKEN", labels: ["token"], ...v }] });

test("built-in plugins follow the rules a user's own plugin has to", () => {
  for (const p of PLUGINS) {
    for (const e of p.executables) assert.match(e, COMMAND_NAME, p.id);
    for (const v of p.vars) assert.equal(reservedVariable(v.env), false, `${p.id} ${v.env}`);
  }
});

test("a definition: defaults", () => {
  const p = parse({});
  assert.equal(p.category, "API_CREDENTIAL");
  assert.deepEqual(p.vars, [{ env: "ACME_TOKEN", labels: ["token"], secret: true, description: "ACME_TOKEN" }]);
  assert.deepEqual(parseDefinition(definitionJson(p)), p, "what create writes reads back the same");
});

test("a definition can't name anything to run, or set variables that make programs run code", () => {
  for (const extra of [{ command: "sh -c id" }, { script: "x" }, { args: [] }]) refused(extra, /unknown setting/);
  refused(variable({ value: "x" }), /unknown setting/);
  refused(variable({ command: "id" }), /unknown setting/);
  for (const bad of ["/bin/sh", "../x", "a b", "a;id", "$(id)", "a'b", "a|b", "-rf", "A", "", 1]) refused({ executables: [bad] }, /command/);
  for (const bad of ["opw", "sudo", "cd", "ls", "sh"]) refused({ executables: [bad] }, /can't be used/);
  for (const env of ["PATH", "path", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "BASH_ENV", "PYTHONPATH", "GIT_CONFIG_COUNT", "GIT_SSH_COMMAND", "SSH_ASKPASS", "EDITOR", "JAVA_TOOL_OPTIONS", "npm_config_script_shell", "OPENPASSWORD_SESSION_me", "BASH_FUNC_x", "RESTIC_PASSWORD_COMMAND"]) {
    refused(variable({ env }), /can't be set by a plugin/);
  }
  for (const env of ["A=B", "A B", "1A", "", "A-B"]) refused(variable({ env }), /variable name/);
});

test("a definition: other strict checks", () => {
  refused({ version: 2 }, /version/);
  refused({ id: "Acme" }, /lower-case/);
  refused({ id: "../acme" }, /lower-case/);
  refused({ id: "gh" }, /built-in/);
  refused({ executables: ["gh"] }, /built-in/);
  refused({ executables: ["huggingface"] }, /built-in/);
  refused({ executables: ["a", "a"] }, /twice/);
  refused({ executables: [] }, /list/);
  refused({ name: "x\u001b[2J" }, /plain text/);
  refused({ name: "x‮y" }, /plain text/);
  refused({ note: "two\nlines" }, /plain text/);
  refused({ vars: [] }, /list/);
  refused(variable({ optional: true }), /required/);
  refused(variable({ secret: "no" }), /true or false/);
  refused(variable({ labels: [] }), /list/);
  for (const file of ["../x", "/etc/passwd", ".ssh", "a/b", true]) refused(variable({ file }), /file name/);
  refused({ vars: [good.vars[0], { env: "acme_token", labels: ["x"] }] }, /twice/);
  refused({ category: "toString" }, /category/);
  assert.throws(() => parseDefinition("{"), /not valid JSON/);
  assert.throws(() => parseDefinition("[]"), /object/);
});

function withConfig(fn: (dir: string) => void) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opw-plugins-"));
  const before = process.env.OPENPASSWORD_CONFIG_DIR;
  process.env.OPENPASSWORD_CONFIG_DIR = dir;
  try {
    fn(dir);
  } finally {
    if (before === undefined) delete process.env.OPENPASSWORD_CONFIG_DIR;
    else process.env.OPENPASSWORD_CONFIG_DIR = before;
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const put = (name: string, def: object, mode = 0o600) => {
  fs.mkdirSync(PLUGIN_DIR(), { recursive: true, mode: 0o700 });
  const file = path.join(PLUGIN_DIR(), `${name}.json`);
  fs.writeFileSync(file, JSON.stringify(def));
  fs.chmodSync(file, mode);
  return file;
};
const loaded = () => loadCustomPlugins();

test("loading definitions: good ones, a wrong file name, two claiming one command", () => {
  withConfig(() => {
    assert.deepEqual(loaded(), { plugins: [], refused: [] }, "no directory, no plugins");
    put("acme", good);
    put("other", good);
    put("zeta", { ...good, id: "zeta" });
    const r = loaded();
    assert.deepEqual(r.plugins.map((p) => [p.id, p.custom]), [["acme", definitionFile("acme")]]);
    assert.deepEqual(r.refused.map((x) => x.id), ["other", "zeta"]);
    assert.match(r.refused[0].reason, /has to be called acme\.json/);
    assert.match(r.refused[1].reason, /claims a command of your plugin "acme"/);
    assert.equal(pluginForCommand("/usr/bin/acme", [...PLUGINS, ...r.plugins])?.id, "acme");
  });
});

test("a definition others can change, or that belongs to someone else, is refused", { skip: !posix }, () => {
  withConfig((dir) => {
    const file = put("acme", good);
    for (const mode of [0o666, 0o620, 0o602]) {
      fs.chmodSync(file, mode);
      assert.match(loaded().refused[0]?.reason ?? "", /changed by other users/, mode.toString(8));
      assert.equal(loaded().plugins.length, 0);
    }
    fs.chmodSync(file, 0o644); // readable by others is fine: it holds no secrets
    assert.equal(loaded().plugins.length, 1);

    for (const open of [PLUGIN_DIR(), dir]) {
      fs.chmodSync(open, 0o777);
      assert.match(loaded().refused[0]?.reason ?? "", /changed by other users/, open);
      fs.chmodSync(open, 0o700);
    }

    const real = path.join(dir, "elsewhere.json");
    fs.renameSync(file, real);
    fs.symlinkSync(real, file);
    assert.match(loaded().refused[0].reason, /symbolic link/);

    const getuid = process.getuid!;
    process.getuid = () => getuid() + 1;
    try {
      assert.throws(() => readTrustedFile(real), /belongs to another user/);
    } finally {
      process.getuid = getuid;
    }
    assert.ok(readTrustedFile(real));
    fs.writeFileSync(real, " ".repeat(70_000));
    assert.throws(() => readTrustedFile(real), /too large/);
  });
});

test("only file variables can come from an attachment", () => {
  const item = newItem("API_CREDENTIAL", "v");
  item.title = "Acme";
  item.sections[0].fields.find((f) => f.label === "credential")!.value = "tok";
  item.sections.push({ id: "s", title: "Files", fields: [{ id: "f", type: "file", label: "config", value: "c.yml", file: { fileId: "x", name: "c.yml", size: 1, mime: "text/plain", sha256: "" } }] });
  const asFile = parse({ vars: [{ env: "ACME_CONFIG", labels: ["config"], file: "config.yml" }] });
  assert.deepEqual(mapVars(asFile, item, {}).map((m) => m.label), ["config"]);
  const asValue = parse({ vars: [{ env: "ACME_CONFIG", labels: ["config"], secret: false }] });
  assert.throws(() => mapVars(asValue, item, {}), /Can't tell which fields/);
  assert.throws(() => mapVars(asValue, item, { ACME_CONFIG: "config" }), /has no field/);
});

test("people and groups by id, email or name; an ambiguous name is an error", () => {
  const person = (id: string, email: string, name: string) => ({ id, email, name }) as MemberInfo;
  const people = [person("u1", "a@x.com", "Ann"), person("u2", "b@x.com", "Sam"), person("u3", "c@x.com", "Sam")];
  assert.equal(findPerson(people, "u2").email, "b@x.com");
  assert.equal(findPerson(people, "A@X.com").id, "u1");
  assert.equal(findPerson(people, "ann").id, "u1");
  assert.throws(() => findPerson(people, "Sam"), (e: unknown) => toCliError(e)?.code === "ambiguous");
  assert.throws(() => findPerson(people, "nobody"), (e: unknown) => toCliError(e)?.exitCode === 4);
  const groups = [{ id: "g1", name: "Eng" }] as GroupInfo[];
  assert.equal(findGroup(groups, "eng").id, "g1");
  assert.throws(() => findGroup(groups, "Ops"), /No group/);
});
