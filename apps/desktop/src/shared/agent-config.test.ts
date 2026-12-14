import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { AgentConfigError, configTemplate, parseAgentConfig, readAgentConfig, selectKeys } from "./agent-config.ts";

const keys = [
  { itemId: "i1", title: "GitHub", vaultId: "v-personal", vault: "Personal" },
  { itemId: "i2", title: "Build server", vaultId: "v-work", vault: "Work" },
  { itemId: "i3", title: "Alpha", vaultId: "v-work", vault: "Work" },
  { itemId: "i4", title: "Old box", vaultId: "v-personal", vault: "Personal" },
];
const titles = (json: unknown) => selectKeys(parseAgentConfig(JSON.stringify(json)), keys).keys.map((k) => k.title);

test("keys are offered in the order of the rules, once, and only the listed ones", () => {
  assert.deepEqual(titles({ keys: [{ item: "old box" }, { vault: "Work" }] }), ["Old box", "Alpha", "Build server"]);
  assert.deepEqual(titles({ keys: [{ item: "i2" }, { vault: "v-work" }] }), ["Build server", "Alpha"]);
  assert.deepEqual(titles({ keys: [{ vault: "Personal", item: "Build server" }] }), []);
  assert.deepEqual(titles({ keys: [] }), []);
  assert.deepEqual(titles({ keys: [{ item: "Build server" }], includeOthers: true }), ["Build server", "GitHub", "Alpha", "Old box"]);
  const s = selectKeys(parseAgentConfig('{"keys":[{"item":"nope"},{"item":"GitHub"}]}'), keys);
  assert.deepEqual(s.unmatched, [{ item: "nope" }]);
});

test("vault rules need vault names from the web app", () => {
  const old = keys.map(({ itemId, title }) => ({ itemId, title }));
  assert.throws(() => selectKeys(parseAgentConfig('{"keys":[{"vault":"Work"}]}'), old), AgentConfigError);
  assert.equal(selectKeys(parseAgentConfig('{"keys":[{"item":"GitHub"}]}'), old).keys.length, 1);
});

test("mistakes are reported, never ignored", () => {
  for (const bad of ["", "[]", "{}", '{"keys":{}}', '{"keys":[{}]}', '{"keys":["GitHub"]}', '{"keys":[{"itme":"x"}]}', '{"keys":[{"item":" "}]}', '{"keys":[{"item":1}]}', '{"keys":[],"includeOther":true}', '{"keys":[],"includeOthers":"yes"}'])
    assert.throws(() => parseAgentConfig(bad), AgentConfigError, bad);
});

test("the template lists the current keys", () => {
  assert.deepEqual(titles(JSON.parse(configTemplate(keys))), ["GitHub", "Build server", "Alpha", "Old box"]);
});

const dir = mkdtempSync(path.join(os.tmpdir(), "opw-cfg-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const posix = process.platform !== "win32";

test("a file another user owns or could write is refused", { skip: !posix }, () => {
  const file = path.join(dir, "ssh-agent.json");
  const uid = process.getuid!();
  assert.equal(readAgentConfig(file), null, "no file: not configured");
  writeFileSync(file, '{"keys":[{"item":"GitHub"}]}', { mode: 0o600 });
  assert.equal(readAgentConfig(file)!.keys.length, 1);
  for (const mode of [0o620, 0o602, 0o666]) {
    chmodSync(file, mode);
    assert.throws(() => readAgentConfig(file), /write to it/, mode.toString(8));
  }
  chmodSync(file, 0o644);
  assert.ok(readAgentConfig(file), "readable by others is fine: it holds no secrets");
  assert.throws(() => readAgentConfig(file, uid + 1), /another user/);

  const open = path.join(dir, "open");
  mkdirSync(open);
  writeFileSync(path.join(open, "c.json"), '{"keys":[]}', { mode: 0o600 });
  chmodSync(open, 0o777);
  assert.throws(() => readAgentConfig(path.join(open, "c.json")), /folder/);
  // a link into that folder is no better than the folder
  symlinkSync(path.join(open, "c.json"), path.join(dir, "link.json"));
  assert.throws(() => readAgentConfig(path.join(dir, "link.json")), /folder/);
  symlinkSync(file, path.join(dir, "ok-link.json"));
  assert.ok(readAgentConfig(path.join(dir, "ok-link.json")));

  assert.throws(() => readAgentConfig(dir), /regular file/);
});
