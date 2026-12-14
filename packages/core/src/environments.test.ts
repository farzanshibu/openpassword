import assert from "node:assert/strict";
import { test } from "node:test";
import { environmentValues, environmentVariables, formatDotenv, parseDotenv, removeEnvironmentVariables, setEnvironmentVariables } from "./environments.ts";
import { newItem } from "./items.ts";

test("set, update, replace and remove variables", () => {
  let env = setEnvironmentVariables(newItem("ENVIRONMENT", "v1"), [
    { name: "API_KEY", value: "k1" },
    { name: "PORT", value: "3000", secret: false },
  ]);
  assert.deepEqual(environmentVariables(env), [
    { name: "API_KEY", value: "k1", secret: true },
    { name: "PORT", value: "3000", secret: false },
  ]);
  env = setEnvironmentVariables(env, [{ name: "PORT", value: "4000" }]);
  assert.deepEqual(environmentVariables(env)[1], { name: "PORT", value: "4000", secret: false });
  env = removeEnvironmentVariables(env, ["API_KEY"]);
  assert.deepEqual(environmentValues(env), { PORT: "4000" });
  env = setEnvironmentVariables(env, [{ name: "NEW", value: "n" }], { replace: true });
  assert.deepEqual(environmentValues(env), { NEW: "n" });
  assert.throws(() => setEnvironmentVariables(env, [{ name: "not a name", value: "" }]), /Invalid variable name/);
});

test("fields that aren't variables are left alone", () => {
  const env = newItem("ENVIRONMENT", "v1");
  env.sections[0].fields.push({ id: "1", type: "text", label: "two words", value: "x" }, { id: "2", type: "file", label: "CERT", value: "" });
  const next = setEnvironmentVariables(env, [{ name: "A", value: "1" }], { replace: true });
  assert.equal(next.sections[0].fields.length, 3);
  assert.deepEqual(environmentValues(next), { A: "1" });
});

test("formatDotenv round-trips awkward values", () => {
  const values = ["", "plain", "has space", "a # b", "$HOME ${X}", "it's", "say \"hi\"", "multi\nline", "cr\r\nlf", "back\\slash\\n", "'\"\\\n\t", " padded "];
  const vars = values.map((value, i) => ({ name: `V${i}`, value }));
  assert.deepEqual(parseDotenv(formatDotenv(vars)), Object.fromEntries(vars.map((v) => [v.name, v.value])));
});

test("parseDotenv reports the line", () => {
  assert.throws(() => parseDotenv("A=1\n\nnonsense\n"), (e: { line?: number }) => e.line === 3);
});
