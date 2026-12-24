/**
 * What changing an environment's variables does to its item, by the TypeScript code (packages/core, packages/sdk).
 * The Go and Python SDKs are checked against it. Writes both copies:
 *
 *   node --experimental-strip-types --no-warnings integrations/go/native/gen/environments.ts
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { environmentVariables, newItem, removeEnvironmentVariables, setEnvironmentVariables, type FieldType, type Item, type Section } from "../../../../packages/core/src/index.ts";

const field = (id: string, type: FieldType, label: string, value: string) => ({ id, type, label, value });
const base = (sections: Section[]): Item => ({ ...newItem("ENVIRONMENT", "v1", "u1"), id: "e1", title: "Env", createdAt: 1, updatedAt: 1, sections });
const items: Record<string, Item> = {
  empty: base([]),
  mixed: base([
    { id: "main", title: "", fields: [field("f1", "concealed", "API_KEY", "k1"), field("f2", "text", "LOG_LEVEL", "info"), field("f3", "otp", "CODE", "JBSWY3DP"), field("f4", "text", "not a name", "kept")] },
    { id: "s2", title: "More", fields: [field("f5", "text", "API_KEY", "hidden duplicate"), field("f6", "url", "SITE", "https://example.com"), { ...field("f7", "file", "LOG_LEVEL", "") }, field("f8", "multiline", "PEM", "a\nb")] },
  ]),
};

type Var = { name: string; value: string; secret?: boolean };
const set = (item: string, vars: Var[], replace = false) => ({ item, op: "set", vars, replace });
const unset = (item: string, names: string[]) => ({ item, op: "unset", names });
const cases = [
  set("empty", [{ name: "A", value: "1" }, { name: "B", value: "2", secret: false }]),
  set("empty", [{ name: "A", value: "1" }, { name: "A", value: "2", secret: false }]),
  set("empty", []),
  set("mixed", [{ name: "API_KEY", value: "k2" }]),
  set("mixed", [{ name: "LOG_LEVEL", value: "debug" }, { name: "CODE", value: "x" }, { name: "PEM", value: "y" }]),
  set("mixed", [{ name: "LOG_LEVEL", value: "debug", secret: true }, { name: "API_KEY", value: "", secret: false }, { name: "SITE", value: "z", secret: false }]),
  set("mixed", [{ name: "NEW.ONE-x", value: "é\0\n" }, { name: "_a", value: "" }]),
  set("mixed", [{ name: "SITE", value: "s" }, { name: "Z", value: "z" }], true),
  set("mixed", [], true),
  set("mixed", [{ name: "OK", value: "1" }, { name: "1bad", value: "2" }]),
  set("mixed", [{ name: "bad name", value: "2" }]),
  unset("mixed", ["API_KEY"]),
  unset("mixed", ["LOG_LEVEL", "PEM"]),
];

/** Fresh ids become "new": they're random. */
function normalized(item: Item) {
  const known = new Set(Object.values(items).flatMap((i) => i.sections.flatMap((s) => s.fields.map((f) => f.id))));
  return item.sections.map((s) => ({ ...s, fields: s.fields.map((f) => ({ ...f, id: known.has(f.id) ? f.id : "new" })) }));
}

const out = {
  items,
  cases: cases.map((c) => {
    try {
      const next = "vars" in c ? setEnvironmentVariables(items[c.item], c.vars, { replace: c.replace }) : removeEnvironmentVariables(items[c.item], c.names);
      return { ...c, sections: normalized(next), variables: environmentVariables(next) };
    } catch {
      return { ...c, error: "invalid" };
    }
  }),
};
const text = JSON.stringify(out, null, 1) + "\n";
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "../../..");
for (const f of ["go/native/testdata/environments.json", "python/tests/fixtures/environments.json"]) fs.writeFileSync(path.join(root, f), text);
