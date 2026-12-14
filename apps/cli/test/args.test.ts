import assert from "node:assert/strict";
import { test } from "node:test";
import { checkArgs, distance, helpText, parseArgs, suggest, type CommandSpec, type FlagSpec } from "../src/args.ts";
import { CliError } from "../src/errors.ts";
import { GLOBAL_FLAGS, ROOT } from "../src/cli.ts";

const globals: FlagSpec[] = [
  { name: "account", type: "string", description: "" },
  { name: "format", type: "string", choices: ["human", "json"], description: "" },
  { name: "offline", type: "boolean", description: "" },
];
const root: CommandSpec = {
  name: "opw",
  summary: "",
  commands: [
    {
      name: "item",
      summary: "",
      commands: [
        {
          name: "create",
          summary: "",
          args: [{ name: "assignment", variadic: true }],
          flags: [
            { name: "tags", type: "list", description: "" },
            { name: "url", type: "string", repeatable: true, description: "" },
            { name: "favorite", type: "boolean", negatable: true, description: "" },
            { name: "generate-password", type: "string", optionalValue: true, description: "" },
            { name: "count", short: "c", type: "number", description: "" },
            { name: "out-file", short: "o", type: "string", description: "" },
            { name: "reveal", short: "r", type: "boolean", description: "" },
            { name: "destination-vault", aliases: ["to"], type: "string", description: "" },
          ],
          run: async () => {},
        },
        { name: "list", aliases: ["ls"], summary: "", run: async () => {} },
      ],
    },
    { name: "run", summary: "", passthrough: true, flags: [{ name: "env-file", type: "string", repeatable: true, description: "" }], run: async () => {} },
    { name: "read", summary: "", args: [{ name: "reference", required: true }], run: async () => {} },
  ],
};

const usage = (fn: () => unknown, re?: RegExp) =>
  assert.throws(fn, (e: unknown) => e instanceof CliError && e.exitCode === 2 && (!re || re.test(e.message + " " + (e.hint ?? ""))));

test("walks subcommands and aliases; global flags anywhere", () => {
  const p = parseArgs(root, ["--account", "work", "item", "ls", "--format=json"], globals);
  assert.deepEqual(p.path.map((c) => c.name), ["opw", "item", "list"]);
  assert.deepEqual(p.flags, { account: "work", format: "json" });
});

test("flag forms: --f v, --f=v, lists, repeatable, negation, optional values, numbers, short clusters", () => {
  const p = parseArgs(
    root,
    ["item", "create", "--tags", "a,b", "--tags=c", "--url", "https://a", "--url=https://b", "--no-favorite", "--generate-password", "-rc", "3", "-o=out.txt", "username=x", "password[password]=y"],
    globals,
  );
  assert.deepEqual(p.flags, { tags: ["a", "b", "c"], url: ["https://a", "https://b"], favorite: false, "generate-password": true, reveal: true, count: 3, "out-file": "out.txt" });
  assert.deepEqual(p.args, ["username=x", "password[password]=y"]);
  assert.equal(parseArgs(root, ["item", "create", "--generate-password=memorable,5"], globals).flags["generate-password"], "memorable,5");
  assert.equal(parseArgs(root, ["item", "create", "--favorite"], globals).flags.favorite, true);
  assert.equal(parseArgs(root, ["item", "create", "--to", "Eng"], globals).flags["destination-vault"], "Eng");
  // an optional-value flag never swallows the next token
  assert.deepEqual(parseArgs(root, ["item", "create", "--generate-password", "username=x"], globals).args, ["username=x"]);
});

test("-- ends flags: passthrough commands get the rest; others take it as positionals", () => {
  const r = parseArgs(root, ["run", "--env-file", ".env", "--", "node", "-e", "x", "--help"], globals);
  assert.deepEqual(r.rest, ["node", "-e", "x", "--help"]);
  assert.equal(r.help, false);
  assert.deepEqual(r.flags, { "env-file": [".env"] });
  assert.deepEqual(parseArgs(root, ["read", "--", "-weird"], globals).args, ["-weird"]);
});

test("help flag, unknown flags and commands with suggestions", () => {
  assert.equal(parseArgs(root, ["item", "create", "--help"], globals).help, true);
  assert.equal(parseArgs(root, ["item", "-h"], globals).help, true);
  usage(() => parseArgs(root, ["item", "create", "--revael"], globals), /--reveal/);
  usage(() => parseArgs(root, ["itme"], globals), /"opw item"/);
  usage(() => parseArgs(root, ["item", "creat"], globals), /item create/);
  usage(() => parseArgs(root, ["item", "create", "--count", "x"], globals), /number/);
  usage(() => parseArgs(root, ["item", "create", "--tags"], globals), /needs a value/);
  usage(() => parseArgs(root, ["--format", "xml", "item", "list"], globals), /human, json/);
  usage(() => parseArgs(root, ["item", "create", "--reveal=maybe"], globals));
});

test("checkArgs: required and extra positionals", () => {
  const p = parseArgs(root, ["read"], globals);
  usage(() => checkArgs(p.path, p.args), /<reference>/);
  const q = parseArgs(root, ["read", "a", "b"], globals);
  usage(() => checkArgs(q.path, q.args), /too many/);
  const ok = parseArgs(root, ["item", "create", "a=1", "b=2", "c=3"], globals);
  checkArgs(ok.path, ok.args);
});

test("distance / suggest", () => {
  assert.equal(distance("itme", "item"), 1);
  assert.equal(distance("kitten", "sitting"), 3);
  assert.equal(suggest("vualt", ["vault", "item"]), "vault");
  assert.equal(suggest("zzz", ["vault", "item"]), null);
});

test("the real command tree: every command has help, and parses", () => {
  const seen: string[] = [];
  const visit = (path: CommandSpec[]) => {
    const cmd = path[path.length - 1];
    const text = helpText(path, GLOBAL_FLAGS);
    assert.ok(text.includes("Usage:"), path.map((c) => c.name).join(" "));
    seen.push(path.map((c) => c.name).join(" "));
    for (const c of cmd.commands ?? []) visit([...path, c]);
  };
  visit([ROOT]);
  for (const must of ["opw signin", "opw signout", "opw whoami", "opw account list", "opw account forget", "opw vault list", "opw vault get", "opw vault create", "opw vault edit", "opw vault delete", "opw vault user list", "opw item list", "opw item get", "opw item create", "opw item edit", "opw item delete", "opw item move", "opw item share", "opw item template list", "opw item template get", "opw document list", "opw document get", "opw document create", "opw read", "opw inject", "opw run", "opw generate", "opw totp", "opw watchtower", "opw sync", "opw completion bash", "opw completion zsh", "opw completion fish"]) {
    assert.ok(seen.includes(must), must);
  }
  const p = parseArgs(ROOT, ["item", "create", "--category", "login", "--generate-password=random,24", "username=a", "--vault", "Eng", "--json"], GLOBAL_FLAGS);
  assert.equal(p.path.at(-1)!.name, "create");
  assert.equal(p.flags.json, true);
});
