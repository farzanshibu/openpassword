/**
 * opw environment list|get|create|delete|rename|set|unset|import|export|mount|push|secret — named variables for programs,
 * kept as items of category ENVIRONMENT (core's environments.ts). See docs/environments.md.
 */
import { environmentVariables, formatDotenv, isEnvName, newItem, removeEnvironmentVariables, setEnvironmentVariables, vaultCan, withHistory, type EnvVariable, type Item, type VariableInput } from "@openpassword/core";
import { findEnvironment, listEnvironments, readableVariable, readableVariables, renameEnvironmentVariable, requireFreeEnvironmentName } from "@openpassword/sdk/environments";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Invocation } from "../args.ts";
import { parseDuration } from "../duration.ts";
import { parseEnvFile } from "../envfile.ts";
import { CliError, EXIT, toCliError, usageError } from "../errors.ts";
import { parseFileMode, readStdin, writeOutputFile } from "../files.ts";
import { defaultVault, findVault } from "../lookup.ts";
import { MASK, MIN_SECRET_LENGTH } from "../mask.ts";
import { dim, info, isJson, isoTime, out, outJson, outRaw, paint, plural, relTime, table, warn } from "../output.ts";
import { ask, interactive } from "../prompt.ts";
import type { Ctx } from "../session.ts";
import { currentPolicies, flagStr, openCtx } from "./common.ts";
import { itemDeleteCmd } from "./item.ts";

const BAD_NAME = "Letters, digits, _ . and -, not starting with a digit, . or -.";

const vaultFlag = (ctx: Ctx, inv: Invocation) => {
  const q = flagStr(inv, "vault");
  return q ? findVault(ctx, q) : null;
};
const lookup = (ctx: Ctx, inv: Invocation, q: string) => findEnvironment(ctx, q, vaultFlag(ctx, inv));
const vaultName = (ctx: Ctx, id: string) => ctx.vaults.find((v) => v.id === id)?.name ?? id;

function summaryJson(ctx: Ctx, item: Item) {
  return {
    id: item.id,
    name: item.title,
    vault: { id: item.vaultId, name: ctx.vaults.find((v) => v.id === item.vaultId)?.name ?? null },
    variables: environmentVariables(item).map((v) => v.name),
    version: item.version,
    createdAt: isoTime(item.createdAt),
    updatedAt: isoTime(item.updatedAt),
  };
}

/** Like summaryJson, with each variable's value (null for secret ones, unless revealed). */
const environmentJson = (ctx: Ctx, item: Item, vars: EnvVariable[], reveal: boolean) => ({
  ...summaryJson(ctx, item),
  variables: vars.map((v) => ({ name: v.name, value: !v.secret || reveal ? v.value : null, secret: v.secret })),
  notes: item.notes,
});

function requireCreate(ctx: Ctx, vaultId: string) {
  const vault = ctx.vaults.find((v) => v.id === vaultId)!;
  if (!vaultCan(vault, "create_items")) throw new CliError(`You can't add items to "${vault.name}" (needs "Create items").`, { exit: EXIT.CONFLICT, code: "forbidden" });
}

const save = (ctx: Ctx, id: string, edit: (current: Item) => Item) => ctx.updateItem(id, (cur) => withHistory(cur, { ...edit(cur), updatedBy: ctx.user.id }, ctx.user.id));

/** The variable a KEY or KEY=VALUE argument is about. Never echoed when it isn't a name: it may be a pasted secret. */
function assignedName(arg: string): string {
  const eq = arg.indexOf("=");
  const name = eq === -1 ? arg : arg.slice(0, eq);
  if (!isEnvName(name)) throw usageError("That isn't NAME=VALUE or a variable name.", BAD_NAME);
  return name;
}

/**
 * KEY=VALUE arguments. A bare KEY takes its value from stdin (or a hidden prompt), so it stays out of shell history
 * and the process list.
 */
async function readAssignments(args: string[], secret: boolean | undefined): Promise<VariableInput[]> {
  const parsed = args.map((a, n) => {
    const eq = a.indexOf("=");
    const name = eq === -1 ? a : a.slice(0, eq);
    // a bare argument that isn't a name may well be a secret pasted by itself: don't echo it
    if (!isEnvName(name)) throw usageError(eq === -1 ? `Argument ${n + 1} isn't KEY=VALUE or a variable name.` : `Invalid variable name "${name}"`, BAD_NAME);
    return { name, value: eq === -1 ? null : a.slice(eq + 1) };
  });
  const bare = parsed.filter((p) => p.value === null);
  if (bare.length && !interactive()) {
    if (bare.length > 1) throw usageError("Only one variable can take its value from stdin at a time.", `Give ${bare.map((b) => b.name).join(" and ")} in separate commands, or use "opw environment import".`);
    const value = (await readStdin()).toString("utf8").replace(/\r?\n$/, "");
    if (!value) throw usageError(`No value for ${bare[0].name} on stdin.`, `Pass ${bare[0].name}= to set an empty value.`);
    bare[0].value = value;
  } else {
    for (const b of bare) b.value = await ask(`${b.name}: `, { hidden: true, what: `a value for ${b.name}` });
  }
  return parsed.map((p) => {
    if (p.value!.includes("\0")) throw usageError(`The value of ${p.name} has a NUL byte, which environment variables can't hold.`);
    return { name: p.name, value: p.value!, secret };
  });
}

function secrecy(inv: Invocation): boolean | undefined {
  if (inv.flags.plain && inv.flags.secret) throw usageError("Use either --plain or --secret.");
  return inv.flags.plain ? false : inv.flags.secret ? true : undefined;
}

// ───────────────────────────── list, get ─────────────────────────────

export async function environmentListCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const list = listEnvironments(ctx, vaultFlag(ctx, inv));
  if (isJson()) return outJson(list.map((i) => summaryJson(ctx, i)));
  if (!list.length) return info('No environments. Create one with "opw environment create <name>" or "opw environment import <name> .env".');
  out(table(["ID", "NAME", "VAULT", "VARIABLES", "EDITED"], list.map((i) => [i.id, i.title, vaultName(ctx, i.vaultId), String(environmentVariables(i).length), relTime(i.updatedAt)])));
}

export const ENV_OUTPUT_FORMATS = ["human", "json", "dotenv"];
const wantsDotenv = (inv: Invocation) => flagStr(inv, "format") === "dotenv" && !inv.flags.json;

/** .env lines; hidden secrets are left as a comment, so the output never claims an empty value. */
const dotenvText = (vars: EnvVariable[], reveal: boolean) =>
  vars.map((v) => (!v.secret || reveal ? formatDotenv([v]) : `# ${v.name} is hidden (add --reveal)\n`)).join("");

/** One line per value: control characters escaped, so a value can't move the cursor or add rows. */
const oneLine = (s: string) => (/[\x00-\x1f\x7f-\x9f]/.test(s) ? JSON.stringify(s) : s);

/** The variables for `get` and `secret list`. With --reveal, the .env form is an export and needs the same permission. */
async function shownVariables(ctx: Ctx, inv: Invocation, item: Item): Promise<EnvVariable[]> {
  const reveal = !!inv.flags.reveal;
  if (reveal && wantsDotenv(inv)) await exportAllowed(ctx, item);
  const vars = reveal ? readableVariables(ctx, item) : environmentVariables(item);
  ctx.used(item, reveal ? "reveal" : "open", reveal ? "other" : undefined);
  return vars;
}

export async function environmentGetCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  const reveal = !!inv.flags.reveal;
  const vars = await shownVariables(ctx, inv, item);
  if (isJson()) return outJson(environmentJson(ctx, item, vars, reveal));
  if (wantsDotenv(inv)) return outRaw(dotenvText(vars, reveal));
  info(dim(`${item.title} · ${vaultName(ctx, item.vaultId)} · ${item.id}`));
  if (!vars.length) return info('No variables. Add one with "opw environment set".');
  out(table(["NAME", "VALUE"], vars.map((v) => [v.name, v.secret && !reveal ? paint("gray", "[concealed]") : oneLine(v.value)])));
  if (!reveal && vars.some((v) => v.secret)) info(dim("Secret values are hidden. Add --reveal to show them."));
}

// ───────────────────────────── create, rename, delete ─────────────────────────────

export async function environmentCreateCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const name = inv.args[0].trim();
  if (!name) throw usageError("The environment needs a name.");
  const vault = defaultVault(ctx, flagStr(inv, "vault"), "use --vault");
  requireCreate(ctx, vault.id);
  requireFreeEnvironmentName(ctx, vault, name);
  ctx.requireOnline();
  const item = setEnvironmentVariables(newItem("ENVIRONMENT", vault.id, ctx.user.id), await readAssignments(inv.args.slice(1), secrecy(inv)));
  item.title = name;
  item.notes = flagStr(inv, "notes") ?? "";
  const saved = await ctx.putItem(item, 0);
  const vars = environmentVariables(saved);
  if (isJson()) return outJson(environmentJson(ctx, saved, vars, false));
  info(`Created environment "${saved.title}" in ${vault.name}${vars.length ? ` with ${plural(vars.length, "variable")}` : ""}.`);
  out(saved.id);
}

export async function environmentRenameCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  const name = inv.args[1].trim();
  if (!name) throw usageError("The environment needs a name.");
  const saved = await save(ctx, item.id, (cur) => {
    requireFreeEnvironmentName(ctx, findVault(ctx, cur.vaultId), name, cur.id);
    return { ...cur, title: name };
  });
  if (isJson()) return outJson(summaryJson(ctx, saved));
  info(`Renamed "${item.title}" to "${saved.title}".`);
}

export async function environmentDeleteCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  // the same as "opw item delete": to Recently Deleted unless --permanent
  await itemDeleteCmd({ ...inv, args: [item.id] });
}

// ───────────────────────────── set, unset, import ─────────────────────────────

export async function environmentSetCmd(inv: Invocation) {
  const secret = secrecy(inv);
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  if (inv.args.length < 2) throw usageError("Give what to set.", "For example: opw environment set Production LOG_LEVEL=info --plain");
  ctx.requireOnline();
  const vars = await readAssignments(inv.args.slice(1), secret);
  const saved = await save(ctx, item.id, (cur) => setEnvironmentVariables(cur, vars));
  if (isJson()) return outJson(environmentJson(ctx, saved, environmentVariables(saved), false));
  info(`Set ${[...new Set(vars.map((v) => v.name))].join(", ")} in "${saved.title}".`);
}

export async function environmentUnsetCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  const names = [...new Set(inv.args.slice(1))];
  if (!names.length) throw usageError("Name the variables to remove.");
  const have = new Set(environmentVariables(item).map((v) => v.name));
  const missing = names.filter((n) => !have.has(n));
  if (missing.length) {
    // not echoed unless it looks like a name (see readAssignments)
    throw new CliError(`"${item.title}" has no variable ${missing.filter(isEnvName).join(", ") || "by that name"}. Nothing was removed.`, { exit: EXIT.NOT_FOUND, code: "not_found" });
  }
  const saved = await save(ctx, item.id, (cur) => removeEnvironmentVariables(cur, names));
  if (isJson()) return outJson(environmentJson(ctx, saved, environmentVariables(saved), false));
  info(`Removed ${names.join(", ")} from "${saved.title}".`);
}

// ───────────────────────────── secret list, get, create, edit, delete ─────────────────────────────

const variableJson = (v: EnvVariable, reveal: boolean) => ({ name: v.name, value: !v.secret || reveal ? v.value : null, secret: v.secret });
const variable = (item: Item, name: string) => environmentVariables(item).find((v) => v.name === name)!;

export async function environmentSecretListCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  const reveal = !!inv.flags.reveal;
  const vars = await shownVariables(ctx, inv, item);
  if (isJson()) return outJson(vars.map((v) => variableJson(v, reveal)));
  if (wantsDotenv(inv)) return outRaw(dotenvText(vars, reveal));
  if (!vars.length) return info('No variables. Add one with "opw environment secret create".');
  out(table(["NAME", "TYPE", "VALUE"], vars.map((v) => [v.name, v.secret ? "secret" : "plain", v.secret && !reveal ? paint("gray", "[concealed]") : oneLine(v.value)])));
}

/** Prints one value: asking for a variable by name is asking for its value (like `opw read`). */
export async function environmentSecretGetCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  const v = readableVariable(ctx, item, inv.args[1]);
  ctx.used(item, "reveal", "other");
  if (isJson()) return outJson(variableJson(v, true));
  if (wantsDotenv(inv)) return outRaw(formatDotenv([v]));
  await outRaw(v.value + (inv.flags["no-newline"] ? "" : "\n"));
}

export async function environmentSecretCreateCmd(inv: Invocation) {
  const secret = secrecy(inv);
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  ctx.requireOnline();
  const name = assignedName(inv.args[1]);
  const mustBeNew = (i: Item) => {
    if (variable(i, name)) throw new CliError(`"${i.title}" already has a variable ${name}.`, { exit: EXIT.CONFLICT, code: "exists", hint: `Change it with "opw environment secret edit".` });
  };
  // before asking for the value
  mustBeNew(item);
  const vars = await readAssignments([inv.args[1]], secret);
  const saved = await save(ctx, item.id, (cur) => {
    mustBeNew(cur);
    return setEnvironmentVariables(cur, vars);
  });
  if (isJson()) return outJson(variableJson(variable(saved, name), false));
  info(`Added ${name} to "${saved.title}".`);
}

export async function environmentSecretEditCmd(inv: Invocation) {
  const secret = secrecy(inv);
  const newName = flagStr(inv, "name")?.trim();
  if (newName !== undefined && !isEnvName(newName)) throw usageError("The new name isn't a variable name.", BAD_NAME);
  const name = assignedName(inv.args[1]);
  const given = inv.args[1].includes("=");
  if (given && inv.flags.value) throw usageError("--value asks for the value: give the name alone.");
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  ctx.requireOnline();
  const exists = (i: Item) => {
    if (!variable(i, name)) throw new CliError(`"${i.title}" has no variable ${name}.`, { exit: EXIT.NOT_FOUND, code: "not_found", hint: `Add it with "opw environment secret create".` });
  };
  const finalName = newName ?? name;
  const edit = (cur: Item, value: string | undefined) => {
    exists(cur);
    const next = finalName === name ? cur : renameEnvironmentVariable(cur, name, finalName);
    if (value === undefined && secret === undefined) return next;
    // showing a secret value to everyone who can open the environment takes the right to see it
    const kept = value === undefined && secret === false ? readableVariable(ctx, cur, name) : variable(cur, name);
    return setEnvironmentVariables(next, [{ name: finalName, value: value ?? kept.value, secret }]);
  };
  // refuse what can't work before asking for the value
  edit(item, undefined);
  const withValue = given || !!inv.flags.value || (newName === undefined && secret === undefined);
  const value = withValue ? (await readAssignments([inv.args[1]], secret))[0].value : undefined;
  const saved = await save(ctx, item.id, (cur) => edit(cur, value));
  if (isJson()) return outJson(variableJson(variable(saved, finalName), false));
  info(`Changed ${name}${finalName === name ? "" : ` (now ${finalName})`} in "${saved.title}".`);
}

export async function environmentImportCmd(inv: Invocation) {
  const [q, file] = inv.args;
  let text: string;
  if (file === "-") text = (await readStdin()).toString("utf8");
  else {
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      throw new CliError(`Can't read the env file "${file}".`, { exit: EXIT.NOT_FOUND, code: "no_file" });
    }
  }
  const parsed = parseEnvFile(text, file === "-" ? "stdin" : file);
  const names = Object.keys(parsed);
  if (!names.length) throw usageError("There are no variables in that file. Nothing was changed.");
  const secret = secrecy(inv);
  const replace = !!inv.flags.replace;
  const vars = names.map((name) => ({ name, value: parsed[name], secret }));
  const ctx = await openCtx(inv);
  ctx.requireOnline();
  let existing: Item | null = null;
  try {
    existing = lookup(ctx, inv, q);
  } catch (e) {
    if (toCliError(e)?.code !== "not_found") throw e;
    // --vault was wrong rather than the environment: say so
    vaultFlag(ctx, inv);
  }
  let saved: Item;
  let removed: string[] = [];
  let added: string[] = names;
  if (existing) {
    const before = new Set(environmentVariables(existing).map((v) => v.name));
    added = names.filter((n) => !before.has(n));
    if (replace) removed = [...before].filter((n) => !(n in parsed));
    saved = await save(ctx, existing.id, (cur) => setEnvironmentVariables(cur, vars, { replace }));
  } else {
    const vault = defaultVault(ctx, flagStr(inv, "vault"), "use --vault");
    requireCreate(ctx, vault.id);
    const item = setEnvironmentVariables(newItem("ENVIRONMENT", vault.id, ctx.user.id), vars);
    item.title = q.trim();
    if (!item.title) throw usageError("The environment needs a name.");
    saved = await ctx.putItem(item, 0);
  }
  const updated = names.length - added.length;
  if (isJson()) return outJson({ ...summaryJson(ctx, saved), created: !existing, added, updated: names.filter((n) => !added.includes(n)), removed });
  info(`${existing ? "Updated" : "Created"} "${saved.title}" in ${vaultName(ctx, saved.vaultId)}: ${added.length} added, ${updated} updated${replace ? `, ${removed.length} removed` : ""}.`);
  if (file !== "-") info(dim(`The plaintext file is still on disk: delete "${file}" if you don't need it.`));
}

// ───────────────────────────── export ─────────────────────────────

/**
 * Writing values out of OpenPassword (export, push): like downloading a .env file in the apps, needs the vault's
 * "Export items" permission and the account's export policy.
 */
async function exportAllowed(ctx: Ctx, item: Item) {
  const vault = ctx.vaults.find((v) => v.id === item.vaultId);
  if (!vaultCan(vault, "export_items")) throw new CliError(`You can't export from "${vault?.name ?? item.vaultId}" (needs "Export items").`, { exit: EXIT.CONFLICT, code: "forbidden" });
  const policies = await currentPolicies(ctx);
  if (policies && !policies.allowExport) throw new CliError("Your administrator has turned off exporting data for this account.", { exit: EXIT.CONFLICT, code: "forbidden" });
}

export const ENV_EXPORT_FORMATS = ["dotenv", "json"];

export async function environmentExportCmd(inv: Invocation) {
  const format = flagStr(inv, "format") ?? (isJson() ? "json" : "dotenv");
  let mode: number;
  try {
    mode = parseFileMode(flagStr(inv, "file-mode"));
  } catch (e) {
    throw usageError((e as Error).message);
  }
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  await exportAllowed(ctx, item);
  const vars = readableVariables(ctx, item);
  ctx.used(item, "export");
  const data = format === "json" ? JSON.stringify(Object.fromEntries(vars.map((v) => [v.name, v.value])), null, 2) + "\n" : formatDotenv(vars);
  const file = flagStr(inv, "out-file");
  if (!file) return outRaw(data);
  if (!writeOutputFile(file, data, { force: !!inv.flags.force, mode })) throw usageError(`"${file}" already exists.`, "Add --force to overwrite it.");
  if (isJson()) return outJson({ path: file, format, variables: vars.length });
  info(`Wrote ${plural(vars.length, "variable")} to ${file} (plaintext).`);
}

// ───────────────────────────── mount ─────────────────────────────

/** how often to look for a reader waiting on the pipe */
const POLL_MS = 40;
/** give up on a reader that opened the pipe but doesn't read */
const STALLED_MS = 30_000;

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const lstat = (p: string) => {
  try {
    return fs.lstatSync(p);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw e;
  }
};

/** Creates a named pipe only this user can use. Never replaces anything: mkfifo fails if the path exists. */
function makePipe(p: string): fs.Stats {
  const r = spawnSync("mkfifo", ["-m", "600", "--", p], { encoding: "utf8" });
  if (r.error) throw new CliError(`Can't run mkfifo to create the pipe: ${r.error.message}`);
  if (r.status !== 0) throw new CliError(`Can't create the pipe "${p}": ${r.stderr.trim().replace(/^mkfifo: /, "") || "mkfifo failed"}`);
  const st = lstat(p);
  if (!st?.isFIFO()) throw new CliError(`"${p}" isn't a named pipe.`);
  return st;
}

export async function environmentMountCmd(inv: Invocation): Promise<number> {
  if (process.platform === "win32") {
    throw usageError('"opw environment mount" needs Unix named pipes, which Windows doesn\'t have.', 'Use "opw run --environment <name> -- <command>" instead (or run opw in WSL).');
  }
  const shown = inv.args[1];
  const target = path.resolve(shown);
  const ttlArg = flagStr(inv, "cache-ttl") ?? "1s";
  const ttl = /^0+(\.0*)?\s*[a-z]*$/i.test(ttlArg.trim()) ? 0 : parseDuration(ttlArg, "s");

  let ctx = await openCtx(inv);
  const id = lookup(ctx, inv, inv.args[0]).id;
  let syncedAt = Date.now();
  /** the environment as .env text, re-synced first when the copy is older than --cache-ttl */
  const render = async (): Promise<string> => {
    if (!inv.flags.offline && Date.now() - syncedAt >= ttl) {
      try {
        try {
          await ctx.sync(false);
        } catch (e) {
          // a service account session ends after a while: sign in again
          if (!(e instanceof CliError && e.exitCode === EXIT.AUTH && ctx.kind === "service")) throw e;
          ctx = await openCtx(inv);
        }
        await ctx.decrypt();
        syncedAt = Date.now();
      } catch (e) {
        // a session that ended stops the mount; a server hiccup doesn't
        if (e instanceof CliError && e.exitCode === EXIT.AUTH) throw e;
        warn(`Couldn't sync: ${e instanceof Error ? e.message : String(e)} Serving the last copy.`);
      }
    }
    const item = ctx.items[id];
    if (!item || item.trashedAt) throw new CliError("The environment was deleted (or you no longer have access to it).", { exit: EXIT.NOT_FOUND, code: "not_found" });
    const text = formatDotenv(readableVariables(ctx, item));
    ctx.used(item, "fill", "other");
    return text;
  };
  const first = ctx.items[id];
  readableVariables(ctx, first); // refuse before creating anything

  const existing = lstat(target);
  if (existing && !existing.isFIFO()) throw usageError(`"${shown}" already exists and isn't a named pipe: it won't be replaced.`, "Choose another path.");
  if (existing && !inv.flags.force) throw usageError(`There's already a named pipe at "${shown}".`, "If nothing else is serving it (an earlier mount was killed), add --force.");

  let current: fs.Stats | null = null;
  /** the pipe that takes over once the current one has a reader */
  const spare = path.join(path.dirname(target), `.${path.basename(target)}.${process.pid}.${randomBytes(4).toString("hex")}.opw-pipe`);
  let spareStats: fs.Stats | null = null;
  const stillOurs = (st: fs.Stats | null) => !!st && !!current && st.ino === current.ino && st.dev === current.dev;
  const cleanup = () => {
    // only what we created: never something put there since
    try {
      if (stillOurs(lstat(target))) fs.unlinkSync(target);
    } catch {
      /* already gone */
    }
    if (spareStats) fs.rmSync(spare, { force: true });
    current = null;
    spareStats = null;
  };

  let stopped = false;
  let stop: () => void = () => {};
  const signalled = new Promise<number>((resolve) => {
    stop = () => {
      stopped = true;
      cleanup();
      resolve(EXIT.OK);
    };
  });
  const signals: NodeJS.Signals[] = ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"];
  for (const s of signals) process.on(s, stop);
  process.on("exit", cleanup);

  /** Writes to a reader that's waiting, without ever blocking (so signals are handled at once). */
  const writeAll = async (fd: number, data: Buffer): Promise<boolean> => {
    let offset = 0;
    let progressed = Date.now();
    while (offset < data.length && !stopped) {
      try {
        offset += fs.writeSync(fd, data, offset);
        progressed = Date.now();
      } catch (e) {
        const code = (e as NodeJS.ErrnoException).code;
        if (code === "EPIPE") return false;
        if (code !== "EAGAIN") throw e;
        if (Date.now() - progressed > STALLED_MS) return false;
        await sleep(5);
      }
    }
    return offset === data.length;
  };

  const serve = async (): Promise<number> => {
    while (!stopped) {
      if (!stillOurs(lstat(target))) {
        warn(`The pipe "${shown}" was removed or replaced: stopping.`);
        return EXIT.ERROR;
      }
      let fd: number;
      try {
        // without a reader this fails at once (ENXIO) instead of waiting in a thread that can't be interrupted
        fd = fs.openSync(target, fs.constants.O_WRONLY | fs.constants.O_NONBLOCK | fs.constants.O_NOFOLLOW);
      } catch (e) {
        const code = (e as NodeJS.ErrnoException).code;
        if (code !== "ENXIO" && code !== "ENOENT") throw e;
        await sleep(POLL_MS);
        continue;
      }
      try {
        const st = fs.fstatSync(fd);
        // swapped for something else since the check: never write secrets into it
        if (!st.isFIFO() || !stillOurs(st)) continue;
        // give the path a fresh pipe first: a reader that comes later must not join this one and get a second copy
        fs.renameSync(spare, target);
        current = spareStats;
        spareStats = null;
        spareStats = makePipe(spare);
        const data = Buffer.from(await render(), "utf8");
        if (stopped) break;
        const complete = await writeAll(fd, data);
        if (!inv.flags.quiet && !stopped) info(dim(`${new Date().toISOString()} ${complete ? "served" : "a reader went away early:"} ${shown}`));
      } finally {
        fs.closeSync(fd);
      }
    }
    return EXIT.OK;
  };

  try {
    if (existing) fs.unlinkSync(target);
    current = makePipe(target);
    spareStats = makePipe(spare);
    if (isJson()) outJson({ environment: id, path: target });
    else out(target);
    info(`Serving "${first.title}" at ${shown}: each program that reads it gets the current values. Nothing is written to disk. Ctrl-C to stop.`);
    return await Promise.race([signalled, serve()]);
  } finally {
    stopped = true;
    cleanup();
    for (const s of signals) process.removeListener(s, stop);
    process.removeListener("exit", cleanup);
  }
}

// ───────────────────────────── push ─────────────────────────────

export const PUSH_TARGETS = ["aws-secrets-manager"];
const AWS_MAX_SECRET_BYTES = 65_536;

/** Runs the user's aws CLI. It gets their AWS setup, but nothing of opw's (session, service account token). */
function aws(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("OPENPASSWORD_")));
  return new Promise((resolve, reject) => {
    const child = spawn("aws", args, { env: { ...env, AWS_PAGER: "" }, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (d) => (stdout += d));
    child.stderr.setEncoding("utf8").on("data", (d) => (stderr += d));
    child.on("error", (e: NodeJS.ErrnoException) =>
      reject(new CliError(e.code === "ENOENT" ? 'The AWS CLI ("aws") isn\'t installed or isn\'t on your PATH.' : `Can't run aws: ${e.message}`, { code: "no_aws", hint: "Install and configure it: https://docs.aws.amazon.com/cli/" })),
    );
    child.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }));
  });
}

export async function environmentPushCmd(inv: Invocation) {
  const to = flagStr(inv, "to");
  if (!to) throw usageError("Say where to push with --to.", `Supported: ${PUSH_TARGETS.join(", ")}`);
  const secretId = flagStr(inv, "secret-id")?.trim();
  if (!secretId) throw usageError("Name the AWS secret with --secret-id (its name or ARN).");
  const ctx = await openCtx(inv);
  const item = lookup(ctx, inv, inv.args[0]);
  await exportAllowed(ctx, item);
  const vars = readableVariables(ctx, item);
  if (!vars.length) throw usageError(`"${item.title}" has no variables. Nothing was pushed.`);
  ctx.used(item, "export");
  const secret = JSON.stringify(Object.fromEntries(vars.map((v) => [v.name, v.value])));
  if (Buffer.byteLength(secret) > AWS_MAX_SECRET_BYTES) throw usageError(`AWS secrets can hold ${AWS_MAX_SECRET_BYTES} bytes; this environment needs ${Buffer.byteLength(secret)}.`);
  /** whatever aws says, without the values */
  const scrub = (s: string) => vars.filter((v) => v.value.length >= MIN_SECRET_LENGTH).reduce((t, v) => t.split(v.value).join(MASK), s.split(secret).join(MASK)).trim();

  // values never go on a command line (other processes can read it): aws reads them from a private file
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opw-push-"));
  const cleanup = () => fs.rmSync(dir, { recursive: true, force: true });
  const signals: NodeJS.Signals[] = ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"];
  const interrupted = () => {
    cleanup();
    process.exit(EXIT.CANCELED);
  };
  for (const s of signals) process.on(s, interrupted);
  let created = false;
  let result: { ARN?: string; VersionId?: string } = {};
  try {
    const file = path.join(dir, "secret.json");
    fs.writeFileSync(file, secret, { mode: 0o600, flag: "wx" });
    const common = [...(flagStr(inv, "region") ? ["--region", flagStr(inv, "region")!] : []), ...(flagStr(inv, "profile") ? ["--profile", flagStr(inv, "profile")!] : []), "--output", "json"];
    let r = await aws(["secretsmanager", "put-secret-value", "--secret-id", secretId, "--secret-string", `file://${file}`, ...common]);
    if (r.code !== 0 && /ResourceNotFoundException/.test(r.stderr)) {
      if (!inv.flags.create) throw new CliError(`There's no AWS secret "${secretId}".`, { exit: EXIT.NOT_FOUND, code: "not_found", hint: "Check the name and --region, or add --create to make it." });
      r = await aws(["secretsmanager", "create-secret", "--name", secretId, "--secret-string", `file://${file}`, ...common]);
      created = true;
    }
    if (r.code !== 0) throw new CliError(`aws failed (exit ${r.code}): ${scrub(r.stderr) || "no error message"}`, { code: "aws" });
    try {
      result = JSON.parse(r.stdout);
    } catch {
      /* pushed; aws printed something else */
    }
  } finally {
    cleanup();
    for (const s of signals) process.removeListener(s, interrupted);
  }
  if (isJson()) return outJson({ environment: item.id, to, secretId, arn: result.ARN ?? null, versionId: result.VersionId ?? null, variables: vars.length, created });
  info(`${created ? "Created" : "Updated"} the AWS secret "${secretId}" with ${plural(vars.length, "variable")} from "${item.title}".`);
}
