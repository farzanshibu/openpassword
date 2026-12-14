/**
 * plugin list|init|inspect|clear|run — shell plugins: give command-line tools (gh, aws, stripe, psql…) their
 * credentials from OpenPassword, as environment variables for that one process.
 *
 * Configuration (<config>/plugins.json) holds no secrets: for each plugin and scope (global, or a directory and
 * everything below it), the item's id and, for each variable, the id of the field it comes from. Aliases for the
 * configured tools are written to <config>/plugins.sh and plugins.fish (source one from your shell profile).
 */
import { allFields, newItem, parseOtp, totp, type Field, type Item } from "@openpassword/core";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Invocation } from "../args.ts";
import { applyAssignments, type Assignment } from "../assign.ts";
import { CliError, EXIT, notFoundError, usageError } from "../errors.ts";
import { configPath, readJson, writeFileAtomic, writeJson } from "../files.ts";
import { defaultVault } from "../lookup.ts";
import { bold, dim, errorLine, info, isJson, out, outJson, paint, table } from "../output.ts";
import { ask, askRequired, interactive } from "../prompt.ts";
import { formatAddress } from "../refs.ts";
import { open, type Ctx } from "../session.ts";
import { loadConfig, type AccountEntry } from "../store.ts";
import { PLUGINS, pluginById, pluginForCommand, type PluginDef, type PluginVar } from "../plugins.ts";
import { flagStr, globals, lookupItem, openCtx } from "./common.ts";

interface VarMapping {
  env: string;
  fieldId: string;
  /** for display, and as a fallback when the field id changed */
  label: string;
  section: string;
}

interface PluginEntry {
  scope: "global" | "directory";
  directory?: string;
  /** user id of the account it was set up with (null: a service account token) */
  account: string | null;
  vaultId: string;
  itemId: string;
  itemTitle: string;
  vars: VarMapping[];
  createdAt: number;
}

interface PluginsFile {
  version: 1;
  plugins: Record<string, PluginEntry[]>;
}

const FILE = () => configPath("plugins.json");
const loadPlugins = (): PluginsFile => {
  const f = readJson<PluginsFile>(FILE());
  return f?.version === 1 && f.plugins ? f : { version: 1, plugins: {} };
};

function savePlugins(f: PluginsFile) {
  for (const [k, v] of Object.entries(f.plugins)) if (!v.length) delete f.plugins[k];
  writeJson(FILE(), f);
  writeAliases(f);
}

function getPlugin(id: string): PluginDef {
  const p = pluginById(id) ?? pluginForCommand(id);
  if (!p) throw usageError(`There's no plugin "${id}".`, `Plugins: ${PLUGINS.map((x) => x.id).join(", ")} ("opw plugin list")`);
  return p;
}

const eq = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();
const realDir = (p: string) => {
  const abs = path.resolve(p);
  try {
    return fs.realpathSync(abs);
  } catch {
    throw usageError(`"${p}" isn't a directory.`);
  }
};

/** The configuration that applies in `cwd`: the deepest directory scope containing it, else the global one. */
function entryFor(f: PluginsFile, pluginId: string, cwd: string): PluginEntry | null {
  const list = f.plugins[pluginId] ?? [];
  let dir: string;
  try {
    dir = fs.realpathSync(cwd);
  } catch {
    dir = path.resolve(cwd);
  }
  const inDir = list
    .filter((e) => e.scope === "directory" && e.directory && (dir === e.directory || dir.startsWith(e.directory.endsWith(path.sep) ? e.directory : e.directory + path.sep)))
    .sort((a, b) => b.directory!.length - a.directory!.length);
  return inDir[0] ?? list.find((e) => e.scope === "global") ?? null;
}

// ───────────────────────────── field mapping ─────────────────────────────

const usable = (f: Field) => f.type !== "passkey" && f.type !== "file" && !(f.type === "reference" && f.signIn);

function findByLabel(item: Item, label: string): { field: Field; section: string } | null {
  const dot = label.indexOf(".");
  for (const s of item.sections)
    for (const f of s.fields) {
      if (!usable(f)) continue;
      if (eq(f.label, label) || f.id === label || (dot > 0 && eq(s.title, label.slice(0, dot)) && eq(f.label, label.slice(dot + 1)))) return { field: f, section: s.title };
    }
  return null;
}

/** Maps a plugin's variables to an item's fields: --map first, then the usual labels, then the password field. */
export function mapVars(plugin: PluginDef, item: Item, explicit: Record<string, string>): VarMapping[] {
  const out: VarMapping[] = [];
  const missing: PluginVar[] = [];
  const pairs = item.sections.flatMap((s) => s.fields.filter(usable).map((f) => ({ f, s })));
  for (const v of plugin.vars) {
    let hit: { field: Field; section: string } | null = null;
    if (explicit[v.env]) {
      hit = findByLabel(item, explicit[v.env]);
      if (!hit) throw notFoundError(`"${item.title}" has no field "${explicit[v.env]}" (for ${v.env}).`, `Fields: ${pairs.map((p) => p.f.label).join(", ")}`);
    } else {
      // automatic mapping only uses fields that have a value (--map can point anywhere)
      for (const l of v.labels) {
        const p = pairs.find((x) => eq(x.f.label, l) && x.f.value);
        if (p) {
          hit = { field: p.f, section: p.s.title };
          break;
        }
      }
      if (!hit && v.secret && !v.optional) {
        const pw = pairs.find((x) => x.f.purpose === "PASSWORD" && x.f.value) ?? (pairs.filter((x) => x.f.type === "concealed" && x.f.value).length === 1 ? pairs.find((x) => x.f.type === "concealed" && x.f.value) : undefined);
        if (pw) hit = { field: pw.f, section: pw.s.title };
      }
    }
    if (hit) out.push({ env: v.env, fieldId: hit.field.id, label: hit.field.label, section: hit.section });
    else if (!v.optional) missing.push(v);
  }
  if (missing.length) {
    throw usageError(
      `Can't tell which fields of "${item.title}" hold ${missing.map((m) => m.env).join(", ")}.`,
      `Say which with --map, e.g. --map ${missing[0].env}="${pairs.find((p) => p.f.type === "concealed")?.f.label ?? "field label"}". Fields: ${pairs.map((p) => (p.s.title ? `${p.s.title}.${p.f.label}` : p.f.label)).join(", ") || "none"}`,
    );
  }
  return out;
}

async function fieldValue(f: Field): Promise<string> {
  if (f.type === "otp") {
    const p = parseOtp(f.value);
    return p ? (await totp(p)).code : f.value;
  }
  if (f.type === "address") return formatAddress(f);
  if (f.type === "reference") return f.ref ?? "";
  return f.value;
}

// ───────────────────────────── aliases ─────────────────────────────

function onPath(bin: string): string | null {
  const exts = process.platform === "win32" ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT").split(";") : [""];
  for (const d of (process.env.PATH ?? "").split(path.delimiter).filter(Boolean))
    for (const e of exts) {
      const p = path.join(d, bin + e);
      try {
        if (fs.statSync(p).isFile()) return p;
      } catch {
        /* next */
      }
    }
  return null;
}

/** How a shell alias should start opw: "opw" when it's on PATH, else this very program. */
function selfCommand(): string {
  if (onPath("opw")) return "opw";
  const q = (s: string) => (/^[\w./-]+$/.test(s) ? s : `"${s.replace(/(["\\$`])/g, "\\$1")}"`);
  if (process.versions.bun || !process.argv[1]) return q(process.execPath);
  return `${q(process.execPath)} ${q(path.resolve(process.argv[1]))}`;
}

function aliasNames(p: PluginDef): string[] {
  return [...new Set([p.executables[0], ...p.executables.filter((e) => onPath(e))])];
}

function writeAliases(f: PluginsFile) {
  const self = selfCommand();
  const configured = PLUGINS.filter((p) => f.plugins[p.id]?.length);
  const head = (how: string) => `# OpenPassword shell plugins — written by "opw plugin init"/"opw plugin clear"; don't edit.\n# Load them from your shell profile: ${how}\n`;
  const sh = configured.flatMap((p) => aliasNames(p).map((e) => `alias ${e}='${self.replace(/'/g, "'\\''")} plugin run -- ${e}'`));
  const fish = configured.flatMap((p) => aliasNames(p).map((e) => `alias ${e} '${self.replace(/'/g, "\\'")} plugin run -- ${e}'`));
  writeFileAtomic(configPath("plugins.sh"), head(`source ${configPath("plugins.sh")}`) + sh.join("\n") + "\n", 0o600);
  writeFileAtomic(configPath("plugins.fish"), head(`source ${configPath("plugins.fish")}`) + fish.join("\n") + "\n", 0o600);
}

// ───────────────────────────── commands ─────────────────────────────

export async function pluginListCmd() {
  const f = loadPlugins();
  const rows = PLUGINS.map((p) => {
    const list = f.plugins[p.id] ?? [];
    const dirs = list.filter((e) => e.scope === "directory").length;
    const setUp = [list.some((e) => e.scope === "global") ? "global" : "", dirs ? `${dirs} director${dirs === 1 ? "y" : "ies"}` : ""].filter(Boolean).join(" + ");
    return { p, setUp };
  });
  if (isJson())
    return outJson(rows.map(({ p, setUp }) => ({ id: p.id, name: p.name, executables: p.executables, variables: p.vars.map((v) => ({ name: v.env, secret: v.secret, optional: !!v.optional, description: v.description })), configured: setUp || null, note: p.note ?? null })));
  out(table(["PLUGIN", "NAME", "COMMANDS", "VARIABLES", "SET UP"], rows.map(({ p, setUp }) => [p.id, p.name, p.executables.join(", "), p.vars.map((v) => (v.optional ? `[${v.env}]` : v.env)).join(" "), setUp ? paint("green", setUp) : dim("—")])));
}

function parseMaps(inv: Invocation, plugin: PluginDef): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of (inv.flags.map as string[] | undefined) ?? []) {
    const i = m.indexOf("=");
    if (i <= 0) throw usageError(`--map needs VARIABLE=field label, got "${m}"`);
    const env = m.slice(0, i).trim();
    if (!plugin.vars.some((v) => v.env === env)) throw usageError(`${plugin.name} doesn't use ${env}.`, `Variables: ${plugin.vars.map((v) => v.env).join(", ")}`);
    out[env] = m.slice(i + 1).trim();
  }
  return out;
}

/** Items whose fields can provide the plugin's variables, likeliest first. */
function candidates(ctx: Ctx, plugin: PluginDef): Item[] {
  const words = [plugin.id, ...plugin.executables, ...plugin.name.toLowerCase().split(/\W+/).filter((w) => w.length > 3 && !["(registry", "token)"].includes(w))];
  const score = (i: Item) => {
    const hay = `${i.title} ${i.websites.map((w) => w.url).join(" ")}`.toLowerCase();
    return (words.some((w) => hay.includes(w)) ? 2 : 0) + (i.category === plugin.category ? 1 : 0);
  };
  return Object.values(ctx.items)
    .filter((i) => !i.trashedAt && !i.archivedAt)
    .filter((i) => {
      try {
        mapVars(plugin, i, {});
        return true;
      } catch {
        return false;
      }
    })
    .sort((a, b) => score(b) - score(a) || a.title.localeCompare(b.title));
}

async function createItem(ctx: Ctx, inv: Invocation, plugin: PluginDef): Promise<Item> {
  const vault = defaultVault(ctx, flagStr(inv, "vault"), "use --vault");
  const item = newItem(plugin.category, vault.id, ctx.user.id);
  item.title = flagStr(inv, "title") ?? plugin.name;
  const template = allFields(item);
  const assignments: Assignment[] = [];
  if (interactive()) info(`New ${plugin.name} item in ${vault.name}. Enter the values (optional ones can be left empty):`);
  for (const v of plugin.vars) {
    const label = v.labels.find((l) => template.some((f) => eq(f.label, l))) ?? v.labels[0];
    const q = `${v.description} (${v.env})${v.optional ? " [optional]" : ""}: `;
    const value = v.optional ? (await ask(q, { hidden: v.secret, what: v.env })).trim() : await askRequired(q, { hidden: v.secret, what: v.env });
    if (!value) continue;
    const existing = template.find((f) => eq(f.label, label));
    assignments.push({ section: null, label, type: v.secret && existing?.type !== "concealed" ? "password" : existing ? null : "text", value, raw: v.env });
  }
  await applyAssignments(item, assignments);
  return ctx.putItem(item, 0);
}

export async function pluginInitCmd(inv: Invocation) {
  const plugin = getPlugin(inv.args[0]);
  const ctx = await openCtx(inv);
  const explicit = parseMaps(inv, plugin);
  let item: Item;
  if (inv.flags.create) item = await createItem(ctx, inv, plugin);
  else if (flagStr(inv, "item")) item = lookupItem(ctx, inv, flagStr(inv, "item")!);
  else if (interactive()) {
    const list = candidates(ctx, plugin).slice(0, 9);
    info(bold(`Which item holds the ${plugin.name} credentials (${plugin.vars.filter((v) => !v.optional).map((v) => v.env).join(", ")})?`));
    list.forEach((i, n) => info(`  ${n + 1}) ${i.title} ${dim(`(${ctx.vaults.find((v) => v.id === i.vaultId)?.name ?? i.vaultId})`)}`));
    info(`  0) Create a new item`);
    const a = (await ask(`Choose [${list.length ? 1 : 0}]: `)).trim() || (list.length ? "1" : "0");
    const n = Number(a);
    if (!Number.isInteger(n) || n < 0 || n > list.length) throw usageError(`"${a}" isn't one of the choices.`);
    item = n === 0 ? await createItem(ctx, inv, plugin) : list[n - 1];
  } else throw usageError("Choose the item with --item <name|id>, or create one with --create.", `For example: opw plugin init ${plugin.id} --item "${plugin.name}"`);

  const vars = mapVars(plugin, item, explicit);
  const dirFlag = inv.flags.directory;
  const directory = dirFlag === undefined || dirFlag === false ? null : realDir(typeof dirFlag === "string" && dirFlag ? dirFlag : process.cwd());
  const entry: PluginEntry = {
    scope: directory ? "directory" : "global",
    ...(directory ? { directory } : {}),
    account: ctx.kind === "user" ? ctx.user.id : null,
    vaultId: item.vaultId,
    itemId: item.id,
    itemTitle: item.title,
    vars,
    createdAt: Date.now(),
  };
  const f = loadPlugins();
  f.plugins[plugin.id] = [...(f.plugins[plugin.id] ?? []).filter((e) => !(e.scope === entry.scope && (e.directory ?? null) === (entry.directory ?? null))), entry];
  savePlugins(f);
  if (isJson()) return outJson({ plugin: plugin.id, ...entry, aliases: aliasNames(plugin), aliasFile: configPath("plugins.sh") });
  info(`${plugin.name} now gets its credentials from "${item.title}"${directory ? ` in ${directory} and below` : ""}:`);
  for (const v of vars) info(`  ${v.env} ← ${v.section ? `${v.section}.` : ""}${v.label}`);
  info("");
  info(`Run it through opw:   opw plugin run -- ${plugin.executables[0]} …`);
  info(`or load the aliases: source ${configPath("plugins.sh")}   ${dim(`(fish: ${configPath("plugins.fish")})`)}`);
  info(dim(`which define: ${aliasNames(plugin).map((e) => `alias ${e}="opw plugin run -- ${e}"`).join("; ")}`));
}

async function tryOpen(inv: Invocation, account: string | undefined): Promise<Ctx | null> {
  try {
    return await open({ ...globals(inv), account: (inv.flags.account as string | undefined) ?? account });
  } catch {
    return null;
  }
}

const accountShorthand = (userId: string | null): string | undefined => {
  if (!userId) return undefined;
  return loadConfig().accounts.find((a: AccountEntry) => a.userId === userId)?.shorthand;
};

export async function pluginInspectCmd(inv: Invocation) {
  const f = loadPlugins();
  const ids = inv.args[0] ? [getPlugin(inv.args[0]).id] : Object.keys(f.plugins);
  const results = [];
  const ctxs = new Map<string, Ctx | null>();
  for (const id of ids) {
    const plugin = getPlugin(id);
    const active = entryFor(f, id, process.cwd());
    for (const e of f.plugins[id] ?? []) {
      const key = e.account ?? "service";
      if (!ctxs.has(key)) ctxs.set(key, await tryOpen(inv, accountShorthand(e.account)));
      const ctx = ctxs.get(key)!;
      const item = ctx?.items[e.itemId];
      const vars = e.vars.map((m) => {
        const field = item ? allFields(item).find((x) => x.id === m.fieldId) ?? allFields(item).find((x) => eq(x.label, m.label)) : undefined;
        return { name: m.env, field: m.label, section: m.section || null, status: !ctx ? "unknown" : !item ? "item missing" : !field ? "field missing" : field.value || field.ref || field.address ? "ok" : "empty" };
      });
      results.push({ plugin: id, name: plugin.name, scope: e.scope, directory: e.directory ?? null, active: e === active, account: accountShorthand(e.account) ?? (e.account ? e.account : "service account"), item: { id: e.itemId, title: item?.title ?? e.itemTitle, vault: ctx?.vaults.find((v) => v.id === e.vaultId)?.name ?? e.vaultId }, variables: vars, checked: !!ctx });
    }
  }
  if (isJson()) return outJson(results);
  if (!results.length) return info(inv.args[0] ? `${getPlugin(inv.args[0]).name} isn't set up. Run: opw plugin init ${getPlugin(inv.args[0]).id}` : 'No plugins are set up. See "opw plugin list".');
  for (const r of results) {
    out(`${bold(r.name)} ${dim(`(${r.plugin})`)} — ${r.scope === "global" ? "everywhere" : `in ${r.directory}`}${r.active ? paint("green", "  ← applies here") : ""}`);
    out(`  item     ${r.item.title} ${dim(`(${r.item.vault}, ${r.item.id})`)}   account ${r.account}`);
    for (const v of r.variables) out(`  ${v.name.padEnd(28)} ← ${v.section ? `${v.section}.` : ""}${v.field}  ${v.status === "ok" ? paint("green", "✓") : v.status === "unknown" ? dim("(not checked: sign in to check)") : paint("red", v.status)}`);
    out("");
  }
}

export async function pluginClearCmd(inv: Invocation) {
  const plugin = getPlugin(inv.args[0]);
  const f = loadPlugins();
  const list = f.plugins[plugin.id] ?? [];
  let keep: PluginEntry[];
  const dirFlag = inv.flags.directory;
  if (inv.flags.all) keep = [];
  else if (dirFlag !== undefined && dirFlag !== false) {
    const dir = path.resolve(typeof dirFlag === "string" && dirFlag ? dirFlag : process.cwd());
    let real = dir;
    try {
      real = fs.realpathSync(dir);
    } catch {
      /* the directory may be gone */
    }
    keep = list.filter((e) => !(e.scope === "directory" && (e.directory === real || e.directory === dir)));
  } else keep = list.filter((e) => e.scope !== "global");
  if (keep.length === list.length) {
    const what = inv.flags.all ? "configuration" : dirFlag !== undefined && dirFlag !== false ? "configuration for that directory" : "global configuration";
    throw notFoundError(`${plugin.name} has no ${what}.`, `See "opw plugin inspect ${plugin.id}".`);
  }
  f.plugins[plugin.id] = keep;
  savePlugins(f);
  if (isJson()) return outJson({ plugin: plugin.id, removed: list.length - keep.length, remaining: keep.length });
  info(`Removed ${list.length - keep.length} ${plugin.name} configuration${list.length - keep.length === 1 ? "" : "s"}.${keep.length ? "" : " Its alias is gone from plugins.sh (open a new shell, or unalias it)."}`);
}

const SIGNALS: NodeJS.Signals[] = ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"];

export async function pluginRunCmd(inv: Invocation): Promise<number> {
  if (!inv.rest.length) throw usageError("Give the command to run after --.", "Example: opw plugin run -- gh repo list");
  const [cmd, ...args] = inv.rest;
  const plugin = flagStr(inv, "plugin") ? getPlugin(flagStr(inv, "plugin")!) : pluginForCommand(cmd);
  if (!plugin) throw usageError(`There's no plugin for "${cmd}".`, `Pick one with --plugin (see "opw plugin list").`);
  const f = loadPlugins();
  const entry = entryFor(f, plugin.id, process.cwd());
  if (!entry) throw usageError(`${plugin.name} isn't set up${(f.plugins[plugin.id] ?? []).length ? " for this directory" : ""}.`, `Run: opw plugin init ${plugin.id}`);
  const ctx = await open({ ...globals(inv), account: (inv.flags.account as string | undefined) ?? accountShorthand(entry.account) });
  const item = ctx.items[entry.itemId];
  if (!item || item.trashedAt) throw new CliError(`The item for the ${plugin.name} plugin ("${entry.itemTitle}") is gone.`, { exit: EXIT.NOT_FOUND, code: "not_found", hint: `Run "opw plugin init ${plugin.id}" again.` });
  const env: NodeJS.ProcessEnv = { ...process.env };
  // the tool gets its own credentials, not the opw session
  for (const k of Object.keys(env)) if (k.startsWith("OPENPASSWORD_SESSION_") || k === "OPENPASSWORD_SERVICE_ACCOUNT_TOKEN") delete env[k];
  for (const m of entry.vars) {
    const field = allFields(item).find((x) => x.id === m.fieldId) ?? allFields(item).find((x) => eq(x.label, m.label));
    const value = field ? await fieldValue(field) : "";
    const required = !plugin.vars.find((v) => v.env === m.env)?.optional;
    if (!value) {
      if (required) throw new CliError(`"${item.title}" has no value in "${m.label}" (for ${m.env}).`, { exit: EXIT.NOT_FOUND, code: "not_found", hint: `Fill it in, or run "opw plugin init ${plugin.id}" again.` });
      continue;
    }
    env[m.env] = value;
  }
  const child = spawn(cmd, args, { env, stdio: "inherit", shell: process.platform === "win32" && !/\.(exe|com)$/i.test(cmd) });
  const handlers = SIGNALS.map((s) => [s, () => void (child.killed || child.kill(s))] as const);
  for (const [s, h] of handlers) process.on(s, h);
  return new Promise<number>((resolve) => {
    let spawnError: NodeJS.ErrnoException | null = null;
    child.on("error", (e: NodeJS.ErrnoException) => (spawnError = e));
    child.on("close", (code, signal) => {
      for (const [s, h] of handlers) process.removeListener(s, h);
      if (spawnError) {
        errorLine(`Can't run "${cmd}": ${spawnError.code === "ENOENT" ? "command not found" : spawnError.message}`);
        return resolve(spawnError.code === "ENOENT" ? 127 : 126);
      }
      resolve(signal ? 128 + (os.constants.signals[signal] ?? 1) : (code ?? 0));
    });
  });
}
