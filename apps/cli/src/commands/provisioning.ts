/** opw provisioning google sync — people and groups from Google Workspace, through the server's SCIM endpoint (docs/scim.md) */
import { normalizeServerUrl } from "@openpassword/core";
import fs from "node:fs";
import type { Invocation } from "../args.ts";
import { parseDuration } from "../duration.ts";
import { CliError, EXIT, usageError } from "../errors.ts";
import { dim, info, isJson, out, outJson, plural, table, warn } from "../output.ts";
import { GoogleDirectory, parseGoogleKey } from "../provisioning/google.ts";
import { ScimClient } from "../provisioning/scim.ts";
import { applyPlan, checkSuspensions, makePlan, pickGroups, type Outcome, type Plan, type Scope } from "../provisioning/sync.ts";
import { expandEnv, parseRef, resolveRef } from "../refs.ts";
import type { Ctx } from "../session.ts";
import { downloadAttachment, flagList, flagStr, openCtx } from "./common.ts";

const DEFAULT_MAX_SUSPEND = 20;
const MIN_WATCH_MS = 60_000;
const MAX_WATCH_MS = 7 * 86_400_000;

/**
 * A secret given as a file, an opw:// reference or, in the environment variable only, as itself. Errors never quote the
 * value: it may be the secret, given the wrong way.
 */
async function secretInput(inv: Invocation, flag: string, envName: string, what: string, literal: (s: string) => boolean, ctx: () => Promise<Ctx>): Promise<string> {
  const given = flagStr(inv, flag)?.trim();
  const v = given || process.env[envName]?.trim();
  if (!v) throw usageError(`Give ${what} with --${flag} <file> (or an opw:// reference), or in ${envName}.`);
  if (literal(v)) {
    if (given) throw usageError(`Don't put ${what} on the command line: other programs can see it.`, `Use a file, an opw:// reference or ${envName}.`);
    return v;
  }
  if (v.startsWith("opw://")) {
    const c = await ctx();
    const r = await resolveRef({ data: c, readFile: (item, field) => downloadAttachment(c, item, field), used: c.usedReference("fill") }, parseRef(expandEnv(v)));
    return (typeof r.value === "string" ? r.value : Buffer.from(r.value).toString("utf8")).trim();
  }
  try {
    if (process.platform !== "win32" && fs.statSync(v).mode & 0o077) warn(`Other users of this computer may be able to read the file with ${what}: chmod 600 it.`);
    return fs.readFileSync(v, "utf8").trim();
  } catch {
    throw new CliError(`Can't read the file with ${what} (${given ? `--${flag}` : envName}).`, { exit: EXIT.NOT_FOUND, code: "no_file" });
  }
}

const jsonLog = (level: "info" | "warn" | "error", msg: string, fields: Record<string, unknown> = {}) => process.stderr.write(JSON.stringify({ time: new Date().toISOString(), level, msg, ...fields }) + "\n");

const count = (plan: Plan, action: string) => plan.people.filter((p) => p.action === action).length;

function planJson(plan: Plan, dryRun: boolean, res: Outcome | null) {
  const name = (googleId: string) => plan.people.find((p) => p.googleId === googleId)?.email ?? plan.ids.get(googleId) ?? googleId;
  return {
    dryRun,
    people: plan.people.map(({ action, email, name: n, id }) => ({ action, email, ...(n ? { name: n } : {}), id: id ?? null })),
    groups: plan.groups.map((g) => ({ action: g.action, name: g.name, ...(g.rename ? { newName: g.rename } : {}), id: g.id ?? null, add: g.add.map(name), remove: g.remove })),
    managed: plan.managed,
    skipped: [...plan.skipped, ...(res?.skipped ?? [])],
    failed: res?.failed ?? [],
  };
}

function printPlan(plan: Plan, dryRun: boolean, res: Outcome | null) {
  const rows = [
    ...plan.people.map((p) => [p.action, p.email, p.action === "update" ? [p.name ? `name: ${p.name}` : "", p.externalId ? "now managed by Google Workspace" : ""].filter(Boolean).join(", ") : (p.name ?? "")]),
    ...plan.groups.map((g) => [g.action === "create" ? "create group" : "update group", g.name, [g.rename ? `new name: ${g.rename}` : "", g.add.length ? `${g.add.length} added` : "", g.remove.length ? `${g.remove.length} removed` : ""].filter(Boolean).join(", ")]),
  ];
  if (rows.length) out(table(["CHANGE", "WHO", "DETAILS"], rows));
  for (const n of [...plan.skipped, ...(res?.skipped ?? [])]) warn(`${n.who}: ${n.reason}. Left as it is.`);
  for (const n of res?.failed ?? []) warn(`${n.who}: ${n.reason}`);
  if (!rows.length) info("Everything is up to date.");
  else if (dryRun) info(dim(`Dry run: nothing was changed. ${plural(rows.length, "change")} to make.`));
  else info(`${plural(res!.done, "change")} made${res!.failed.length ? `, ${res!.failed.length} failed` : ""}.`);
}

export async function googleSyncCmd(inv: Invocation): Promise<number> {
  const scope: Scope = { groups: flagList(inv, "group"), allGroups: !!inv.flags["all-groups"], allUsers: !!inv.flags["all-users"], takeOver: flagList(inv, "take-over") };
  if (!scope.groups.length && !scope.allGroups && !scope.allUsers) throw usageError("Say who to sync: --group <email> (repeatable), --all-groups or --all-users.");
  if (scope.groups.length && scope.allGroups) throw usageError("Use either --group or --all-groups.");
  const maxSuspend = (inv.flags["max-suspend"] as number | undefined) ?? DEFAULT_MAX_SUSPEND;
  if (maxSuspend < 0 || maxSuspend > 100) throw usageError("--max-suspend is a percentage from 0 to 100.");
  const dryRun = !!inv.flags["dry-run"];
  const watch = flagStr(inv, "watch");
  if (watch && dryRun) throw usageError("Use either --dry-run or --watch.");
  const every = watch ? parseDuration(watch) : 0;
  if (watch && (every < MIN_WATCH_MS || every > MAX_WATCH_MS)) throw usageError("--watch must be between 1m and 7d.");
  const admin = (flagStr(inv, "admin") ?? process.env.OPENPASSWORD_GOOGLE_ADMIN)?.trim();
  if (!admin?.includes("@")) throw usageError("Name the Google Workspace administrator to read as with --admin <email> (or OPENPASSWORD_GOOGLE_ADMIN).");
  const serverArg = flagStr(inv, "server") ?? process.env.OPENPASSWORD_SERVER;
  if (!serverArg) throw usageError("Name the OpenPassword server with --server <url> (or OPENPASSWORD_SERVER).");
  const server = normalizeServerUrl(serverArg);
  if (!server) throw usageError("The server's address must start with https:// (http:// only on this computer).");

  let opened: Promise<Ctx> | null = null;
  const ctx = () => (opened ??= openCtx(inv));
  const key = parseGoogleKey(await secretInput(inv, "key", "OPENPASSWORD_GOOGLE_KEY", "the Google service account key", (s) => s.startsWith("{"), ctx));
  const token = await secretInput(inv, "token", "OPENPASSWORD_SCIM_TOKEN", "the SCIM token", (s) => s.startsWith("opwscim_"), ctx);
  if (!/^opwscim_[\w-]+$/.test(token)) throw usageError("That isn't a SCIM token (opwscim_…).", "Create one in the admin console: Integrations → SCIM provisioning.");
  const google = new GoogleDirectory(key, admin);
  const scim = new ScimClient(server, token);

  const pass = async (report?: Parameters<typeof applyPlan>[2]) => {
    // all of Google first: an error there leaves OpenPassword as it is
    const dir = await google.read((groups) => pickGroups(scope, groups));
    const plan = makePlan(dir, await scim.read(), scope);
    if (!dryRun) checkSuspensions(plan, maxSuspend);
    return { dir, plan, res: dryRun ? null : await applyPlan(plan, scim, report) };
  };

  if (!watch) {
    const { dir, plan, res } = await pass();
    if (isJson()) outJson(planJson(plan, dryRun, res));
    else {
      printPlan(plan, dryRun, res);
      if (dir.external) info(dim(`${plural(dir.external, "group member")} from outside your Google Workspace left out.`));
    }
    if (dryRun) {
      try {
        checkSuspensions(plan, maxSuspend);
      } catch (e) {
        warn(`${(e as Error).message.replace("Nothing was changed.", "A real run would stop here.")}`);
      }
    }
    return res?.failed.length ? EXIT.ERROR : EXIT.OK;
  }

  jsonLog("info", "google sync started", { intervalSeconds: every / 1000 });
  let stopped = false;
  let wake = () => {};
  const stop = () => {
    stopped = true;
    wake();
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  // the same note isn't repeated on every pass; ids only, like the bridge's log
  let noted = new Set<string>();
  while (!stopped) {
    try {
      const { plan, res } = await pass((what, fields) => jsonLog("info", what, fields));
      const now = new Set<string>();
      for (const n of [...plan.skipped, ...res!.skipped]) {
        const k = `${n.id} ${n.reason}`;
        now.add(k);
        if (!noted.has(k)) jsonLog("warn", "left as it is", { id: n.id, reason: n.reason });
      }
      noted = now;
      for (const n of res!.failed) jsonLog("error", "change refused", { id: n.id, error: n.reason });
      jsonLog("info", "synced", { invited: count(plan, "invite"), updated: count(plan, "update"), suspended: count(plan, "suspend"), reactivated: count(plan, "reactivate"), groups: plan.groups.length, failed: res!.failed.length });
    } catch (e) {
      // tried again next time
      jsonLog("error", "sync failed", { error: e instanceof Error ? e.message : String(e) });
    }
    if (stopped) break;
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, every);
      wake = () => {
        clearTimeout(timer);
        resolve();
      };
    });
  }
  return EXIT.OK;
}
