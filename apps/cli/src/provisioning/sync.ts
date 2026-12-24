/**
 * Works out what has to change in OpenPassword so that people and groups match Google Workspace, and does it.
 *
 * What belongs to the sync is marked in SCIM's externalId, so no state is kept anywhere else:
 *   google:<id>            a person or group this sync manages
 *   google-suspended:<id>  a person this sync suspended; only these are put back when they return
 * Someone an administrator suspended in OpenPassword therefore stays suspended, and people and groups without a mark
 * are never suspended or emptied.
 */
import { CliError, EXIT, usageError } from "../errors.ts";
import type { Directory, GoogleGroup, GoogleUser } from "./google.ts";
import { HttpFailure } from "./http.ts";
import type { ScimClient, ScimState, ScimUser } from "./scim.ts";

const MANAGED = "google:";
const SUSPENDED = "google-suspended:";
/** as the server cuts them */
const MAX_NAME = 100;
const MAX_GROUP_NAME = 80;

export interface Scope {
  /** email, name or id */
  groups: string[];
  allGroups: boolean;
  allUsers: boolean;
  /** email addresses to manage although something else manages them now */
  takeOver: string[];
}

export interface PersonChange {
  action: "invite" | "update" | "suspend" | "reactivate";
  email: string;
  googleId: string;
  /** SCIM id; none for a new person */
  id?: string;
  name?: string;
  externalId?: string;
}

export interface GroupChange {
  action: "create" | "update";
  googleId: string;
  name: string;
  id?: string;
  rename?: string;
  externalId?: string;
  /** Google ids: someone new has no SCIM id yet */
  add: string[];
  /** SCIM ids */
  remove: string[];
}

export interface Note {
  /** an email address or group name */
  who: string;
  /** its Google or SCIM id, for logs */
  id: string;
  reason: string;
}

export interface Plan {
  people: PersonChange[];
  groups: GroupChange[];
  /** left alone, and why */
  skipped: Note[];
  /** people this sync manages who are active now: what the suspension limit is a share of */
  managed: number;
  /** Google id → SCIM id of the people who are there already */
  ids: Map<string, string>;
}

/** The groups named by --group. One that doesn't exist is an error: it must never look like an empty group. */
export function pickGroups(scope: Scope, all: GoogleGroup[]): GoogleGroup[] {
  if (scope.allGroups) return all;
  const picked = new Map<string, GoogleGroup>();
  for (const q of scope.groups) {
    const s = q.trim().toLowerCase();
    const exact = all.filter((g) => g.id === q.trim() || g.email === s || g.aliases.includes(s));
    const hits = exact.length ? exact : all.filter((g) => g.name.toLowerCase() === s);
    if (!hits.length) throw new CliError(`Google Workspace has no group "${q}". Nothing was changed.`, { exit: EXIT.NOT_FOUND, code: "not_found", hint: "Name it by its email address." });
    if (hits.length > 1) throw usageError(`${hits.length} Google groups are called "${q}".`, `Use the email address: ${hits.slice(0, 5).map((g) => g.email).join(", ")}`);
    picked.set(hits[0].id, hits[0]);
  }
  return [...picked.values()];
}

export function makePlan(dir: Directory, scim: ScimState, scope: Scope): Plan {
  const plan: Plan = { people: [], groups: [], skipped: [], managed: 0, ids: new Map() };
  const takeOver = new Set(scope.takeOver.map((e) => e.trim().toLowerCase()));
  const byGoogleId = new Map<string, ScimUser>();
  for (const u of scim.users) {
    const id = googleId(u.externalId);
    if (id) byGoogleId.set(id, u);
  }
  const byEmail = new Map(scim.users.map((u) => [u.email, u]));

  // ── people ──
  const wanted = new Map<string, GoogleUser>();
  const left = new Map<string, GoogleUser>();
  const inScope = scope.allUsers ? dir.users.keys() : dir.groups.flatMap((g) => [...g.members]);
  for (const id of inScope) {
    const u = dir.users.get(id);
    if (u?.active) wanted.set(id, u);
    else if (u) left.set(id, u);
  }

  for (const g of left.values()) {
    const u = byEmail.get(g.email);
    if (u?.active && !googleId(u.externalId)) plan.skipped.push({ who: g.email, id: u.id, reason: "suspended in Google, but still active here: this sync doesn't manage them" });
  }

  const mine = new Set<string>();
  for (const g of wanted.values()) {
    let u = byGoogleId.get(g.id);
    let adopt = false;
    if (!u) {
      u = byEmail.get(g.email);
      if (!u) {
        plan.people.push({ action: "invite", email: g.email, googleId: g.id, name: g.name.slice(0, MAX_NAME).trim(), externalId: MANAGED + g.id });
        continue;
      }
      // an address can pass to someone else: they mustn't get the account of the person who had it before
      if (u.externalId && u.externalId !== g.id && !takeOver.has(g.email)) {
        plan.skipped.push({ who: g.email, id: u.id, reason: googleId(u.externalId) ? "the account belongs to another Google user who had this address" : "another identity provider manages this person" });
        continue;
      }
      adopt = true;
    }
    mine.add(u.id);
    plan.ids.set(g.id, u.id);
    if (u.email !== g.email) plan.skipped.push({ who: g.email, id: u.id, reason: "the address changed in Google, and OpenPassword can't change it" });
    const name = g.name.slice(0, MAX_NAME).trim();
    const rename = name && name !== u.name ? { name } : {};
    if (!u.active) {
      const back = u.externalId.startsWith(SUSPENDED);
      if (back) {
        plan.people.push({ action: "reactivate", email: u.email, googleId: g.id, id: u.id, externalId: MANAGED + g.id, ...rename });
        continue;
      }
      plan.skipped.push({ who: u.email, id: u.id, reason: "suspended in OpenPassword, not by this sync" });
      if (!adopt) continue;
    }
    const externalId = u.externalId === MANAGED + g.id ? {} : { externalId: MANAGED + g.id };
    if (Object.keys({ ...rename, ...externalId }).length) plan.people.push({ action: "update", email: u.email, googleId: g.id, id: u.id, ...rename, ...externalId });
  }

  for (const [gid, u] of byGoogleId) {
    if (!u.active) {
      if (!plan.ids.has(gid)) plan.ids.set(gid, u.id);
      continue;
    }
    plan.managed++;
    if (mine.has(u.id)) continue;
    plan.ids.set(gid, u.id);
    plan.people.push({ action: "suspend", email: u.email, googleId: gid, id: u.id, externalId: SUSPENDED + gid });
  }

  // ── groups ──
  const invited = new Set(plan.people.filter((p) => p.action === "invite").map((p) => p.googleId));
  const guests = new Set(scim.users.filter((u) => u.guest).map((u) => u.id));
  const taken = new Set<string>();
  for (const g of [...dir.groups].sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id))) {
    const name = g.name.slice(0, MAX_GROUP_NAME).trim();
    const cur = scim.groups.find((x) => x.externalId === MANAGED + g.id) ?? scim.groups.find((x) => !x.externalId && !taken.has(x.id) && x.name.toLowerCase() === name.toLowerCase());
    if (cur) taken.add(cur.id);
    const add: string[] = [];
    const keep = new Set<string>();
    for (const m of g.members) {
      const id = plan.ids.get(m);
      if (!id) {
        if (invited.has(m)) add.push(m);
        continue;
      }
      if (guests.has(id)) {
        plan.skipped.push({ who: dir.users.get(m)?.email ?? id, id, reason: "a guest can't be in a group" });
        continue;
      }
      keep.add(id);
      // someone suspended keeps the groups they have, but gets no new ones
      if (wanted.has(m) && !cur?.members.includes(id)) add.push(m);
    }
    if (!cur) {
      plan.groups.push({ action: "create", googleId: g.id, name, externalId: MANAGED + g.id, add, remove: [] });
      continue;
    }
    const change: GroupChange = { action: "update", googleId: g.id, id: cur.id, name: cur.name, add, remove: cur.members.filter((id) => !keep.has(id)) };
    if (name !== cur.name) change.rename = name;
    if (cur.externalId !== MANAGED + g.id) change.externalId = MANAGED + g.id;
    if (change.rename || change.externalId || change.add.length || change.remove.length) plan.groups.push(change);
  }
  for (const g of scim.groups) {
    const gid = g.externalId.startsWith(MANAGED) ? g.externalId.slice(MANAGED.length) : "";
    if (!gid || taken.has(g.id)) continue;
    if (dir.groupIds.has(gid)) {
      if (g.members.length) plan.skipped.push({ who: g.name, id: g.id, reason: "this group isn't synced any more: its members stay as they are" });
    } else if (g.members.length) {
      // the group itself stays, with its vault access, for an administrator to delete
      plan.groups.push({ action: "update", googleId: gid, id: g.id, name: g.name, add: [], remove: [...g.members] });
    }
  }
  return plan;
}

function googleId(externalId: string): string {
  for (const p of [MANAGED, SUSPENDED]) if (externalId.startsWith(p)) return externalId.slice(p.length);
  return "";
}

/** Refuses a plan that suspends too many people at once: more likely a wrong option or a mistake at Google. */
export function checkSuspensions(plan: Plan, maxPercent: number) {
  const n = plan.people.filter((p) => p.action === "suspend").length;
  if (!n || (n / plan.managed) * 100 <= maxPercent) return;
  throw new CliError(`This would suspend ${n} of ${plan.managed} people, more than ${maxPercent} %. Nothing was changed.`, {
    exit: EXIT.CONFLICT,
    code: "too_many_suspensions",
    hint: `Check who with --dry-run. If it's right, allow it with --max-suspend ${Math.ceil((n / plan.managed) * 100)}.`,
  });
}

export interface Outcome {
  done: number;
  /** changes the server refused */
  failed: Note[];
  /** refused for a reason that isn't an error: an owner, an address in use */
  skipped: Note[];
}

/** Carries the plan out, removals of access first. One refused change doesn't stop the others; a lost server does. */
export async function applyPlan(plan: Plan, scim: ScimClient, report: (what: string, fields: Record<string, unknown>) => void = () => {}): Promise<Outcome> {
  const out: Outcome = { done: 0, failed: [], skipped: [] };
  const ids = new Map(plan.ids);
  const attempt = async (who: string, id: string, fn: () => Promise<void>, expected: Record<number, string> = {}) => {
    try {
      await fn();
      out.done++;
      return true;
    } catch (e) {
      if (!(e instanceof HttpFailure) || e.status < 400 || e.status === 429 || e.status >= 500) throw e;
      (expected[e.status] ? out.skipped : out.failed).push({ who, id, reason: expected[e.status] ?? e.message });
      return false;
    }
  };

  const order = { suspend: 0, reactivate: 1, update: 2, invite: 3 };
  for (const p of [...plan.people].sort((a, b) => order[a.action] - order[b.action])) {
    const ok = await attempt(
      p.email,
      p.id ?? p.googleId,
      async () => {
        if (p.action === "invite") ids.set(p.googleId, (await scim.createUser({ email: p.email, name: p.name ?? "", externalId: p.externalId! })).id);
        else if (p.action === "suspend") {
          try {
            await scim.updateUser(p.id!, { active: false, externalId: p.externalId });
          } catch (e) {
            // an owner: let go of them, or they'd count as a suspension on every run
            if (e instanceof HttpFailure && e.status === 403) await scim.updateUser(p.id!, { externalId: "" });
            throw e;
          }
        } else
          await scim.updateUser(p.id!, {
            ...(p.action === "reactivate" ? { active: true } : {}),
            ...(p.externalId ? { externalId: p.externalId } : {}),
            ...(p.name ? { displayName: p.name } : {}),
          });
      },
      p.action === "suspend" ? { 403: "an owner can't be suspended by a sync, and isn't managed by it any more. Change their role in the admin console first" } : p.action === "invite" ? { 409: "the address already has an account or an invitation" } : {},
    );
    if (ok) report(p.action, { user: ids.get(p.googleId) ?? p.id });
  }
  for (const g of plan.groups) {
    await attempt(g.name, g.id ?? g.googleId, async () => {
      let id = g.id;
      // people first: a new name that's taken mustn't keep someone's access alive
      if (id && g.remove.length) await scim.changeMembers(id, "remove", g.remove);
      if (!id) id = (await scim.createGroup(g.name, g.externalId!)).id;
      else if (g.externalId) await scim.updateGroup(id, { externalId: g.externalId });
      // someone whose invitation was refused has no id
      const add = g.add.map((m) => ids.get(m)).filter((x): x is string => !!x);
      if (add.length) await scim.changeMembers(id, "add", add);
      if (g.rename) await scim.updateGroup(id, { displayName: g.rename });
      report(g.action === "create" ? "group created" : "group updated", { group: id, added: add.length, removed: g.remove.length });
    });
  }
  return out;
}
