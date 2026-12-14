/**
 * user list|get|invite|confirm|suspend|reactivate|remove|set-role and user invitation list|revoke: the People and
 * Invitations pages of the admin console. The server enforces who may do what (only owners touch owners, an account
 * keeps one, guests stay guests); confirming and promoting wrap keys here, as the web app does in the browser.
 */
import { pinSubject, publicKeyFingerprint, vaultCan, wrapVaultKey, presetMask, type InvitationInfo, type MemberInfo, type UserInfo, type UserRole, type VaultPermission } from "@openpassword/core";
import type { CommandSpec, Invocation } from "../args.ts";
import { CliError, EXIT, notFoundError, toCliError, usageError } from "../errors.ts";
import { keyTrustFor } from "../keytrust.ts";
import { bold, details, dim, errorLine, fmtTime, info, isJson, isoTime, out, outJson, plural, relTime, table, warn } from "../output.ts";
import { confirm, interactive } from "../prompt.ts";
import type { Ctx } from "../session.ts";
import {
  ACCEPT_KEY_FLAG,
  ROLES,
  findPerson,
  isManagerRole,
  isTeamGroup,
  loadGroups,
  loadMembers,
  myGroupKey,
  openAdmin,
  personKey,
  shareManagerKeys,
  warnSkipped,
  type ManagerKeys,
} from "./admin-keys.ts";
import { flagBool, flagStr } from "./common.ts";

const STATES = ["active", "invited", "suspended", "recovery"];
const isRecovering = (m: UserInfo) => m.state === "recovery" || m.state === "recovery_pending";
const stateLabel = (s: UserInfo["state"]) => (s === "invited" ? "waiting for confirmation" : s === "recovery" ? "in recovery" : s === "recovery_pending" ? "recovery to complete" : s);

const userJson = (m: UserInfo) => ({
  id: m.id,
  email: m.email,
  name: m.name,
  role: m.role,
  state: m.state,
  signIn: m.authMethod,
  twoFactor: m.mfaEnabled,
  travelMode: m.travelMode,
  createdAt: isoTime(m.createdAt),
  lastSignInAt: isoTime(m.lastAuthAt),
});

export async function userListCmd(inv: Invocation) {
  const ctx = await openAdmin(inv);
  const state = flagStr(inv, "state");
  const role = flagStr(inv, "role");
  const list = (await loadMembers(ctx)).filter((m) => (!state || (state === "recovery" ? isRecovering(m) : m.state === state)) && (!role || m.role === role));
  if (isJson()) return outJson(list.map(userJson));
  if (!list.length) return info("Nobody matches.");
  out(table(["ID", "NAME", "EMAIL", "ROLE", "STATE", "LAST SIGN-IN"], list.map((m) => [m.id, m.name, m.email, m.role, stateLabel(m.state), relTime(m.lastAuthAt)])));
}

export async function userGetCmd(inv: Invocation) {
  const ctx = await openAdmin(inv);
  const p = findPerson(await loadMembers(ctx), inv.args[0]);
  const [access, groups, directory] = await Promise.all([ctx.call((api) => api.memberVaults(p.id)), loadGroups(ctx), ctx.call((api) => api.adminVaults())]);
  const shared = new Set(directory.map((v) => v.id));
  const vaults = access.map((a) => ({ id: a.vaultId, name: ctx.vaults.find((v) => v.id === a.vaultId)?.name ?? null, personal: !shared.has(a.vaultId), permission: a.permission }));
  const theirGroups = groups.filter((g) => g.memberIds.includes(p.id));
  const fingerprint = p.publicKey ? await publicKeyFingerprint(p.publicKey) : null;
  // read only: nothing is remembered until something is actually shared with them
  const trust = p.publicKey && p.id !== ctx.user.id ? await keyTrustFor(ctx.user.id, ctx.keys).status(pinSubject.user(p.id), p.publicKey) : null;
  if (isJson()) return outJson({ ...userJson(p), fingerprint, keyChanged: trust?.state === "changed", groups: theirGroups.map((g) => ({ id: g.id, name: g.name })), vaults });
  out(
    details([
      ["ID", p.id],
      ["Name", bold(p.name)],
      ["Email", p.email],
      ["Role", p.role],
      ["State", stateLabel(p.state)],
      ["Sign-in", p.authMethod === "sso" ? "single sign-on" : `password${p.mfaEnabled ? " with two-factor" : ""}`],
      ["Travel Mode", p.travelMode ? "on" : "off"],
      ["Joined", fmtTime(p.createdAt)],
      ["Last sign-in", fmtTime(p.lastAuthAt)],
      ["Groups", theirGroups.map((g) => g.name).join(", ") || "none"],
      ["Vaults", vaults.map((v) => `${v.name ?? (v.personal ? "their Personal vault" : "a vault you can't open")} ${dim(`(${v.permission})`)}`).join(", ") || "none"],
      ...(fingerprint ? ([["Key fingerprint", fingerprint]] as [string, string][]) : []),
    ]),
  );
  if (trust?.state === "changed") warn(`The public key of ${p.email} changed since this computer last saw it (it was ${trust.previous!.fingerprint}). Compare it with them before sharing anything.`);
}

// ───────────────────────────── invitations ─────────────────────────────

export async function userInviteCmd(inv: Invocation) {
  const email = inv.args[0].trim().toLowerCase();
  const role = (flagStr(inv, "role") ?? "member") as UserRole;
  const ctx = await openAdmin(inv);
  // the server would quietly invite them as a member instead
  if (role === "owner" && (await loadMembers(ctx)).find((m) => m.id === ctx.user.id)?.role !== "owner") {
    throw new CliError("Only owners can invite owners.", { exit: EXIT.CONFLICT, code: "forbidden" });
  }
  const r = await ctx.call((api) => api.invite({ email, role }));
  const link = `${ctx.server.replace(/\/+$/, "")}/signup?invite=${encodeURIComponent(r.token)}`;
  if (isJson()) return outJson({ id: r.id, email: r.email, role: r.role, link, emailed: r.emailed });
  info(`Invited ${r.email} as ${r.role}.${r.emailed ? " The server emailed them the link:" : " Send them this link:"}`);
  out(link);
  info(`It's shown only now and works for one sign-up; anyone with it can join as ${r.email}, so send it privately.`);
  info(`After they create their account, confirm them: opw user confirm ${r.email}`);
}

const invitationJson = (i: InvitationInfo) => ({ id: i.id, email: i.email, role: i.role, invitedBy: i.invitedBy, createdAt: isoTime(i.createdAt), acceptedAt: isoTime(i.acceptedAt) });

export async function invitationListCmd(inv: Invocation) {
  const ctx = await openAdmin(inv);
  const all = await ctx.call((api) => api.invitations());
  const list = all.filter((i) => (inv.flags.all ? true : inv.flags.accepted ? !!i.acceptedAt : !i.acceptedAt));
  if (isJson()) return outJson(list.map(invitationJson));
  if (!list.length) return info(inv.flags.accepted ? "No accepted invitations." : "No pending invitations.");
  out(table(["ID", "EMAIL", "ROLE", "INVITED BY", "SENT", "ACCEPTED"], list.map((i) => [i.id, i.email, i.role, i.invitedBy || "—", relTime(i.createdAt), i.acceptedAt ? relTime(i.acceptedAt) : "—"])));
}

export async function invitationRevokeCmd(inv: Invocation) {
  const ctx = await openAdmin(inv);
  const q = inv.args[0].trim();
  const i = (await ctx.call((api) => api.invitations())).find((x) => !x.acceptedAt && (x.id === q || x.email === q.toLowerCase()));
  if (!i) throw notFoundError(`No pending invitation for "${q}".`, 'See "opw user invitation list".');
  await ctx.call((api) => api.revokeInvitation(i.id));
  if (isJson()) return outJson({ revoked: i.id, email: i.email });
  info(`Revoked the invitation for ${i.email}: its link no longer works.`);
}

// ───────────────────────────── confirming ─────────────────────────────

interface Confirmed {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  state: UserInfo["state"];
  fingerprint: string;
  /** vaults they can open now: shared directly or through Team Members */
  sharedVaults: number;
  teamMembersKey: boolean;
  managerKeys: ManagerKeys | null;
}

/** `confirmMember` in the web app's keys.ts. */
async function confirmOne(ctx: Ctx, inv: Invocation, person: MemberInfo): Promise<Confirmed> {
  if (!person.publicKey) throw usageError(`${person.email} hasn't finished setting up their account yet.`);
  const fingerprint = await publicKeyFingerprint(person.publicKey);
  const done = (user: UserInfo, sharedVaults: number, teamMembersKey: boolean, managerKeys: ManagerKeys | null): Confirmed => ({ id: user.id, email: user.email, name: user.name, role: user.role, state: user.state, fingerprint, sharedVaults, teamMembersKey, managerKeys });
  // guests get neither the Team Members group nor Everyone vaults: give them their one vault afterwards
  if (person.role === "guest") return done(await ctx.call((api) => api.confirmMember(person.id, [], [])), 0, false, null);

  const pub = await personKey(ctx, inv, person);
  const team = (await loadGroups(ctx)).find(isTeamGroup);
  const teamKey = team?.publicKey ? await myGroupKey(ctx, team) : null;
  const groupKeys = team && teamKey ? [{ groupId: team.id, encGroupKey: await wrapVaultKey(teamKey, pub) }] : [];
  const viaTeam = new Set(team && teamKey ? team.vaultIds : []);
  const grants: { vaultId: string; encVaultKey: string; permission: VaultPermission; permissions: number }[] = [];
  // only someone who can manage an Everyone vault hands it out (as in the web app)
  const notMine: string[] = [];
  for (const v of ctx.vaults) {
    if (v.type !== "everyone" || viaTeam.has(v.id)) continue;
    if (!vaultCan(v, "manage_vault")) {
      notMine.push(v.name);
      continue;
    }
    const key = ctx.ring.vaultKeys.get(v.id);
    if (key) grants.push({ vaultId: v.id, encVaultKey: await wrapVaultKey(key, pub), permission: "edit", permissions: presetMask("edit") });
  }
  const user = await ctx.call((api) => api.confirmMember(person.id, grants, groupKeys));
  if (notMine.length) warn(`${person.email} didn't get ${notMine.join(", ")}, because you can't manage ${notMine.length === 1 ? "it" : "them"}. Someone who can may add them: opw vault user grant <vault> --user ${person.email}`);
  if (team?.publicKey && !teamKey) warn(`You don't hold the key of ${team.name}, so ${person.email} can't open its vaults yet. Someone who does can run: opw group user add "${team.name}" --user ${person.email}`);

  let managerKeys: ManagerKeys | null = null;
  if (isManagerRole(user.role)) {
    try {
      managerKeys = await shareManagerKeys(ctx, inv, { ...person, ...user });
    } catch {
      managerKeys = { recovery: false, groups: 0, skipped: ["the account recovery key and group keys"] };
    }
    warnSkipped(person.email, managerKeys.skipped);
  }
  return done(user, grants.length + viaTeam.size, groupKeys.length > 0, managerKeys);
}

export async function userConfirmCmd(inv: Invocation) {
  const all = !!inv.flags.all;
  if (all === inv.args.length > 0) throw usageError("Name who to confirm, or use --all.", "For example: opw user confirm alice@example.com");
  const ctx = await openAdmin(inv);
  const members = await loadMembers(ctx);
  const targets = all ? members.filter((m) => m.state === "invited") : [...new Set(inv.args.map((q) => findPerson(members, q)))];
  const done = targets.find((m) => m.state !== "invited");
  if (done) throw new CliError(`${done.email} is already confirmed.`, { exit: EXIT.CONFLICT, code: "not_pending" });

  const results: Confirmed[] = [];
  let failed: number | null = null;
  for (const p of targets) {
    try {
      const r = await confirmOne(ctx, inv, p);
      results.push(r);
      info(`Confirmed ${r.email}${r.sharedVaults ? ` and gave them access to ${plural(r.sharedVaults, "shared vault")}` : ""}.`);
      info(`Their key fingerprint: ${r.fingerprint}`);
    } catch (e) {
      // one person at a time: let the error through; with several, go on with the others
      if (targets.length === 1) throw e;
      const c = toCliError(e);
      failed ??= c?.exitCode ?? EXIT.ERROR;
      errorLine(`Couldn't confirm ${p.email}: ${(e as Error).message}`, c?.hint);
    }
  }
  if (isJson()) outJson(results);
  else if (!targets.length) info("Nobody is waiting for confirmation.");
  return failed ?? EXIT.OK;
}

// ───────────────────────────── state and role ─────────────────────────────

const changed = (u: UserInfo, message: string) => {
  if (isJson()) return outJson(userJson(u));
  info(message);
};

async function setState(inv: Invocation, state: "active" | "suspended") {
  const ctx = await openAdmin(inv);
  const p = findPerson(await loadMembers(ctx), inv.args[0]);
  // the server ignores a state change for someone who isn't confirmed yet
  if (p.state === "invited") throw new CliError(`${p.email} isn't confirmed yet.`, { exit: EXIT.CONFLICT, code: "not_confirmed", hint: `Confirm them (opw user confirm ${p.email}) or remove them (opw user remove ${p.email}).` });
  if (p.state === state) return changed(p, `${p.email} is ${state === "active" ? "already active" : "already suspended"}.`);
  const u = await ctx.call((api) => api.updateMember(p.id, { state }));
  return changed(u, state === "suspended" ? `Suspended ${u.email}: signed out everywhere until reactivated.` : `Reactivated ${u.email}${u.state === "invited" ? " (still waiting for confirmation)" : ""}.`);
}

export const userSuspendCmd = (inv: Invocation) => setState(inv, "suspended");
export const userReactivateCmd = (inv: Invocation) => setState(inv, "active");

/** --yes, or a yes at the terminal; scripts have to say --yes. */
async function sure(inv: Invocation, warning: string, question: string) {
  if (flagBool(inv, "yes")) return;
  if (!interactive()) throw usageError(warning, "Add --yes to confirm.");
  warn(warning);
  if (!(await confirm(question))) throw new CliError("Canceled.", { exit: EXIT.CANCELED, code: "canceled" });
}

export async function userRemoveCmd(inv: Invocation) {
  const ctx = await openAdmin(inv);
  const p = findPerson(await loadMembers(ctx), inv.args[0]);
  if (p.id === ctx.user.id) throw usageError("You can't remove yourself. Use Delete Account in the web app's settings.");
  await sure(inv, `Removing ${p.email} permanently deletes their Personal vault and everything in it. This can't be undone.`, `Remove ${p.email}?`);
  await ctx.call((api) => api.removeMember(p.id));
  if (isJson()) return outJson({ removed: p.id, email: p.email });
  info(`Removed ${p.email}. Items they created in shared vaults stay.`);
}

export async function userSetRoleCmd(inv: Invocation) {
  const role = inv.args[1] as UserRole;
  if (!ROLES.includes(role)) throw usageError(`Unknown role "${inv.args[1]}".`, `Roles: ${ROLES.join(", ")}`);
  const ctx = await openAdmin(inv);
  const p = findPerson(await loadMembers(ctx), inv.args[0]);
  // new owners and administrators get the recovery key and group keys, once they're confirmed
  const needsKeys = isManagerRole(role) && p.state !== "invited" && !!p.publicKey && p.id !== ctx.user.id;
  if (p.role !== role && p.id === ctx.user.id && !isManagerRole(role)) {
    await sure(inv, "You'll lose access to the admin commands and console as soon as your role changes; another owner or administrator has to restore it.", `Change your own role to ${role}?`);
  }
  // a changed public key stops everything before anything changes
  if (needsKeys) await personKey(ctx, inv, p);

  const u = p.role === role ? p : await ctx.call((api) => api.updateMember(p.id, { role }));
  let keys: ManagerKeys | null = null;
  let failed: string | null = null;
  if (needsKeys) {
    try {
      keys = await shareManagerKeys(ctx, inv, { ...p, ...u });
    } catch (e) {
      failed = (e as Error).message;
    }
  }
  if (isJson()) outJson({ ...userJson(u), managerKeys: keys });
  else {
    info(p.role === role ? `${u.email} is already ${role}.` : `Changed ${u.email}'s role to ${u.role}.`);
    const shared = [keys?.recovery ? "the recovery key" : "", keys?.groups ? plural(keys.groups, "group key") : ""].filter(Boolean);
    if (shared.length) info(`Shared ${shared.join(" and ")} with them.`);
  }
  warnSkipped(u.email, keys?.skipped ?? []);
  if (failed) {
    errorLine(`Couldn't share the account's keys with ${u.email}: ${failed}`, `Run "opw user set-role ${u.email} ${role}" again to retry.`);
    return EXIT.ERROR;
  }
}

// ───────────────────────────── command tree ─────────────────────────────

const WHO = { name: "user", required: true, description: "Email address, id or name" };
const YES = { name: "yes", short: "y", type: "boolean" as const, description: "Don't ask for confirmation" };

export const USER_COMMAND: CommandSpec = {
  name: "user",
  summary: "Manage people (owners and administrators)",
  description:
    "The People and Invitations pages of the admin console. Needs an owner or administrator (service accounts can't). Only owners change owners, and an account always keeps one.\n\nConfirming someone, and making someone an owner or administrator, wraps keys on this computer for their public key; a key that changed since it was last seen is refused unless you accept it.",
  commands: [
    {
      name: "list",
      aliases: ["ls"],
      summary: "List people",
      flags: [
        { name: "state", type: "string", value: "state", choices: STATES, description: "Only people in this state (invited: waiting for confirmation)" },
        { name: "role", type: "string", value: "role", choices: ROLES, description: "Only this role" },
      ],
      run: userListCmd,
    },
    { name: "get", summary: "Show a person: role, groups, vault access, key fingerprint", args: [WHO], run: userGetCmd },
    {
      name: "invite",
      summary: "Invite someone (prints a one-time sign-up link)",
      args: [{ name: "email", required: true }],
      flags: [{ name: "role", type: "string", value: "role", choices: ROLES, description: "Role (default member; only owners invite owners)" }],
      examples: ["opw user invite alice@example.com", "opw user invite contractor@example.com --role guest"],
      run: userInviteCmd,
    },
    {
      name: "invitation",
      summary: "Invitations that are out",
      commands: [
        {
          name: "list",
          aliases: ["ls"],
          summary: "List invitations (pending ones by default)",
          flags: [
            { name: "accepted", type: "boolean", description: "The accepted ones" },
            { name: "all", type: "boolean", description: "Both" },
          ],
          run: invitationListCmd,
        },
        { name: "revoke", summary: "Stop a pending invitation's link from working", args: [{ name: "invitation", required: true, description: "Email address or id" }], run: invitationRevokeCmd },
      ],
    },
    {
      name: "confirm",
      summary: "Confirm people who signed up, giving them the shared vaults",
      args: [{ name: "user", variadic: true, description: "Email addresses, ids or names" }],
      flags: [{ name: "all", type: "boolean", description: "Everyone who is waiting" }, ACCEPT_KEY_FLAG],
      examples: ["opw user confirm alice@example.com", "opw user confirm --all"],
      run: userConfirmCmd,
    },
    { name: "suspend", summary: "Suspend someone (signs them out everywhere)", args: [WHO], run: userSuspendCmd },
    { name: "reactivate", summary: "Lift a suspension", args: [WHO], run: userReactivateCmd },
    { name: "remove", aliases: ["rm"], summary: "Remove someone and their Personal vault", args: [WHO], flags: [YES], run: userRemoveCmd },
    {
      name: "set-role",
      summary: "Change someone's role",
      args: [WHO, { name: "role", required: true, description: ROLES.join(", ") }],
      flags: [YES, ACCEPT_KEY_FLAG],
      examples: ["opw user set-role alice@example.com admin"],
      run: userSetRoleCmd,
    },
  ],
};
