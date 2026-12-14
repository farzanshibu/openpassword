/**
 * group list|get|create|rename|edit|delete and group user list|add|remove: the Groups page of the admin console. A
 * group has its own keypair; its key is made and wrapped on this computer for members, owners and administrators, as
 * the web app does in the browser (admin-keys.ts).
 */
import { createSharedKeypair, groupAad, newId, pinSubject, publicKeyFingerprint, type GroupInfo, type MemberInfo } from "@openpassword/core";
import type { CommandSpec, Invocation } from "../args.ts";
import { CliError, EXIT, notFoundError, usageError } from "../errors.ts";
import { bold, details, dim, fmtTime, info, isJson, isoTime, out, outJson, plural, table, warn } from "../output.ts";
import type { Ctx } from "../session.ts";
import { ACCEPT_KEY_FLAG, findGroup, findPerson, groupKeysFor, isManagerRole, isRoleGroup, loadGroups, loadMembers, managersOf, noKeyYet, openAdmin, pinOwn, wrapFor } from "./admin-keys.ts";
import { flagStr } from "./common.ts";

const groupJson = (g: GroupInfo) => ({
  id: g.id,
  name: g.name,
  description: g.description,
  builtin: g.builtin,
  scimManaged: !!g.scimManaged,
  members: g.memberIds.length,
  vaultIds: g.vaultIds,
  /** has its own keys, so it can be given access to vaults */
  vaultAccess: !!g.publicKey,
  youHoldKey: !!g.myEncGroupKey,
  createdAt: isoTime(g.createdAt),
});

/** People who should hold the group's key but don't (e.g. promoted or confirmed by someone without it). */
const missingHolders = (g: GroupInfo, members: MemberInfo[]) =>
  !g.publicKey ? [] : members.filter((m) => !!m.publicKey && (m.state === "active" || m.state === "suspended") && !g.keyHolderIds.includes(m.id) && (g.memberIds.includes(m.id) || isManagerRole(m.role)));

const memberJson = (g: GroupInfo, m: MemberInfo) => ({ id: m.id, email: m.email, name: m.name, role: m.role, state: m.state, holdsKey: g.publicKey ? g.keyHolderIds.includes(m.id) : null });

export async function groupListCmd(inv: Invocation) {
  const ctx = await openAdmin(inv);
  const groups = await loadGroups(ctx);
  if (isJson()) return outJson(groups.map(groupJson));
  out(
    table(
      ["ID", "NAME", "MEMBERS", "VAULTS", "KIND"],
      groups.map((g) => [g.id, g.name, String(g.memberIds.length), g.publicKey ? String(g.vaultIds.length) : "—", [g.builtin ? "built-in" : "custom", g.scimManaged ? "SCIM" : ""].filter(Boolean).join(", ")]),
    ),
  );
}

export async function groupGetCmd(inv: Invocation) {
  const ctx = await openAdmin(inv);
  const [groups, members] = await Promise.all([loadGroups(ctx), loadMembers(ctx)]);
  const g = findGroup(groups, inv.args[0]);
  const list = members.filter((m) => g.memberIds.includes(m.id));
  const vaults = g.vaultIds.map((id) => ({ id, name: ctx.vaults.find((v) => v.id === id)?.name ?? null }));
  const missing = missingHolders(g, members);
  const fingerprint = g.publicKey ? await publicKeyFingerprint(g.publicKey) : null;
  if (isJson()) return outJson({ ...groupJson(g), members: list.map((m) => memberJson(g, m)), vaults, fingerprint, missingKey: missing.map((m) => m.email) });
  out(
    details([
      ["ID", g.id],
      ["Name", bold(g.name)],
      ...(g.description ? ([["Description", g.description]] as [string, string][]) : []),
      ["Kind", `${g.builtin ? "built-in" : "custom"}${g.scimManaged ? ", managed by your identity provider" : ""}`],
      ["Members", list.map((m) => m.email).join(", ") || "none"],
      ["Vaults", g.publicKey ? vaults.map((v) => v.name ?? "a vault you can't open").join(", ") || "none" : dim(isRoleGroup(g) ? "none: this group only organizes people" : "can't be given vault access yet (set it up in the web app)")],
      ["Created", fmtTime(g.createdAt)],
      ...(fingerprint ? ([["Key fingerprint", fingerprint]] as [string, string][]) : []),
    ]),
  );
  if (missing.length) warn(`${missing.map((m) => m.email).join(", ")} can't open this group's vaults yet: they don't hold its key.`);
}

/** Refuses people a group can't take: guests (a group could give them more than their one vault). */
function checkJoinable(g: Pick<GroupInfo, "publicKey">, p: MemberInfo) {
  if (p.role === "guest") throw new CliError(`${p.email} is a guest: guests can't be in groups.`, { exit: EXIT.CONFLICT, code: "guest_role" });
  if (!g.publicKey) return;
  // people waiting for confirmation can't get group keys yet
  if (p.state === "invited") throw new CliError(`${p.email} isn't confirmed yet.`, { exit: EXIT.CONFLICT, code: "not_confirmed", hint: `Confirm them first: opw user confirm ${p.email}` });
  if (!p.publicKey) throw noKeyYet(p.email);
}

const flagUsers = (inv: Invocation, members: MemberInfo[], name: string) => [...new Set(((inv.flags[name] as string[] | undefined) ?? []).map((q) => findPerson(members, q)))];

function checkName(name: string): string {
  const n = name.trim();
  if (!n) throw usageError("The group needs a name.");
  if (n.length > 80) throw usageError("Group names can be up to 80 characters.");
  return n;
}

async function checkNameFree(ctx: Ctx, name: string, except?: string) {
  const clash = (await loadGroups(ctx)).find((g) => g.id !== except && g.name.trim().toLowerCase() === name.toLowerCase());
  if (clash) throw new CliError(`There's already a group called "${clash.name}".`, { exit: EXIT.CONFLICT, code: "exists" });
}

export async function groupCreateCmd(inv: Invocation) {
  const name = checkName(inv.args[0]);
  const description = (flagStr(inv, "description") ?? "").slice(0, 500);
  const ctx = await openAdmin(inv);
  await checkNameFree(ctx, name);
  const members = await loadMembers(ctx);
  const chosen = flagUsers(inv, members, "member");

  // as createGroupWithKeys in the web app: the id is picked here (the private key is encrypted with it as associated data)
  const id = newId();
  const kp = await createSharedKeypair(groupAad(id));
  for (const p of chosen) checkJoinable({ publicKey: kp.publicKeyJwk }, p);
  const keys = (await wrapFor(ctx, inv, kp.holderKey, [...managersOf(members), ...chosen])).map((k) => ({ userId: k.userId, encGroupKey: k.wrapped }));
  let g = await ctx.call((api) => api.createGroup({ id, name, description, publicKey: kp.publicKeyJwk, encPrivateKey: kp.encPrivateKey, keys }));
  await pinOwn(ctx, pinSubject.group(id), kp.publicKeyJwk);
  if (chosen.length) g = await ctx.call((api) => api.updateGroup(id, { memberIds: chosen.map((m) => m.id) }));
  if (isJson()) return outJson(groupJson(g));
  info(`Created the group "${g.name}"${chosen.length ? ` with ${plural(chosen.length, "member")}` : ""}.`);
  info(`Give it access to a vault: opw vault group grant <vault> --group ${JSON.stringify(g.name)}`);
  out(g.id);
}

export async function groupRenameCmd(inv: Invocation) {
  return edit(inv, inv.args[1], undefined);
}

export async function groupEditCmd(inv: Invocation) {
  const name = flagStr(inv, "name");
  const description = flagStr(inv, "description");
  if (name === undefined && description === undefined) throw usageError("Nothing to change.", "Use --name or --description.");
  return edit(inv, name, description);
}

async function edit(inv: Invocation, rawName: string | undefined, description: string | undefined) {
  const name = rawName === undefined ? undefined : checkName(rawName);
  const ctx = await openAdmin(inv);
  const g = findGroup(await loadGroups(ctx), inv.args[0]);
  if (name !== undefined && g.builtin) throw new CliError("Built-in groups can't be renamed.", { exit: EXIT.CONFLICT, code: "builtin" });
  if (name !== undefined) await checkNameFree(ctx, name, g.id);
  const after = await ctx.call((api) => api.updateGroup(g.id, { ...(name !== undefined ? { name } : {}), ...(description !== undefined ? { description: description.slice(0, 500) } : {}) }));
  if (isJson()) return outJson(groupJson(after));
  info(name !== undefined && name !== g.name ? `Renamed "${g.name}" to "${after.name}".` : `Updated "${after.name}".`);
}

export async function groupDeleteCmd(inv: Invocation) {
  const ctx = await openAdmin(inv);
  const g = findGroup(await loadGroups(ctx), inv.args[0]);
  if (g.builtin) throw new CliError("Built-in groups can't be deleted.", { exit: EXIT.CONFLICT, code: "builtin" });
  await ctx.call((api) => api.deleteGroup(g.id));
  if (isJson()) return outJson({ deleted: g.id, name: g.name });
  info(`Deleted the group "${g.name}".${g.vaultIds.length ? ` Its members lost the access it gave them to ${plural(g.vaultIds.length, "vault")}.` : ""}`);
}

// ───────────────────────────── members ─────────────────────────────

export async function groupUserListCmd(inv: Invocation) {
  const ctx = await openAdmin(inv);
  const [groups, members] = await Promise.all([loadGroups(ctx), loadMembers(ctx)]);
  const g = findGroup(groups, inv.args[0]);
  const list = members.filter((m) => g.memberIds.includes(m.id));
  if (isJson()) return outJson(list.map((m) => memberJson(g, m)));
  if (!list.length) return info(`Nobody is in "${g.name}".`);
  out(table(["USER ID", "NAME", "EMAIL", "ROLE", "STATE", "KEY"], list.map((m) => [m.id, m.name, m.email, m.role, m.state, !g.publicKey ? "—" : g.keyHolderIds.includes(m.id) ? "yes" : "missing"])));
}

export async function groupUserAddCmd(inv: Invocation) {
  if (!(inv.flags.user as string[] | undefined)?.length) throw usageError("--user is required (an email address or user id).");
  const ctx = await openAdmin(inv);
  const [groups, members] = await Promise.all([loadGroups(ctx), loadMembers(ctx)]);
  const g = findGroup(groups, inv.args[0]);
  const users = flagUsers(inv, members, "user");
  const added = users.filter((m) => !g.memberIds.includes(m.id));
  if (g.builtin && added.length) throw new CliError("Built-in groups are managed automatically from each person's role.", { exit: EXIT.CONFLICT, code: "builtin" });
  for (const p of added) checkJoinable(g, p);
  // new members who don't hold the key, and members named again who are missing it (e.g. in Team Members)
  const needKey = !g.publicKey ? [] : users.filter((m) => !g.keyHolderIds.includes(m.id));
  for (const p of needKey) checkJoinable(g, p);
  const keys = needKey.length ? await groupKeysFor(ctx, inv, g, needKey) : undefined;
  const after =
    added.length || keys ? await ctx.call((api) => api.updateGroup(g.id, { ...(added.length ? { memberIds: [...g.memberIds, ...added.map((m) => m.id)] } : {}), ...(keys ? { keys } : {}) })) : g;
  if (isJson()) return outJson({ group: g.id, added: added.map((m) => m.id), keysShared: needKey.map((m) => m.id), members: after.memberIds.length });
  if (added.length) info(`Added ${added.map((m) => m.email).join(", ")} to "${g.name}".`);
  const healed = needKey.filter((m) => !added.includes(m));
  if (healed.length) info(`Gave ${healed.map((m) => m.email).join(", ")} the key of "${g.name}".`);
  if (!added.length && !healed.length) info(`Already in "${g.name}".`);
}

export async function groupUserRemoveCmd(inv: Invocation) {
  if (!(inv.flags.user as string[] | undefined)?.length) throw usageError("--user is required (an email address or user id).");
  const ctx = await openAdmin(inv);
  const [groups, members] = await Promise.all([loadGroups(ctx), loadMembers(ctx)]);
  const g = findGroup(groups, inv.args[0]);
  if (g.builtin) throw new CliError("Built-in groups are managed automatically from each person's role.", { exit: EXIT.CONFLICT, code: "builtin" });
  const users = flagUsers(inv, members, "user");
  const outsider = users.find((m) => !g.memberIds.includes(m.id));
  if (outsider) throw notFoundError(`${outsider.email} isn't in "${g.name}".`);
  const gone = new Set(users.map((m) => m.id));
  // the server drops their copy of the group key (owners and administrators keep theirs)
  const after = await ctx.call((api) => api.updateGroup(g.id, { memberIds: g.memberIds.filter((id) => !gone.has(id)) }));
  if (isJson()) return outJson({ group: g.id, removed: [...gone], members: after.memberIds.length });
  info(`Removed ${users.map((m) => m.email).join(", ")} from "${g.name}".`);
}

// ───────────────────────────── command tree ─────────────────────────────

const GROUP = { name: "group", required: true, description: "Name or id" };
const USER_FLAG = { name: "user", type: "string" as const, repeatable: true, value: "email", description: "Email address or user id (repeatable)" };

export const GROUP_COMMAND: CommandSpec = {
  name: "group",
  summary: "Manage groups (owners and administrators)",
  description:
    "The Groups page of the admin console. Needs an owner or administrator (service accounts can't). A group has its own encryption keys, made on this computer and wrapped to its members and every owner and administrator. Give a group access to vaults with \"opw vault group grant\".",
  commands: [
    { name: "list", aliases: ["ls"], summary: "List groups", run: groupListCmd },
    { name: "get", summary: "Show a group: members, vaults, key fingerprint", args: [GROUP], run: groupGetCmd },
    {
      name: "create",
      summary: "Create a group (its keys are made on this computer)",
      args: [{ name: "name", required: true }],
      flags: [
        { name: "description", type: "string", value: "text", description: "Description" },
        { name: "member", type: "string", repeatable: true, value: "email", description: "Add this person (repeatable)" },
        ACCEPT_KEY_FLAG,
      ],
      examples: ['opw group create Engineering --member alice@example.com --member bob@example.com'],
      run: groupCreateCmd,
    },
    { name: "rename", summary: "Rename a group", args: [GROUP, { name: "new-name", required: true }], run: groupRenameCmd },
    {
      name: "edit",
      summary: "Change a group's name or description",
      args: [GROUP],
      flags: [
        { name: "name", type: "string", value: "name", description: "New name" },
        { name: "description", type: "string", value: "text", description: "Description" },
      ],
      run: groupEditCmd,
    },
    { name: "delete", aliases: ["rm"], summary: "Delete a group (its members keep their accounts)", args: [GROUP], run: groupDeleteCmd },
    {
      name: "user",
      summary: "Who is in a group",
      commands: [
        { name: "list", aliases: ["ls"], summary: "List members", args: [GROUP], run: groupUserListCmd },
        { name: "add", summary: "Add people (the group key is wrapped to them)", args: [GROUP], flags: [USER_FLAG, ACCEPT_KEY_FLAG], run: groupUserAddCmd },
        { name: "remove", aliases: ["rm"], summary: "Remove people", args: [GROUP], flags: [USER_FLAG], run: groupUserRemoveCmd },
      ],
    },
  ],
};
