/** vault list|get|create|edit|delete, vault user list|grant|revoke, vault group list|grant|revoke */
import { encryptJSON, isTemplate, newVaultRecord, vaultAad, wrapVaultKey, type VaultAttrs, type VaultIcon, type VaultPermission } from "@openpassword/core";
import type { Invocation } from "../args.ts";
import { notFoundError, usageError } from "../errors.ts";
import { findVault } from "../lookup.ts";
import { bold, details, dim, fmtTime, info, isJson, out, outJson, table } from "../output.ts";
import { vaultJson } from "../render.ts";
import type { Ctx } from "../session.ts";
import { flagBool, flagStr, openCtx } from "./common.ts";
import { pinSubject, publicKeyFingerprint } from "@openpassword/core";
import { trustedKey, trustedRecoveryKey } from "../keytrust.ts";

export const VAULT_ICONS: VaultIcon[] = ["vault", "personal", "briefcase", "home", "heart", "star", "code", "cloud", "shield", "wallet", "plane", "gamepad", "graduation", "music", "camera", "leaf"];
export const PERMISSIONS: VaultPermission[] = ["view", "edit", "manage"];
const RANK: Record<VaultPermission, number> = { view: 0, edit: 1, manage: 2 };

const itemCount = (ctx: Ctx, id: string) => Object.values(ctx.items).filter((i) => i.vaultId === id && !i.trashedAt && !isTemplate(i)).length;

function checkColor(c: string | undefined) {
  if (c !== undefined && !/^#[0-9a-fA-F]{6}$/.test(c)) throw usageError(`Invalid color "${c}"`, "Use a hex color like #4f7cff.");
}
function checkIcon(i: string | undefined): VaultIcon | undefined {
  if (i === undefined) return undefined;
  if (!VAULT_ICONS.includes(i as VaultIcon)) throw usageError(`Unknown icon "${i}"`, `Icons: ${VAULT_ICONS.join(", ")}`);
  return i as VaultIcon;
}

export async function vaultListCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const min = flagStr(inv, "permission") as VaultPermission | undefined;
  const vaults = ctx.vaults.filter((v) => !min || RANK[v.permission] >= RANK[min]);
  if (isJson()) return outJson(vaults.map((v) => vaultJson(v, itemCount(ctx, v.id))));
  if (!vaults.length) return info("No vaults.");
  out(table(["ID", "NAME", "TYPE", "PERMISSION", "ITEMS"], vaults.map((v) => [v.id, v.name, v.type, v.permission, String(itemCount(ctx, v.id))])));
}

export async function vaultGetCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const v = findVault(ctx, inv.args[0]);
  if (isJson()) return outJson(vaultJson(v, itemCount(ctx, v.id)));
  out(
    details([
      ["ID", v.id],
      ["Name", bold(v.name)],
      ...(v.description ? ([["Description", v.description]] as [string, string][]) : []),
      ["Type", v.type],
      ["Permission", v.permission],
      ["Items", String(itemCount(ctx, v.id))],
      ["People", String(v.memberCount)],
      ["Icon", `${v.icon} ${dim(v.color)}`],
      ["Travel safe", v.travelSafe ? "yes" : "no"],
      ["Created", fmtTime(v.createdAt)],
      ["Updated", fmtTime(v.updatedAt)],
    ]),
  );
}

export async function vaultCreateCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const name = inv.args[0].trim();
  if (!name) throw usageError("The vault needs a name.");
  const color = flagStr(inv, "color") ?? "#4f7cff";
  checkColor(color);
  const attrs: VaultAttrs = { name, description: flagStr(inv, "description") ?? "", icon: checkIcon(flagStr(inv, "icon")) ?? "vault", color };
  ctx.requireOnline();
  const rp = await trustedRecoveryKey(ctx, inv);
  const { key, record } = await newVaultRecord(attrs, "shared", ctx.keys.publicKey, rp);
  await ctx.call((api) => api.createVault(record));
  ctx.ring.vaultKeys.set(record.id, key);
  await ctx.sync(false);
  await ctx.decrypt();
  const v = ctx.vaults.find((x) => x.id === record.id);
  if (!v) throw notFoundError("The vault was created, but it didn't show up after syncing.");
  if (isJson()) return outJson(vaultJson(v, 0));
  info(`Created vault "${v.name}" (${v.id}).`);
  out(v.id);
}

export async function vaultEditCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const v = findVault(ctx, inv.args[0]);
  const name = flagStr(inv, "name");
  const description = flagStr(inv, "description");
  const icon = checkIcon(flagStr(inv, "icon"));
  const color = flagStr(inv, "color");
  checkColor(color);
  const travelSafe = flagBool(inv, "travel-safe");
  if (name === undefined && description === undefined && icon === undefined && color === undefined && travelSafe === undefined) {
    throw usageError("Nothing to change.", "Use --name, --description, --icon, --color or --[no-]travel-safe.");
  }
  if (name !== undefined && !name.trim()) throw usageError("The vault name can't be empty.");
  const attrs: VaultAttrs = { name: name?.trim() ?? v.name, description: description ?? v.description, icon: icon ?? v.icon, color: color ?? v.color };
  const changedAttrs = name !== undefined || description !== undefined || icon !== undefined || color !== undefined;
  const enc = changedAttrs ? await encryptJSON(ctx.vaultKey(v.id), attrs, vaultAad(v.id)) : undefined;
  await ctx.call((api) => api.updateVault(v.id, { ...(enc ? { encAttrs: enc } : {}), ...(travelSafe !== undefined ? { travelSafe } : {}) }));
  await ctx.sync(false);
  await ctx.decrypt();
  const after = ctx.vaults.find((x) => x.id === v.id) ?? v;
  if (isJson()) return outJson(vaultJson(after, itemCount(ctx, v.id)));
  info(`Updated vault "${after.name}".`);
}

export async function vaultDeleteCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const v = findVault(ctx, inv.args[0]);
  if (v.type === "personal") throw usageError("Your Personal vault can't be deleted.");
  await ctx.call((api) => api.deleteVault(v.id));
  await ctx.sync(true);
  if (isJson()) return outJson({ deleted: v.id, name: v.name });
  info(`Deleted vault "${v.name}" and its items.`);
}

// ───────────────────────────── access ─────────────────────────────

export async function vaultUserListCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const v = findVault(ctx, inv.args[0]);
  const list = await ctx.call((api) => api.vaultAccess(v.id));
  if (isJson()) return outJson(list.map((e) => ({ userId: e.userId, name: e.name, email: e.email, permission: e.permission })));
  out(table(["USER ID", "NAME", "EMAIL", "PERMISSION"], list.map((e) => [e.userId, e.name, e.email, e.permission])));
}

export async function vaultUserGrantCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const v = findVault(ctx, inv.args[0]);
  const who = (flagStr(inv, "user") ?? "").trim().toLowerCase();
  if (!who) throw usageError("--user is required (an email address or user id).");
  const permission = (flagStr(inv, "permission") ?? "view") as VaultPermission;
  const members = await ctx.call((api) => api.members());
  const m = members.find((x) => x.email === who || x.id === who);
  if (!m) throw notFoundError(`No one in this account with the email address or id "${who}".`);
  if (!m.publicKey) throw usageError(`${m.email} hasn't finished setting up their account yet.`);
  const encVaultKey = await wrapVaultKey(ctx.vaultKey(v.id), await trustedKey(ctx, inv, pinSubject.user(m.id), m.email, m.publicKey));
  await ctx.call((api) => api.grantVault(v.id, { userId: m.id, encVaultKey, permission }));
  if (isJson()) return outJson({ vault: v.id, userId: m.id, email: m.email, permission });
  info(`${m.email} can now ${permission === "view" ? "view" : permission === "edit" ? "view and edit" : "manage"} "${v.name}".`);
  info(`Their key fingerprint: ${await publicKeyFingerprint(m.publicKey)}`);
}

export async function vaultUserRevokeCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const v = findVault(ctx, inv.args[0]);
  const who = (flagStr(inv, "user") ?? "").trim().toLowerCase();
  if (!who) throw usageError("--user is required (an email address or user id).");
  const access = await ctx.call((api) => api.vaultAccess(v.id));
  const e = access.find((x) => x.email === who || x.userId === who);
  if (!e) throw notFoundError(`${who} doesn't have direct access to "${v.name}".`);
  await ctx.call((api) => api.revokeVault(v.id, e.userId));
  if (isJson()) return outJson({ vault: v.id, revoked: e.userId });
  info(`Removed ${e.email}'s access to "${v.name}".`);
}

export async function vaultGroupListCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const v = findVault(ctx, inv.args[0]);
  const list = await ctx.call((api) => api.vaultGroupAccess(v.id));
  if (isJson()) return outJson(list);
  out(table(["GROUP ID", "NAME", "PERMISSION", "MEMBERS"], list.map((g) => [g.groupId, g.name, g.permission, String(g.memberCount)])));
}

export async function vaultGroupGrantCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const v = findVault(ctx, inv.args[0]);
  const q = (flagStr(inv, "group") ?? "").trim();
  if (!q) throw usageError("--group is required (a group name or id).");
  const permission = (flagStr(inv, "permission") ?? "view") as VaultPermission;
  const groups = await ctx.call((api) => api.shareableGroups());
  const g = groups.find((x) => x.id === q) ?? groups.find((x) => x.name.toLowerCase() === q.toLowerCase());
  if (!g) throw notFoundError(`No group "${q}" that can be given vault access.`);
  const encVaultKey = await wrapVaultKey(ctx.vaultKey(v.id), await trustedKey(ctx, inv, pinSubject.group(g.id), `the ${g.name} group`, g.publicKey));
  await ctx.call((api) => api.grantVaultGroup(v.id, { groupId: g.id, encVaultKey, permission }));
  if (isJson()) return outJson({ vault: v.id, groupId: g.id, name: g.name, permission });
  info(`The group "${g.name}" can now ${permission} "${v.name}".`);
}

export async function vaultGroupRevokeCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const v = findVault(ctx, inv.args[0]);
  const q = (flagStr(inv, "group") ?? "").trim();
  if (!q) throw usageError("--group is required (a group name or id).");
  const list = await ctx.call((api) => api.vaultGroupAccess(v.id));
  const g = list.find((x) => x.groupId === q) ?? list.find((x) => x.name.toLowerCase() === q.toLowerCase());
  if (!g) throw notFoundError(`The group "${q}" doesn't have access to "${v.name}".`);
  await ctx.call((api) => api.revokeVaultGroup(v.id, g.groupId));
  if (isJson()) return outJson({ vault: v.id, revoked: g.groupId });
  info(`Removed the group "${g.name}"'s access to "${v.name}".`);
}
