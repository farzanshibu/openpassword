/**
 * What `opw user` and `opw group` share: opening an administrator's account, finding people and groups, and the key
 * handling of the admin console (apps/web/src/components/admin/keys.ts). Keys are wrapped here, on this computer, only
 * after the recipient's public key was checked against the CLI's pins (keytrust.ts). Keep it in step with the web app.
 */
import {
  RECOVERY_AAD,
  openSharedPrivateKey,
  pinSubject,
  unwrapVaultKey,
  wrapVaultKey,
  type GroupInfo,
  type MemberInfo,
  type PublicKeyJwk,
  type RecoveryKeys,
  type UserRole,
} from "@openpassword/core";
import type { FlagSpec, Invocation } from "../args.ts";
import { CliError, EXIT, notFoundError, usageError } from "../errors.ts";
import { keyTrustFor, trustedKey } from "../keytrust.ts";
import { warn } from "../output.ts";
import { serviceToken, type Ctx } from "../session.ts";
import { openCtx } from "./common.ts";

export const ROLES: UserRole[] = ["owner", "admin", "member", "guest"];

export const isManagerRole = (role: string | undefined) => role === "owner" || role === "admin";
/** The built-in group everyone belongs to; with keys, it's how everyone gets the Shared vault. */
export const isTeamGroup = (g: Pick<GroupInfo, "builtin" | "name">) => g.builtin && g.name === "Team Members";
/** The Owners and Administrators groups only organize people; they never get keys or vault access. */
export const isRoleGroup = (g: Pick<GroupInfo, "builtin" | "name">) => g.builtin && (g.name === "Owners" || g.name === "Administrators");
/** Owners and administrators: they hold every group key and the account recovery key. */
export const managersOf = (members: MemberInfo[]) => members.filter((m) => isManagerRole(m.role) && !!m.publicKey);

export const ACCEPT_KEY_FLAG: FlagSpec = { name: "accept-changed-key", type: "boolean", description: "Share even though the recipient's public key changed since it was last seen (compare the fingerprint first)" };

const serviceRefusal = () =>
  new CliError("Service accounts can't manage people or groups: only owners and administrators can.", {
    exit: EXIT.CONFLICT,
    code: "forbidden",
    hint: "Unset OPENPASSWORD_SERVICE_ACCOUNT_TOKEN and sign in as an owner or administrator (opw signin), or pick that account with --account.",
  });

/**
 * The signed-in administrator's account, online. Whether they are one is the server's decision (a role can change while
 * a session lasts), so a member gets its "Administrator access required" from the first request.
 */
export async function openAdmin(inv: Invocation): Promise<Ctx> {
  // before signing the token in: it would be refused anyway
  if (serviceToken() && !inv.flags.account) throw serviceRefusal();
  const ctx = await openCtx(inv);
  if (ctx.kind === "service") throw serviceRefusal();
  ctx.requireOnline();
  return ctx;
}

export const loadMembers = (ctx: Ctx) => ctx.call((api) => api.adminMembers());
export const loadGroups = (ctx: Ctx) => ctx.call((api) => api.groups());

const listing = <T extends { id: string }>(list: T[], label: (x: T) => string) => list.map((x) => `${x.id}  ${label(x)}`).join("\n  ");

/** By id, email address, then (unique) name. */
export function findPerson(members: MemberInfo[], q: string): MemberInfo {
  const needle = q.trim().toLowerCase();
  const exact = members.find((m) => m.id === q.trim() || m.email.toLowerCase() === needle);
  if (exact) return exact;
  const named = members.filter((m) => m.name.trim().toLowerCase() === needle);
  if (named.length === 1) return named[0];
  if (named.length > 1) throw new CliError(`More than one person is called "${q}":\n  ${listing(named, (m) => m.email)}`, { exit: EXIT.NOT_FOUND, code: "ambiguous", hint: "Use the email address." });
  throw notFoundError(`No one in this account matches "${q}".`, 'See "opw user list" (someone invited who hasn\'t signed up yet is in "opw user invitation list").');
}

export function findGroup(groups: GroupInfo[], q: string): GroupInfo {
  const needle = q.trim().toLowerCase();
  const byId = groups.find((g) => g.id === q.trim());
  if (byId) return byId;
  const named = groups.filter((g) => g.name.trim().toLowerCase() === needle);
  if (named.length === 1) return named[0];
  if (named.length > 1) throw new CliError(`More than one group is called "${q}":\n  ${listing(named, (g) => g.name)}`, { exit: EXIT.NOT_FOUND, code: "ambiguous", hint: "Use the group id." });
  throw notFoundError(`No group "${q}".`, `Groups: ${groups.map((g) => g.name).join(", ") || "none"}`);
}

export const noKeyYet = (who: string) => usageError(`${who} hasn't finished setting up their account yet.`);

// ───────────────────────────── keys ─────────────────────────────

/** The public key to wrap to for a person, checked against what this computer remembers. */
export async function personKey(ctx: Ctx, inv: Invocation, p: { id: string; email: string; publicKey: PublicKeyJwk | null }): Promise<CryptoKey> {
  if (p.id === ctx.user.id) return ctx.keys.publicKey;
  if (!p.publicKey) throw noKeyYet(p.email);
  return trustedKey(ctx, inv, pinSubject.user(p.id), p.email, p.publicKey);
}

/** Keys made on this computer are ours: remember them as verified. */
export const pinOwn = (ctx: Ctx, subject: string, publicKey: PublicKeyJwk) => keyTrustFor(ctx.user.id, ctx.keys).set(subject, publicKey, true);

/** Wraps a group or recovery "holder" key to each person (people without keys are skipped), and always to me. */
export async function wrapFor(ctx: Ctx, inv: Invocation, key: CryptoKey, people: MemberInfo[]): Promise<{ userId: string; wrapped: string }[]> {
  const out: { userId: string; wrapped: string }[] = [];
  const seen = new Set<string>();
  for (const p of people) {
    if (seen.has(p.id) || (p.id !== ctx.user.id && !p.publicKey)) continue;
    seen.add(p.id);
    out.push({ userId: p.id, wrapped: await wrapVaultKey(key, await personKey(ctx, inv, p)) });
  }
  if (!seen.has(ctx.user.id)) out.push({ userId: ctx.user.id, wrapped: await wrapVaultKey(key, ctx.keys.publicKey) });
  return out;
}

/** The group's key, if I hold it. */
export async function myGroupKey(ctx: Ctx, g: Pick<GroupInfo, "myEncGroupKey">): Promise<CryptoKey | null> {
  if (!g.myEncGroupKey) return null;
  try {
    return await unwrapVaultKey(g.myEncGroupKey, ctx.keys.privateKey);
  } catch {
    return null;
  }
}

export async function requireGroupKey(ctx: Ctx, g: GroupInfo): Promise<CryptoKey> {
  const key = await myGroupKey(ctx, g);
  if (!key) throw new CliError(`You don't hold the key for ${g.name}, so you can't give anyone access to it. Ask another owner or administrator.`, { exit: EXIT.CONFLICT, code: "forbidden" });
  return key;
}

/** Wraps a group's key for people who should have it, as `keys` for updateGroup. */
export async function groupKeysFor(ctx: Ctx, inv: Invocation, g: GroupInfo, people: MemberInfo[]) {
  const key = await requireGroupKey(ctx, g);
  return (await wrapFor(ctx, inv, key, people)).filter((k) => people.some((p) => p.id === k.userId)).map((k) => ({ userId: k.userId, encGroupKey: k.wrapped }));
}

async function shareRecoveryKey(ctx: Ctx, inv: Invocation, person: MemberInfo, rk: RecoveryKeys) {
  const holderKey = await unwrapVaultKey(rk.myEncKey!, ctx.keys.privateKey);
  // the same check the web app makes: the holder key has to open the recovery private key
  await openSharedPrivateKey(holderKey, rk.encPrivateKey!, RECOVERY_AAD);
  const keys = (await wrapFor(ctx, inv, holderKey, [person])).filter((k) => k.userId === person.id).map((k) => ({ userId: k.userId, encKey: k.wrapped }));
  await ctx.call((api) => api.putRecoveryKeys({ keys }));
}

export interface ManagerKeys {
  recovery: boolean;
  groups: number;
  /** keys I don't hold, so couldn't pass on */
  skipped: string[];
}

/**
 * For an owner or administrator: wrap the recovery key and every group key I hold for them, so they can confirm and
 * recover people too. Keys they already hold are left alone.
 */
export async function shareManagerKeys(ctx: Ctx, inv: Invocation, person: MemberInfo): Promise<ManagerKeys> {
  const out: ManagerKeys = { recovery: false, groups: 0, skipped: [] };
  if (!person.publicKey) return out;
  const [rk, groups] = await Promise.all([ctx.call((api) => api.recoveryKeys()), loadGroups(ctx)]);
  if (rk.publicKey && !rk.holderIds.includes(person.id)) {
    if (rk.myEncKey) {
      await shareRecoveryKey(ctx, inv, person, rk);
      out.recovery = true;
    } else out.skipped.push("the account recovery key");
  }
  for (const g of groups) {
    if (!g.publicKey || g.keyHolderIds.includes(person.id)) continue;
    const key = await myGroupKey(ctx, g);
    if (!key) {
      out.skipped.push(g.name);
      continue;
    }
    const encGroupKey = await wrapVaultKey(key, await personKey(ctx, inv, person));
    await ctx.call((api) => api.updateGroup(g.id, { keys: [{ userId: person.id, encGroupKey }] }));
    out.groups++;
  }
  return out;
}

export function warnSkipped(name: string, skipped: string[]) {
  if (skipped.length) warn(`${name} didn't get ${skipped.join(", ")}, because you don't hold ${skipped.length === 1 ? "it" : "them"}. Someone who does can share from the web app (Dashboard or Groups).`);
}
