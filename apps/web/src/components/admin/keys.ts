/**
 * End-to-end key handling for the admin console: group keys, account recovery and SSO device approval.
 *
 * Everything here runs in the administrator's browser. It only imports `@openpassword/core` (no app state), so
 * the same code can be exercised from Node in smoke tests. The UI passes a `KeyContext` built from the
 * unlocked vault (see `keyContext()` in ./data).
 */
import {
  RECOVERY_AAD,
  createSharedKeypair,
  groupAad,
  importPublicKey,
  newId,
  openSharedPrivateKey,
  pinSubject,
  unwrapRaw,
  unwrapVaultKey,
  wrapVaultKey,
} from "@openpassword/core";
import { presetMask } from "@openpassword/core";
import type { ApiClient, GroupInfo, MemberInfo, PublicKeyJwk, RecoveryKeys, UnlockedKeyset, UserInfo, UserRole, UserState, VaultPermission } from "@openpassword/core";
import { keyTrust, trustedPublicKey } from "@/lib/key-trust";
import { t } from "@openpassword/core";

export interface KeyContext {
  api: ApiClient;
  me: { id: string; accountId: string };
  /** the signed-in administrator's unlocked keys */
  keys: UnlockedKeyset;
  /** vault keys this administrator can already open (the vault store's key ring) */
  vaultKeys?: Map<string, CryptoKey>;
}

type Person = Pick<MemberInfo, "id" | "publicKey"> & { name?: string; role?: UserRole; state?: UserState };

export const isManagerRole = (role: UserRole | string | undefined) => role === "owner" || role === "admin";

/** The built-in group everyone belongs to; with keys, it's how everyone gets the Shared vault. */
export const isTeamGroup = (g: Pick<GroupInfo, "builtin" | "name">) => g.builtin && g.name === "Team Members";

/** Owners/Administrators built-in groups only organize people; they never get keys or vault access. */
export const isRoleGroup = (g: Pick<GroupInfo, "builtin" | "name">) => g.builtin && (g.name === "Owners" || g.name === "Administrators");

/** People whose current keys should hold group and recovery keys now (pending people get them when confirmed). */
export const holdsKeysNow = (p: Pick<MemberInfo, "state">) => p.state === "active" || p.state === "suspended";

/** Owners and administrators: they hold every group key and the account recovery key. */
export const managersOf = (members: MemberInfo[]) => members.filter((m) => isManagerRole(m.role) && !!m.publicKey);

function uniquePeople<T extends { id: string }>(list: T[]): T[] {
  const seen = new Set<string>();
  return list.filter((p) => (seen.has(p.id) ? false : (seen.add(p.id), true)));
}

/** Someone's public key, after checking it against what this browser remembers (lib/key-trust.ts). */
const publicKeyOf = (ctx: KeyContext, person: { id: string; name?: string }, jwk: PublicKeyJwk) =>
  trustedPublicKey({ userId: ctx.me.id, keys: ctx.keys }, pinSubject.user(person.id), person.name ?? t("This person"), jwk);

/** Keys made on this device are ours: remember them as verified. */
const pinOwn = (ctx: KeyContext, subject: string, jwk: PublicKeyJwk) => keyTrust({ userId: ctx.me.id, keys: ctx.keys }).set(subject, jwk, true);

/** Wrap an AES key (group or recovery "holder" key) to each person's public key. People without keys are skipped. */
async function wrapFor(ctx: KeyContext, key: CryptoKey, people: Person[]): Promise<{ userId: string; wrapped: string }[]> {
  const out: { userId: string; wrapped: string }[] = [];
  for (const p of uniquePeople(people)) {
    if (p.id === ctx.me.id) out.push({ userId: p.id, wrapped: await wrapVaultKey(key, ctx.keys.publicKey) });
    else if (p.publicKey) out.push({ userId: p.id, wrapped: await wrapVaultKey(key, await publicKeyOf(ctx, p, p.publicKey)) });
  }
  if (!out.some((k) => k.userId === ctx.me.id)) out.push({ userId: ctx.me.id, wrapped: await wrapVaultKey(key, ctx.keys.publicKey) });
  return out;
}

const noKeyYet = (name?: string) => new Error(t("{name} hasn't finished setting up their account yet.", { name: name ?? t("This person") }));

// ───────────────────────────── groups ─────────────────────────────

/** The group's AES key, if this administrator holds it. */
export async function myGroupKey(ctx: KeyContext, g: Pick<GroupInfo, "myEncGroupKey">): Promise<CryptoKey | null> {
  if (!g.myEncGroupKey) return null;
  try {
    return await unwrapVaultKey(g.myEncGroupKey, ctx.keys.privateKey);
  } catch {
    return null;
  }
}

async function requireGroupKey(ctx: KeyContext, g: GroupInfo): Promise<CryptoKey> {
  const key = await myGroupKey(ctx, g);
  if (!key) throw new Error(t("You don't hold the key for {name}, so you can't give anyone access to it. Ask another owner or administrator.", { name: g.name }));
  return key;
}

/**
 * Create a group that can be given vault access. The browser picks the id (the private key is encrypted
 * with the id as associated data) and wraps the group key to me, every owner/admin and the chosen members.
 */
export async function createGroupWithKeys(ctx: KeyContext, input: { name: string; description: string; memberIds: string[] }, members: MemberInfo[]): Promise<GroupInfo> {
  const id = newId();
  const kp = await createSharedKeypair(groupAad(id));
  const chosen = members.filter((m) => input.memberIds.includes(m.id));
  const missing = chosen.find((m) => !m.publicKey);
  if (missing) throw noKeyYet(missing.name);
  const keys = (await wrapFor(ctx, kp.holderKey, [...managersOf(members), ...chosen])).map((k) => ({ userId: k.userId, encGroupKey: k.wrapped }));
  const g = await ctx.api.createGroup({ id, name: input.name, description: input.description, publicKey: kp.publicKeyJwk, encPrivateKey: kp.encPrivateKey, keys });
  await pinOwn(ctx, pinSubject.group(id), kp.publicKeyJwk);
  return input.memberIds.length ? ctx.api.updateGroup(id, { memberIds: input.memberIds }) : g;
}

/** Give an existing group (e.g. the built-in Team Members group) its keys, wrapped to its members and every owner/admin. */
export async function setUpGroupKeys(ctx: KeyContext, g: GroupInfo, members: MemberInfo[]): Promise<GroupInfo> {
  if (g.publicKey) throw new Error(t("{name} can already be given access to vaults.", { name: g.name }));
  if (isRoleGroup(g)) throw new Error(t("{name} is only used to organize people. Give vault access to Team Members or a custom group instead.", { name: g.name }));
  const kp = await createSharedKeypair(groupAad(g.id));
  // People waiting for confirmation get the key when they're confirmed.
  const inGroup = members.filter((m) => g.memberIds.includes(m.id) && m.state !== "invited");
  const holders = [...managersOf(members).filter((m) => m.state !== "invited"), ...inGroup];
  const keys = (await wrapFor(ctx, kp.holderKey, holders)).map((k) => ({ userId: k.userId, encGroupKey: k.wrapped }));
  const group = await ctx.api.initGroupKeys(g.id, { publicKey: kp.publicKeyJwk, encPrivateKey: kp.encPrivateKey, keys });
  await pinOwn(ctx, pinSubject.group(g.id), kp.publicKeyJwk);
  return group;
}

/** Change a custom group's members; people who don't hold the group key yet get it wrapped to them. */
export async function saveGroupMembers(ctx: KeyContext, g: GroupInfo, memberIds: string[], members: MemberInfo[]): Promise<GroupInfo> {
  const added = members.filter((m) => memberIds.includes(m.id) && !g.keyHolderIds.includes(m.id));
  let keys: { userId: string; encGroupKey: string }[] | undefined;
  if (g.publicKey && added.length) {
    const missing = added.find((m) => !m.publicKey);
    if (missing) throw noKeyYet(missing.name);
    const key = await requireGroupKey(ctx, g);
    keys = (await wrapFor(ctx, key, added)).filter((k) => k.userId !== ctx.me.id || added.some((m) => m.id === ctx.me.id)).map((k) => ({ userId: k.userId, encGroupKey: k.wrapped }));
  }
  return ctx.api.updateGroup(g.id, { memberIds, ...(keys ? { keys } : {}) });
}

/** People who should hold a group's key but don't (e.g. confirmed by someone without it, or promoted). */
export function missingGroupHolders(g: GroupInfo, members: MemberInfo[]): MemberInfo[] {
  if (!g.publicKey) return [];
  return members.filter(
    (m) => !!m.publicKey && holdsKeysNow(m) && !g.keyHolderIds.includes(m.id) && (g.memberIds.includes(m.id) || isManagerRole(m.role)),
  );
}

/** Wrap a group's key for people who should have it. */
export async function shareGroupKey(ctx: KeyContext, g: GroupInfo, people: Person[]): Promise<GroupInfo> {
  const key = await requireGroupKey(ctx, g);
  const keys = (await wrapFor(ctx, key, people)).filter((k) => people.some((p) => p.id === k.userId)).map((k) => ({ userId: k.userId, encGroupKey: k.wrapped }));
  return ctx.api.updateGroup(g.id, { keys });
}

// ───────────────────────────── account recovery ─────────────────────────────

export interface OpenRecovery {
  /** AES key that encrypts the recovery private key (wrapped to each holder) */
  holderKey: CryptoKey;
  privateKey: CryptoKey;
  keys: RecoveryKeys;
}

/** Unwrap the account recovery key with my private key. */
export async function openRecovery(ctx: KeyContext, rk?: RecoveryKeys): Promise<OpenRecovery> {
  const keys = rk ?? (await ctx.api.recoveryKeys());
  if (!keys.publicKey || !keys.encPrivateKey) throw new Error(t("Account recovery isn't set up yet. Set it up on the admin console's Dashboard."));
  if (!keys.myEncKey) throw new Error(t("You don't hold the account recovery key yet. Ask an owner or administrator who does to share it with you from the Dashboard."));
  const holderKey = await unwrapVaultKey(keys.myEncKey, ctx.keys.privateKey);
  const privateKey = await openSharedPrivateKey(holderKey, keys.encPrivateKey, RECOVERY_AAD);
  return { holderKey, privateKey, keys };
}

/** Create the account recovery keypair and wrap its key to me and every owner/admin. */
export async function setUpRecovery(ctx: KeyContext, members: MemberInfo[]): Promise<RecoveryKeys> {
  const kp = await createSharedKeypair(RECOVERY_AAD);
  const holders = managersOf(members).filter((m) => m.state !== "invited");
  const keys = (await wrapFor(ctx, kp.holderKey, holders)).map((k) => ({ userId: k.userId, encKey: k.wrapped }));
  const state = await ctx.api.putRecoveryKeys({ publicKey: kp.publicKeyJwk, encPrivateKey: kp.encPrivateKey, keys });
  await pinOwn(ctx, pinSubject.recovery(ctx.me.accountId), kp.publicKeyJwk);
  return state;
}

/** Owners/admins who should hold the recovery key but don't. */
export function missingRecoveryHolders(rk: RecoveryKeys, members: MemberInfo[]): MemberInfo[] {
  if (!rk.publicKey) return [];
  return managersOf(members).filter((m) => holdsKeysNow(m) && !rk.holderIds.includes(m.id));
}

export async function shareRecoveryKey(ctx: KeyContext, people: Person[], rk?: RecoveryKeys): Promise<RecoveryKeys> {
  const { holderKey } = await openRecovery(ctx, rk);
  const keys = (await wrapFor(ctx, holderKey, people)).filter((k) => people.some((p) => p.id === k.userId)).map((k) => ({ userId: k.userId, encKey: k.wrapped }));
  return ctx.api.putRecoveryKeys({ keys });
}

/**
 * After someone becomes an owner or administrator: wrap the recovery key and every group key I hold
 * for them, so they can confirm and recover people too.
 */
export async function shareManagerKeys(ctx: KeyContext, person: Person): Promise<{ recovery: boolean; groups: number; skipped: string[] }> {
  const out = { recovery: false, groups: 0, skipped: [] as string[] };
  if (!person.publicKey) return out;
  const [rk, groups] = await Promise.all([ctx.api.recoveryKeys(), ctx.api.groups()]);
  if (rk.publicKey && !rk.holderIds.includes(person.id)) {
    if (rk.myEncKey) {
      await shareRecoveryKey(ctx, [person], rk);
      out.recovery = true;
    } else out.skipped.push(t("the account recovery key"));
  }
  for (const g of groups) {
    if (!g.publicKey || g.keyHolderIds.includes(person.id)) continue;
    const key = await myGroupKey(ctx, g);
    if (!key) {
      out.skipped.push(g.name);
      continue;
    }
    await ctx.api.updateGroup(g.id, { keys: [{ userId: person.id, encGroupKey: await wrapVaultKey(key, await publicKeyOf(ctx, person, person.publicKey)) }] });
    out.groups++;
  }
  return out;
}

// ───────────────────────────── confirming people ─────────────────────────────

export interface ConfirmResult {
  user: UserInfo;
  /** vaults shared directly (Everyone vaults not shared with Team Members) */
  direct: number;
  /** vaults they can open through Team Members */
  viaTeam: number;
  usedTeamKey: boolean;
  manager: Awaited<ReturnType<typeof shareManagerKeys>> | null;
}

/**
 * Confirm someone who accepted an invitation. If Team Members has keys and I hold its key, the group key
 * is wrapped to them (that's how everyone gets the Shared vault). Everyone vaults that aren't shared with
 * Team Members are shared directly, like before groups had keys.
 */
export async function confirmMember(ctx: KeyContext, person: MemberInfo, everyoneVaultIds: string[]): Promise<ConfirmResult> {
  if (!person.publicKey) throw noKeyYet(person.name);
  // Guests get neither the Team Members group nor Everyone vaults: give them their one vault afterwards.
  if (person.role === "guest") {
    const user = await ctx.api.confirmMember(person.id, [], []);
    return { user, direct: 0, viaTeam: 0, usedTeamKey: false, manager: null };
  }
  const pub = await publicKeyOf(ctx, person, person.publicKey);
  const groups = await ctx.api.groups();
  const team = groups.find(isTeamGroup);
  const teamKey = team?.publicKey ? await myGroupKey(ctx, team) : null;
  const groupKeys = team && teamKey ? [{ groupId: team.id, encGroupKey: await wrapVaultKey(teamKey, pub) }] : [];
  const viaTeam = new Set(team && teamKey ? team.vaultIds : []);
  const grants: { vaultId: string; encVaultKey: string; permission: VaultPermission; permissions: number }[] = [];
  for (const vaultId of everyoneVaultIds) {
    if (viaTeam.has(vaultId)) continue;
    const key = ctx.vaultKeys?.get(vaultId);
    if (key) grants.push({ vaultId, encVaultKey: await wrapVaultKey(key, pub), permission: "edit", permissions: presetMask("edit") });
  }
  const user = await ctx.api.confirmMember(person.id, grants, groupKeys);
  let manager: ConfirmResult["manager"] = null;
  if (isManagerRole(user.role)) {
    try {
      manager = await shareManagerKeys(ctx, { ...person, ...user });
    } catch {
      manager = { recovery: false, groups: 0, skipped: [t("the account recovery key and group keys")] };
    }
  }
  return { user, direct: grants.length, viaTeam: viaTeam.size, usedTeamKey: groupKeys.length > 0, manager };
}

// ───────────────────────────── completing account recovery ─────────────────────────────

export interface RecoveryResult {
  user: UserInfo;
  vaults: number;
  groups: number;
  recoveryKey: boolean;
  /** vault ids whose key neither the recovery key nor I could open; the person loses access to them */
  failedVaults: string[];
  /** names of groups whose key I don't hold */
  failedGroups: string[];
}

/**
 * The person chose a new password, so they have a new keypair. Unwrap each of their vault keys with the
 * recovery private key (or my own copy) and re-wrap it to their new public key; do the same for the group
 * keys I hold and, if they had it, the recovery key.
 */
export async function completeRecovery(ctx: KeyContext, personId: string): Promise<RecoveryResult> {
  const [material, access, groups, members] = await Promise.all([ctx.api.memberRecoveryMaterial(personId), ctx.api.memberVaults(personId), ctx.api.groups(), ctx.api.adminMembers()]);
  const rec = await openRecovery(ctx);
  // their keys are new after a recovery, so this asks about the change before anything is wrapped to them
  const pub = await publicKeyOf(ctx, { id: personId, name: members.find((m) => m.id === personId)?.name }, material.publicKey);

  const recoveryWrapped = new Map(material.vaults.map((v) => [v.vaultId, v.encVaultKey]));
  const vaultIds = [...new Set([...access.map((a) => a.vaultId), ...recoveryWrapped.keys()])];
  const grants: { vaultId: string; encVaultKey: string }[] = [];
  const failedVaults: string[] = [];
  for (const vaultId of vaultIds) {
    let key: CryptoKey | null = null;
    const wrapped = recoveryWrapped.get(vaultId);
    if (wrapped) key = await unwrapVaultKey(wrapped, rec.privateKey).catch(() => null);
    key ??= ctx.vaultKeys?.get(vaultId) ?? null;
    if (key) grants.push({ vaultId, encVaultKey: await wrapVaultKey(key, pub) });
    else failedVaults.push(vaultId);
  }

  const groupKeys: { groupId: string; encGroupKey: string }[] = [];
  const failedGroups: string[] = [];
  for (const groupId of material.groupIds) {
    const g = groups.find((x) => x.id === groupId);
    if (!g) continue;
    const key = await myGroupKey(ctx, g);
    if (key) groupKeys.push({ groupId, encGroupKey: await wrapVaultKey(key, pub) });
    else failedGroups.push(g.name);
  }

  const recoveryKey = material.wasRecoveryHolder ? await wrapVaultKey(rec.holderKey, pub) : null;
  const user = await ctx.api.completeMemberRecovery(personId, { grants, groupKeys, recoveryKey });
  return { user, vaults: grants.length, groups: groupKeys.length, recoveryKey: !!recoveryKey, failedVaults, failedGroups };
}

// ───────────────────────────── SSO devices ─────────────────────────────

/**
 * Someone's account key, opened with the account recovery key (their key is wrapped to it), for approving their new SSO
 * device over a code-checked link (packages/core/src/device-link.ts). The key goes to the device only if the code the
 * administrator reads to them is typed there.
 */
export async function memberAccountKey(ctx: KeyContext, device: { recoveryEncSymKey: string | null; accountPublicKey?: PublicKeyJwk }): Promise<{ symKey: Uint8Array; publicKey: PublicKeyJwk }> {
  if (!device.recoveryEncSymKey || !device.accountPublicKey) throw new Error(t("This person's account key isn't available to account recovery. They need to approve the device from one they're already signed in on."));
  const rec = await openRecovery(ctx);
  return { symKey: await unwrapRaw(device.recoveryEncSymKey, rec.privateKey), publicKey: device.accountPublicKey };
}
