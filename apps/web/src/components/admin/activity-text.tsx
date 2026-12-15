"use client";
import { useMemo, type ReactNode } from "react";
import {
  Activity,
  Bot,
  Building2,
  FileUp,
  KeyRound,
  KeySquare,
  Laptop,
  LifeBuoy,
  LogIn,
  LogOut,
  Plane,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  User,
  UsersRound,
  Vault,
  Webhook,
} from "lucide-react";
import { describePermissions, type ActivityEntry, type Policies, type UserRole, type VaultPermission } from "@openpassword/core";
import { cx } from "@/components/ui";
import { ROLE_LABEL, fullTime, relTime, useNow, type PeopleIndex } from "./data";
import { msg, t, tn } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { inSentence } from "@/lib/locale";

/** Names the formatter can resolve ids to. Anything missing falls back to a generic phrase. */
export interface ActivityContext {
  people: Map<string, { name: string; email: string }>;
  vaults: Map<string, string>;
  groups: Map<string, string>;
}

export const emptyActivityContext = (): ActivityContext => ({ people: new Map(), vaults: new Map(), groups: new Map() });

/** Filters for the activity log (server matches by action prefix). */
export const ACTION_FILTERS: { value: string; label: string }[] = [
  { value: "", label: msg("All activity") },
  { value: "signin", label: msg("Sign-in attempts") },
  { value: "signin.failed", label: msg("Failed sign-ins") },
  { value: "item.", label: msg("Items") },
  { value: "item.share", label: msg("Item sharing") },
  { value: "share.", label: msg("Shared links (views, revocations)") },
  { value: "vault.", label: msg("Vaults & vault access") },
  { value: "member.", label: msg("People") },
  { value: "mfa.", label: msg("Two-factor authentication") },
  { value: "recovery.", label: msg("Account recovery") },
  { value: "device.", label: msg("SSO devices") },
  { value: "travel.", label: msg("Travel Mode") },
  { value: "group.", label: msg("Groups") },
  { value: "policy.", label: msg("Policies") },
  { value: "account.", label: msg("Account settings") },
  { value: "integration.", label: msg("Integrations") },
  { value: "sso.", label: msg("Single sign-on settings") },
  { value: "service_account.", label: msg("Service accounts") },
  { value: "scim.", label: msg("SCIM provisioning") },
  { value: "user.", label: msg("Profile & password changes") },
  { value: "session.", label: msg("Devices") },
  { value: "file.", label: msg("Attachments") },
  { value: "events.", label: msg("API tokens") },
  { value: "emergency.", label: msg("Emergency access") },
  { value: "account_reset.", label: msg("Starting over") },
  { value: "signout", label: msg("Sign-outs") },
];

const POLICY_LABEL: Record<keyof Policies, string> = {
  minPasswordLength: msg("minimum password length"),
  requireTwoFactor: msg("two-factor requirement"),
  autoLockMinutes: msg("auto-lock"),
  allowItemSharing: msg("item sharing"),
  maxShareDays: msg("share link duration"),
  allowExport: msg("exports"),
  websiteIcons: msg("website icons"),
  itemUsageReporting: msg("item usage reporting"),
  passkeySignIn: msg("passkey sign-in"),
  emergencyAccess: msg("emergency access"),
};

/** the earlier three permission levels, as a word in a sentence */
const LEVEL_WORD: Record<VaultPermission, string> = { view: msg("view"), edit: msg("edit"), manage: msg("manage") };

/** The icon for an activity entry (returned as an element so it isn't a component created during render). */
export function activityGlyph(action: string, size = 14): ReactNode {
  if (action === "signin.failed") return <ShieldAlert size={size} />;
  if (action.startsWith("signin")) return <LogIn size={size} />;
  if (action.startsWith("mfa.")) return <Smartphone size={size} />;
  if (action.startsWith("recovery.")) return <LifeBuoy size={size} />;
  if (action.startsWith("device.")) return <Laptop size={size} />;
  if (action.startsWith("travel.") || action === "vault.travel_safe") return <Plane size={size} />;
  if (action.startsWith("sso.")) return <KeySquare size={size} />;
  if (action === "signout" || action.startsWith("session.")) return <LogOut size={size} />;
  if (action === "item.share" || action.startsWith("share.")) return <Share2 size={size} />;
  if (action.startsWith("item.")) return <KeyRound size={size} />;
  if (action.startsWith("file.")) return <FileUp size={size} />;
  if (action.startsWith("vault.")) return <Vault size={size} />;
  if (action.startsWith("member.") || action.startsWith("user.")) return <User size={size} />;
  if (action.startsWith("group.") || action.startsWith("scim.")) return <UsersRound size={size} />;
  if (action.startsWith("policy.")) return <ShieldCheck size={size} />;
  if (action.startsWith("account.")) return <Building2 size={size} />;
  if (action.startsWith("integration.") || action.startsWith("events.")) return <Webhook size={size} />;
  if (action.startsWith("service_account.")) return <Bot size={size} />;
  return <Activity size={size} />;
}

const B = ({ children }: { children: ReactNode }) => <b className="font-semibold text-fg">{children}</b>;

const str = (v: unknown) => (typeof v === "string" ? v : "");

/** A human-readable sentence for one activity entry: "<b>Alice</b> shared an item from <b>Engineering</b>". */
export function describeActivity(e: ActivityEntry, ctx: ActivityContext): ReactNode {
  const d = e.details ?? {};
  const actorName = e.userName ?? (e.userId ? ctx.people.get(e.userId)?.name : null);
  const actor = actorName ? <B>{actorName}</B> : <B>{t("Someone")}</B>;
  const person = (id: unknown, fallback = t("someone")) => {
    const p = typeof id === "string" ? ctx.people.get(id) : undefined;
    return p ? <B>{p.name}</B> : <>{fallback}</>;
  };
  const target = e.targetId ? person(e.targetId, t("a person")) : <>{t("a person")}</>;
  const vaultName = (id: unknown) => {
    const n = typeof id === "string" ? ctx.vaults.get(id) : undefined;
    return n ? <B>{n}</B> : null;
  };
  const theVault = vaultName(e.targetId) ?? <>{t("a vault")}</>;
  const group = e.targetId ? ctx.groups.get(e.targetId) : undefined;
  const thisGroup = group ? <B>{group}</B> : t("a group");
  const groupNamed = (id: unknown) => {
    const n = typeof id === "string" ? ctx.groups.get(id) : undefined;
    return n ? <>{rich(t("the <b>{name}</b> group"), { b: (c) => <B>{c}</B> }, { name: n })}</> : <>{t("a group")}</>;
  };
  /** the whole translated sentence, with the people and things in it as markup */
  const say = (text: string, vars: Record<string, ReactNode> = {}) => <>{rich(text, { b: (c) => <B>{c}</B> }, { actor, target, vault: theVault, ...vars })}</>;
  /** a sentence that may name the vault: "… an item in <b>Engineering</b>" */
  const inVault = (plain: string, named: string) => {
    const v = vaultName(d.vaultId);
    return v ? say(named, { vault: v }) : say(plain);
  };
  /** "View & Edit" or "Custom (5 of 12)" from the bitmask; the earlier level for entries from before it */
  const perm = (p: unknown, mask?: unknown) => (typeof mask === "number" ? describePermissions(mask) : Object.hasOwn(LEVEL_WORD, str(p)) ? t(LEVEL_WORD[p as VaultPermission]) : "");
  /** "<b>Alice</b>" when someone acted on another person, or "their own" phrasing when it's the same person */
  const onSomeoneElse = e.targetId && e.targetType === "user" && e.targetId !== e.userId;
  const device = str(d.device);
  const email = <B>{str(d.email)}</B>;
  const contact = str(d.contact);
  const role = (r: unknown) => (Object.hasOwn(ROLE_LABEL, str(r)) ? inSentence(t(ROLE_LABEL[r as UserRole])) : "");

  switch (e.action) {
    case "signin":
      if (d.method === "sso") return device ? say(t("{actor} signed in with single sign-on on {device}"), { device }) : say(t("{actor} signed in with single sign-on"));
      if (d.method === "passkey") return device ? say(t("{actor} signed in with a passkey on {device}"), { device }) : say(t("{actor} signed in with a passkey"));
      return device ? say(t("{actor} signed in on {device}"), { device }) : say(t("{actor} signed in"));
    case "signin.failed":
      if (d.reason === "expired") return say(t("Sign-in with the expired token of {actor} was refused"));
      return device ? say(t("Failed sign-in attempt for {actor} on {device}"), { device }) : say(t("Failed sign-in attempt for {actor}"));
    case "signout":
      return say(t("{actor} signed out"));
    case "session.revoke":
      return say(t("{actor} signed out one of their devices"));
    case "account.create":
      return say(t("{actor} created the account"));
    case "account.update":
      return say(t("{actor} updated the account details"));
    case "member.invite": {
      const who = <B>{str(d.email) || t("someone")}</B>;
      return role(d.role) ? say(t("{actor} invited {who} as {role}"), { who, role: role(d.role) }) : say(t("{actor} invited {who}"), { who });
    }
    case "member.invite_revoke":
      return say(t("{actor} revoked an invitation"));
    case "member.join":
      return say(t("{actor} accepted an invitation and joined the account"));
    case "member.confirm": {
      const n = Number(d.vaults) || 0;
      return n > 0 ? say(tn("{actor} confirmed {target} and shared {count} vault with them", "{actor} confirmed {target} and shared {count} vaults with them", n)) : say(t("{actor} confirmed {target}"));
    }
    case "member.role": {
      const from = role(d.from);
      const to = role(d.to);
      return from && to ? say(t("{actor} changed {target}'s role from {from} to <b>{to}</b>"), { from, to }) : say(t("{actor} changed {target}'s role"));
    }
    case "member.suspend":
      if (d.via === "users_api") return say(t("{target} was suspended with the API token <b>{name}</b>"), { name: str(d.name) || t("unnamed") });
      return say(t("{actor} suspended {target}"));
    case "member.reactivate":
      if (d.via === "users_api") return say(t("{target} was reactivated with the API token <b>{name}</b>"), { name: str(d.name) || t("unnamed") });
      return say(t("{actor} reactivated {target}"));
    case "member.remove":
      return say(t("{actor} removed {who} from the account"), { who: <B>{str(d.email) || t("a person")}</B> });
    case "member.delete":
      return say(t("{who} deleted their account"), { who: <B>{str(d.email) || t("Someone")}</B> });
    case "user.update":
      return say(t("{actor} updated their profile"));
    case "user.password_change":
      return say(t("{actor} changed their account password"));
    case "item.create":
      return inVault(t("{actor} created an item"), t("{actor} created an item in {vault}"));
    case "item.update":
      return inVault(t("{actor} edited an item"), t("{actor} edited an item in {vault}"));
    case "item.move":
      return inVault(t("{actor} moved an item"), t("{actor} moved an item to {vault}"));
    case "item.archive":
      return inVault(t("{actor} archived an item"), t("{actor} archived an item in {vault}"));
    case "item.trash":
      return inVault(t("{actor} moved an item to Recently Deleted"), t("{actor} moved an item from {vault} to Recently Deleted"));
    case "item.restore":
      return inVault(t("{actor} restored an item"), t("{actor} restored an item in {vault}"));
    case "item.delete":
      return inVault(t("{actor} permanently deleted an item"), t("{actor} permanently deleted an item from {vault}"));
    case "item.share":
      if (d.oneTime) return d.restricted ? say(t("{actor} shared an item with a one-time link for specific people")) : say(t("{actor} shared an item with a one-time link"));
      return d.restricted ? say(t("{actor} shared an item with a link for specific people")) : say(t("{actor} shared an item with a link"));
    case "share.view":
      return say(t("A shared item link was viewed"));
    case "share.revoke":
      return say(t("{actor} revoked a shared item link"));
    case "file.upload":
      return inVault(t("{actor} uploaded an attachment"), t("{actor} uploaded an attachment to {vault}"));
    case "file.cleanup": {
      const n = Number(d.deleted) || 0;
      return say(tn("{actor}'s app removed {count} unused attachment from {vault}", "{actor}'s app removed {count} unused attachments from {vault}", n));
    }
    case "item.import": {
      const n = Number(d.count) || 1;
      return inVault(
        tn("{actor} imported {count} item", "{actor} imported {count} items", n),
        tn("{actor} imported {count} item into {vault}", "{actor} imported {count} items into {vault}", n),
      );
    }
    case "events.token_create":
      return say(t("{actor} created the API token <b>{name}</b>"), { name: str(d.name) || t("unnamed") });
    case "events.token_revoke":
      return say(t("{actor} revoked the API token <b>{name}</b>"), { name: str(d.name) || t("unnamed") });
    case "vault.create":
      return d.vaultType === "everyone" ? say(t("{actor} created the everyone vault {vault}")) : say(t("{actor} created the vault {vault}"));
    case "vault.update":
      return say(t("{actor} updated the details of {vault}"));
    case "vault.delete":
      return say(t("{actor} deleted a vault"));
    case "vault.grant":
      return say(t("{actor} gave {who} {perm} access to {vault}"), { who: person(d.userId), perm: perm(d.permission, d.permissions) });
    case "vault.grant_group":
      return say(t("{actor} gave {who} {perm} access to {vault}"), { who: groupNamed(d.groupId), perm: perm(d.permission, d.permissions) });
    case "vault.revoke_group":
      return say(t("{actor} removed {who} from {vault}"), { who: groupNamed(d.groupId) });
    case "vault.travel_safe":
      return d.travelSafe ? say(t("{actor} marked {vault} as safe for travel")) : say(t("{actor} marked {vault} as not safe for travel"));
    case "vault.revoke":
      return d.userId === e.userId ? say(t("{actor} left {vault}")) : say(t("{actor} removed {who} from {vault}"), { who: person(d.userId) });
    case "group.create":
      return say(t("{actor} created the group <b>{name}</b>"), { name: str(d.name) || group || t("Untitled") });
    case "group.update":
      return say(t("{actor} updated {group}"), { group: thisGroup });
    case "group.delete":
      return say(t("{actor} deleted a group"));
    case "group.keys":
      return say(t("{actor} set up vault access for {group}"), { group: thisGroup });
    case "user.password_reset_passkey":
      return say(t("{actor} reset their account password with a passkey"));
    case "emergency.invite":
      return say(t("{actor} invited {contact} as an emergency contact"), { contact });
    case "emergency.accept":
      return say(t("{contact} agreed to be an emergency contact of {actor}"), { contact });
    case "emergency.confirm":
      return say(t("{actor} confirmed {contact} as an emergency contact"), { contact });
    case "emergency.revoke":
      return say(t("{actor} removed the emergency contact {contact}"), { contact });
    case "emergency.decline":
      return say(t("{actor} declined being an emergency contact"));
    case "emergency.request":
      return say(t("{contact} asked for emergency access to the account of {actor}"), { contact });
    case "emergency.withdraw":
      return say(t("{contact} cancelled an emergency access request"), { contact });
    case "emergency.approve":
      return say(t("{actor} approved emergency access for {contact}"), { contact });
    case "emergency.reject":
      return say(t("{actor} rejected an emergency access request from {contact}"), { contact });
    case "emergency.access":
      return say(t("{contact} opened the account of {actor} with emergency access"), { contact });
    case "emergency.takeover":
      return say(t("{contact} took over the account of {actor} with emergency access"), { contact });
    case "account_reset.scheduled":
      return say(t("A request to erase {actor}’s data and start over is waiting"));
    case "account_reset.cancelled":
      return say(t("A request to erase {actor}’s data was cancelled"));
    case "account_reset.completed":
      return say(t("{actor} started over: their old data was erased"));
    case "passkey.add":
      return str(d.key) ? say(t("{actor} added a passkey “{key}”"), { key: str(d.key) }) : say(t("{actor} added a passkey"));
    case "passkey.remove":
      return str(d.key) ? say(t("{actor} removed a passkey “{key}”"), { key: str(d.key) }) : say(t("{actor} removed a passkey"));
    case "passkey.clone_warning":
      return say(t("A passkey of {actor} was refused: it may have been copied"));
    case "duo.update":
      return d.enabled ? say(t("{actor} turned on Duo two-factor authentication")) : say(t("{actor} saved settings with Duo turned off"));
    case "mfa.enable":
      return say(t("{actor} turned on two-factor authentication"));
    case "mfa.disable":
      return say(t("{actor} turned off two-factor authentication"));
    case "mfa.reset":
      return say(t("{actor} reset {target}'s two-factor authentication"));
    case "mfa.recovery_codes":
      return say(t("{actor} created new two-factor recovery codes"));
    case "mfa.recovery_code_used":
      return say(t("{actor} used a two-factor recovery code to sign in"));
    case "recovery.setup":
      return say(t("{actor} set up account recovery"));
    case "recovery.start":
      return say(t("{actor} started recovering {target}'s account"));
    case "recovery.cancel":
      return say(t("{actor} cancelled the recovery of {target}'s account"));
    case "recovery.cancel_signin":
      return device
        ? say(t("{actor} signed in on {device}, which cancelled the recovery of their account an administrator had started"), { device })
        : say(t("{actor} signed in, which cancelled the recovery of their account an administrator had started"));
    case "recovery.keys_created":
      return say(t("{actor} chose a new account password to recover their account"));
    case "recovery.complete": {
      const n = Number(d.vaults) || 0;
      return n > 0
        ? say(tn("{actor} completed the recovery of {target}'s account and restored access to {count} vault", "{actor} completed the recovery of {target}'s account and restored access to {count} vaults", n))
        : say(t("{actor} completed the recovery of {target}'s account"));
    }
    case "device.request":
      return say(t("{actor} asked to approve a new device"));
    case "device.approve":
      return say(t("{actor} approved one of their new devices"));
    case "device.approve_admin":
      return say(t("{actor} approved a new device for {target}"));
    case "device.remove":
      return say(t("{actor} removed a device"));
    case "travel.on":
      return onSomeoneElse ? say(t("{actor} turned on Travel Mode for {target}")) : say(t("{actor} turned on Travel Mode"));
    case "travel.off":
      return onSomeoneElse ? say(t("{actor} turned off Travel Mode for {target}")) : say(t("{actor} turned off Travel Mode"));
    case "sso.update":
      if (typeof d.enabled !== "boolean") return say(t("{actor} updated single sign-on settings"));
      if (d.enabled) return d.enforce ? say(t("{actor} updated single sign-on settings (on, required for new members)")) : say(t("{actor} updated single sign-on settings (on)"));
      return d.enforce ? say(t("{actor} updated single sign-on settings (off, required for new members)")) : say(t("{actor} updated single sign-on settings (off)"));
    case "policy.update": {
      const changed = Array.isArray(d.changed) ? (d.changed as (keyof Policies)[]).map((k) => (POLICY_LABEL[k] ? t(POLICY_LABEL[k]) : k)) : [];
      return changed.length ? say(t("{actor} updated account policies ({list})"), { list: changed.join(", ") }) : say(t("{actor} updated account policies"));
    }
    case "integration.update":
      return d.webhook ? say(t("{actor} updated the activity webhook")) : say(t("{actor} turned off the activity webhook"));
    case "service_account.create":
      return say(t("{actor} created the service account <b>{name}</b>"), { name: str(d.name) || t("Untitled") });
    case "service_account.delete":
      return str(d.name) ? say(t("{actor} deleted the service account <b>{name}</b>"), { name: str(d.name) }) : say(t("{actor} deleted a service account"));
    case "service_account.rotate":
      return say(t("{actor} rotated the token of the service account <b>{name}</b>"), { name: str(d.name) || t("Untitled") });
    case "service_account.rotate_self":
      return say(t("The service account <b>{name}</b> replaced its own token"), { name: str(d.name) || t("Untitled") });
    case "service_account.expiry":
      return typeof d.expiresAt === "number"
        ? say(t("{actor} set the token of the service account <b>{name}</b> to expire on {date}"), { name: str(d.name) || t("Untitled"), date: fullTime(d.expiresAt) })
        : say(t("{actor} removed the expiry date of the service account <b>{name}</b>"), { name: str(d.name) || t("Untitled") });
    case "scim.user.invite":
      return say(t("Your identity provider invited {email}"), { email });
    case "scim.user.invite_revoke":
      return say(t("Your identity provider revoked the invitation for {email}"), { email });
    case "scim.user.suspend":
      return say(t("Your identity provider suspended {email}"), { email });
    case "scim.user.reactivate":
      return say(t("Your identity provider reactivated {email}"), { email });
    case "scim.user.update":
      return say(t("Your identity provider updated {email}"), { email });
    case "scim.user.delete":
      return say(t("Your identity provider removed {email}"), { email });
    case "scim.group.create":
      return say(t("Your identity provider created the group <b>{name}</b>"), { name: str(d.name) });
    case "scim.group.update":
      return say(t("Your identity provider updated the group <b>{name}</b>"), { name: str(d.name) });
    case "scim.group.delete":
      return say(t("Your identity provider deleted the group <b>{name}</b>"), { name: str(d.name) });
    case "scim.group.keys":
      return say(t("The SCIM bridge set up vault access for {group}"), { group: thisGroup });
    case "scim.member.confirm":
      return say(t("The SCIM bridge confirmed {email}"), { email });
    case "scim.member.group":
      return say(t("The SCIM bridge added {email} to {group}"), { email, group: thisGroup });
    case "scim.settings":
      return say(t("{actor} updated SCIM provisioning settings"));
    case "scim.token_create":
      return say(t("{actor} created a SCIM token"));
    case "scim.token_revoke":
      return say(t("{actor} revoked a SCIM token"));
    default:
      return (
        <>
          {actor} <span className="font-mono text-[12px]">{e.action}</span>
        </>
      );
  }
}

export const isAlert = (e: ActivityEntry) => e.action === "signin.failed" || e.action === "mfa.recovery_code_used";

export function useActivityContext(index: PeopleIndex | undefined, vaults: { id: string; name: string }[]): ActivityContext {
  return useMemo(() => {
    const ctx = emptyActivityContext();
    for (const m of index?.members ?? []) ctx.people.set(m.id, { name: m.name, email: m.email });
    for (const s of index?.services ?? []) ctx.people.set(s.id, { name: s.name, email: s.email });
    for (const g of index?.groups ?? []) ctx.groups.set(g.id, g.name);
    for (const v of vaults) ctx.vaults.set(v.id, v.name);
    return ctx;
  }, [index, vaults]);
}

/** One activity entry: icon, sentence, time. Used on the dashboard and in the activity log. */
export function ActivityLine({ entry: e, ctx, showIp }: { entry: ActivityEntry; ctx: ActivityContext; showIp?: boolean }) {
  const now = useNow();
  const alert = isAlert(e);
  return (
    <li className="flex items-start gap-3 border-b border-line px-4 py-2.5 last:border-b-0">
      <span
        className={cx(
          "mt-px flex h-7 w-7 shrink-0 items-center justify-center rounded-full ring-1",
          alert ? "bg-danger/10 text-danger ring-danger/25" : "bg-card text-fg2 ring-line",
        )}
        aria-hidden
      >
        {activityGlyph(e.action)}
      </span>
      <div className="min-w-0 flex-1">
        <div className="text-[13px] leading-snug text-fg2">{describeActivity(e, ctx)}</div>
        <div className="mt-0.5 flex flex-wrap gap-x-2 text-[11.5px] text-fg3">
          <span>{fullTime(e.createdAt)}</span>
          {showIp && e.ip && (
            <>
              <span aria-hidden>·</span>
              <span className="font-mono">{e.ip}</span>
            </>
          )}
        </div>
      </div>
      <time dateTime={new Date(e.createdAt).toISOString()} title={fullTime(e.createdAt)} className="shrink-0 whitespace-nowrap pt-px text-[12px] text-fg3">
        {relTime(e.createdAt, now)}
      </time>
    </li>
  );
}
