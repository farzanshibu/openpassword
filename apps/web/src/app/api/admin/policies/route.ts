import { DEFAULT_POLICIES, type Policies } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { run } from "@/server/db";
import { body, json, logActivity, policiesOf, route } from "@/server/http";

export const GET = route(async (req) => {
  const { account } = requireAdmin(req);
  return json(policiesOf(account.id));
});

export const PUT = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const b = await body<Partial<Policies>>(req);
  const cur = policiesOf(account.id);
  const clamp = (v: unknown, lo: number, hi: number, d: number) => (typeof v === "number" && Number.isFinite(v) ? Math.min(hi, Math.max(lo, Math.round(v))) : d);
  const next: Policies = {
    minPasswordLength: clamp(b.minPasswordLength, 8, 64, cur.minPasswordLength),
    requireTwoFactor: typeof b.requireTwoFactor === "boolean" ? b.requireTwoFactor : cur.requireTwoFactor,
    autoLockMinutes: clamp(b.autoLockMinutes, 1, 1440, cur.autoLockMinutes),
    allowItemSharing: typeof b.allowItemSharing === "boolean" ? b.allowItemSharing : cur.allowItemSharing,
    maxShareDays: clamp(b.maxShareDays, 1, 30, cur.maxShareDays),
    allowExport: typeof b.allowExport === "boolean" ? b.allowExport : cur.allowExport,
    websiteIcons: typeof b.websiteIcons === "boolean" ? b.websiteIcons : cur.websiteIcons,
    itemUsageReporting: typeof b.itemUsageReporting === "boolean" ? b.itemUsageReporting : cur.itemUsageReporting,
    passkeySignIn: typeof b.passkeySignIn === "boolean" ? b.passkeySignIn : cur.passkeySignIn,
    emergencyAccess: typeof b.emergencyAccess === "boolean" ? b.emergencyAccess : cur.emergencyAccess,
  };
  run("UPDATE accounts SET policies = ? WHERE id = ?", JSON.stringify(next), account.id);
  const changed = Object.keys(next).filter((k) => next[k as keyof Policies] !== cur[k as keyof Policies]);
  logActivity(req, account.id, user.id, "policy.update", { type: "account", id: account.id }, { changed });
  return json({ ...DEFAULT_POLICIES, ...next });
});
