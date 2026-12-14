import type { UserRole } from "@openpassword/core";
import { isProvisioner, requireAdmin } from "@/server/auth";
import { deleteUser, syncBuiltinRoleGroups } from "@/server/admin";
import { one, run } from "@/server/db";
import { HttpError, body, json, logActivity, noContent, route, type UserRow } from "@/server/http";
import { isTravelManaged, requireFreshSignin, toUserWithTravel, type FreshSignin } from "@/server/travel";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/admin/members/[id]">;
const ROLES: UserRole[] = ["owner", "admin", "member", "guest"];

function target(accountId: string, id: string) {
  const u = one<UserRow>("SELECT * FROM users WHERE id = ? AND account_id = ?", id, accountId);
  if (!u) throw new HttpError(404, "not_found", msg("Person not found"));
  return u;
}

const activeOwners = (accountId: string) => one<{ n: number }>("SELECT COUNT(*) n FROM users WHERE account_id = ? AND role = 'owner' AND state = 'active'", accountId)!.n;

export const PATCH = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const c = requireAdmin(req);
  const { user: me, account } = c;
  const u = target(account.id, id);
  const b = await body<{ role?: UserRole; state?: "active" | "suspended"; name?: string; travelMode?: boolean; travelManaged?: boolean } & FreshSignin>(req);
  // Travel Mode first: turning it off can fail (fresh sign-in), and then nothing else in the request applies.
  const travelOn = typeof b.travelMode === "boolean" ? b.travelMode : !!u.travel_mode;
  const managed = travelOn && (typeof b.travelManaged === "boolean" ? b.travelManaged : isTravelManaged(u));
  if (travelOn !== !!u.travel_mode || managed !== isTravelManaged(u)) {
    if (u.role === "owner" && me.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can change Travel Mode for owners"));
    if (id === me.id) {
      // Your own Travel Mode, from the admin console: the same rules as in your settings.
      if (managed) throw new HttpError(400, "self", msg("Another owner or administrator has to manage Travel Mode for you"));
      if (!travelOn) {
        if (isTravelManaged(u)) throw new HttpError(403, "travel_managed", msg("An administrator turned on Travel Mode for you. Ask another owner or administrator to turn it off."));
        await requireFreshSignin(req, c, b);
      }
    }
    run("UPDATE users SET travel_mode = ?, travel_managed = ? WHERE id = ?", travelOn ? 1 : 0, managed ? 1 : 0, id);
    if (travelOn !== !!u.travel_mode) logActivity(req, account.id, me.id, travelOn ? "travel.on" : "travel.off", { type: "user", id }, { managed });
  }
  if (b.state && b.state !== "active" && b.state !== "suspended") throw new HttpError(400, "invalid", "Invalid state");
  if (b.role && b.role !== u.role) {
    if (isProvisioner(u)) throw new HttpError(409, "provisioner", msg("The bridge account's role can't be changed. Delete it and create another account instead."));
    // its token is made by whoever created it: a role would be theirs to use
    if (u.kind === "service") throw new HttpError(409, "service_account", msg("Service accounts can't be given a role."));
    if (!ROLES.includes(b.role)) throw new HttpError(400, "invalid", msg("Invalid role"));
    // Guests have no Personal vault and use one shared vault: they're invited as guests and stay guests.
    if (b.role === "guest" || u.role === "guest") {
      throw new HttpError(409, "guest_role", u.role === "guest" ? msg("Guests can't be made members. Invite them again as a member instead.") : msg("Members can't be made guests. Invite the person as a guest instead."));
    }
    if ((b.role === "owner" || u.role === "owner") && me.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can change ownership"));
    // Only an active owner counts towards "at least one owner" (a pending owner can be demoted freely).
    if (u.role === "owner" && u.state === "active" && activeOwners(account.id) < 2) throw new HttpError(409, "last_owner", msg("An account needs at least one owner"));
    run("UPDATE users SET role = ? WHERE id = ?", b.role, id);
    syncBuiltinRoleGroups(account.id, id, b.role);
    if (b.role !== "owner" && b.role !== "admin") {
      // No longer an account manager: drop the recovery key and keys of groups they aren't in.
      run("DELETE FROM recovery_keys WHERE user_id = ?", id);
      run("DELETE FROM group_keys WHERE user_id = ? AND group_id NOT IN (SELECT group_id FROM group_members WHERE user_id = ?)", id, id);
    }
    logActivity(req, account.id, me.id, "member.role", { type: "user", id }, { from: u.role, to: b.role });
  }
  if (b.state && b.state !== u.state && u.state !== "invited") {
    // Reactivating someone mid-recovery would skip re-sharing their vault keys to their new keys.
    if (u.state === "recovery" || u.state === "recovery_pending") throw new HttpError(409, "recovery", msg("Finish or cancel this person's account recovery first"));
    if (id === me.id) throw new HttpError(400, "self", msg("You can't suspend yourself"));
    if (u.role === "owner" && me.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can suspend or reactivate owners"));
    if (u.role === "owner" && b.state === "suspended" && activeOwners(account.id) < 2) throw new HttpError(409, "last_owner", msg("An account needs at least one owner"));
    // lifting a suspension the identity provider made puts them back where they were (e.g. still to be confirmed)
    const next = b.state === "active" ? ((u as UserRow & { scim_suspended_from?: string | null }).scim_suspended_from ?? b.state) : b.state;
    run("UPDATE users SET state = ?, scim_suspended_from = NULL WHERE id = ?", next, id);
    if (b.state === "suspended") run("DELETE FROM sessions WHERE user_id = ?", id);
    logActivity(req, account.id, me.id, b.state === "suspended" ? "member.suspend" : "member.reactivate", { type: "user", id });
  }
  if (b.name) run("UPDATE users SET name = ? WHERE id = ?", String(b.name).trim().slice(0, 100), id);
  return json(toUserWithTravel(target(account.id, id)));
});

export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user: me, account } = requireAdmin(req);
  const u = target(account.id, id);
  if (id === me.id) throw new HttpError(400, "self", msg("Use Delete Account in your settings to remove yourself"));
  if (u.role === "owner" && me.role !== "owner") throw new HttpError(403, "forbidden", msg("Only owners can remove owners"));
  deleteUser(id);
  logActivity(req, account.id, me.id, "member.remove", { type: "user", id }, { email: u.email });
  return noContent();
});
