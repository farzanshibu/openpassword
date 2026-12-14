import { requireUser } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, body, json, logActivity, noContent, route } from "@/server/http";
import { toPasskey, type PasskeyRow } from "@/server/passkeys";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/me/passkeys/[id]">;

function passkeyOf(userId: string, id: string) {
  const k = one<PasskeyRow>("SELECT * FROM account_passkeys WHERE id = ? AND user_id = ?", id, userId);
  if (!k) throw new HttpError(404, "not_found", msg("Passkey not found"));
  return k;
}

export const PATCH = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user } = requireUser(req, { mfaExempt: true });
  passkeyOf(user.id, id);
  const b = await body<{ name: string }>(req);
  const name = String(b.name ?? "").trim().slice(0, 60);
  if (!name) throw new HttpError(400, "invalid", msg("Enter a name"));
  run("UPDATE account_passkeys SET name = ? WHERE id = ?", name, id);
  return json(toPasskey(passkeyOf(user.id, id)));
});

/** Removing a passkey only takes a way in away, so the session is enough. Allowed even when passkeys are turned off. */
export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account } = requireUser(req, { mfaExempt: true });
  const k = passkeyOf(user.id, id);
  run("DELETE FROM account_passkeys WHERE id = ?", id);
  logActivity(req, account.id, user.id, "passkey.remove", { type: "user", id: user.id }, { key: k.name });
  return noContent();
});
