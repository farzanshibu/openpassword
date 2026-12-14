import { currentSession } from "@/server/auth";
import { one, run } from "@/server/db";
import { HttpError, json, logActivity, noContent, route } from "@/server/http";
import { openShare, shareFor, type ShareRow } from "@/server/shares";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/shares/[id]">;

/**
 * Public, format-1 links only (/share/{id}#{key}, made before retrieval tokens): anyone with the id can fetch the
 * ciphertext; the key never reaches the server (URL fragment). Format-2 links answer here as if they didn't
 * exist — they open with POST /api/shares/{id}/open and the link's retrieval token.
 */
export const GET = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const q = new URL(req.url).searchParams;
  const s = shareFor(req, id, undefined);
  return json(await openShare(req, s, q.get("email"), q.get("code")));
});

export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const c = currentSession(req);
  if (!c) throw new HttpError(401, "unauthorized", msg("Sign in required"));
  const s = one<ShareRow>("SELECT * FROM shares WHERE id = ?", id);
  if (!s) return noContent();
  const isAdmin = (c.user.role === "owner" || c.user.role === "admin") && s.account_id === c.account.id;
  if (s.created_by !== c.user.id && !isAdmin) throw new HttpError(403, "forbidden", msg("You can't revoke this link"));
  run("UPDATE shares SET revoked = 1 WHERE id = ?", id);
  logActivity(req, s.account_id, c.user.id, "share.revoke", { type: "item", id: s.item_id }, { shareId: id });
  return noContent();
});
