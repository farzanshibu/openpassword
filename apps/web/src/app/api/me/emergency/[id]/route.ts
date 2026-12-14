import { requireUser } from "@/server/auth";
import type { NewCredentials } from "@/server/credentials";
import { accept, approve, confirm, reject, release, remove, request, takeover, withdraw } from "@/server/emergency";
import { HttpError, body, json, noContent, route } from "@/server/http";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/me/emergency/[id]">;

export const POST = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const c = requireUser(req, { active: true });
  const b = await body<Record<string, unknown>>(req);
  switch (b.action) {
    case "accept":
      return json(accept(req, c, id));
    case "confirm":
      return json(await confirm(req, c, id, b));
    case "request":
      return json(request(req, c, id));
    case "withdraw":
      return json(withdraw(req, c, id));
    case "approve":
      return json(await approve(req, c, id, b));
    case "reject":
      return json(reject(req, c, id));
    case "access":
      return json(release(req, c, id));
    case "takeover":
      takeover(req, c, id, b as unknown as NewCredentials);
      return noContent();
    default:
      throw new HttpError(400, "invalid", msg("Invalid request"));
  }
});

/** Revoke a contact (grantor), or decline / step down (contact). */
export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  remove(req, requireUser(req, { active: true }), id);
  return noContent();
});
