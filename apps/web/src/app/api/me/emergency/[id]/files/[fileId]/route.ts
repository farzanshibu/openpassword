import { requireUser } from "@/server/auth";
import { releasedFile } from "@/server/emergency";
import { HttpError, route } from "@/server/http";
import { openBlob } from "@/server/storage";
import { msg } from "@openpassword/core";

/** An attachment of a vault opened with emergency access (still encrypted). */
export const GET = route<RouteContext<"/api/me/emergency/[id]/files/[fileId]">>(async (req, ctx) => {
  const { id, fileId } = await ctx.params;
  const blob = await openBlob(releasedFile(requireUser(req, { active: true }), id, fileId));
  if (!blob) throw new HttpError(404, "not_found", msg("File not found"));
  return new Response(blob.body, { headers: { "content-type": "application/octet-stream", "cache-control": "private, no-store" } });
});
