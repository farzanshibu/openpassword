import { body, json, route } from "@/server/http";
import { openShare, shareFor } from "@/server/shares";

type Ctx = RouteContext<"/api/shares/[id]/open">;

/**
 * Public: opens a shared item for whoever holds the link. Format-2 links need the retrieval token derived from the
 * link's #secret (in the body, so it never shows up in URLs or logs); the decryption key never reaches the server.
 * Format-1 links (no token) also open here, until they expire.
 */
export const POST = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const b = await body<{ token?: string | null; email?: string; code?: string }>(req, 4_000);
  const s = shareFor(req, id, b.token ?? null);
  return json(await openShare(req, s, b.email, b.code));
});
