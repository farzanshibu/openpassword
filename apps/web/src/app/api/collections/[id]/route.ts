import type { EncBlob } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { one, run, tx } from "@/server/db";
import { toCollectionRecord, type CollectionRow } from "@/server/collections";
import { HttpError, body, json, noContent, route } from "@/server/http";
import { msg } from "@openpassword/core";

type Ctx = RouteContext<"/api/collections/[id]">;
const MAX_COLLECTIONS = 100;

/** Create or update one of my collections (optimistic concurrency: baseVersion 0 creates). */
export const PUT = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user } = requireUser(req);
  const b = await body<{ enc: EncBlob; baseVersion: number }>(req, 100_000);
  if (!/^[a-z0-9]{10,40}$/.test(id) || !b.enc?.ct || !b.enc.iv || !Number.isInteger(b.baseVersion)) throw new HttpError(400, "invalid", "Invalid collection");
  const now = Date.now();
  const row = tx(() => {
    const existing = one<CollectionRow>("SELECT * FROM collections WHERE id = ?", id);
    if (existing && existing.user_id !== user.id) throw new HttpError(404, "not_found", msg("Collection not found"));
    if ((existing?.version ?? 0) !== b.baseVersion) {
      throw Object.assign(new HttpError(409, "conflict", msg("This collection was changed on another device")), existing ? { current: toCollectionRecord(existing) } : {});
    }
    if (!existing) {
      const n = one<{ n: number }>("SELECT COUNT(*) n FROM collections WHERE user_id = ?", user.id)!.n;
      if (n >= MAX_COLLECTIONS) throw new HttpError(400, "too_many", `You can have up to ${MAX_COLLECTIONS} collections`);
      run("INSERT INTO collections (id, user_id, enc, version, created_at, updated_at) VALUES (?,?,?,?,?,?)", id, user.id, JSON.stringify(b.enc), 1, now, now);
    } else {
      run("UPDATE collections SET enc = ?, version = version + 1, updated_at = ? WHERE id = ?", JSON.stringify(b.enc), now, id);
    }
    return one<CollectionRow>("SELECT * FROM collections WHERE id = ?", id)!;
  });
  return json(toCollectionRecord(row));
});

export const DELETE = route<Ctx>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user } = requireUser(req);
  run("DELETE FROM collections WHERE id = ? AND user_id = ?", id, user.id);
  return noContent();
});
