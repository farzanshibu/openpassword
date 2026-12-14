import type { EventStream } from "@openpassword/core";
import { isStream, pageRequest, readStream, requireEventToken } from "@/server/events";
import { HttpError, json, route } from "@/server/http";

/**
 * One page of an event stream, oldest first: `{ items, cursor, has_more }`.
 *   ?cursor=…                       the events after a previous page (keep polling with the last cursor)
 *   ?start_time=…&end_time=…        a reset: ISO 8601 times or milliseconds (default: everything kept, no end)
 *   ?limit=1–1000                   default 100
 * The token must include the stream in its scopes (403 otherwise).
 */
export const GET = route<RouteContext<"/api/events/[stream]">>(async (req, ctx) => {
  const { stream } = await ctx.params;
  if (!isStream(stream)) throw new HttpError(404, "not_found", "Unknown event stream (signinattempts, itemusages, auditevents)");
  const t = requireEventToken(req);
  if (!(JSON.parse(t.scopes) as EventStream[]).includes(stream)) throw new HttpError(403, "scope", `This token can't read ${stream}`);
  const { from, limit } = pageRequest(new URL(req.url), stream);
  return json(readStream(t.account_id, stream, from, limit));
});
