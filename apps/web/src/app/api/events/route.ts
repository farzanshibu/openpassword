import { EVENT_STREAMS, type EventStream, type EventsIntrospection } from "@openpassword/core";
import { one } from "@/server/db";
import { requireEventToken, toTokenInfo } from "@/server/events";
import { eventsRetentionDays } from "@/server/files";
import { json, route } from "@/server/http";

/**
 * Events API introspection: what this token can read. `Authorization: Bearer opwev_…` (an Events API token from
 * Admin console → Integrations). Streams: GET /api/events/{signinattempts,itemusages,auditevents}.
 */
export const GET = route(async (req) => {
  const t = requireEventToken(req);
  const account = one<{ id: string; name: string }>("SELECT id, name FROM accounts WHERE id = ?", t.account_id)!;
  const scopes = JSON.parse(t.scopes) as EventStream[];
  return json({
    account: { uuid: account.id, name: account.name },
    token: toTokenInfo(t),
    streams: EVENT_STREAMS.filter((s) => scopes.includes(s)),
    retentionDays: eventsRetentionDays(),
  } satisfies EventsIntrospection);
});
