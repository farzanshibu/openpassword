import { ITEM_USAGE_ACTIONS, type ItemUsageAction, type ItemUsageReport } from "@openpassword/core";
import { requireUser, throttle } from "@/server/auth";
import { one, run, tx } from "@/server/db";
import { HttpError, body, clientIp, json, newId, policiesOf, route } from "@/server/http";
import { effectiveAccess } from "@/server/vaults";

const FIELDS = new Set(["username", "password", "otp", "card", "other"]);
const ID = /^[a-z0-9]{10,40}$/;

/**
 * Apps report item usage: which item (ids only), what (open, reveal, copy, fill, share, export, print) and which kind
 * of field — never titles or values. Kept for reports and the Events API (itemusages); dropped when the account
 * turned "Item usage reporting" off. Reports for items the person can't open are ignored.
 */
export const POST = route(async (req) => {
  const { user, account, sessionId } = requireUser(req);
  throttle(`usage:${user.id}`, 120, 60_000);
  const b = await body<{ events?: ItemUsageReport[] }>(req, 200_000);
  if (!Array.isArray(b.events) || b.events.length > 200) throw new HttpError(400, "invalid", "Send up to 200 events");
  if (!policiesOf(account.id).itemUsageReporting) return json({ accepted: 0 });
  const now = Date.now();
  const client = one<{ device_name: string }>("SELECT device_name FROM sessions WHERE id = ?", sessionId)?.device_name ?? null;
  const ip = clientIp(req);
  const canOpen = new Map<string, boolean>();
  let accepted = 0;
  tx(() => {
    for (const e of b.events!) {
      if (!e || !ID.test(String(e.itemId)) || !ID.test(String(e.vaultId)) || !ITEM_USAGE_ACTIONS.includes(e.action as ItemUsageAction)) continue;
      if (!canOpen.has(e.vaultId)) canOpen.set(e.vaultId, !!effectiveAccess(user.id, e.vaultId));
      if (!canOpen.get(e.vaultId) || !one("SELECT 1 FROM items WHERE id = ? AND vault_id = ?", e.itemId, e.vaultId)) continue;
      // Stored at the time the server receives it (apps send reports within seconds), so the Events API's
      // cursors, which follow insertion order, never skip a late report.
      const at = now;
      const field = e.field && FIELDS.has(e.field) ? e.field : null;
      run(
        "INSERT INTO item_usage (id, account_id, user_id, vault_id, item_id, action, field, client, ip, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        newId(), account.id, user.id, e.vaultId, e.itemId, e.action, field, client, ip, at,
      );
      accepted++;
    }
  });
  return json({ accepted });
});
