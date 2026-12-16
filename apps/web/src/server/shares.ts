import "server-only";
import crypto from "node:crypto";
import type { ShareRecord } from "@openpassword/core";
import { throttle } from "./auth";
import { one, run, serialized } from "./db";
import { HttpError, clientIp, logActivity, sha256hex } from "./http";
import { sendMail } from "./mail";
import { msg } from "@openpassword/core";

export interface ShareRow {
  id: string;
  account_id: string;
  item_id: string;
  vault_id: string;
  created_by: string;
  enc: string;
  expires_at: number;
  one_time: number;
  emails: string;
  views: number;
  revoked: number;
  created_at: number;
  /** hex sha256 of the retrieval token (format-2 links); null for format-1 links (schema v4) */
  token_hash: string | null;
}

/** One answer for "no such link", "wrong token", expired, revoked and used up, so a link's id reveals nothing. */
const gone = () => new HttpError(410, "expired", msg("This link has expired or is no longer available."));

export const TOKEN_HASH = /^[0-9a-f]{64}$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

function tokenMatches(token: unknown, tokenHash: string): boolean {
  if (typeof token !== "string" || !TOKEN.test(token)) return false;
  const h = crypto.createHash("sha256").update(Buffer.from(token, "base64url")).digest();
  return crypto.timingSafeEqual(h, Buffer.from(tokenHash, "hex"));
}

/**
 * The share a request may open: it exists, is live, and — for format-2 links — the request holds the retrieval
 * token derived from the link's secret. `token` undefined means the legacy GET by id, which only format-1 links
 * allow. Every failure looks the same.
 */
export function shareFor(req: Request, id: string, token: string | null | undefined): ShareRow {
  // Generous for people, but keeps anyone from hammering the endpoint for ids and tokens.
  throttle(`share-open:${clientIp(req) ?? "unknown"}`, 120, 60_000);
  const s = one<ShareRow>("SELECT * FROM shares WHERE id = ?", String(id));
  if (!s || s.revoked || s.expires_at < Date.now() || (s.one_time && s.views > 0)) throw gone();
  if (s.token_hash) {
    if (token === undefined || !tokenMatches(token, s.token_hash)) throw gone();
  }
  return s;
}

/**
 * Email check (for links restricted to people) and the view itself: counts it, logs it and returns the encrypted
 * snapshot. The first call with an address sends a code to it; the next call with address + code opens the item.
 */
export async function openShare(req: Request, s: ShareRow, emailIn: unknown, codeIn: unknown): Promise<ShareRecord> {
  const id = s.id;
  const emails = JSON.parse(s.emails) as string[];
  if (emails.length) {
    const email = String(emailIn ?? "").trim().toLowerCase();
    const code = String(codeIn ?? "").replace(/\D/g, "");
    if (!email) throw new HttpError(401, "email_required", msg("This item was shared with specific people. Enter your email address to view it."));
    if (!code) {
      throttle(`share-code:${id}:${clientIp(req)}`, 5, 600_000);
      if (emails.includes(email)) {
        const c = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
        run(
          `INSERT INTO share_codes (share_id, email, code_hash, expires_at, attempts) VALUES (?,?,?,?,0)
           ON CONFLICT(share_id, email) DO UPDATE SET code_hash = excluded.code_hash, expires_at = excluded.expires_at, attempts = 0`,
          id, email, sha256hex(`${id}:${c}`), Date.now() + 10 * 60_000,
        );
        const by = one<{ name: string }>("SELECT name FROM users WHERE id = ?", s.created_by);
        await sendMail({
          to: email,
          subject: `Your code to view the item ${by?.name ?? "someone"} shared`,
          title: "Your verification code",
          paragraphs: [`Enter this code to view the item ${by?.name ?? "someone"} shared with you:`, c, "The code expires in 10 minutes. If you didn't ask for it, you can ignore this email."],
        });
      }
      // Same answer either way, so the link doesn't reveal who it was shared with.
      throw new HttpError(401, "code_sent", `If ${email} can view this item, we sent a 6-digit code to it.`);
    }
    // Check, count and use the code in one step, so concurrent guesses (on any server process) can't exceed the limit.
    serialized(() => {
      const row = one<{ code_hash: string; expires_at: number; attempts: number }>("SELECT * FROM share_codes WHERE share_id = ? AND email = ?", id, email);
      if (!row || row.expires_at < Date.now() || row.attempts >= 5) throw new HttpError(401, "code_invalid", msg("That code has expired. Request a new one."));
      if (row.code_hash !== sha256hex(`${id}:${code}`)) {
        run("UPDATE share_codes SET attempts = attempts + 1 WHERE share_id = ? AND email = ?", id, email);
        throw new HttpError(401, "code_invalid", msg("That code isn't right."));
      }
      run("DELETE FROM share_codes WHERE share_id = ? AND email = ?", id, email);
    });
  }
  // A one-time link is used up by exactly one request, even when two arrive together.
  const counted = s.one_time
    ? run("UPDATE shares SET views = views + 1 WHERE id = ? AND views = 0", id)
    : run("UPDATE shares SET views = views + 1 WHERE id = ?", id);
  if (s.one_time && Number(counted.changes) === 0) throw gone();
  logActivity(req, s.account_id, null, "share.view", { type: "item", id: s.item_id }, { shareId: id, format: s.token_hash ? 2 : 1 });
  const by = one<{ name: string }>("SELECT name FROM users WHERE id = ?", s.created_by);
  return {
    id: s.id,
    enc: JSON.parse(s.enc),
    expiresAt: s.expires_at,
    oneTime: !!s.one_time,
    views: s.views + 1,
    emails: [],
    sharedBy: by?.name ?? "Someone",
    createdAt: s.created_at,
  };
}
