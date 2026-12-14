import { clearCookie, normalizeEmail, startSrp, throttle, tokenFrom } from "@/server/auth";
import { revocationOf, revokedError } from "@/server/credentials";
import { one } from "@/server/db";
import { body, clientIp, json, route, type UserRow } from "@/server/http";

/** SRP step 1: returns salt, iteration count and the server's public ephemeral B. */
export const POST = route(async (req) => {
  const b = await body<{ email: string; stamp?: string }>(req);
  const email = normalizeEmail(b.email);
  throttle(`srp:${clientIp(req)}`, 60);
  // This device was removed from the account: tell it (once its old session cookie or token shows up) to delete what
  // it keeps for the account before signing in again.
  const ended = revocationOf(tokenFrom(req));
  if (ended?.wipe) {
    const e = revokedError(ended);
    e.headers = { "set-cookie": clearCookie };
    throw e;
  }
  const user = one<UserRow>("SELECT * FROM users WHERE email = ?", email);
  return json(await startSrp(email, user, b.stamp));
});
