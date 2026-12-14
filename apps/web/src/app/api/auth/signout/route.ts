import { clearCookie, currentSession, tokenFrom } from "@/server/auth";
import { forgetRevocation } from "@/server/credentials";
import { run } from "@/server/db";
import { logActivity, noContent, route, sha256hex } from "@/server/http";

export const POST = route(async (req) => {
  const c = currentSession(req);
  const token = tokenFrom(req);
  if (token) run("DELETE FROM sessions WHERE token_hash = ?", sha256hex(token));
  forgetRevocation(token); // the device has heard why its session ended
  if (c) logActivity(req, c.account.id, c.user.id, "signout", { type: "user", id: c.user.id });
  return noContent({ "set-cookie": clearCookie });
});
