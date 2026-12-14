import { requireUser } from "@/server/auth";
import { json, route } from "@/server/http";
import { recoveryOverview } from "@/server/recovery-overview";

/** Every way back into this account: what's set up, and anything that's waiting for an answer. */
export const GET = route(async (req) => {
  const { user, account } = requireUser(req, { mfaExempt: true });
  return json(recoveryOverview(user, account));
});
