import { requireUser } from "@/server/auth";
import { HttpError, route } from "@/server/http";
import { msg } from "@openpassword/core";

/**
 * Retired: wrapping the account key to a public key the server hands out let a malicious server substitute its own
 * key. New devices are approved over a code-checked link instead (POST /api/me/devices/[id]/link).
 */
export const POST = route<RouteContext<"/api/me/devices/[id]/approve">>(async (req) => {
  requireUser(req, { mfaExempt: true });
  throw new HttpError(410, "link_required", msg("Approving a device now needs the code shown on the device. Update OpenPassword and approve it again."));
});
