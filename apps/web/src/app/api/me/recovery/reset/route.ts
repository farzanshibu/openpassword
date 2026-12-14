import { cancelResetFromDevice } from "@/server/account-reset";
import { requireUser } from "@/server/auth";
import { noContent, route } from "@/server/http";

/** Cancel a pending "start over" from a signed-in device. */
export const DELETE = route(async (req) => {
  cancelResetFromDevice(req, requireUser(req, { mfaExempt: true }).user);
  return noContent();
});
