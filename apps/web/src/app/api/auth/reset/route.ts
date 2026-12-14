import { cancelResetByLink, completeReset, confirmReset, resetStatus, startReset, verifyReset, type ResetCompletion } from "@/server/account-reset";
import { normalizeEmail } from "@/server/auth";
import { HttpError, body, json, noContent, route } from "@/server/http";
import { msg } from "@openpassword/core";

/** Starting over when every way in is lost: see server/account-reset.ts. */
export const POST = route(async (req) => {
  const b = await body<Record<string, unknown>>(req);
  const id = String(b.resetId ?? "");
  switch (b.action) {
    case "start":
      return json(startReset(req, normalizeEmail(b.email)));
    case "verify":
      return json(verifyReset(req, id, String(b.code ?? "").replace(/\D/g, "")));
    case "status":
      return json(resetStatus(req, id, b.token));
    case "confirm":
      return json(confirmReset(req, id, b.token, b.phrase));
    case "cancel":
      cancelResetByLink(req, id, b.token);
      return noContent();
    case "complete":
      return completeReset(req, b as unknown as ResetCompletion);
    default:
      throw new HttpError(400, "invalid", msg("Invalid request"));
  }
});
