import type { SrpProof } from "@openpassword/core";
import { requireProof, requireUser, throttle } from "@/server/auth";
import { body, json, route } from "@/server/http";
import { assertPasskeysAllowed, passkeyCreationOptions } from "@/server/passkeys";
import { refuseInTravelMode } from "@/server/travel";

/** WebAuthn creation options for adding an account passkey. Needs a fresh proof of the account password. */
export const POST = route(async (req) => {
  const { user, sessionId } = requireUser(req);
  assertPasskeysAllowed(user);
  // a passkey opens every vault: don't add one while some are hidden for travel
  refuseInTravelMode(user, "Turn off Travel Mode before adding a passkey.");
  throttle(`passkey-register:${user.id}`, 10);
  const b = await body<{ proof?: SrpProof }>(req);
  await requireProof(user, b.proof);
  return json({ options: passkeyCreationOptions(req, user, sessionId) });
});
