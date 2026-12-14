import { requireUser, throttle } from "@/server/auth";
import { json, route } from "@/server/http";
import { assertionOptions } from "@/server/mfa";
import { travelChallengeKey } from "@/server/travel";

/** WebAuthn request options for confirming "turn off Travel Mode" with a security key (see server/travel.ts). */
export const POST = route(async (req) => {
  const { user } = requireUser(req, { mfaExempt: true });
  throttle(`travel-webauthn:${user.id}`, 20);
  return json(assertionOptions(req, user, travelChallengeKey(user.id)));
});
