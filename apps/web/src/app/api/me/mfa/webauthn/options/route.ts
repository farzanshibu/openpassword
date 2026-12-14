import { requireUser, throttle } from "@/server/auth";
import { json, route } from "@/server/http";
import { registrationOptions } from "@/server/mfa";

/** WebAuthn creation options for adding a security key (the challenge is kept for 5 minutes, single use). */
export const POST = route(async (req) => {
  const { user } = requireUser(req, { mfaExempt: true });
  throttle(`webauthn-options:${user.id}`, 20);
  return json(registrationOptions(req, user));
});
