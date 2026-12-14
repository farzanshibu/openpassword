import { throttle } from "@/server/auth";
import { clientIp, json, route } from "@/server/http";
import { passkeyRequestOptions } from "@/server/passkeys";

/** Passkey sign-in, step 1: a single-use challenge. No email address: the passkey says whose it is. */
export const POST = route(async (req) => {
  throttle(`passkey-options:${clientIp(req)}`, 60);
  return json(passkeyRequestOptions(req));
});
