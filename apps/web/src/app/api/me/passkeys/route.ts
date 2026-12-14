import type { EncBlob, RegistrationResponseJSON } from "@openpassword/core";
import { requireUser, throttle } from "@/server/auth";
import { body, json, logActivity, route } from "@/server/http";
import { addPasskey, assertPasskeysAllowed, notifyPasskeyAdded, passkeysOf, toPasskey } from "@/server/passkeys";
import { refuseInTravelMode } from "@/server/travel";

export const GET = route(async (req) => {
  const { user } = requireUser(req, { mfaExempt: true });
  return json(passkeysOf(user.id).map(toPasskey));
});

/** Adds the passkey made with the options from /options, with the account key wrapped for it. */
export const POST = route(async (req) => {
  const { user, account, sessionId } = requireUser(req);
  assertPasskeysAllowed(user);
  refuseInTravelMode(user, "Turn off Travel Mode before adding a passkey.");
  throttle(`passkey-add:${user.id}`, 10);
  const b = await body<{ name: string; credential: RegistrationResponseJSON; encSymKey: EncBlob }>(req, 100_000);
  const row = await addPasskey(req, user, sessionId, b);
  logActivity(req, account.id, user.id, "passkey.add", { type: "user", id: user.id }, { key: row.name });
  notifyPasskeyAdded(req, user, row.name);
  return json(toPasskey(row));
});
