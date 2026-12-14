import { requireUser } from "@/server/auth";
import { invite, listEmergency } from "@/server/emergency";
import { body, json, route } from "@/server/http";

export const GET = route(async (req) => json(listEmergency(requireUser(req, { active: true }).user)));

/** Invite someone to be an emergency contact. */
export const POST = route(async (req) => {
  const c = requireUser(req, { active: true });
  return json(invite(req, c, await body(req)));
});
