import { isProvisioner, requireUser } from "@/server/auth";
import { HttpError, json, route } from "@/server/http";
import { scimPending } from "@/server/scim";

/** The SCIM bridge's work list (docs/scim.md). Only the provisioner account. */
export const GET = route(async (req) => {
  const { user, account } = requireUser(req, { active: true, provisioner: true });
  if (!isProvisioner(user)) throw new HttpError(403, "forbidden", "Only the SCIM bridge account can read this");
  return json(scimPending(account.id, user.id));
});
