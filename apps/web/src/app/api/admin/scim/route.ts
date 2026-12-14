import type { ScimSettings } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { body, json, logActivity, route } from "@/server/http";
import { saveScimSettings, scimAdminInfo } from "@/server/scim";

/** Admin console → Integrations → SCIM provisioning. */
export const GET = route(async (req) => json(scimAdminInfo(requireAdmin(req).account.id)));

export const PUT = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const settings = saveScimSettings(account.id, await body<Partial<ScimSettings>>(req, 10_000));
  logActivity(req, account.id, user.id, "scim.settings", { type: "account", id: account.id }, { ...settings });
  return json(settings);
});
