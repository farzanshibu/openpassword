import type { EncBlob, PublicKeyJwk } from "@openpassword/core";
import { requireAdminOrProvisioner } from "@/server/auth";
import { groupInfo, putGroupKeys, type GroupRow } from "@/server/admin";
import { one, run, tx } from "@/server/db";
import { HttpError, body, json, logActivity, route } from "@/server/http";
import { provisionerGroupKeys } from "@/server/scim";
import { needPublicKey } from "@/server/keys";
import { msg } from "@openpassword/core";

/** Give a group its keypair (once), e.g. the built-in Team Members group. */
export const PUT = route<RouteContext<"/api/admin/groups/[id]/keys">>(async (req, ctx) => {
  const { id } = await ctx.params;
  const { user, account, provisioner } = requireAdminOrProvisioner(req);
  const g = one<GroupRow>("SELECT * FROM groups_ WHERE id = ? AND account_id = ?", id, account.id);
  if (!g) throw new HttpError(404, "not_found", msg("Group not found"));
  const b = await body<{ publicKey: PublicKeyJwk; encPrivateKey: EncBlob; keys: { userId: string; encGroupKey: string }[] }>(req, 2_000_000);
  if (g.public_key) throw new HttpError(409, "exists", msg("This group already has keys"));
  if (!b.encPrivateKey?.ct) throw new HttpError(400, "invalid", "Invalid group keys");
  const publicKey = needPublicKey(b.publicKey, "Invalid group keys");
  if (provisioner) provisionerGroupKeys(req, account.id, user.id, id, b.keys);
  tx(() => {
    run("UPDATE groups_ SET public_key = ?, enc_private_key = ? WHERE id = ?", JSON.stringify(publicKey), JSON.stringify(b.encPrivateKey), id);
    putGroupKeys(account.id, id, b.keys);
  });
  logActivity(req, account.id, user.id, "group.keys", { type: "group", id });
  return json(groupInfo(one<GroupRow>("SELECT * FROM groups_ WHERE id = ?", id)!, user.id));
});
