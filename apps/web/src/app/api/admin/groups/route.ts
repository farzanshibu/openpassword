import type { EncBlob, PublicKeyJwk } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { groupInfo, putGroupKeys, type GroupRow } from "@/server/admin";
import { all, one, run, tx } from "@/server/db";
import { HttpError, body, json, logActivity, need, route } from "@/server/http";
import { needPublicKey } from "@/server/keys";

export const GET = route(async (req) => {
  const { user, account } = requireAdmin(req);
  return json(all<GroupRow>("SELECT * FROM groups_ WHERE account_id = ? ORDER BY builtin DESC, name", account.id).map((g) => groupInfo(g, user.id)));
});

/** New group. The admin's browser creates the group keypair and wraps the group key for each holder. */
export const POST = route(async (req) => {
  const { user, account } = requireAdmin(req);
  const b = await body<{ id: string; name: string; description: string; publicKey: PublicKeyJwk; encPrivateKey: EncBlob; keys: { userId: string; encGroupKey: string }[] }>(req, 2_000_000);
  if (!b.encPrivateKey?.ct) throw new HttpError(400, "invalid", "Invalid group keys");
  const publicKey = needPublicKey(b.publicKey, "Invalid group keys");
  // The client picks the id: the group's private key is encrypted with the id as associated data.
  if (!/^[a-z0-9]{10,40}$/.test(b.id ?? "") || one("SELECT 1 FROM groups_ WHERE id = ?", b.id)) throw new HttpError(400, "invalid", "Invalid group id");
  const id = b.id;
  tx(() => {
    run(
      "INSERT INTO groups_ (id, account_id, name, description, builtin, public_key, enc_private_key, created_at) VALUES (?,?,?,?,0,?,?,?)",
      id, account.id, String(need(b.name, "name")).trim().slice(0, 80), String(b.description ?? "").slice(0, 500), JSON.stringify(publicKey), JSON.stringify(b.encPrivateKey), Date.now(),
    );
    putGroupKeys(account.id, id, b.keys);
  });
  logActivity(req, account.id, user.id, "group.create", { type: "group", id }, { name: b.name });
  return json(groupInfo(one<GroupRow>("SELECT * FROM groups_ WHERE id = ?", id)!, user.id));
});
