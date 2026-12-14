import type { MemberInfo } from "@openpassword/core";
import { requireAdmin } from "@/server/auth";
import { all } from "@/server/db";
import { json, route, type UserRow } from "@/server/http";
import { toUserWithTravel } from "@/server/travel";

export const GET = route(async (req) => {
  const { account } = requireAdmin(req);
  const rows = all<UserRow>("SELECT * FROM users WHERE account_id = ? AND kind = 'person' ORDER BY state = 'invited' DESC, name", account.id);
  return json(rows.map<MemberInfo>((r) => ({ ...toUserWithTravel(r), publicKey: JSON.parse(r.keyset).publicKey })));
});
