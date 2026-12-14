import { requireUser } from "@/server/auth";
import { myCollections } from "@/server/collections";
import { json, route } from "@/server/http";

/** My collections of vaults, encrypted with my account key (also part of every sync). */
export const GET = route(async (req) => {
  const { user } = requireUser(req);
  return json(myCollections(user.id));
});
