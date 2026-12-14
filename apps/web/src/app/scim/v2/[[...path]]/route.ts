import { handleScim, scimRoute } from "@/server/scim";

/** SCIM 2.0 for identity providers (docs/scim.md): /scim/v2/{Users,Groups,ServiceProviderConfig,ResourceTypes,Schemas}. */
const handler = scimRoute<{ params: Promise<{ path?: string[] }> }>(async (req, token, ctx) => handleScim(req, token, (await ctx.params).path ?? []));

export { handler as DELETE, handler as GET, handler as PATCH, handler as POST, handler as PUT };
