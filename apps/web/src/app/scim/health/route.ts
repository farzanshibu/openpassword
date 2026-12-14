import { scimJson, scimRoute } from "@/server/scim";

/** For the identity provider's connection test: 200 when the token works. */
export const GET = scimRoute(() => scimJson({ status: "ok" }));
