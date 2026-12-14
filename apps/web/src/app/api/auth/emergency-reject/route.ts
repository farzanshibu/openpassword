import { throttle } from "@/server/auth";
import { rejectByToken } from "@/server/emergency";
import { body, clientIp, noContent, route } from "@/server/http";

/** The "reject" link in the email about an emergency access request. It works without signing in: it only protects. */
export const POST = route(async (req) => {
  throttle(`emergency-reject:${clientIp(req)}`, 30);
  const b = await body<{ id?: string; token?: string }>(req);
  rejectByToken(req, String(b.id ?? ""), String(b.token ?? ""));
  return noContent();
});
