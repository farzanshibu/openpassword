import { iconDomain } from "@openpassword/core";
import { requireUser, throttle } from "@/server/auth";
import { HttpError, policiesOf, route } from "@/server/http";
import { iconFor } from "@/server/icons";
import { msg } from "@openpassword/core";

/**
 * GET /api/icons?domain=figma.com → the website's logo (PNG/ICO/JPEG/GIF/WebP), fetched and cached by this
 * server; 404 when there's none. Signed-in people only; the account's "websiteIcons" policy can turn it off.
 * Images are served with a sandboxing CSP and nosniff so they can never run as a page on this origin.
 */
export const GET = route(async (req) => {
  const { user, account } = requireUser(req);
  if (!policiesOf(account.id).websiteIcons) throw new HttpError(403, "icons_disabled", msg("Website icons are turned off for this account"));
  const domain = iconDomain(new URL(req.url).searchParams.get("domain") ?? "");
  if (!domain) throw new HttpError(400, "invalid", "Invalid domain");
  const { icon, fetched } = await iconFor(domain);
  if (fetched) throttle(`icons:${user.id}`, 240, 60_000); // only lookups that went to the network count
  const headers = { "x-content-type-options": "nosniff", "content-security-policy": "default-src 'none'; sandbox", "cache-control": "private, max-age=86400" };
  if (!icon) return new Response(null, { status: 404, headers });
  return new Response(new Uint8Array(icon.body), {
    headers: { ...headers, "content-type": icon.type, "cache-control": "private, max-age=604800" },
  });
});
