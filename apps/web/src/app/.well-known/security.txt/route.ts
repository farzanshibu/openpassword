import { HttpError, route } from "@/server/http";

/**
 * security.txt (RFC 9116): who to tell about a security problem with this server, from SECURITY_CONTACT — email
 * addresses and/or https:// links, separated by commas or spaces. Without it there is no security.txt (404): an
 * address nobody reads is worse than none. Vulnerabilities in OpenPassword itself: see SECURITY.md in the repository.
 */

const DAY = 24 * 3600_000;

function contacts(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(/[\s,]+/)
    .map((c) => (/^[^@:/]+@[^@:/]+\.[^@:/]+$/.test(c) ? `mailto:${c}` : c))
    .filter((c) => /^(mailto:[^@]+@[^@]+|https:\/\/.+|tel:\+?[\d-]+)$/i.test(c));
}

export const GET = route(async () => {
  const list = contacts(process.env.SECURITY_CONTACT);
  if (!list.length) throw new HttpError(404, "not_found", "No security contact is configured");
  const base = process.env.PUBLIC_URL?.trim().replace(/\/$/, "");
  // served live, so the date moves with it: always about half a year ahead, changing at most daily
  const expires = new Date((Math.floor(Date.now() / DAY) + 180) * DAY).toISOString();
  const lines = [
    "# Security contact for this OpenPassword server (RFC 9116).",
    ...list.map((c) => `Contact: ${c}`),
    `Expires: ${expires}`,
    "Preferred-Languages: en",
    ...(base?.startsWith("https://") ? [`Canonical: ${base}/.well-known/security.txt`] : []),
  ];
  return new Response(lines.join("\n") + "\n", { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=3600" } });
});
