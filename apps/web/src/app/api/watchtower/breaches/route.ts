import type { Breach } from "@openpassword/core";
import { requireUser } from "@/server/auth";
import { json, route } from "@/server/http";

let cache: { at: number; data: Breach[] } | null = null;

/** Proxy + 24h cache of the public Have I Been Pwned breach list, used by Watchtower's Compromised Websites check. */
export const GET = route(async (req) => {
  requireUser(req);
  if (!cache || Date.now() - cache.at > 864e5) {
    try {
      const res = await fetch("https://haveibeenpwned.com/api/v3/breaches", {
        headers: { "user-agent": "OpenPassword-Watchtower" },
        signal: AbortSignal.timeout(10_000),
      });
      const list = (await res.json()) as { Name: string; Title: string; Domain: string; BreachDate: string; AddedDate: string; IsVerified: boolean }[];
      cache = {
        at: Date.now(),
        data: list
          .filter((b) => b.Domain && b.IsVerified)
          .map((b) => ({ domain: b.Domain.toLowerCase(), name: b.Name, title: b.Title, breachDate: b.BreachDate, addedDate: b.AddedDate })),
      };
    } catch {
      return json(cache?.data ?? []);
    }
  }
  return json(cache.data);
});
