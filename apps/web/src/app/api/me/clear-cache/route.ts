import { requireUser } from "@/server/auth";
import { noContent, route } from "@/server/http";

/**
 * Empties this browser's HTTP cache for the server (Clear-Site-Data: "cache"). The app calls it when Travel Mode
 * turns on: cached website logos (/api/icons?domain=…) would otherwise still name the sites saved in vaults that
 * were just removed from the device. Leaves cookies, storage and the service worker's offline copy of the app alone.
 */
export const POST = route(async (req) => {
  requireUser(req, { mfaExempt: true });
  return noContent({ "clear-site-data": '"cache"', "cache-control": "no-store" });
});
