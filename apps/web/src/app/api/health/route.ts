import { SCHEMA_VERSION, one } from "@/server/db";
import { json, route } from "@/server/http";
import { logger } from "@/server/log";
import { APP_VERSION } from "@/server/version";

/** Liveness/readiness probe for Docker and reverse proxies: no auth, checks the database. */
export const GET = route(async () => {
  try {
    one("SELECT 1");
    return json({ status: "ok", version: APP_VERSION, schemaVersion: SCHEMA_VERSION });
  } catch (e) {
    logger.error("health check: database unavailable", { err: e });
    return json({ status: "error", error: "database unavailable", version: APP_VERSION, schemaVersion: SCHEMA_VERSION }, { status: 503 });
  }
});
