import "server-only";

/**
 * Server startup (from instrumentation.ts): opens the database — creating or upgrading it, see db.ts — so
 * problems surface before the first request. A database this version can't open (from a newer OpenPassword, or
 * an early development build) stops the server with a clear message instead of failing every request.
 */
export async function startup() {
  // `next build` opens the database in its own workers when it needs to; nothing to check there.
  if (process.env.NEXT_PHASE === "phase-production-build") return;
  try {
    const { DATA_DIR, SCHEMA_VERSION, all, dialect } = await import("./db");
    const { logger } = await import("./log");
    const { APP_VERSION } = await import("./version");
    // Created now if missing, and checked (OPENPASSWORD_SERVER_SECRET against server.secret) before any request.
    (await import("./http")).serverSecret();
    // Throws on an incomplete S3 configuration, so it stops the server here rather than failing uploads.
    const { describeStorage, unmigratedBlobs } = await import("./storage");
    logger.info("OpenPassword server starting", { version: APP_VERSION, schemaVersion: SCHEMA_VERSION, database: dialect, dataDir: DATA_DIR, attachments: describeStorage(), node: process.version });
    const ids = all<{ id: string }>("SELECT id FROM files").map((r) => r.id);
    // not awaited: an S3 that is still starting mustn't delay the server
    unmigratedBlobs(ids)
      .then((n) => n && logger.warn(`${n} attachment(s) are still only in the data directory: run scripts/migrate-attachments-to-s3.mjs`))
      .catch((e: Error) => logger.error("attachment storage isn't reachable", { error: e.message }));
    // Attachments nothing uses any more (and other expired data): a pass now, then hourly. See files.ts.
    (await import("./files")).startGarbageCollection();
    (await import("./recovery-overview")).startRecoveryReminders();
  } catch (e) {
    console.error(`\nOpenPassword can't start: ${(e as Error).message}\n`);
    if (process.env.NODE_ENV === "production") process.exit(1);
    throw e;
  }
}
