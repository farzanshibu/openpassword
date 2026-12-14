import "server-only";
import pkg from "../../package.json";

/**
 * The server's version: `version` in apps/web/package.json is the single source. The backup scripts read the
 * same field (scripts/lib/backup-lib.mjs), and release tags (vX.Y.Z) must match it.
 */
export const APP_VERSION: string = pkg.version;
