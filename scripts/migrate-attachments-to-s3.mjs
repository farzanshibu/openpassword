#!/usr/bin/env node
// Copies attachments from the data directory into the S3 bucket. See docs/self-hosting.md#s3-compatible-storage.
//
//   node scripts/migrate-attachments-to-s3.mjs [--data-dir <dir>] [--delete-local] [--dry-run]
//
// Needs the S3_* settings. Safe to run while OpenPassword is running and safe to repeat: files already in the bucket are
// skipped. Run it, set ATTACHMENT_STORAGE=s3, restart OpenPassword, and run it once more for what was uploaded meanwhile.

import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { DB_FILE, FILES_DIR, SECRET_FILE, UserError, dataDirFrom, dropPrivileges, fmtBytes, main, s3FromEnv, sqlite } from "./lib/backup-lib.mjs";
import { OWNER_OBJECT, ownerMarker } from "./lib/s3.mjs";

const HELP = `Usage: node scripts/migrate-attachments-to-s3.mjs [options]

Uploads the attachments in the data directory to the S3 bucket configured with S3_BUCKET, S3_ACCESS_KEY_ID,
S3_SECRET_ACCESS_KEY, and optionally S3_ENDPOINT, S3_REGION, S3_PATH_STYLE, S3_PREFIX.

Options:
  --data-dir <dir>   OpenPassword data directory (OPENPASSWORD_DATA_DIR; default apps/web/.data)
  --delete-local     After reading each object back and comparing it byte for byte, delete the local file
  --dry-run          Only report what would be uploaded
`;

main(async () => {
  const { values } = parseArgs({
    options: { "data-dir": { type: "string" }, "delete-local": { type: "boolean" }, "dry-run": { type: "boolean" }, help: { type: "boolean", short: "h" } },
  });
  if (values.help) return void console.log(HELP);
  const dataDir = dataDirFrom(values["data-dir"]);
  const s3 = s3FromEnv({ required: true });
  const dbPath = path.join(dataDir, DB_FILE);
  const databaseUrl = process.env.DATABASE_URL?.trim(); // PostgreSQL, as for the server
  if (!databaseUrl && !fs.existsSync(dbPath)) throw new UserError(`No database at ${dbPath}.`);
  dropPrivileges(dataDir);

  let rows;
  if (databaseUrl) {
    const { default: pg } = await import("pg");
    const client = new pg.Client({ connectionString: databaseUrl, application_name: "openpassword migrate-attachments-to-s3" });
    await client.connect();
    try {
      rows = (await client.query("SELECT id, size FROM files ORDER BY created_at")).rows.map((r) => ({ id: r.id, size: Number(r.size) }));
    } finally {
      await client.end();
    }
  } else {
    const { DatabaseSync } = await sqlite();
    const db = new DatabaseSync(dbPath, { readOnly: true, timeout: 30_000 });
    try {
      rows = db.prepare("SELECT id, size FROM files ORDER BY created_at").all();
    } finally {
      db.close();
    }
  }

  // Refuse to mix two installations in one prefix: each would delete the other's objects as leftovers.
  const secretPath = path.join(dataDir, SECRET_FILE);
  const secretFromEnv = process.env.OPENPASSWORD_SERVER_SECRET?.trim();
  if (secretFromEnv || fs.existsSync(secretPath)) {
    const mine = ownerMarker(secretFromEnv ? Buffer.from(secretFromEnv, "base64") : fs.readFileSync(secretPath));
    const found = await s3.get(OWNER_OBJECT);
    if (found && (await new Response(found.body).text()).trim() !== mine) {
      throw new UserError(`The prefix "${s3.config.prefix}" in ${s3.describe()} belongs to another OpenPassword installation. Use a bucket or S3_PREFIX of its own.`);
    }
    if (!found && !values["dry-run"]) await s3.put(OWNER_OBJECT, Buffer.from(mine));
  }

  const remote = new Map();
  for await (const o of s3.list()) remote.set(o.name, o.size);

  console.log(`${rows.length} attachment(s) in ${dataDir} → ${s3.describe()}, prefix "${s3.config.prefix}"`);
  let uploaded = 0;
  let bytes = 0;
  let present = 0;
  let deleted = 0;
  const problems = [];
  for (const { id, size } of rows) {
    const file = path.join(dataDir, FILES_DIR, id);
    const local = fs.existsSync(file) ? fs.readFileSync(file) : null;
    try {
      if (remote.get(id) === (local?.length ?? size)) present++;
      else if (!local) {
        problems.push(`${id}: neither in ${FILES_DIR}/ nor in the bucket`);
        continue;
      } else {
        uploaded++;
        bytes += local.length;
        if (values["dry-run"]) continue;
        await s3.put(id, local);
        const stored = await s3.head(id);
        if (stored?.size !== local.length) throw new Error(`the bucket holds ${stored?.size ?? "nothing"} instead of ${local.length} bytes`);
      }
      if (values["delete-local"] && local && !values["dry-run"]) {
        const object = await s3.get(id);
        if (!object || !Buffer.from(await new Response(object.body).arrayBuffer()).equals(local)) {
          throw new Error("the object in the bucket differs from the local file, which was kept");
        }
        fs.rmSync(file);
        deleted++;
      }
    } catch (e) {
      problems.push(`${id}: ${e.message}`);
    }
  }
  console.log(
    `${values["dry-run"] ? "Would upload" : "Uploaded"} ${uploaded} (${fmtBytes(bytes)}), ${present} already in the bucket` +
      (values["delete-local"] ? `, ${deleted} local file(s) deleted` : ""),
  );
  for (const p of problems.slice(0, 20)) console.error(`  ${p}`);
  if (problems.length) {
    console.error(`${problems.length} attachment(s) need attention.`);
    return 1;
  }
});
