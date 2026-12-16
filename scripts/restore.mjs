#!/usr/bin/env node
// Restore an OpenPassword backup into a data directory. See docs/self-hosting.md#restore.
//
//   node scripts/restore.mjs <backup file> [--force] [--data-dir <dir>]
//
// The archive is fully verified (decryption, checksums, database integrity, schema version) in a
// staging folder inside the data directory before anything existing is touched. Backups from older
// versions are fine: OpenPassword upgrades their database when it starts. Newer ones are refused. With --force, the
// current contents are moved aside to <data dir>/pre-restore-<time>/ rather than deleted.
//
// With ATTACHMENT_STORAGE=s3 (and the S3_* settings) the backup's attachments are uploaded to the bucket instead of
// being written to <data dir>/files.

import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import {
  DB_FILE,
  FILES_DIR,
  SECRET_FILE,
  UserError,
  buildInfo,
  closeArchive,
  databaseInUse,
  dataDirFrom,
  dropPrivileges,
  fmtBytes,
  main,
  openArchive,
  passphraseFrom,
  readArchive,
  s3FromEnv,
  schemaCompatibility,
  timestamp,
} from "./lib/backup-lib.mjs";

const HELP = `Usage: node scripts/restore.mjs <backup file> [options]

Restores a backup made by scripts/backup.mjs into the OpenPassword data directory.
Stop OpenPassword first (docker compose stop web).

Options:
  --data-dir <dir>          Data directory to restore into (OPENPASSWORD_DATA_DIR; default apps/web/.data)
  --force                   Replace existing data (it's moved to <data dir>/pre-restore-<time>/)
  --passphrase-file <file>  Passphrase for an encrypted backup (or BACKUP_PASSPHRASE[_FILE])
  --skip-schema-check       Restore even if this version can't open the backup's database schema
                            (older schemas are upgraded automatically when OpenPassword starts)

With ATTACHMENT_STORAGE=s3 (and S3_*) attachments are restored into the bucket.
`;

/** Paths in the data directory that make up an installation (and that a restore replaces). */
const MANAGED = [DB_FILE, `${DB_FILE}-wal`, `${DB_FILE}-shm`, `${DB_FILE}-journal`, SECRET_FILE, FILES_DIR];

function existingData(dataDir) {
  const found = [];
  for (const name of MANAGED) {
    const p = path.join(dataDir, name);
    if (!fs.existsSync(p)) continue;
    if (name === FILES_DIR) {
      const n = fs.readdirSync(p).length;
      if (n) found.push(`${FILES_DIR}/ (${n} file${n === 1 ? "" : "s"})`);
    } else found.push(name);
  }
  return found;
}

const STOP_HINT =
  "OpenPassword is still running (the database is in use). Stop it first:\n" +
  "  docker compose stop web        (Docker)\n" +
  "  or stop `npm start` / `npm run dev`";

main(async () => {
  if (process.env.DATABASE_URL?.trim()) {
    throw new UserError(
      "DATABASE_URL is set: this installation keeps its data in PostgreSQL, and restore.mjs restores SQLite backups. " +
        "Restore a pg_dump backup with pg_restore: see docs/self-hosting.md#backups-with-postgresql.",
    );
  }
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      "data-dir": { type: "string" },
      force: { type: "boolean" },
      "passphrase-file": { type: "string" },
      "skip-schema-check": { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (values.help) return void console.log(HELP);
  if (positionals.length !== 1) throw new UserError(`Expected exactly one backup file.\n\n${HELP}`);

  const file = path.resolve(positionals[0]);
  const dataDir = dataDirFrom(values["data-dir"]);
  const passphrase = passphraseFrom(values["passphrase-file"]);
  const s3 = s3FromEnv();
  const archive = openArchive(file); // opened before dropping privileges, in case it's root-owned
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  dropPrivileges(dataDir);

  const dbPath = path.join(dataDir, DB_FILE);
  let staging;
  try {
    if (await databaseInUse(dbPath)) throw new UserError(STOP_HINT);
    const existing = existingData(dataDir);
    if (existing.length && !values.force) {
      throw new UserError(
        `${dataDir} already contains an OpenPassword installation (${existing.join(", ")}).\n` +
          "Re-run with --force to replace it; the current data will be moved to a pre-restore-<time> folder inside it.",
      );
    }

    console.log(`Restoring ${path.basename(file)}${archive.encrypted ? " (encrypted)" : ""} into ${dataDir}`);
    staging = fs.mkdtempSync(path.join(dataDir, ".restore-"));
    const r = await readArchive(archive, { passphrase, extractTo: staging });
    const m = r.manifest;
    console.log(`  verified: created ${m.createdAt}, app ${m.appVersion ?? "?"}, schema v${m.schemaVersion}, ${r.entries} files (${fmtBytes(r.bytes)})`);

    const compat = schemaCompatibility(m.schemaVersion);
    let upgradeNote = null;
    if (compat == null) {
      console.log("  note: couldn't determine which schema version this OpenPassword expects; skipping that check");
    } else if (!compat.ok && !values["skip-schema-check"]) {
      throw new UserError(`This backup can't be restored with this version of OpenPassword: ${compat.reason}`);
    } else if (compat.ok && compat.upgrade) {
      upgradeNote =
        `This backup uses database schema v${m.schemaVersion}; OpenPassword upgrades it to v${buildInfo().schemaVersion} when it starts ` +
        "(and keeps a copy of the restored database next to it, openpassword-v" + m.schemaVersion + "-pre-migration-<time>.db).";
    }
    const excluded = m.attachments?.included === false;
    if (excluded) {
      console.log(
        s3
          ? `  note: this backup has no attachments; ${s3.describe()} must still hold them`
          : "  WARNING: the attachments were kept in S3 and aren't in this backup; configure ATTACHMENT_STORAGE=s3 with that bucket or they stay missing",
      );
    } else if (r.missingAttachments.length) {
      console.log(`  WARNING: ${r.missingAttachments.length} attachment(s) referenced by the database aren't in the backup`);
    }

    // Before anything local changes, so a failed upload leaves the installation as it was. Objects never change
    // once written (they're named by file id), so ones already in the bucket stay.
    const stagedFiles = path.join(staging, FILES_DIR);
    if (s3 && fs.existsSync(stagedFiles)) {
      let uploaded = 0;
      const names = fs.readdirSync(stagedFiles);
      for (const name of names) {
        const p = path.join(stagedFiles, name);
        if ((await s3.head(name))?.size !== fs.statSync(p).size) {
          await s3.put(name, fs.readFileSync(p));
          uploaded++;
        }
        fs.rmSync(p);
      }
      if (names.length) console.log(`  attachments: ${uploaded} uploaded to ${s3.describe()}, ${names.length - uploaded} already there`);
    }

    // Last check right before swapping, in case OpenPassword was started meanwhile.
    if (await databaseInUse(dbPath)) throw new UserError(STOP_HINT);
    let movedTo = null;
    const filesDir = path.join(dataDir, FILES_DIR);
    if (fs.existsSync(filesDir) && !fs.readdirSync(filesDir).length) fs.rmdirSync(filesDir);
    if (MANAGED.some((n) => fs.existsSync(path.join(dataDir, n)))) {
      movedTo = path.join(dataDir, `pre-restore-${timestamp()}`);
      fs.mkdirSync(movedTo, { mode: 0o700 });
      for (const name of MANAGED) {
        const p = path.join(dataDir, name);
        if (fs.existsSync(p)) fs.renameSync(p, path.join(movedTo, name));
      }
    }
    for (const name of [DB_FILE, SECRET_FILE, FILES_DIR]) {
      const p = path.join(staging, name);
      if (fs.existsSync(p)) fs.renameSync(p, path.join(dataDir, name));
    }
    fs.mkdirSync(path.join(dataDir, FILES_DIR), { recursive: true, mode: 0o700 });
    for (const name of [DB_FILE, SECRET_FILE]) {
      const p = path.join(dataDir, name);
      if (fs.existsSync(p)) fs.chmodSync(p, 0o600);
    }

    const c = r.db.counts;
    console.log(`Restored: ${c.accounts} account(s), ${c.users} user(s), ${c.vaults} vault(s), ${c.items} item(s), ${c.attachments} attachment(s).`);
    if (!r.hasSecret) console.log("  note: the backup had no server.secret; OpenPassword will create a new one.");
    if (movedTo) console.log(`The previous data was moved to ${movedTo} — delete it once you've checked the restore.`);
    if (upgradeNote) console.log(upgradeNote);
    if (s3) {
      console.log(
        "Attachments uploaded after this backup have no record in it, so the clean-up removes them from the bucket within hours. " +
          "If you may want to go forward again, copy the bucket (or turn on versioning) before starting OpenPassword.",
      );
    }
    console.log("Now start OpenPassword again (docker compose start web) and sign in.");
  } finally {
    closeArchive(archive);
    if (staging) fs.rmSync(staging, { recursive: true, force: true });
  }
});
