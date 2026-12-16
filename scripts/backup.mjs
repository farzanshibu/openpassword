#!/usr/bin/env node
// OpenPassword backups. See docs/self-hosting.md#backups.
//
//   node scripts/backup.mjs [now]          take one backup now (default)
//   node scripts/backup.mjs schedule       keep taking backups every BACKUP_INTERVAL_HOURS
//   node scripts/backup.mjs verify <file>  check an existing backup
//   node scripts/backup.mjs list           list backups in the backup directory
//
// Options: --data-dir <dir> (OPENPASSWORD_DATA_DIR), --dir <dir> (BACKUP_DIR), --keep <n> (BACKUP_KEEP),
//          --passphrase-file <file> (BACKUP_PASSPHRASE_FILE; or BACKUP_PASSPHRASE)
//
// With ATTACHMENT_STORAGE=s3 (and the S3_* settings) attachments are downloaded from the bucket into the backup;
// BACKUP_ATTACHMENTS=false leaves them out, for a bucket that is backed up some other way.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";
import {
  DB_FILE,
  UserError,
  backupDirFrom,
  buildInfo,
  closeArchive,
  dataDirFrom,
  dropPrivileges,
  fmtBytes,
  listArchives,
  log,
  main,
  openArchive,
  passphraseFrom,
  readArchive,
  recordBackupInDataDir,
  s3FromEnv,
  schemaCompatibility,
  snapshotDatabase,
  timestamp,
  warn,
  writeArchive,
} from "./lib/backup-lib.mjs";

const HELP = `Usage: node scripts/backup.mjs [now|schedule|verify <file>|list] [options]

  now                  Take one backup now (default)
  schedule             Take a backup every BACKUP_INTERVAL_HOURS (default 24), keeping BACKUP_KEEP
  verify <file>        Check a backup: decrypt, checksums, database integrity
  list                 List the backups in the backup directory

Options:
  --data-dir <dir>         OpenPassword data directory (OPENPASSWORD_DATA_DIR; default apps/web/.data)
  --dir <dir>              Where backups go (BACKUP_DIR; default ./backups)
  --keep <n>               Keep the newest n backups, 0 = keep all (BACKUP_KEEP; default 14)
  --passphrase-file <file> Encrypt with the passphrase in this file (BACKUP_PASSPHRASE_FILE,
                           or put the passphrase itself in BACKUP_PASSPHRASE)

Attachments in S3 (ATTACHMENT_STORAGE=s3 and S3_*) are included unless BACKUP_ATTACHMENTS=false.
`;

const POSTGRES_NOTE =
  "DATABASE_URL is set: this installation keeps its data in PostgreSQL, and backup.mjs backs up the SQLite database. " +
  "Back up PostgreSQL with pg_dump — compose.ha.yml's pg-backup service (docker/pg-backup.sh) does it on a schedule, " +
  "together with server.secret and the attachments on disk. See docs/self-hosting.md#backups-with-postgresql.";

function intEnv(name, fallback, { min = 0 } = {}) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min) throw new UserError(`${name} must be a number ≥ ${min} (got ${JSON.stringify(raw)}).`);
  return n;
}

/** Status for the container healthcheck (`backup.mjs health`), only when BACKUP_STATUS_FILE is set. */
function writeStatus(status) {
  const file = process.env.BACKUP_STATUS_FILE;
  if (!file) return;
  try {
    let prev = {};
    try {
      prev = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch {
      /* first write */
    }
    const next = { ...prev, ...status, at: new Date().toISOString() };
    if (status.state === "ok") next.lastSuccess = next.at;
    fs.writeFileSync(file, JSON.stringify(next, null, 2));
  } catch (e) {
    warn(`couldn't write ${file}: ${e.message}`);
  }
}

let cleanupPaths = [];
function cleanup() {
  for (const p of cleanupPaths) fs.rmSync(p, { recursive: true, force: true });
  cleanupPaths = [];
}

/** Removes leftovers of interrupted runs (older than an hour, so a concurrent run isn't disturbed). */
function removeStaleTemp(dir) {
  for (const name of fs.readdirSync(dir)) {
    if (!name.startsWith(".openpassword-backup-")) continue;
    const p = path.join(dir, name);
    try {
      if (Date.now() - fs.statSync(p).mtimeMs > 3600_000) fs.rmSync(p, { recursive: true, force: true });
    } catch {
      /* gone */
    }
  }
}

function prune(dir, keep) {
  if (!keep) return;
  for (const old of listArchives(dir).slice(keep)) {
    fs.rmSync(old.path, { force: true });
    log(`removed old backup ${old.name} (BACKUP_KEEP=${keep})`);
  }
}

async function backupOnce({ dataDir, backupDir, passphrase, keep, s3, includeAttachments }) {
  const dbPath = path.join(dataDir, DB_FILE);
  if (!fs.existsSync(dbPath)) throw new UserError(`No database at ${dbPath} — nothing to back up yet.`);
  fs.mkdirSync(backupDir, { recursive: true });
  removeStaleTemp(backupDir);

  const stamp = timestamp();
  const ext = passphrase ? ".tar.gz.enc" : ".tar.gz";
  let name = `openpassword-backup-${stamp}${ext}`;
  for (let i = 2; fs.existsSync(path.join(backupDir, name)); i++) name = `openpassword-backup-${stamp}-${i}${ext}`;
  const finalPath = path.join(backupDir, name);
  const partial = path.join(backupDir, `.${name}.partial`);
  const tmpDir = fs.mkdtempSync(path.join(backupDir, `.openpassword-backup-${stamp}-`));
  cleanupPaths.push(partial, tmpDir);
  const started = Date.now();
  try {
    const snapshotPath = path.join(tmpDir, DB_FILE);
    const { schemaVersion } = await snapshotDatabase(dbPath, snapshotPath);
    const manifest = await writeArchive({ outPath: partial, snapshotPath, dataDir, schemaVersion, passphrase, s3, includeAttachments });
    fs.rmSync(snapshotPath, { force: true });

    // Read the archive back and check everything before calling it a backup.
    const archive = openArchive(partial);
    let result;
    try {
      result = await readArchive(archive, { passphrase, tmpDir });
    } finally {
      closeArchive(archive);
    }
    fs.renameSync(partial, finalPath);
    const size = fs.statSync(finalPath).size;
    const c = result.db.counts;
    log(
      `backup ${name} written and verified in ${((Date.now() - started) / 1000).toFixed(1)}s: ${fmtBytes(size)}, ` +
        `${c.users} user(s), ${c.items} item(s), ${c.attachments} attachment(s)` +
        (includeAttachments ? (s3 ? " (from S3)" : "") : " (in S3, NOT in this backup)") +
        `, schema v${schemaVersion}` +
        (passphrase ? ", encrypted" : ""),
    );
    if (!result.hasSecret) log("note: no server.secret in the data directory yet (OpenPassword creates it when first needed).");
    if (manifest.missing?.length) warn(`${manifest.missing.length} file(s) disappeared while backing up: ${manifest.missing.join(", ")}`);
    if (includeAttachments && result.missingAttachments.length) {
      warn(`${result.missingAttachments.length} attachment(s) referenced by the database aren't in files/: ${result.missingAttachments.slice(0, 5).join(", ")}`);
    }
    prune(backupDir, keep);
    recordBackupInDataDir(dataDir, {
      lastSuccess: new Date().toISOString(),
      lastFile: name,
      lastSize: size,
      schemaVersion,
      encrypted: !!passphrase,
    });
    return { file: finalPath, size, manifest };
  } catch (e) {
    recordBackupInDataDir(dataDir, { lastFailure: new Date().toISOString(), lastError: String(e.message ?? e).slice(0, 500) });
    throw e;
  } finally {
    cleanup();
  }
}

async function schedule(opts) {
  const hours = intEnv("BACKUP_INTERVAL_HOURS", 24);
  if (hours < 0.1) throw new UserError("BACKUP_INTERVAL_HOURS must be at least 0.1.");
  const interval = hours * 3600_000;
  const retry = Math.min(interval, 15 * 60_000);
  const startupDelay = intEnv("BACKUP_STARTUP_DELAY_SECONDS", 60) * 1000;
  let stopping = false;
  let wake = () => {};
  for (const sig of ["SIGTERM", "SIGINT"]) {
    process.on(sig, () => {
      log(`${sig} received, stopping`);
      stopping = true;
      cleanup();
      wake();
      process.exit(0);
    });
  }
  const sleepUntil = async (t) => {
    while (!stopping && Date.now() < t) {
      await new Promise((r) => {
        wake = r;
        setTimeout(r, Math.min(t - Date.now(), 3600_000));
      });
    }
  };

  const last = listArchives(opts.backupDir)[0];
  let next = Math.max(last ? last.time + interval : 0, Date.now() + startupDelay);
  log(
    `backup schedule: every ${hours}h, keeping ${opts.keep || "all"}, ${opts.passphrase ? "encrypted" : "NOT encrypted"}; ` +
      `data ${opts.dataDir} → ${opts.backupDir}; ` +
      (last ? `last backup ${last.name}; ` : "no backups yet; ") +
      `next at ${new Date(next).toISOString()}`,
  );
  writeStatus({ state: "scheduled", next: new Date(next).toISOString() });
  for (;;) {
    await sleepUntil(next);
    try {
      const r = await backupOnce(opts);
      next = Date.now() + interval;
      writeStatus({ state: "ok", file: path.basename(r.file), message: null, next: new Date(next).toISOString() });
    } catch (e) {
      const waiting = e instanceof UserError && /nothing to back up yet/.test(e.message);
      next = Date.now() + retry;
      if (waiting) log(`${e.message} Retrying at ${new Date(next).toISOString()}.`);
      else console.error(new Date().toISOString(), "BACKUP FAILED:", e instanceof UserError ? e.message : e);
      writeStatus({ state: waiting ? "waiting" : "error", message: e.message, next: new Date(next).toISOString() });
    }
  }
}

main(async () => {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      "data-dir": { type: "string" },
      dir: { type: "string" },
      keep: { type: "string" },
      "passphrase-file": { type: "string" },
      help: { type: "boolean", short: "h" },
    },
  });
  const [cmd = "now", ...rest] = positionals;
  if (values.help) return void console.log(HELP);

  if (cmd === "build-info") {
    // Used by the Dockerfile to record versions for the runtime image.
    return void console.log(JSON.stringify(buildInfo({ fromSource: true })));
  }
  if (cmd === "health") {
    const file = process.env.BACKUP_STATUS_FILE;
    if (!file || !fs.existsSync(file)) return 0;
    const s = JSON.parse(fs.readFileSync(file, "utf8"));
    console.log(JSON.stringify(s));
    return s.state === "error" ? 1 : 0;
  }

  const dataDir = dataDirFrom(values["data-dir"]);
  const backupDir = backupDirFrom(values.dir);
  const keep = values.keep !== undefined ? Number(values.keep) : intEnv("BACKUP_KEEP", 14);
  if (!Number.isInteger(keep) || keep < 0) throw new UserError("--keep / BACKUP_KEEP must be a whole number ≥ 0.");

  if (cmd === "list") {
    const all = listArchives(backupDir);
    if (!all.length) return void console.log(`No backups in ${backupDir}`);
    for (const a of all) console.log(`${a.name}  ${fmtBytes(a.size).padStart(8)}  ${new Date(a.time).toISOString()}${a.encrypted ? "  encrypted" : ""}`);
    return;
  }

  // Read the passphrase file (it may be root-only) before dropping privileges.
  const passphrase = passphraseFrom(values["passphrase-file"]);

  if (cmd === "verify") {
    const file = rest[0];
    if (!file) throw new UserError("Usage: backup.mjs verify <file>");
    const archive = openArchive(path.resolve(file));
    dropPrivileges(dataDir);
    try {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opw-verify-"));
      try {
        const r = await readArchive(archive, { passphrase, tmpDir });
        const c = r.db.counts;
        console.log(`OK: ${path.basename(file)} is a valid backup${archive.encrypted ? " (encrypted)" : ""}.`);
        console.log(`  created ${r.manifest.createdAt}, app ${r.manifest.appVersion ?? "?"}, schema v${r.manifest.schemaVersion}`);
        console.log(`  ${r.entries} files, ${fmtBytes(r.bytes)} uncompressed; database integrity ok`);
        console.log(`  ${c.accounts} account(s), ${c.users} user(s), ${c.vaults} vault(s), ${c.items} item(s), ${c.attachments} attachment(s)`);
        if (!r.hasSecret) console.log("  note: no server.secret in this backup");
        if (r.manifest.attachments?.included === false) console.log("  note: attachments kept in S3 are NOT in this backup (BACKUP_ATTACHMENTS=false)");
        else if (r.missingAttachments.length) console.log(`  WARNING: ${r.missingAttachments.length} attachment(s) referenced by the database are missing`);
        const compat = schemaCompatibility(r.manifest.schemaVersion);
        if (compat && !compat.ok) console.log(`  WARNING: this version of OpenPassword can't restore it: ${compat.reason}`);
        else if (compat?.upgrade) console.log(`  note: older schema; restoring it with this version upgrades the database to v${buildInfo().schemaVersion} on start`);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    } finally {
      closeArchive(archive);
    }
    return;
  }

  if (cmd !== "now" && cmd !== "schedule") throw new UserError(`Unknown command "${cmd}".\n\n${HELP}`);
  if (process.env.DATABASE_URL?.trim()) throw new UserError(POSTGRES_NOTE);
  const s3 = s3FromEnv(); // may read S3_SECRET_ACCESS_KEY_FILE, so before dropping privileges
  const includeAttachments = !/^(false|0|no)$/i.test(process.env.BACKUP_ATTACHMENTS?.trim() ?? "");
  if (!includeAttachments && !s3) throw new UserError("BACKUP_ATTACHMENTS=false only applies to attachments in S3 (ATTACHMENT_STORAGE=s3).");
  dropPrivileges(dataDir, { ensureDirs: [backupDir] });
  const opts = { dataDir, backupDir, passphrase, keep, s3, includeAttachments };
  if (cmd === "schedule") return schedule(opts);
  try {
    const r = await backupOnce(opts);
    writeStatus({ state: "ok", file: path.basename(r.file), message: null });
    console.log(r.file);
  } catch (e) {
    writeStatus({ state: "error", message: e.message });
    throw e;
  }
});
