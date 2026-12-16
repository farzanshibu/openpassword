import "server-only";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { DatabaseSync as DatabaseSyncType, StatementSync } from "node:sqlite";
import { logger } from "./log";
import { PgSync, isWrite, mixedCaseNames, pgDDL, pgPlaceholders, type Param } from "./pg-sync";

// node:sqlite is stable enough for us but still prints an ExperimentalWarning on load; keep logs clean.
const emitWarning = process.emitWarning.bind(process);
process.emitWarning = ((warning: string | Error, ...rest: unknown[]) => {
  if (String(warning).includes("SQLite is an experimental feature")) return;
  return (emitWarning as (...a: unknown[]) => void)(warning, ...rest);
}) as typeof process.emitWarning;
const { DatabaseSync } = process.getBuiltinModule("node:sqlite") as typeof import("node:sqlite");
type DatabaseSync = DatabaseSyncType;

export const DATA_DIR = process.env.OPENPASSWORD_DATA_DIR ?? path.join(process.cwd(), ".data");
export const FILES_DIR = path.join(DATA_DIR, "files");
export const DB_FILE = path.join(DATA_DIR, "openpassword.db");

/**
 * The database: SQLite in DATA_DIR (the default), or PostgreSQL when DATABASE_URL is a postgres:// URL — what several
 * server processes behind a load balancer share (docs/self-hosting.md#several-server-instances-postgresql).
 */
const DATABASE_URL = (process.env.DATABASE_URL ?? "").trim();
if (DATABASE_URL && !/^postgres(?:ql)?:\/\//i.test(DATABASE_URL)) {
  throw new Error("DATABASE_URL must be a postgres:// URL (leave it unset to use SQLite in the data directory).");
}
export type Dialect = "sqlite" | "postgres";
export const dialect: Dialect = DATABASE_URL ? "postgres" : "sqlite";
export const isPostgres = dialect === "postgres";

// Schema versions (PRAGMA user_version). Keep each `const …_VERSION = N` on one line: scripts/lib/backup-lib.mjs
// reads them from this file to check backups and to know which databases this version can open or upgrade.
export const SCHEMA_VERSION = 10;
/** Oldest schema that can still be upgraded. Earlier development databases used a different sign-in protocol. */
export const MIN_SCHEMA_VERSION = 2;

/**
 * The schema as of version 2, the first released one. Frozen: never edit it — add a migration below instead.
 * New databases are created from it and then go through every migration, exactly like upgraded ones.
 */
const BASE_VERSION = 2;
const BASE_SCHEMA = `
CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  domain TEXT NOT NULL,
  policies TEXT NOT NULL DEFAULT '{}',
  integrations TEXT NOT NULL DEFAULT '{}',
  sso TEXT NOT NULL DEFAULT '{}',
  recovery_public_key TEXT,
  recovery_enc_private_key TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  avatar_color TEXT NOT NULL,
  role TEXT NOT NULL,
  state TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'person',
  auth_method TEXT NOT NULL DEFAULT 'password',
  salt TEXT NOT NULL,
  iterations INTEGER NOT NULL,
  srp_verifier TEXT,
  keyset TEXT NOT NULL,
  mfa_secret TEXT,
  mfa_pending_secret TEXT,
  mfa_enabled_at INTEGER,
  mfa_recovery TEXT NOT NULL DEFAULT '[]',
  mfa_last_counter INTEGER NOT NULL DEFAULT 0,
  travel_mode INTEGER NOT NULL DEFAULT 0,
  recovery_enc_sym_key TEXT,
  recovery_token_hash TEXT,
  recovery_started_at INTEGER,
  created_at INTEGER NOT NULL,
  last_auth_at INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_name TEXT NOT NULL,
  device_id TEXT,
  ip TEXT,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS vaults (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  enc_attrs TEXT NOT NULL,
  travel_safe INTEGER NOT NULL DEFAULT 0,
  recovery_enc_key TEXT,
  created_by TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS vault_access (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  enc_vault_key TEXT NOT NULL,
  permission TEXT NOT NULL,
  granted_at INTEGER NOT NULL,
  PRIMARY KEY (vault_id, user_id)
);
CREATE TABLE IF NOT EXISTS items (
  id TEXT PRIMARY KEY,
  vault_id TEXT NOT NULL,
  enc TEXT NOT NULL,
  state TEXT NOT NULL,
  trashed_at INTEGER,
  version INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS items_vault_updated ON items(vault_id, updated_at);
CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  vault_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  size INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS shares (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  item_id TEXT NOT NULL,
  vault_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  enc TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  one_time INTEGER NOT NULL,
  emails TEXT NOT NULL DEFAULT '[]',
  views INTEGER NOT NULL DEFAULT 0,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS activity (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  user_id TEXT,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  details TEXT NOT NULL DEFAULT '{}',
  ip TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_account ON activity(account_id, created_at);
CREATE TABLE IF NOT EXISTS invitations (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  role TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  invited_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  accepted_at INTEGER
);
CREATE TABLE IF NOT EXISTS groups_ (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  builtin INTEGER NOT NULL DEFAULT 0,
  public_key TEXT,
  enc_private_key TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group_members (
  group_id TEXT NOT NULL REFERENCES groups_(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, user_id)
);
-- group key wrapped to each person who holds it (members and the owners/admins who manage groups)
CREATE TABLE IF NOT EXISTS group_keys (
  group_id TEXT NOT NULL REFERENCES groups_(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  enc_group_key TEXT NOT NULL,
  PRIMARY KEY (group_id, user_id)
);
CREATE TABLE IF NOT EXISTS vault_group_access (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  group_id TEXT NOT NULL REFERENCES groups_(id) ON DELETE CASCADE,
  enc_vault_key TEXT NOT NULL,
  permission TEXT NOT NULL,
  granted_at INTEGER NOT NULL,
  PRIMARY KEY (vault_id, group_id)
);
-- account recovery key wrapped to each owner/admin
CREATE TABLE IF NOT EXISTS recovery_keys (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  enc_key TEXT NOT NULL
);
-- SSO devices: the account key wrapped by a key that only exists on the device
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  public_key TEXT,
  enc_sym_key TEXT,
  enc_sym_key_for_device TEXT,
  state TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE TABLE IF NOT EXISTS share_codes (
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  verified_at INTEGER,
  PRIMARY KEY (share_id, email)
);
CREATE TABLE IF NOT EXISTS email_verifications (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  token_hash TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  verified_at INTEGER,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mfa_challenges (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_name TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0
);
`;

/** What a migration runs its SQL with. */
interface MigrationDb {
  dialect: Dialect;
  /**
   * Runs SQLite DDL/DML (several statements, no parameters). On PostgreSQL it is translated first (pgDDL in
   * pg-sync.ts: INTEGER → BIGINT, TEXT compared byte by byte like SQLite, no WITHOUT ROWID).
   */
  exec: (sql: string) => void;
}

interface Migration {
  version: number;
  description: string;
  /**
   * Runs inside the migration's write transaction — on SQLite with foreign key enforcement off (checked afterwards).
   * New databases on PostgreSQL go through the same migrations; branch on `db.dialect` where SQLite-only SQL (such as
   * a table rebuild) has no direct translation, and test both (scripts/ci.sh with CI_DATABASE_URL).
   */
  up: (db: MigrationDb) => void;
}

/**
 * Forward migrations, applied in order at startup to bring older databases to SCHEMA_VERSION. Append only:
 * never change or reorder a migration that has been released, and bump SCHEMA_VERSION with each new one.
 * To rebuild a table (SQLite can't drop/alter most constraints), follow https://sqlite.org/lang_altertable.html#otheralter:
 * foreign keys are already off here and `PRAGMA foreign_key_check` runs before the commit. PostgreSQL can usually
 * ALTER the table in place instead.
 */
const MIGRATIONS: Migration[] = [
  {
    version: 3,
    description: "indexes for sync, sessions, activity log and email verifications; persistent rate limits; recovery cooldown",
    up: (db) =>
      db.exec(`
        -- sync: the vaults someone can open (directly or through a group) and the Recently Deleted purge
        CREATE INDEX IF NOT EXISTS vault_access_user ON vault_access(user_id);
        CREATE INDEX IF NOT EXISTS vault_group_access_group ON vault_group_access(group_id);
        CREATE INDEX IF NOT EXISTS group_members_user ON group_members(user_id);
        CREATE INDEX IF NOT EXISTS group_keys_user ON group_keys(user_id);
        CREATE INDEX IF NOT EXISTS items_trashed ON items(vault_id, trashed_at) WHERE state = 'trashed' AND deleted = 0;
        -- sessions: device lists and new-device checks by person, expiry for active-session counts, SSO devices
        CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id, expires_at);
        CREATE INDEX IF NOT EXISTS sessions_expires ON sessions(expires_at);
        CREATE INDEX IF NOT EXISTS sessions_device ON sessions(device_id) WHERE device_id IS NOT NULL;
        -- activity log filtered by person or action, sign-in reports
        CREATE INDEX IF NOT EXISTS activity_account_user ON activity(account_id, user_id, created_at);
        CREATE INDEX IF NOT EXISTS activity_account_action ON activity(account_id, action, created_at);
        -- short-lived rows cleaned up by expiry
        CREATE INDEX IF NOT EXISTS email_verifications_expires ON email_verifications(expires_at);
        CREATE INDEX IF NOT EXISTS email_verifications_email ON email_verifications(email);
        CREATE INDEX IF NOT EXISTS mfa_challenges_expires ON mfa_challenges(expires_at);
        -- per-account lists (people, vaults, attachments and storage quota, shares, invitations, devices)
        CREATE INDEX IF NOT EXISTS users_account ON users(account_id);
        CREATE INDEX IF NOT EXISTS vaults_account ON vaults(account_id);
        CREATE INDEX IF NOT EXISTS vaults_created_by ON vaults(created_by);
        CREATE INDEX IF NOT EXISTS files_account ON files(account_id);
        CREATE INDEX IF NOT EXISTS files_vault ON files(vault_id);
        CREATE INDEX IF NOT EXISTS shares_account ON shares(account_id);
        CREATE INDEX IF NOT EXISTS shares_created_by ON shares(created_by, created_at);
        CREATE INDEX IF NOT EXISTS invitations_account ON invitations(account_id, email);
        CREATE INDEX IF NOT EXISTS devices_user ON devices(user_id);
        -- rate limits that survive restarts (fixed windows; keys are HMACs, never raw emails or addresses)
        CREATE TABLE IF NOT EXISTS rate_limits (
          key TEXT PRIMARY KEY,
          hits INTEGER NOT NULL,
          reset_at INTEGER NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS rate_limits_reset ON rate_limits(reset_at);
        -- when the person cancelled an admin-started recovery by signing in (a new one waits for a cooldown)
        ALTER TABLE users ADD COLUMN recovery_cancelled_at INTEGER;
      `),
  },
  {
    version: 4,
    description: "share-link retrieval tokens; administrator-managed Travel Mode",
    up: (db) =>
      db.exec(`
        -- sha256 of the retrieval token derived from the link's secret (null: an older link, fetched by id alone)
        ALTER TABLE shares ADD COLUMN token_hash TEXT;
        -- Travel Mode turned on by an owner or administrator that only an owner or administrator can turn off
        ALTER TABLE users ADD COLUMN travel_managed INTEGER NOT NULL DEFAULT 0;
      `),
  },
  {
    version: 5,
    description: "granular vault permissions; collections; attachments linked to items (and orphans removed); item usage; Events API tokens",
    up: (db) =>
      db.exec(`
        -- Vault permissions as a bitmask (packages/core/src/permissions.ts). The earlier levels map to presets:
        -- view = view items + view and copy passwords + view item history (97); edit = everything but manage
        -- vault (2047); manage = everything (4095). \`permission\` keeps the closest earlier level for older code;
        -- a row without \`permissions\` (written by older code) is read from \`permission\`.
        ALTER TABLE vault_access ADD COLUMN permissions INTEGER;
        ALTER TABLE vault_group_access ADD COLUMN permissions INTEGER;
        UPDATE vault_access SET permissions = CASE permission WHEN 'manage' THEN 4095 WHEN 'edit' THEN 2047 ELSE 97 END;
        UPDATE vault_group_access SET permissions = CASE permission WHEN 'manage' THEN 4095 WHEN 'edit' THEN 2047 ELSE 97 END;
        -- a person's collections of vaults, encrypted with their account key
        CREATE TABLE IF NOT EXISTS collections (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          enc TEXT NOT NULL,
          version INTEGER NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS collections_user ON collections(user_id);
        -- which items use which attachment (an attachment can be shared by copies of an item). \`linked\`: the
        -- file has been linked to an item at least once, so it's deleted when no item uses it any more.
        ALTER TABLE files ADD COLUMN linked INTEGER NOT NULL DEFAULT 0;
        CREATE TABLE IF NOT EXISTS file_refs (
          file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
          item_id TEXT NOT NULL,
          PRIMARY KEY (file_id, item_id)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS file_refs_item ON file_refs(item_id);
        -- Orphaned attachments: rows of vaults that no longer exist (e.g. Personal vaults of people who deleted their
        -- account). They counted towards the storage quota; their encrypted files are removed at startup.
        DELETE FROM files WHERE vault_id NOT IN (SELECT id FROM vaults);
        -- item usage reported by apps (ids and actions only)
        CREATE TABLE IF NOT EXISTS item_usage (
          id TEXT PRIMARY KEY,
          account_id TEXT NOT NULL,
          user_id TEXT,
          vault_id TEXT NOT NULL,
          item_id TEXT NOT NULL,
          action TEXT NOT NULL,
          field TEXT,
          client TEXT,
          ip TEXT,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS item_usage_account ON item_usage(account_id, created_at);
        -- Events API tokens (sha256 of the token; scopes: JSON list of streams)
        CREATE TABLE IF NOT EXISTS event_tokens (
          id TEXT PRIMARY KEY,
          account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
          name TEXT NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          scopes TEXT NOT NULL,
          created_by TEXT,
          created_at INTEGER NOT NULL,
          expires_at INTEGER,
          revoked_at INTEGER,
          last_used_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS event_tokens_account ON event_tokens(account_id);
      `),
  },
  {
    version: 6,
    description: "account security: code-checked SSO device links, recovery codes, security keys, credential stamps, ended-session notices",
    up: (db) =>
      db.exec(`
        -- SSO device linking over a code-keyed PAKE (packages/core/src/device-link.ts): the server only relays
        -- opaque messages for the current round of a pending device request
        CREATE TABLE IF NOT EXISTS device_links (
          device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          round INTEGER NOT NULL,
          approver_kind TEXT NOT NULL,
          approver_user_id TEXT NOT NULL,
          approver_session_id TEXT NOT NULL,
          msg_a TEXT NOT NULL,
          msg_b TEXT,
          final TEXT,
          failures INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        );
        -- the IP address a device request came from, shown to whoever approves it
        ALTER TABLE devices ADD COLUMN ip TEXT;
        -- recovery codes (individual and family accounts): an SRP verifier and the account key wrapped by the code
        CREATE TABLE IF NOT EXISTS recovery_codes (
          user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
          code_id TEXT NOT NULL UNIQUE,
          srp_verifier TEXT NOT NULL,
          enc_sym_key TEXT NOT NULL,
          enc_code_backup TEXT NOT NULL,
          delay_hours INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL,
          last_used_at INTEGER,
          aborted_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS recovery_code_attempts (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          code_id TEXT NOT NULL,
          email_code_hash TEXT NOT NULL,
          email_attempts INTEGER NOT NULL DEFAULT 0,
          srp TEXT,
          stage TEXT NOT NULL,
          token_hash TEXT,
          mfa_token_hash TEXT,
          ready_at INTEGER NOT NULL,
          ip TEXT,
          created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS recovery_code_attempts_user ON recovery_code_attempts(user_id);
        -- security keys (WebAuthn) as a second factor
        CREATE TABLE IF NOT EXISTS webauthn_credentials (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          credential_id TEXT NOT NULL UNIQUE,
          public_key TEXT NOT NULL,
          algorithm INTEGER NOT NULL,
          sign_count INTEGER NOT NULL DEFAULT 0,
          transports TEXT NOT NULL DEFAULT '[]',
          aaguid TEXT,
          backup_eligible INTEGER NOT NULL DEFAULT 0,
          name TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          last_used_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS webauthn_credentials_user ON webauthn_credentials(user_id);
        CREATE TABLE IF NOT EXISTS webauthn_challenges (
          key TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          challenge TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        ) WITHOUT ROWID;
        -- changes whenever the password, Secret Key or keys are replaced; earlier values (hashed) let srp/start
        -- tell an out-of-date device what changed
        ALTER TABLE users ADD COLUMN credential_stamp TEXT;
        ALTER TABLE users ADD COLUMN credential_history TEXT NOT NULL DEFAULT '[]';
        -- why a session was ended (so its device can say so, and forget the account when it was removed)
        CREATE TABLE IF NOT EXISTS session_revocations (
          token_hash TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          reason TEXT NOT NULL,
          wipe INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS session_revocations_expires ON session_revocations(expires_at);
        -- what a two-factor challenge is for: signing in, or finishing a recovery with a recovery code
        ALTER TABLE mfa_challenges ADD COLUMN purpose TEXT NOT NULL DEFAULT 'signin';
      `),
  },
  {
    version: 7,
    description: "SCIM provisioning, passkey sign-in to OpenPassword accounts, Duo as a second factor",
    up: (db) =>
      db.exec(`
        -- SCIM 2.0: bearer tokens (hashed) an identity provider uses to create invitations, suspend people and
        -- manage group membership. It never gets keys: a bridge (opw scim-bridge) confirms people.
        CREATE TABLE IF NOT EXISTS scim_tokens (
          id TEXT PRIMARY KEY,
          account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
          token_hash TEXT NOT NULL UNIQUE,
          created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          expires_at INTEGER,
          revoked_at INTEGER,
          last_used_at INTEGER
        );
        ALTER TABLE accounts ADD COLUMN scim TEXT NOT NULL DEFAULT '{}';
        ALTER TABLE users ADD COLUMN external_id TEXT;
        ALTER TABLE groups_ ADD COLUMN external_id TEXT;
        ALTER TABLE groups_ ADD COLUMN scim_managed INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE invitations ADD COLUMN external_id TEXT;
        ALTER TABLE invitations ADD COLUMN scim_name TEXT;
        -- deactivated by the identity provider before the person signed up
        ALTER TABLE invitations ADD COLUMN scim_suspended INTEGER NOT NULL DEFAULT 0;
        -- only people who signed up from a SCIM invitation are confirmed by the bridge
        ALTER TABLE users ADD COLUMN scim_provisioned INTEGER NOT NULL DEFAULT 0;
        -- the state to return to when a suspension is lifted (e.g. still waiting for confirmation)
        ALTER TABLE users ADD COLUMN scim_suspended_from TEXT;
        -- memberships waiting for someone who holds the group key to wrap it
        CREATE TABLE IF NOT EXISTS pending_memberships (
          group_id TEXT NOT NULL REFERENCES groups_(id) ON DELETE CASCADE,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          created_at INTEGER NOT NULL,
          PRIMARY KEY (group_id, user_id)
        );
        CREATE TABLE IF NOT EXISTS pending_invitation_memberships (
          group_id TEXT NOT NULL REFERENCES groups_(id) ON DELETE CASCADE,
          invitation_id TEXT NOT NULL REFERENCES invitations(id) ON DELETE CASCADE,
          created_at INTEGER NOT NULL,
          PRIMARY KEY (group_id, invitation_id)
        );
        -- passkeys that sign in to and unlock an OpenPassword account: the account key wrapped by a key derived from
        -- the authenticator's PRF output, which never reaches the server
        CREATE TABLE IF NOT EXISTS account_passkeys (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          credential_id TEXT NOT NULL UNIQUE,
          public_key TEXT NOT NULL,
          algorithm INTEGER NOT NULL,
          sign_count INTEGER NOT NULL DEFAULT 0,
          transports TEXT NOT NULL DEFAULT '[]',
          aaguid TEXT,
          backup_eligible INTEGER NOT NULL DEFAULT 0,
          name TEXT NOT NULL,
          prf_salt TEXT NOT NULL,
          enc_sym_key TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          last_used_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS account_passkeys_user ON account_passkeys(user_id);
        -- user_id is null for a sign-in that starts without an email address (discoverable credential)
        CREATE TABLE IF NOT EXISTS passkey_challenges (
          key TEXT PRIMARY KEY,
          user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
          challenge TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        ) WITHOUT ROWID;
        -- Duo Universal Prompt: account settings, and one row per prompt in flight
        ALTER TABLE accounts ADD COLUMN duo TEXT NOT NULL DEFAULT '{}';
        CREATE TABLE IF NOT EXISTS duo_transactions (
          state_hash TEXT PRIMARY KEY,
          tx_hash TEXT NOT NULL UNIQUE,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          result TEXT NOT NULL DEFAULT 'pending',
          created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        );
      `),
  },
  {
    version: 8,
    description: "emergency access by trusted contacts, and starting over when every way in is lost",
    up: (db) =>
      db.exec(`
        -- A trusted contact holds the grantor's account key wrapped to the contact's public key; the server hands it
        -- out only after a request has waited out wait_hours without being rejected.
        -- state: invited → accepted (by the contact) → active (grantor confirmed: enc_key set) → requested → approved.
        -- contact_id is null until a person with contact_email accepts (inviting never says whether an address has
        -- an account). contact_key/grantor_key are fingerprints of the public keys the wrap was made for: if either
        -- person's keys are replaced, the grant has to be set up again.
        CREATE TABLE IF NOT EXISTS emergency_grants (
          id TEXT PRIMARY KEY,
          grantor_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          contact_id TEXT REFERENCES users(id) ON DELETE CASCADE,
          contact_email TEXT NOT NULL,
          access TEXT NOT NULL,
          wait_hours INTEGER NOT NULL,
          enc_key TEXT,
          contact_key TEXT,
          grantor_key TEXT,
          state TEXT NOT NULL,
          requested_at INTEGER,
          available_at INTEGER,
          rejected_at INTEGER,
          reminded_at INTEGER,
          notified_at INTEGER,
          released_at INTEGER,
          url TEXT,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          UNIQUE (grantor_id, contact_email)
        );
        CREATE INDEX IF NOT EXISTS emergency_grants_contact ON emergency_grants(contact_id);
        -- "I lost everything": an emailed, delayed and cancellable request to erase a person's data and start over.
        -- state: email (code sent) → verified → waiting → done | cancelled. operator: JSON, set only by
        -- scripts/reset-account.mjs for the cases self-service refuses.
        CREATE TABLE IF NOT EXISTS account_resets (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          email_code_hash TEXT,
          email_attempts INTEGER NOT NULL DEFAULT 0,
          state TEXT NOT NULL,
          operator TEXT,
          ip TEXT,
          created_at INTEGER NOT NULL,
          ready_at INTEGER,
          reminded_at INTEGER,
          cancelled_at INTEGER,
          url TEXT,
          expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS account_resets_user ON account_resets(user_id);
      `),
  },
  {
    version: 9,
    description: "service account token expiry and rotation",
    up: (db) =>
      db.exec(`
        -- service accounts: an optional time after which the token stops working, and when it was last replaced
        ALTER TABLE users ADD COLUMN token_expires_at INTEGER;
        ALTER TABLE users ADD COLUMN token_rotated_at INTEGER;
      `),
  },
  {
    version: 10,
    description: "state shared by several server processes: sign-in handshakes, used one-time tokens, background job runs",
    up: (db) => {
      db.exec(`
        -- SRP sign-in handshakes between the two requests of a sign-in, so any server process can answer the second.
        -- id_hash: sha256 of the handshake id the client holds. eph_secret: the server's secret ephemeral value,
        -- sealed with the server secret. A row is deleted as it is used (single use) or once expired.
        CREATE TABLE IF NOT EXISTS srp_handshakes (
          id_hash TEXT PRIMARY KEY,
          user_id TEXT,
          verifier TEXT NOT NULL,
          eph_secret TEXT NOT NULL,
          eph_public TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS srp_handshakes_expires ON srp_handshakes(expires_at);
        -- one-time values already redeemed (e.g. single sign-on handoffs to the browser extension), kept until they
        -- would have expired anyway
        CREATE TABLE IF NOT EXISTS used_tokens (
          key TEXT PRIMARY KEY,
          expires_at INTEGER NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS used_tokens_expires ON used_tokens(expires_at);
        -- background jobs (clean-up, reminder emails): when one last started, so that of several server processes
        -- only one runs it each time
        CREATE TABLE IF NOT EXISTS job_runs (
          name TEXT PRIMARY KEY,
          started_at INTEGER NOT NULL,
          holder TEXT
        ) WITHOUT ROWID;
      `);
      if (db.dialect === "postgres") {
        // SQLite's implicit rowid, which events.ts (Events API cursors) and users-api.ts (SCIM-style paging) order by.
        // Writes hold the write lock until they commit (pg-sync.ts), so these become visible in increasing order.
        db.exec(`
          ALTER TABLE users ADD COLUMN rowid BIGINT GENERATED ALWAYS AS IDENTITY;
          ALTER TABLE activity ADD COLUMN rowid BIGINT GENERATED ALWAYS AS IDENTITY;
          ALTER TABLE item_usage ADD COLUMN rowid BIGINT GENERATED ALWAYS AS IDENTITY;
          CREATE INDEX IF NOT EXISTS activity_account_rowid ON activity(account_id, rowid);
          CREATE INDEX IF NOT EXISTS item_usage_account_rowid ON item_usage(account_id, rowid);
          CREATE INDEX IF NOT EXISTS users_rowid ON users(rowid);
        `);
      }
    },
  },
];

if (MIGRATIONS.at(-1)!.version !== SCHEMA_VERSION) throw new Error("SCHEMA_VERSION must equal the last migration's version");

function retryWhileBusy<T>(fn: () => T, ms = 10_000): T {
  const deadline = Date.now() + ms;
  const pause = new Int32Array(new SharedArrayBuffer(4));
  for (;;) {
    try {
      return fn();
    } catch (e) {
      if ((e as { errcode?: number }).errcode !== 5 /* SQLITE_BUSY */ || Date.now() > deadline) throw e;
      Atomics.wait(pause, 0, 0, 20); // synchronous sleep; this runs once, while the server starts
    }
  }
}

const userVersion = (db: DatabaseSync) => (db.prepare("PRAGMA user_version").get() as { user_version: number }).user_version;
const hasSchema = (db: DatabaseSync) => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'").get();

const where = () => (isPostgres ? "The PostgreSQL database in DATABASE_URL" : `The database in ${DATA_DIR}`);

function newerError(version: number) {
  return new Error(
    `${where()} is from a newer version of OpenPassword (schema v${version}; this version understands up to v${SCHEMA_VERSION}). ` +
      "Upgrade OpenPassword, or restore a backup made with this version. Databases are never downgraded.",
  );
}

/** Consistent copy of the database before migrating it, next to it (openpassword-v2-pre-migration-<time>.db). */
function snapshotBeforeMigration(from: number): string {
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  let file = path.join(DATA_DIR, `openpassword-v${from}-pre-migration-${stamp}.db`);
  for (let i = 2; fs.existsSync(file); i++) file = path.join(DATA_DIR, `openpassword-v${from}-pre-migration-${stamp}-${i}.db`);
  // A second connection: this one holds the write lock, and VACUUM INTO can't run inside a transaction.
  // In WAL mode it reads the last committed state, which nobody can change while we hold the lock.
  const reader = new DatabaseSync(DB_FILE, { timeout: 30_000 });
  try {
    reader.prepare("VACUUM INTO ?").run(file);
  } catch (e) {
    fs.rmSync(file, { force: true });
    throw new Error(`Couldn't save a copy of the database before upgrading it (is the disk full?): ${(e as Error).message}`, { cause: e });
  } finally {
    reader.close();
  }
  fs.chmodSync(file, 0o600);
  return file;
}

function runMigrations(m: MigrationDb, from: number) {
  for (const mig of MIGRATIONS) {
    if (mig.version <= from) continue;
    try {
      mig.up(m);
    } catch (e) {
      throw new Error(`Database migration to schema v${mig.version} (${mig.description}) failed: ${(e as Error).message}`, { cause: e });
    }
  }
}

function earlyVersionError(version: number) {
  return new Error(
    `${where()} (schema v${version}) was created by an early development version that used a different sign-in protocol ` +
      `and can't be upgraded. Move that folder away to start fresh.`,
  );
}

/**
 * Brings the database to SCHEMA_VERSION: creates a new one, or snapshots and upgrades an older one, all in one
 * write transaction — so with several processes opening it at once (build workers, the backup job), exactly one
 * migrates and the others wait and then see the result. Refuses databases from a newer version.
 */
function migrate(db: DatabaseSync) {
  const seen = userVersion(db);
  if (seen === SCHEMA_VERSION) return;
  if (seen > SCHEMA_VERSION) throw newerError(seen);
  // Table rebuilds need foreign keys off, and that can only change outside a transaction.
  db.exec("PRAGMA foreign_keys = OFF");
  try {
    // Another process may be migrating: wait for it rather than failing after the busy timeout.
    retryWhileBusy(() => db.exec("BEGIN IMMEDIATE"), 120_000);
    let done: { from: number | null; snapshot: string | null } | null = null;
    try {
      const version = userVersion(db); // again, under the lock
      if (version > SCHEMA_VERSION) throw newerError(version);
      if (version < SCHEMA_VERSION) {
        const fresh = !hasSchema(db);
        if (!fresh && version < MIN_SCHEMA_VERSION) throw earlyVersionError(version);
        const from = fresh ? BASE_VERSION : version;
        const snapshot = fresh ? null : snapshotBeforeMigration(from);
        if (fresh) db.exec(BASE_SCHEMA);
        runMigrations({ dialect: "sqlite", exec: (sql) => db.exec(sql) }, from);
        const broken = db.prepare("PRAGMA foreign_key_check").all();
        if (broken.length) throw new Error(`Database migration left ${broken.length} broken foreign key reference(s); nothing was changed.`);
        db.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
        done = { from: fresh ? null : from, snapshot };
      }
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
    if (done?.from != null) {
      logger.warn("database upgraded", {
        from: done.from,
        to: SCHEMA_VERSION,
        previousVersion: done.snapshot,
        hint: "the previous version is a full copy of the database; delete it once you're happy with the upgrade",
      });
    }
  } finally {
    db.exec("PRAGMA foreign_keys = ON");
  }
}

/**
 * PostgreSQL: the same schema and migrations (translated), with the version in schema_version instead of
 * PRAGMA user_version. One transaction holding the write lock, so of several server processes starting together one
 * migrates and the others wait; PostgreSQL's DDL is transactional, so a failed migration changes nothing. There is no
 * automatic snapshot: take a pg_dump before upgrading (docs/self-hosting.md).
 */
function migratePostgres(pg: PgSync) {
  const versionOf = () => (pg.query<{ version: number }>("SELECT version FROM schema_version").rows[0]?.version ?? 0);
  pg.begin();
  let upgradedFrom: number | null = null;
  try {
    pg.exec("CREATE TABLE IF NOT EXISTS schema_version (version BIGINT NOT NULL)");
    const version = versionOf();
    if (version > SCHEMA_VERSION) throw newerError(version);
    if (version < SCHEMA_VERSION) {
      const fresh = version === 0;
      if (fresh && pg.query<{ t: string | null }>("SELECT to_regclass('users')::text AS t").rows[0]?.t) {
        throw new Error("The PostgreSQL database in DATABASE_URL already has a users table but no OpenPassword schema version: use an empty database (or schema).");
      }
      if (!fresh && version < MIN_SCHEMA_VERSION) throw earlyVersionError(version);
      const from = fresh ? BASE_VERSION : version;
      const m: MigrationDb = { dialect: "postgres", exec: (sql) => pg.exec(pgDDL(sql)) };
      if (fresh) m.exec(BASE_SCHEMA);
      runMigrations(m, from);
      pg.exec(`DELETE FROM schema_version; INSERT INTO schema_version (version) VALUES (${SCHEMA_VERSION})`);
      if (!fresh) upgradedFrom = from;
    }
    pg.commit();
  } catch (e) {
    try {
      pg.rollback();
    } catch {
      /* the connection is gone; so is the transaction */
    }
    throw e;
  }
  if (upgradedFrom != null) logger.warn("database upgraded", { from: upgradedFrom, to: SCHEMA_VERSION, database: "postgres" });
}

function openSqlite(): DatabaseSync {
  fs.mkdirSync(FILES_DIR, { recursive: true });
  // Several processes can open the database at once (build workers, the backup job): wait for their locks.
  const db = new DatabaseSync(DB_FILE, { timeout: 5000 });
  try {
    // WAL is stored in the file, so this only switches a brand-new database. SQLite reports "busy" here at once
    // (without waiting) when another process is doing the same, so retry for a moment.
    if ((db.prepare("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode !== "wal") {
      retryWhileBusy(() => db.exec("PRAGMA journal_mode = WAL"));
    }
    db.exec("PRAGMA foreign_keys = ON");
    migrate(db);
  } catch (e) {
    db.close();
    throw e;
  }
  return db;
}

function openPostgres(): PgSync {
  // The worker thread loads `pg` by name (pg-sync.ts); importing it here too is what makes the build's file tracing put
  // it into the standalone server.
  void import("pg").catch(() => {});
  // Attachments stored on disk, the outbox and server.secret still live in the data directory.
  fs.mkdirSync(FILES_DIR, { recursive: true });
  const pg = new PgSync(DATABASE_URL, { appName: `openpassword ${os.hostname()}:${process.pid}` });
  try {
    migratePostgres(pg);
  } catch (e) {
    pg.close();
    throw e;
  }
  return pg;
}

const g = globalThis as unknown as {
  __opwDb?: DatabaseSync;
  __opwPg?: PgSync;
  __opwStmts?: Map<string, StatementSync>;
  __opwPgSql?: Map<string, PgStatement>;
  __opwDbState?: { inTx: boolean };
};
// Dev reloads keep the open database; run migrations added since it was opened.
if (g.__opwDb) migrate(g.__opwDb);
if (g.__opwPg) migratePostgres(g.__opwPg);
const sqlite: DatabaseSync | null = isPostgres ? null : (g.__opwDb ??= openSqlite());
const pg: PgSync | null = isPostgres ? (g.__opwPg ??= openPostgres()) : null;

type Row = Record<string, unknown>;
export type RunResult = { changes: number | bigint };

// ───────────────────────────── SQLite ─────────────────────────────

// Prepared statements are reused: compiling SQL costs more than running most of our queries.
// Bounded, because some statements are built per request (IN lists).
const stmts = (g.__opwStmts ??= new Map<string, StatementSync>());
const MAX_STATEMENTS = 500;
function stmt(sql: string): StatementSync {
  let s = stmts.get(sql);
  if (s) return s;
  s = sqlite!.prepare(sql);
  if (stmts.size >= MAX_STATEMENTS) stmts.delete(stmts.keys().next().value!);
  stmts.set(sql, s);
  return s;
}

// ───────────────────────────── PostgreSQL ─────────────────────────────

/** A statement written for SQLite, as PostgreSQL runs it. */
interface PgStatement {
  text: string;
  write: boolean;
  /** result keys PostgreSQL lowercased, and the names the SQL gave them */
  names: Map<string, string> | null;
}
const pgSql = (g.__opwPgSql ??= new Map<string, PgStatement>());
function pgStatement(sql: string): PgStatement {
  let s = pgSql.get(sql);
  if (s) return s;
  s = { text: pgPlaceholders(sql), write: isWrite(sql), names: mixedCaseNames(sql) };
  if (pgSql.size >= MAX_STATEMENTS) pgSql.delete(pgSql.keys().next().value!);
  pgSql.set(sql, s);
  return s;
}

/**
 * Whether a tx() or serialized() is open. One connection per process and synchronous calls make one flag enough; it
 * lives with the connection, so it holds even if the build has bundled this module more than once.
 */
const state = (g.__opwDbState ??= { inTx: false });

/**
 * The schema has no REAL columns: a fractional number (a duration from a setting like ACCOUNT_RESET_DELAY_HOURS=0.3)
 * is a millisecond count that SQLite would store as given and PostgreSQL's BIGINT would refuse. Round it.
 */
const pgParam = (p: Param): Param => (typeof p === "number" && Number.isFinite(p) && !Number.isInteger(p) ? Math.round(p) : p);

function pgQuery<T>(sql: string, params: Param[]) {
  const s = pgStatement(sql);
  const values = params.map(pgParam);
  // In a transaction the write lock is already held; outside one, a write takes it for its own transaction.
  const r = !state.inTx && s.write ? pg!.write<T>(s.text, values) : pg!.query<T>(s.text, values);
  if (s.names) {
    const names = s.names;
    r.rows = r.rows.map((row) => Object.fromEntries(Object.entries(row as Row).map(([k, v]) => [names.get(k) ?? k, v])) as T);
  }
  return r;
}

// ───────────────────────────── API ─────────────────────────────
//
// The SQL is SQLite's, kept to what PostgreSQL also understands: `?` placeholders (translated to $1…), ON CONFLICT
// instead of INSERT OR IGNORE/REPLACE, CASE instead of summing comparisons, CAST(? AS TEXT) where PostgreSQL can't
// tell a parameter's type (`? IS NULL`), an alias on every subquery in FROM, and no SQLite-only functions (use the
// dialect helpers below). Results have SQLite's shapes on both: integers as numbers, comparisons as 1/0.

export function one<T = Row>(sql: string, ...params: Param[]): T | undefined {
  if (pg) return pgQuery<T>(sql, params).rows[0];
  return stmt(sql).get(...params) as T | undefined;
}

export function all<T = Row>(sql: string, ...params: Param[]): T[] {
  if (pg) return pgQuery<T>(sql, params).rows;
  return stmt(sql).all(...params) as T[];
}

export function run(sql: string, ...params: Param[]): RunResult {
  if (pg) return { changes: pgQuery(sql, params).rowCount };
  return stmt(sql).run(...params);
}

/**
 * A write transaction: SQLite's BEGIN IMMEDIATE, or on PostgreSQL a transaction that first takes the write lock every
 * writer takes — either way no other writer, in this process or another, runs until it commits. `fn` must be
 * synchronous. On PostgreSQL a failed statement aborts the whole transaction: don't catch SQL errors inside `fn`.
 */
export function tx<T>(fn: () => T): T {
  return transaction(fn, false);
}

/**
 * Runs a synchronous check-then-act sequence (read a row, decide, write) so that no other writer — in another server
 * process too — runs between its statements, keeping what it wrote even when it throws (a refusal that counted a wrong
 * attempt). On one SQLite process such a sequence is atomic anyway, as nothing else runs until it returns; with several
 * processes on PostgreSQL it needs this. Inside tx() it simply runs as part of that transaction.
 */
export function serialized<T>(fn: () => T): T {
  return state.inTx ? fn() : transaction(fn, true);
}

function transaction<T>(fn: () => T, keepOnThrow: boolean): T {
  if (state.inTx) throw new Error("tx() can't be nested");
  const begin = () => (pg ? pg.begin() : sqlite!.exec("BEGIN IMMEDIATE"));
  const commit = () => (pg ? pg.commit() : sqlite!.exec("COMMIT"));
  const rollback = () => (pg ? pg.rollback() : sqlite!.exec("ROLLBACK"));
  begin();
  state.inTx = true;
  try {
    const r = fn();
    commit();
    return r;
  } catch (e) {
    try {
      // On PostgreSQL a failed statement has aborted the transaction: COMMIT then rolls back, as it must.
      if (keepOnThrow) commit();
      else rollback();
    } catch {
      /* PostgreSQL: the connection is gone, and the transaction with it */
    }
    throw e;
  } finally {
    state.inTx = false;
  }
}

// ───────────────────────────── dialect helpers ─────────────────────────────

/** SQL for the UTC day (YYYY-MM-DD) of a millisecond timestamp column. */
export const sqlDay = (col: string) =>
  isPostgres ? `to_char(to_timestamp(${col} / 1000) AT TIME ZONE 'UTC', 'YYYY-MM-DD')` : `strftime('%Y-%m-%d', ${col} / 1000, 'unixepoch')`;

/** Size of the database on disk, by part (SQLite: the file and its write-ahead log). */
export function databaseSize(): Record<string, number> {
  if (pg) return { db: one<{ n: number }>("SELECT pg_database_size(current_database()) n")?.n ?? 0 };
  const size = (p: string) => {
    try {
      return fs.statSync(p).size;
    } catch {
      return 0;
    }
  };
  return { db: size(DB_FILE), wal: size(DB_FILE + "-wal") };
}

/** This server process, as recorded with the background jobs it runs. */
export const INSTANCE_ID = `${os.hostname()}:${process.pid}:${crypto.randomBytes(3).toString("hex")}`;

/**
 * Claims this run of a background job that every server process schedules: true for exactly one process per
 * `intervalMs` (less a minute's slack for timers drifting apart), so with several server processes a job runs once.
 */
export function claimJob(name: string, intervalMs: number, now = Date.now()): boolean {
  const r = run(
    `INSERT INTO job_runs (name, started_at, holder) VALUES (?, ?, ?)
     ON CONFLICT(name) DO UPDATE SET started_at = excluded.started_at, holder = excluded.holder WHERE job_runs.started_at <= ?`,
    name,
    now,
    INSTANCE_ID,
    now - Math.max(0, intervalMs - 60_000),
  );
  return Number(r.changes) === 1;
}
