// SQLite store for memory-package v3.
// Uses Node built-in `node:sqlite` (DatabaseSync). WAL mode, foreign keys on,
// `PRAGMA user_version = 3`. Every write path goes through `transaction()` so a
// step is never half-done (SPEC §8 invariant 5). All queries are parameterised —
// no string interpolation of user input, ever.
//
// Multi-writer concurrency (v2, SPEC §6.2 / §14; extended to workflows in v3,
// SPEC §16.5): WAL + `busy_timeout` + `BEGIN IMMEDIATE` + bounded retry with
// backoff on SQLITE_BUSY. The retry loop lives here, in the one place every
// write passes through, so no caller can accidentally bypass it. Sleeps use
// Atomics.wait (this is synchronous code — setTimeout cannot block a sync
// transaction).
import { DatabaseSync } from "node:sqlite";
import { randomUUID } from "node:crypto";
import { copyFileSync, existsSync } from "node:fs";
import { storage } from "./types";

export const SCHEMA_VERSION = 4;

/** Max attempts for a write transaction that hits SQLITE_BUSY. */
export const TX_MAX_ATTEMPTS = 6;
/** Backoff per attempt (ms): 10, 20, 40, 80, 160, capped at 200. */
export function txBackoffMs(attempt: number): number {
  return Math.min(10 * 2 ** (attempt - 1), 200);
}

const SCHEMA_V4 = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS identities (
  id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  handle TEXT NOT NULL UNIQUE,
  salt BLOB NOT NULL,
  wrapped_dek BLOB NOT NULL,
  dek_iv BLOB NOT NULL,
  kek_params TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memories (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  type TEXT NOT NULL,
  key TEXT NOT NULL,
  value_enc BLOB NOT NULL,
  value_iv BLOB NOT NULL,
  confidence REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
  source TEXT NOT NULL,
  version INTEGER NOT NULL,
  superseded_by TEXT,
  is_current INTEGER NOT NULL DEFAULT 1,
  scope TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
-- Scope-aware uniqueness: the same key in different scopes are different
-- memories (v2). COALESCE makes unscoped (NULL) memories unique too —
-- SQLite treats NULLs as distinct in a plain UNIQUE constraint, so the
-- expression index is what actually enforces it.
CREATE UNIQUE INDEX IF NOT EXISTS idx_memories_unique
  ON memories(identity_id, type, key, COALESCE(scope, ''), version);
CREATE INDEX IF NOT EXISTS idx_memories_identity_current
  ON memories(identity_id, is_current);
CREATE INDEX IF NOT EXISTS idx_memories_identity_key
  ON memories(identity_id, type, key);
CREATE INDEX IF NOT EXISTS idx_memories_scope
  ON memories(identity_id, scope, is_current);

CREATE TABLE IF NOT EXISTS memory_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  memory_id TEXT,
  kind TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_identity ON memory_events(identity_id, seq);

CREATE TABLE IF NOT EXISTS idempotency_keys (
  key TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  operation TEXT NOT NULL,
  result_hash TEXT NOT NULL,
  result_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workflow_executions (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  workflow_name TEXT NOT NULL,
  definition_hash TEXT NOT NULL,
  definition_version INTEGER NOT NULL,
  status TEXT NOT NULL,
  input_json TEXT NOT NULL,
  output_json TEXT,
  error_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workflow_steps (
  id TEXT PRIMARY KEY,
  execution_id TEXT NOT NULL REFERENCES workflow_executions(id),
  name TEXT NOT NULL,
  seq INTEGER NOT NULL,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL,
  last_error TEXT,
  result_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (execution_id, seq)
);

CREATE TABLE IF NOT EXISTS workflow_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  execution_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

-- v2: versioned migrations ledger.
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL,
  checksum TEXT NOT NULL
);

-- v2: devices registered for sync (revocation is a timestamp, never a delete).
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  device_name TEXT NOT NULL,
  registered_at TEXT NOT NULL,
  last_seen_at TEXT,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_devices_identity ON devices(identity_id, revoked_at);

-- v2: per-memory consent shares. A share is a consent record; the mirrored
-- memory it authorises lives in the grantee's namespace and is deleted on revoke.
CREATE TABLE IF NOT EXISTS shares (
  id TEXT PRIMARY KEY,
  owner_identity_id TEXT NOT NULL,
  owner_handle TEXT NOT NULL,
  memory_id TEXT NOT NULL,
  memory_type TEXT NOT NULL,
  memory_key TEXT NOT NULL,
  grantee_identity_id TEXT NOT NULL,
  grantee_handle TEXT NOT NULL,
  consent_at TEXT NOT NULL,
  consent_detail TEXT NOT NULL DEFAULT '',
  revoked_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shares_owner ON shares(owner_identity_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_shares_grantee ON shares(grantee_identity_id, revoked_at);

-- v2: biometric factors. Stores provider reference + opaque factor id ONLY.
-- NEVER a biometric template, embedding, or sample.
CREATE TABLE IF NOT EXISTS biometric_factors (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  provider_id TEXT NOT NULL,
  factor_ref TEXT NOT NULL,
  enrolled_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_bio_identity ON biometric_factors(identity_id, revoked_at);

-- WebAuthn/passkey credentials for biometric approval (v4.5, additive:
-- created idempotently when any v4 vault opens, so no schema-version bump
-- and older code simply ignores the table). Stores the credential PUBLIC
-- key (SPKI) and metadata only — never a biometric template, sample, or
-- private key; those never leave the enrolled device.
CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  credential_id TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  algorithm INTEGER NOT NULL,
  rp_id TEXT NOT NULL,
  user_handle TEXT NOT NULL,
  transports_json TEXT NOT NULL DEFAULT '[]',
  sign_count INTEGER NOT NULL DEFAULT 0,
  backup_eligible INTEGER NOT NULL DEFAULT 0,
  backup_state INTEGER NOT NULL DEFAULT 0,
  enrolled_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_webauthn_identity ON webauthn_credentials(identity_id, rp_id, revoked_at);

-- v2: identity signatures. Traits are SHA-256 hashes of normalised values —
-- the plaintext value is never stored here. See src/identity.ts.
CREATE TABLE IF NOT EXISTS identity_signatures (
  identity_id TEXT PRIMARY KEY REFERENCES identities(id),
  handle TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  traits_json TEXT NOT NULL,
  observations INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

-- v2: sync bookkeeping (opaque cursors only; no plaintext).
CREATE TABLE IF NOT EXISTS sync_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- v3: cross-vault shares (owner side). A share is a consent record for ONE
-- memory, granted to a grantee identified by handle in ANOTHER vault file.
-- The mirrored value never lives here: it travels as an encrypted envelope
-- the grantee accepts into their own vault. Revocation is stamped here and
-- a signed revocation notice (HMAC under the share secret) is issued so the
-- grantee vault can apply it and delete its mirror.
CREATE TABLE IF NOT EXISTS cross_vault_shares (
  id TEXT PRIMARY KEY,
  owner_identity_id TEXT NOT NULL,
  owner_handle TEXT NOT NULL,
  memory_id TEXT NOT NULL,
  memory_type TEXT NOT NULL,
  memory_key TEXT NOT NULL,
  grantee_handle TEXT NOT NULL,
  grantee_vault_hint TEXT NOT NULL DEFAULT '',
  consent_at TEXT NOT NULL,
  consent_detail TEXT NOT NULL DEFAULT '',
  revoked_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_xvault_owner ON cross_vault_shares(owner_identity_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_xvault_grantee ON cross_vault_shares(grantee_handle, revoked_at);

-- v3: cross-vault shares received by this vault (grantee side). The mirror
-- is an ordinary memory with source "shared-cross-vault-from:<ownerHandle>";
-- this row is the consent/revocation record that gates reads of it.
CREATE TABLE IF NOT EXISTS received_shares (
  id TEXT PRIMARY KEY,
  share_id TEXT NOT NULL UNIQUE,
  owner_handle TEXT NOT NULL,
  memory_type TEXT NOT NULL,
  memory_key TEXT NOT NULL,
  grantee_identity_id TEXT NOT NULL,
  consent_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_received_grantee ON received_shares(grantee_identity_id, revoked_at);

-- v3: durable sync-server storage (replaces the v2 in-memory server).
-- Envelopes are opaque ciphertext; the server never sees plaintext.
CREATE TABLE IF NOT EXISTS sync_envelopes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  identity_handle TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  payload TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sync_env_handle ON sync_envelopes(identity_handle, seq);
CREATE TABLE IF NOT EXISTS sync_devices (
  device_id TEXT PRIMARY KEY,
  revoked INTEGER NOT NULL DEFAULT 0,
  registered_at TEXT NOT NULL,
  revoked_at TEXT
);

-- v4: stored cross-vault revocation notices (owner side). A notice is minted
-- at revoke time (HMAC over shareId + revokedAt) and kept here so it can be
-- published — and re-published — to the sync server's revocation channel.
-- The notice holds only the share id, owner handle, timestamp and HMAC:
-- no memory values, no share secrets.
CREATE TABLE IF NOT EXISTS cross_vault_revocation_notices (
  share_id TEXT PRIMARY KEY,
  notice_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- v4.4+: sync conflicts preserved by syncPull (2026-12-05). When a pulled
-- value and a local value both diverged from the last-synced base, the
-- incoming value is stored here — encrypted with the identity DEK, like
-- every other value — instead of silently overwriting the local value.
-- Added with IF NOT EXISTS inside the v4 schema so existing v4 vaults
-- gain the table on open without a schema-version bump.
CREATE TABLE IF NOT EXISTS sync_conflicts (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  type TEXT NOT NULL,
  key TEXT NOT NULL,
  scope TEXT,
  local_updated_at TEXT,
  incoming_updated_at TEXT,
  incoming_value_enc BLOB NOT NULL,
  incoming_value_iv BLOB NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sync_conflicts_identity ON sync_conflicts(identity_id, created_at);
`;

/** SQL that turns a v1 vault into a v2 vault. Run inside one transaction. */
export const MIGRATION_V1_TO_V2: string[] = [
  // Rebuild `memories`: add the scope column AND make uniqueness
  // scope-aware. The v1 table-level UNIQUE(identity_id, type, key, version)
  // would otherwise block the same key in two scopes at version 1.
  `ALTER TABLE memories RENAME TO memories_v1`,
  `CREATE TABLE memories (
     id TEXT PRIMARY KEY,
     identity_id TEXT NOT NULL REFERENCES identities(id),
     type TEXT NOT NULL,
     key TEXT NOT NULL,
     value_enc BLOB NOT NULL,
     value_iv BLOB NOT NULL,
     confidence REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
     source TEXT NOT NULL,
     version INTEGER NOT NULL,
     superseded_by TEXT,
     is_current INTEGER NOT NULL DEFAULT 1,
     scope TEXT,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
  `INSERT INTO memories (id, identity_id, type, key, value_enc, value_iv, confidence, source, version, superseded_by, is_current, scope, created_at, updated_at)
   SELECT id, identity_id, type, key, value_enc, value_iv, confidence, source, version, superseded_by, is_current, NULL, created_at, updated_at FROM memories_v1`,
  `DROP TABLE memories_v1`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_memories_unique
     ON memories(identity_id, type, key, COALESCE(scope, ''), version)`,
  `CREATE INDEX IF NOT EXISTS idx_memories_identity_current ON memories(identity_id, is_current)`,
  `CREATE INDEX IF NOT EXISTS idx_memories_identity_key ON memories(identity_id, type, key)`,
  `CREATE TABLE IF NOT EXISTS schema_migrations (
     version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, checksum TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS devices (
     id TEXT PRIMARY KEY, identity_id TEXT NOT NULL REFERENCES identities(id),
     device_name TEXT NOT NULL, registered_at TEXT NOT NULL,
     last_seen_at TEXT, revoked_at TEXT)`,
  `CREATE INDEX IF NOT EXISTS idx_devices_identity ON devices(identity_id, revoked_at)`,
  `CREATE TABLE IF NOT EXISTS shares (
     id TEXT PRIMARY KEY, owner_identity_id TEXT NOT NULL, owner_handle TEXT NOT NULL,
     memory_id TEXT NOT NULL, memory_type TEXT NOT NULL, memory_key TEXT NOT NULL,
     grantee_identity_id TEXT NOT NULL, grantee_handle TEXT NOT NULL,
     consent_at TEXT NOT NULL, consent_detail TEXT NOT NULL DEFAULT '',
     revoked_at TEXT, created_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_shares_owner ON shares(owner_identity_id, revoked_at)`,
  `CREATE INDEX IF NOT EXISTS idx_shares_grantee ON shares(grantee_identity_id, revoked_at)`,
  `CREATE TABLE IF NOT EXISTS biometric_factors (
     id TEXT PRIMARY KEY, identity_id TEXT NOT NULL REFERENCES identities(id),
     provider_id TEXT NOT NULL, factor_ref TEXT NOT NULL,
     enrolled_at TEXT NOT NULL, revoked_at TEXT)`,
  `CREATE INDEX IF NOT EXISTS idx_bio_identity ON biometric_factors(identity_id, revoked_at)`,
  `CREATE TABLE IF NOT EXISTS identity_signatures (
     identity_id TEXT PRIMARY KEY REFERENCES identities(id), handle TEXT NOT NULL,
     fingerprint TEXT NOT NULL, traits_json TEXT NOT NULL,
     observations INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sync_meta (
     key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_memories_scope ON memories(identity_id, scope, is_current)`,
];


/** SQL that turns a v2 vault into a v3 vault. Run inside one transaction.
 *  Additive only: new tables, no rebuilds, no data movement. */
export const MIGRATION_V2_TO_V3: string[] = [
  `CREATE TABLE IF NOT EXISTS cross_vault_shares (
     id TEXT PRIMARY KEY, owner_identity_id TEXT NOT NULL, owner_handle TEXT NOT NULL,
     memory_id TEXT NOT NULL, memory_type TEXT NOT NULL, memory_key TEXT NOT NULL,
     grantee_handle TEXT NOT NULL, grantee_vault_hint TEXT NOT NULL DEFAULT '',
     consent_at TEXT NOT NULL, consent_detail TEXT NOT NULL DEFAULT '',
     revoked_at TEXT, created_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_xvault_owner ON cross_vault_shares(owner_identity_id, revoked_at)`,
  `CREATE INDEX IF NOT EXISTS idx_xvault_grantee ON cross_vault_shares(grantee_handle, revoked_at)`,
  `CREATE TABLE IF NOT EXISTS received_shares (
     id TEXT PRIMARY KEY, share_id TEXT NOT NULL UNIQUE, owner_handle TEXT NOT NULL,
     memory_type TEXT NOT NULL, memory_key TEXT NOT NULL,
     grantee_identity_id TEXT NOT NULL, consent_at TEXT NOT NULL,
     revoked_at TEXT, created_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_received_grantee ON received_shares(grantee_identity_id, revoked_at)`,
  `CREATE TABLE IF NOT EXISTS sync_envelopes (
     id INTEGER PRIMARY KEY AUTOINCREMENT, identity_handle TEXT NOT NULL,
     identity_id TEXT NOT NULL, device_id TEXT NOT NULL, seq INTEGER NOT NULL,
     payload TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_sync_env_handle ON sync_envelopes(identity_handle, seq)`,
  `CREATE TABLE IF NOT EXISTS sync_devices (
     device_id TEXT PRIMARY KEY, revoked INTEGER NOT NULL DEFAULT 0,
     registered_at TEXT NOT NULL, revoked_at TEXT)`,
];

/** v1 -> v3 is the v1 -> v2 chain followed by v2 -> v3. */
export const MIGRATION_V1_TO_V3: string[] = [...MIGRATION_V1_TO_V2, ...MIGRATION_V2_TO_V3];

/** SQL that turns a v3 vault into a v4 vault. Additive only: one new table
 *  (stored revocation notices); no rebuilds, no data movement. */
export const MIGRATION_V3_TO_V4: string[] = [
  `CREATE TABLE IF NOT EXISTS cross_vault_revocation_notices (
     share_id TEXT PRIMARY KEY, notice_json TEXT NOT NULL, created_at TEXT NOT NULL)`,
];

/** v2 -> v4 is the v2 -> v3 chain followed by v3 -> v4. */
export const MIGRATION_V2_TO_V4: string[] = [...MIGRATION_V2_TO_V3, ...MIGRATION_V3_TO_V4];

/** v1 -> v4 is the v1 -> v3 chain followed by v3 -> v4. */
export const MIGRATION_V1_TO_V4: string[] = [...MIGRATION_V1_TO_V3, ...MIGRATION_V3_TO_V4];

export function nowIso(): string {
  return new Date().toISOString();
}

export function newId(): string {
  return randomUUID();
}

function isBusyError(e: unknown): boolean {
  const msg = e instanceof Error ? e.message : String(e);
  return /database is locked|database table is locked|busy/i.test(msg);
}

function sleepSync(ms: number): void {
  // Atomics.wait blocks the current thread synchronously — the only way to
  // sleep inside a synchronous DatabaseSync transaction retry loop.
  const sab = new SharedArrayBuffer(4);
  const view = new Int32Array(sab);
  Atomics.wait(view, 0, 0, ms);
}

export class Store {
  readonly db: DatabaseSync;
  readonly path: string;

  constructor(path: string) {
    this.path = path;
    try {
      this.db = new DatabaseSync(path);
    } catch (e) {
      throw storage(`cannot open vault at ${path}: ${e instanceof Error ? e.message : String(e)}`);
    }
    try {
      this.db.exec("PRAGMA journal_mode = WAL;");
      this.db.exec("PRAGMA foreign_keys = ON;");
      this.db.exec("PRAGMA busy_timeout = 5000;");
      const row = this.db.prepare("PRAGMA user_version").get() as { user_version?: number } | undefined;
      const version = Number(row?.user_version ?? 0);
      if (version > SCHEMA_VERSION) {
        throw storage(
          `vault schema version ${version} is newer than this package supports (${SCHEMA_VERSION}) — refusing to open (downgrade guard)`,
        );
      }
      if (version === 0) {
        // Fresh vault: full v4 schema.
        this.db.exec(SCHEMA_V4);
        this.db.exec(`PRAGMA user_version = ${SCHEMA_VERSION};`);
        this.recordMigration(4, "fresh-v4");
      } else if (version === 1) {
        this.migrateToV4(MIGRATION_V1_TO_V4, 1);
        this.db.exec(SCHEMA_V4); // additive v4.5 tables (webauthn_credentials)
      } else if (version === 2) {
        this.migrateToV4(MIGRATION_V2_TO_V4, 2);
        this.db.exec(SCHEMA_V4); // additive v4.5 tables (webauthn_credentials)
      } else if (version === 3) {
        this.migrateToV4(MIGRATION_V3_TO_V4, 3);
        this.db.exec(SCHEMA_V4); // additive v4.5 tables (webauthn_credentials)
      } else {
        // version === 4: ensure all objects exist (idempotent).
        this.db.exec(SCHEMA_V4);
        this.db.exec(`PRAGMA user_version = ${SCHEMA_VERSION};`);
      }
    } catch (e) {
      if (e instanceof Error && e.name === "StorageError") throw e;
      throw storage(`cannot initialise vault schema: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  /** Copy the vault file aside before a migration. Returns the backup path or null. */
  backupBeforeMigration(): string | null {
    if (this.path === ":memory:" || !existsSync(this.path)) return null;
    const backup = `${this.path}.bak-v1-${new Date().toISOString().replace(/[:.]/g, "-")}`;
    // Copy the main file; WAL sidecars are checkpointed first so the backup is complete.
    try {
      this.db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
    } catch {
      /* best effort */
    }
    copyFileSync(this.path, backup);
    return backup;
  }

  private recordMigration(version: number, checksum: string): void {
    try {
      this.db
        .prepare(`INSERT OR IGNORE INTO schema_migrations (version, applied_at, checksum) VALUES (?, ?, ?)`)
        .run(version, nowIso(), checksum);
    } catch {
      /* ledger is best-effort on fresh DBs created before the table existed */
    }
  }

  /** Migrate a v1 or v2 vault to v3, inside a single transaction. On any
   *  failure the transaction rolls back and user_version stays at the old
   *  version — a failed migration never leaves a half-migrated vault behind. */
  private migrateToV4(migrations: string[], fromVersion: number): void {
    this.backupBeforeMigration();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const sql of migrations) {
        this.db.exec(sql);
      }
      this.db.exec(`PRAGMA user_version = ${SCHEMA_VERSION};`);
      this.db.exec("COMMIT");
    } catch (e) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        /* already rolled back */
      }
      throw storage(`v${fromVersion} -> v4 migration failed and was rolled back: ${e instanceof Error ? e.message : String(e)}`);
    }
    this.recordMigration(4, `v${fromVersion}-to-v4`);
  }

  schemaVersion(): number {
    const row = this.db.prepare("PRAGMA user_version").get() as { user_version?: number } | undefined;
    return Number(row?.user_version ?? 0);
  }

  /** Run `fn` inside a single SQLite transaction, retrying on SQLITE_BUSY
   *  with bounded backoff (multi-writer concurrency, v2). Rolls back on any
   *  non-busy throw, exactly as in v1. */
  transaction<T>(fn: () => T): T {
    let lastError: unknown;
    for (let attempt = 1; attempt <= TX_MAX_ATTEMPTS; attempt++) {
      try {
        this.db.exec("BEGIN IMMEDIATE");
      } catch (e) {
        if (isBusyError(e) && attempt < TX_MAX_ATTEMPTS) {
          sleepSync(txBackoffMs(attempt));
          continue;
        }
        throw e;
      }
      try {
        const out = fn();
        this.db.exec("COMMIT");
        return out;
      } catch (e) {
        try {
          this.db.exec("ROLLBACK");
        } catch {
          /* already rolled back */
        }
        if (isBusyError(e) && attempt < TX_MAX_ATTEMPTS) {
          lastError = e;
          sleepSync(txBackoffMs(attempt));
          continue;
        }
        throw e;
      }
    }
    throw lastError instanceof Error ? lastError : storage("transaction failed after retries (database busy)");
  }

  close(): void {
    this.db.close();
  }

  query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T[] {
    try {
      return this.db.prepare(sql).all(...(params as never[])) as T[];
    } catch (e) {
      throw storage(`query failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  queryOne<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T | null {
    const rows = this.query<T>(sql, params);
    return rows.length > 0 ? (rows[0] as T) : null;
  }

  run(sql: string, params: unknown[] = []): void {
    try {
      this.db.prepare(sql).run(...(params as never[]));
    } catch (e) {
      throw storage(`write failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  /** Run a write and return how many rows it changed. Used for atomic
   *  claim operations (v3 workflow concurrency): a conditional UPDATE that
   *  changes 0 rows means another worker already claimed the row. */
  runChanges(sql: string, params: unknown[] = []): number {
    try {
      const result = this.db.prepare(sql).run(...(params as never[]));
      return Number((result as { changes?: number }).changes ?? 0);
    } catch (e) {
      throw storage(`write failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  appendEvent(identityId: string, memoryId: string | null, kind: string, detail: unknown): void {
    this.run(
      `INSERT INTO memory_events (id, identity_id, memory_id, kind, detail, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [newId(), identityId, memoryId, kind, JSON.stringify(detail ?? {}), nowIso()],
    );
  }

  listEvents(identityId: string, limit = 100): Array<Record<string, unknown>> {
    return this.query(
      `SELECT seq, id, identity_id AS identityId, memory_id AS memoryId, kind, detail, created_at AS createdAt
       FROM memory_events WHERE identity_id = ? ORDER BY seq DESC LIMIT ?`,
      [identityId, limit],
    );
  }
}
