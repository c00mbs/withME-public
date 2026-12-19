// Versioned migration tooling for memory-package v4 (SPEC §15b).
// - `migrateVault(path)`: open a vault file, back it up, apply every missing
//   migration in order (v1 -> v4, v2 -> v4, or v3 -> v4), return the report.
//   Idempotent: a v4 vault reports "already at version 4" and changes nothing.
// - Downgrade guard: a vault whose user_version is newer than this package
//   supports is refused, never opened, never rewritten.
// - Failed-migration rollback: migrations run inside one transaction; any
//   failure rolls back and leaves user_version untouched. The backup file
//   is kept so the operator can restore the pre-migration bytes.
import { copyFileSync, existsSync, readdirSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import {
  MIGRATION_V1_TO_V4,
  MIGRATION_V2_TO_V4,
  MIGRATION_V3_TO_V4,
  SCHEMA_VERSION,
} from "./store";
import { storage } from "./types";

export interface MigrationReport {
  path: string;
  fromVersion: number;
  toVersion: number;
  backupPath: string | null;
  applied: string[];
  alreadyCurrent: boolean;
}

export function getSchemaVersion(path: string): number {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const row = db.prepare("PRAGMA user_version").get() as { user_version?: number } | undefined;
    return Number(row?.user_version ?? 0);
  } finally {
    db.close();
  }
}

/** Find the backup file created for a vault path, if any. */
export function findBackups(path: string): string[] {
  const dir = path.slice(0, path.lastIndexOf("/")) || ".";
  const base = path.slice(path.lastIndexOf("/") + 1);
  try {
    return readdirSync(dir)
      .filter((f) => f.startsWith(`${base}.bak-v1-`))
      .map((f) => `${dir}/${f}`)
      .sort();
  } catch {
    return [];
  }
}

export function migrateVault(path: string): MigrationReport {
  if (!existsSync(path)) {
    throw storage(`vault file not found: ${path}`);
  }
  const fromVersion = getSchemaVersion(path);
  if (fromVersion > SCHEMA_VERSION) {
    throw storage(
      `vault schema version ${fromVersion} is newer than this package supports (${SCHEMA_VERSION}) — refusing to migrate (downgrade guard)`,
    );
  }
  if (fromVersion === SCHEMA_VERSION) {
    return { path, fromVersion, toVersion: SCHEMA_VERSION, backupPath: null, applied: [], alreadyCurrent: true };
  }
  const migrations =
    fromVersion === 1 ? MIGRATION_V1_TO_V4 : fromVersion === 2 ? MIGRATION_V2_TO_V4 : fromVersion === 3 ? MIGRATION_V3_TO_V4 : null;
  if (!migrations) {
    throw storage(`cannot migrate vault schema version ${fromVersion} — only v1 -> v4, v2 -> v4 and v3 -> v4 are supported`);
  }
  const appliedLabel =
    fromVersion === 1
      ? [
          "v1-to-v2: scope column, devices, shares, biometric_factors, identity_signatures, sync_meta, schema_migrations",
          "v2-to-v3: cross_vault_shares, received_shares, sync_envelopes, sync_devices",
          "v3-to-v4: cross_vault_revocation_notices",
        ]
      : fromVersion === 2
        ? ["v2-to-v3: cross_vault_shares, received_shares, sync_envelopes, sync_devices", "v3-to-v4: cross_vault_revocation_notices"]
        : ["v3-to-v4: cross_vault_revocation_notices"];
  // Backup BEFORE opening for write.
  const backupPath = `${path}.bak-v1-${new Date().toISOString().replace(/[:.]/g, "-")}`;
  copyFileSync(path, backupPath);
  const db = new DatabaseSync(path);
  try {
    db.exec("PRAGMA journal_mode = WAL;");
    db.exec("BEGIN IMMEDIATE");
    try {
      for (const sql of migrations) db.exec(sql);
      db.exec(`PRAGMA user_version = ${SCHEMA_VERSION};`);
      db.exec("COMMIT");
    } catch (e) {
      try {
        db.exec("ROLLBACK");
      } catch {
        /* already rolled back */
      }
      throw storage(`migration failed and was rolled back: ${e instanceof Error ? e.message : String(e)}`);
    }
    try {
      db.prepare(`INSERT OR IGNORE INTO schema_migrations (version, applied_at, checksum) VALUES (4, ?, 'v${fromVersion}-to-v4')`).run(
        new Date().toISOString(),
      );
    } catch {
      /* ledger best-effort */
    }
  } finally {
    db.close();
  }
  return {
    path,
    fromVersion,
    toVersion: SCHEMA_VERSION,
    backupPath,
    applied: appliedLabel,
    alreadyCurrent: false,
  };
}

/** Apply an arbitrary migration list inside one transaction — the test hook
 *  for proving failed-migration rollback without corrupting a real vault. */
export function applyMigrations(db: DatabaseSync, migrations: string[], targetVersion: number): void {
  db.exec("BEGIN IMMEDIATE");
  try {
    for (const sql of migrations) db.exec(sql);
    db.exec(`PRAGMA user_version = ${targetVersion};`);
    db.exec("COMMIT");
  } catch (e) {
    try {
      db.exec("ROLLBACK");
    } catch {
      /* already rolled back */
    }
    throw e;
  }
}
