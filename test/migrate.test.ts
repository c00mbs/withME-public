// v4 migration tests: v1 -> v4, v2 -> v4 and v3 -> v4 upgrades, backup,
// downgrade guard, rollback, and v1 export import compatibility.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { applyMigrations, getSchemaVersion, migrateVault } from "../src/migrate";
import { deriveKek, encryptWithKey, randomSalt } from "../src/crypto";
import { MemoryPackage } from "../src/api";
import { cleanupVault, makePkg, makeUnlocked, tmpVault } from "./helpers";

const v1ApiPath = join(__dirname, "..", "..", "..", "memory-package-v1", "dist", "src", "api.js");
const v2ApiPath = join(__dirname, "..", "..", "..", "memory-package-v2", "dist", "src", "api.js");
const v3ApiPath = join(__dirname, "..", "..", "..", "memory-package-v3", "dist", "src", "api.js");
const hasV1 = existsSync(v1ApiPath);
const hasV2 = existsSync(v2ApiPath);
const hasV3 = existsSync(v3ApiPath);

/** Build a genuine v1 vault using the v1 package's own build, then hand it to v4. */
function buildV1Vault(path: string): void {
  assert.ok(existsSync(v1ApiPath), `v1 build not found at ${v1ApiPath}`);
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { MemoryPackage: V1Package } = require(v1ApiPath) as typeof import("../src/api");
  const pkg = new V1Package({ path });
  try {
    const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
    void tok;
  } catch {
    pkg.createIdentity({ displayName: "Alex Mercer", handle: "alex", passphrase: "correct-horse-battery-staple" });
  }
  const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
  pkg.remember(tok.token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
  pkg.remember(tok.token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
  pkg.lock(tok.token);
  pkg.close();
}

/** Build a genuine v2 vault using the v2 package's own build, then hand it to v4. */
function buildV2Vault(path: string): void {
  assert.ok(existsSync(v2ApiPath), `v2 build not found at ${v2ApiPath}`);
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { MemoryPackage: V2Package } = require(v2ApiPath) as typeof import("../src/api");
  const pkg = new V2Package({ path });
  try {
    const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
    void tok;
  } catch {
    pkg.createIdentity({ displayName: "Alex Mercer", handle: "alex", passphrase: "correct-horse-battery-staple" });
  }
  const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
  pkg.remember(tok.token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
  pkg.remember(tok.token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
  pkg.lock(tok.token);
  pkg.close();
}


/** Build a genuine v3 vault using the v3 package's own build, then hand it to v4. */
function buildV3Vault(path: string): void {
  assert.ok(existsSync(v3ApiPath), `v3 build not found at ${v3ApiPath}`);
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { MemoryPackage: V3Package } = require(v3ApiPath) as typeof import("../src/api");
  const pkg = new V3Package({ path });
  try {
    const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
    void tok;
  } catch {
    pkg.createIdentity({ displayName: "Alex Mercer", handle: "alex", passphrase: "correct-horse-battery-staple" });
  }
  const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
  pkg.remember(tok.token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
  pkg.remember(tok.token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
  pkg.lock(tok.token);
  pkg.close();
}

function tableExists(path: string, name: string): boolean {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const rows = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name=?").all(name) as unknown[];
    return rows.length === 1;
  } finally {
    db.close();
  }
}

describe("migration: v1 -> v4, v2 -> v4 and v3 -> v4", () => {
  it("a v1 vault opens in v4, migrates to 4, keeps its data, and leaves a backup", { skip: hasV1 ? false : "sibling memory-package-v1 build not present in standalone clone" }, () => {
    const path = tmpVault();
    try {
      buildV1Vault(path);
      assert.equal(getSchemaVersion(path), 1, "v1 vault must start at user_version 1");
      const pkg = new MemoryPackage({ path });
      try {
        assert.equal(pkg.schemaVersion(), 4);
        const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
        assert.equal(pkg.listMemories(tok.token).length, 2);
        assert.equal(pkg.recall(tok.token, { key: "education.school" })[0]?.memory.value, "Cascade State University");
        assert.equal(pkg.recall(tok.token, { key: "person.age" })[0]?.memory.value, 32);
        // v4 features work on the migrated vault.
        pkg.remember(tok.token, { type: "fact", key: "work.focus", value: "CCP", source: "user-stated", scope: "echo" });
        assert.equal(pkg.listMemories(tok.token, { scope: "echo" }).length, 1);
      } finally {
        pkg.close();
      }
      assert.ok(tableExists(path, "cross_vault_shares"), "v3 tables must exist after migration");
      assert.ok(tableExists(path, "cross_vault_revocation_notices"), "v4 tables must exist after migration");
      assert.ok(tableExists(path, "received_shares"), "v3 tables must exist after migration");
      const dir = path.slice(0, path.lastIndexOf("/"));
      const backups = readdirSync(dir).filter((f) => f.includes(".bak-v1-"));
      assert.ok(backups.length >= 1, "a pre-migration backup must exist");
      assert.equal(getSchemaVersion(path), 4);
    } finally {
      cleanupVault(path);
    }
  });

  it("a v2 vault opens in v4, migrates to 4, and keeps its data", { skip: hasV2 ? false : "sibling memory-package-v2 build not present in standalone clone" }, () => {
    const path = tmpVault();
    try {
      buildV2Vault(path);
      assert.equal(getSchemaVersion(path), 2, "v2 vault must start at user_version 2");
      const pkg = new MemoryPackage({ path });
      try {
        assert.equal(pkg.schemaVersion(), 4);
        const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
        assert.equal(pkg.listMemories(tok.token).length, 2);
        assert.equal(pkg.recall(tok.token, { key: "education.school" })[0]?.memory.value, "Cascade State University");
      } finally {
        pkg.close();
      }
      assert.ok(tableExists(path, "cross_vault_shares"), "v3 tables must exist after v2 -> v4 migration");
      assert.ok(tableExists(path, "cross_vault_revocation_notices"), "v4 tables must exist after v2 -> v4 migration");
      assert.equal(getSchemaVersion(path), 4);
    } finally {
      cleanupVault(path);
    }
  });

  it("a v3 vault opens in v4, migrates to 4, and keeps its data", { skip: hasV3 ? false : "sibling memory-package-v3 build not present in standalone clone" }, () => {
    const path = tmpVault();
    try {
      buildV3Vault(path);
      assert.equal(getSchemaVersion(path), 3, "v3 vault must start at user_version 3");
      const pkg = new MemoryPackage({ path });
      try {
        assert.equal(pkg.schemaVersion(), 4);
        const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
        assert.equal(pkg.listMemories(tok.token).length, 2);
        assert.equal(pkg.recall(tok.token, { key: "education.school" })[0]?.memory.value, "Cascade State University");
        // v4 features work on the migrated vault: revoking a cross-vault
        // share stores its notice for the revocation channel.
        const created = pkg.createCrossVaultShare(tok.token, {
          type: "fact",
          key: "education.school",
          granteeHandle: "nova",
          consent: true,
        });
        const { revocationNotice } = pkg.revokeCrossVaultShare(tok.token, created.share.id, created.shareSecret);
        assert.ok(revocationNotice.hmac.length === 64);
      } finally {
        pkg.close();
      }
      assert.ok(tableExists(path, "cross_vault_revocation_notices"), "v4 tables must exist after v3 -> v4 migration");
      assert.equal(getSchemaVersion(path), 4);
    } finally {
      cleanupVault(path);
    }
  });

  it("migrateVault() upgrades a v3 file to v4 and reports the backup", { skip: hasV3 ? false : "sibling memory-package-v3 build not present in standalone clone" }, () => {
    const path = tmpVault();
    try {
      buildV3Vault(path);
      const report = MemoryPackage.migrateVault(path);
      assert.equal(report.alreadyCurrent, false);
      assert.equal(report.fromVersion, 3);
      assert.equal(report.toVersion, 4);
      assert.ok(report.backupPath && existsSync(report.backupPath));
      assert.equal(getSchemaVersion(path), 4);
      const pkg = new MemoryPackage({ path });
      try {
        const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
        assert.equal(pkg.listMemories(tok.token).length, 2);
      } finally {
        pkg.close();
      }
    } finally {
      cleanupVault(path);
    }
  });

  it("migrateVault() is idempotent on a v4 vault and reports alreadyCurrent", () => {
    const { pkg, path } = makePkg();
    try {
      makeUnlocked(pkg);
      pkg.close();
      const report = migrateVault(path);
      assert.equal(report.alreadyCurrent, true);
      assert.equal(report.fromVersion, 4);
      assert.equal(report.toVersion, 4);
      assert.equal(report.backupPath, null);
    } finally {
      cleanupVault(path);
    }
  });

  it("migrateVault() upgrades a v1 file to v4 and reports the backup", { skip: hasV1 ? false : "sibling memory-package-v1 build not present in standalone clone" }, () => {
    const path = tmpVault();
    try {
      buildV1Vault(path);
      const report = MemoryPackage.migrateVault(path);
      assert.equal(report.alreadyCurrent, false);
      assert.equal(report.fromVersion, 1);
      assert.equal(report.toVersion, 4);
      assert.ok(report.backupPath && existsSync(report.backupPath));
      assert.equal(getSchemaVersion(path), 4);
      const pkg = new MemoryPackage({ path });
      try {
        const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
        assert.equal(pkg.listMemories(tok.token).length, 2);
      } finally {
        pkg.close();
      }
    } finally {
      cleanupVault(path);
    }
  });

  it("migrateVault() upgrades a v2 file to v4", { skip: hasV2 ? false : "sibling memory-package-v2 build not present in standalone clone" }, () => {
    const path = tmpVault();
    try {
      buildV2Vault(path);
      const report = MemoryPackage.migrateVault(path);
      assert.equal(report.alreadyCurrent, false);
      assert.equal(report.fromVersion, 2);
      assert.equal(report.toVersion, 4);
      assert.ok(report.backupPath && existsSync(report.backupPath));
      assert.equal(getSchemaVersion(path), 4);
      const pkg = new MemoryPackage({ path });
      try {
        const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
        assert.equal(pkg.listMemories(tok.token).length, 2);
      } finally {
        pkg.close();
      }
    } finally {
      cleanupVault(path);
    }
  });

  it("downgrade guard: a vault newer than v4 is refused, never rewritten", () => {
    const path = tmpVault();
    try {
      const db = new DatabaseSync(path);
      db.exec("CREATE TABLE t (id TEXT); PRAGMA user_version = 99;");
      db.close();
      assert.throws(() => new MemoryPackage({ path }), /newer than this package supports/);
      assert.throws(() => migrateVault(path), /newer than this package supports/);
      assert.equal(getSchemaVersion(path), 99, "the file must be untouched");
    } finally {
      cleanupVault(path);
    }
  });

  it("a failed migration rolls back: version and data are unchanged", () => {
    const path = tmpVault();
    try {
      const db = new DatabaseSync(path);
      db.exec("CREATE TABLE keep_me (id TEXT PRIMARY KEY); INSERT INTO keep_me VALUES ('a'); PRAGMA user_version = 1;");
      // applyMigrations is the test hook: a bad statement must roll back the whole batch.
      assert.throws(() =>
        applyMigrations(db, ["CREATE TABLE x (id TEXT);", "THIS IS NOT VALID SQL;"], 2),
      );
      assert.equal(getSchemaVersion(path), 1, "user_version must stay 1 after a failed migration");
      const rows = db.prepare("SELECT * FROM keep_me").all() as Array<{ id: string }>;
      assert.equal(rows.length, 1);
      const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='x'").all() as unknown[];
      assert.equal(tables.length, 0, "the partial migration must not leave table x behind");
      db.close();
    } finally {
      cleanupVault(path);
    }
  });

  it("a v1 export file imports into v4 (backward-compatible portability)", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      // Craft a v1-format export by hand: PBKDF2 export key, version 1.
      const payload = {
        identity: { id: "x", displayName: "Alice", handle: "alice" },
        memories: [
          { id: "m1", type: "fact", key: "person.name", value: "Alice", confidence: 1, source: "user-stated", version: 1, createdAt: "", updatedAt: "" },
        ],
        contentHash: "abc",
        exportedAt: new Date().toISOString(),
      };
      const salt = randomSalt();
      const exportKey = deriveKek("export-passphrase-1", salt);
      const { iv, ciphertext } = encryptWithKey(exportKey, Buffer.from(JSON.stringify(payload), "utf8"));
      const blob = Buffer.concat([salt, iv, ciphertext]).toString("base64url");
      const v1File = { format: "memory-package-export", version: 1, exportedAt: payload.exportedAt, identity: payload.identity, payload: blob };
      const result = pkg.importIdentity(token, { exportData: v1File as never, exportPassphrase: "export-passphrase-1" });
      assert.equal(result.imported, 1);
      assert.equal(pkg.recall(token, { key: "person.name" })[0]?.memory.value, "Alice");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("migrateVault() on a missing file fails cleanly", () => {
    assert.throws(() => migrateVault("/tmp/definitely-not-a-vault-12345.db"), /not found/);
  });
});
