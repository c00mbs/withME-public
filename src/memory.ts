// Memory store: CRUD, versioning (supersede, never overwrite), recall inputs,
// history, and forget. All values are encrypted with the caller's identity DEK
// before they touch SQLite, and decrypted only inside this module.
// Every query is scoped by identity_id — there is no unscoped read path.
import { decryptWithKey, encryptWithKey, sha256Hex } from "./crypto";
import { scoreMemory } from "./recall";
import { Store, newId, nowIso } from "./store";
import { Vault } from "./vault";
import {
  MEMORY_TYPES,
  canonicalJson,
  conflict,
  notFound,
  validation,
  type CorrectInput,
  type MemoryRecord,
  type MemoryType,
  type RecallQuery,
  type RecallResult,
  type RememberInput,
  type VectorScorer,
} from "./types";

export const KEY_RE = /^[a-z0-9]+(\.[a-z0-9-]+)+$/;

export function validateKey(key: string): void {
  if (!KEY_RE.test(key)) {
    throw validation(
      "key must be lowercase dot-namespaced, e.g. 'person.name' — got: " + JSON.stringify(key),
    );
  }
}

export function validateMemoryType(type: string): asserts type is MemoryType {
  if (!(MEMORY_TYPES as readonly string[]).includes(type)) {
    throw validation(`type must be one of ${MEMORY_TYPES.join(", ")} — got: ${JSON.stringify(type)}`);
  }
}

export const SCOPE_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export function validateScope(scope: string | null | undefined): string | null {
  if (scope === undefined || scope === null) return null;
  if (!SCOPE_RE.test(scope)) {
    throw validation(`scope must be lowercase dot-namespaced, e.g. 'echo' — got: ${JSON.stringify(scope)}`);
  }
  return scope;
}

export function validateConfidence(confidence: number | undefined): number {
  const c = confidence ?? 1.0;
  if (typeof c !== "number" || !Number.isFinite(c) || c < 0 || c > 1) {
    throw validation("confidence must be a number between 0 and 1");
  }
  return c;
}

interface MemoryRow {
  id: string;
  identity_id: string;
  type: string;
  key: string;
  value_enc: Buffer;
  value_iv: Buffer;
  confidence: number;
  source: string;
  version: number;
  superseded_by: string | null;
  is_current: number;
  scope: string | null;
  created_at: string;
  updated_at: string;
}

export class MemoryStore {
  constructor(
    private readonly store: Store,
    private readonly vault: Vault,
  ) {}

  private decryptRow(row: MemoryRow, dek: Buffer): MemoryRecord {
    const plain = decryptWithKey(dek, row.value_iv, row.value_enc);
    const value = JSON.parse(plain.toString("utf8")) as MemoryRecord["value"];
    return {
      id: row.id,
      identityId: row.identity_id,
      type: row.type as MemoryType,
      key: row.key,
      value,
      confidence: row.confidence,
      source: row.source,
      version: row.version,
      supersededBy: row.superseded_by,
      isCurrent: row.is_current === 1,
      scope: row.scope ?? null,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private encryptValue(dek: Buffer, value: unknown): { enc: Buffer; iv: Buffer } {
    const plain = Buffer.from(JSON.stringify(value), "utf8");
    const { iv, ciphertext } = encryptWithKey(dek, plain);
    return { enc: ciphertext, iv };
  }

  remember(token: string, input: RememberInput): { record: MemoryRecord; changed: boolean } {
    const { identityId, dek } = this.vault.dekFor(token);
    validateMemoryType(input.type);
    validateKey(input.key);
    if (typeof input.source !== "string" || input.source.trim().length === 0) {
      throw validation("source is required (e.g. 'user-stated')");
    }
    const confidence = validateConfidence(input.confidence);
    const scope = validateScope(input.scope);
    const valueJson = canonicalJson(input.value);
    const now = nowIso();

    return this.store.transaction(() => {
      const current = scope === null
        ? this.store.queryOne<MemoryRow>(
            `SELECT * FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND is_current = 1 AND scope IS NULL`,
            [identityId, input.type, input.key],
          )
        : this.store.queryOne<MemoryRow>(
            `SELECT * FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND is_current = 1 AND scope = ?`,
            [identityId, input.type, input.key, scope],
          );
      if (current) {
        // Idempotent no-op: identical value returns the current version unchanged.
        const existing = this.decryptRow(current, dek);
        if (canonicalJson(existing.value) === valueJson && existing.confidence === confidence && (existing.scope ?? null) === scope) {
          return { record: existing, changed: false };
        }
        const { enc, iv } = this.encryptValue(dek, input.value);
        const newIdValue = newId();
        this.store.run(
          `UPDATE memories SET is_current = 0, superseded_by = ?, updated_at = ? WHERE id = ?`,
          [newIdValue, now, current.id],
        );
        this.store.run(
          `INSERT INTO memories (id, identity_id, type, key, value_enc, value_iv, confidence, source, version, superseded_by, is_current, scope, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1, ?, ?, ?)`,
          [
            newIdValue,
            identityId,
            input.type,
            input.key,
            enc,
            iv,
            confidence,
            input.source,
            current.version + 1,
            scope,
            now,
            now,
          ],
        );
        this.store.appendEvent(identityId, current.id, "superseded", {
          type: input.type,
          key: input.key,
          fromVersion: current.version,
          toVersion: current.version + 1,
        });
        this.store.appendEvent(identityId, newIdValue, "created", {
          type: input.type,
          key: input.key,
          version: current.version + 1,
          source: input.source,
        });
        const row = this.store.queryOne<MemoryRow>(`SELECT * FROM memories WHERE id = ?`, [newIdValue]);
        if (!row) throw new Error("internal: newly created memory not found");
        return { record: this.decryptRow(row, dek), changed: true };
      }
      const { enc, iv } = this.encryptValue(dek, input.value);
      const id = newId();
      this.store.run(
        `INSERT INTO memories (id, identity_id, type, key, value_enc, value_iv, confidence, source, version, superseded_by, is_current, scope, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, 1, ?, ?, ?)`,
        [id, identityId, input.type, input.key, enc, iv, confidence, input.source, scope, now, now],
      );
      this.store.appendEvent(identityId, id, "created", {
        type: input.type,
        key: input.key,
        version: 1,
        source: input.source,
      });
      const row = this.store.queryOne<MemoryRow>(`SELECT * FROM memories WHERE id = ?`, [id]);
      if (!row) throw new Error("internal: newly created memory not found");
      return { record: this.decryptRow(row, dek), changed: true };
    });
  }

  correct(token: string, input: CorrectInput): { record: MemoryRecord; changed: boolean } {
    if (typeof input.reason !== "string" || input.reason.trim().length === 0) {
      throw validation("correct() requires a non-empty reason");
    }
    return this.remember(token, {
      type: input.type,
      key: input.key,
      value: input.value,
      confidence: input.confidence,
      source: "correction",
      detail: { reason: input.reason },
    });
  }

  getMemory(token: string, memoryId: string): MemoryRecord | null {
    const { identityId, dek } = this.vault.dekFor(token);
    const row = this.store.queryOne<MemoryRow>(
      `SELECT * FROM memories WHERE id = ? AND identity_id = ?`,
      [memoryId, identityId],
    );
    return row ? this.decryptRow(row, dek) : null;
  }

  getCurrent(token: string, type: MemoryType, key: string, scope?: string | null): MemoryRecord | null {
    const { identityId, dek } = this.vault.dekFor(token);
    validateMemoryType(type);
    validateKey(key);
    const s = validateScope(scope);
    const row = s === null
      ? this.store.queryOne<MemoryRow>(
          `SELECT * FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND is_current = 1 AND scope IS NULL`,
          [identityId, type, key],
        )
      : this.store.queryOne<MemoryRow>(
          `SELECT * FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND is_current = 1 AND scope = ?`,
          [identityId, type, key, s],
        );
    return row ? this.decryptRow(row, dek) : null;
  }

  listMemories(token: string, opts?: { type?: MemoryType; limit?: number; scope?: string | null }): MemoryRecord[] {
    const { identityId, dek } = this.vault.dekFor(token);
    const limit = opts?.limit ?? 100;
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
      throw validation("limit must be an integer between 1 and 500");
    }
    if (opts?.type) validateMemoryType(opts.type);
    const scope = validateScope(opts?.scope);
    const where: string[] = [`identity_id = ?`, `is_current = 1`];
    const params: unknown[] = [identityId];
    if (opts?.type) { where.push(`type = ?`); params.push(opts.type); }
    if (scope !== null) { where.push(`scope = ?`); params.push(scope); }
    else if (opts?.scope !== undefined) { where.push(`scope IS NULL`); }
    const rows = this.store.query<MemoryRow>(
      `SELECT * FROM memories WHERE ${where.join(" AND ")} ORDER BY updated_at DESC LIMIT ?`,
      [...params, limit],
    );
    return rows.map((r) => this.decryptRow(r, dek));
  }

  history(token: string, memoryId: string): MemoryRecord[] {
    const { identityId, dek } = this.vault.dekFor(token);
    const anchor = this.store.queryOne<MemoryRow>(
      `SELECT * FROM memories WHERE id = ? AND identity_id = ?`,
      [memoryId, identityId],
    );
    if (!anchor) throw notFound(`memory ${memoryId} not found`);
    // All versions share the same (identity, type, key). History = that family.
    const rows = this.store.query<MemoryRow>(
      `SELECT * FROM memories WHERE identity_id = ? AND type = ? AND key = ? ORDER BY version DESC`,
      [identityId, anchor.type, anchor.key],
    );
    return rows.map((r) => this.decryptRow(r, dek));
  }

  /** Recall with deterministic scoring — see src/recall.ts for the scorer.
   *  A VectorScorer is opt-in: when absent (the default) results are exactly
   *  the v1 deterministic results. When present and query.useVector is set,
   *  its score is added as a separate, explainable `vectorScore`. */
  recall(token: string, query: RecallQuery, vectorScorer?: VectorScorer | null): RecallResult[] {
    const { identityId, dek } = this.vault.dekFor(token);
    const limit = query.limit ?? 10;
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      throw validation("recall limit must be an integer between 1 and 100");
    }
    if (query.type) validateMemoryType(query.type);
    if (query.key) validateKey(query.key);
    const scope = validateScope(query.scope);
    const rows = scope !== null
      ? this.store.query<MemoryRow>(
          `SELECT * FROM memories WHERE identity_id = ? AND is_current = 1 AND scope = ?`,
          [identityId, scope],
        )
      : query.scope !== undefined
        ? this.store.query<MemoryRow>(
            `SELECT * FROM memories WHERE identity_id = ? AND is_current = 1 AND scope IS NULL`,
            [identityId],
          )
        : this.store.query<MemoryRow>(
            `SELECT * FROM memories WHERE identity_id = ? AND is_current = 1`,
            [identityId],
          );
    const records = rows.map((r) => this.decryptRow(r, dek));
    const useVector = Boolean(query.useVector && vectorScorer);
    const scored = records
      .map((memory) => {
        const base = scoreMemory(memory, query);
        if (!useVector || !vectorScorer) return base;
        const v = vectorScorer.score(memory, query);
        if (v <= 0) return base;
        return {
          ...base,
          score: Math.round((base.score + v) * 100) / 100,
          matchedOn: [...base.matchedOn, "vector" as const],
          vectorScore: v,
        };
      })
      .filter((s) => s.score > 0 || Object.keys(query).length === 0)
      .sort((a, b) => b.score - a.score || b.memory.updatedAt.localeCompare(a.memory.updatedAt) || a.memory.key.localeCompare(b.memory.key));
    return scored.slice(0, limit);
  }

  /** Async recall with an AsyncVectorScorer (v4, transformer). Mirrors
   *  `recall()` exactly — same deterministic base, same filter/sort/limit —
   *  except the vector signal is awaited. When no async scorer is given,
   *  behaves exactly like `recall()` with no scorer. */
  async recallAsync(
    token: string,
    query: RecallQuery,
    asyncScorer?: import("./types").AsyncVectorScorer | null,
  ): Promise<RecallResult[]> {
    const { identityId, dek } = this.vault.dekFor(token);
    const limit = query.limit ?? 10;
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      throw validation("recall limit must be an integer between 1 and 100");
    }
    if (query.type) validateMemoryType(query.type);
    if (query.key) validateKey(query.key);
    const scope = validateScope(query.scope);
    const rows = scope !== null
      ? this.store.query<MemoryRow>(
          `SELECT * FROM memories WHERE identity_id = ? AND is_current = 1 AND scope = ?`,
          [identityId, scope],
        )
      : query.scope !== undefined
        ? this.store.query<MemoryRow>(
            `SELECT * FROM memories WHERE identity_id = ? AND is_current = 1 AND scope IS NULL`,
            [identityId],
          )
        : this.store.query<MemoryRow>(
            `SELECT * FROM memories WHERE identity_id = ? AND is_current = 1`,
            [identityId],
          );
    const records = rows.map((r) => this.decryptRow(r, dek));
    const useVector = Boolean(query.useVector && asyncScorer);
    const scored: RecallResult[] = [];
    for (const memory of records) {
      const base = scoreMemory(memory, query);
      if (!useVector || !asyncScorer) {
        scored.push(base);
        continue;
      }
      const v = await asyncScorer.scoreAsync(memory, query);
      if (v <= 0) {
        scored.push(base);
        continue;
      }
      scored.push({
        ...base,
        score: Math.round((base.score + v) * 100) / 100,
        matchedOn: [...base.matchedOn, "vector" as const],
        vectorScore: v,
      });
    }
    return scored
      .filter((s) => s.score > 0 || Object.keys(query).length === 0)
      .sort((a, b) => b.score - a.score || b.memory.updatedAt.localeCompare(a.memory.updatedAt) || a.memory.key.localeCompare(b.memory.key))
      .slice(0, limit);
  }

  forget(token: string, input: { type: MemoryType; key: string; scope?: string | null }): { deleted: number } {
    const { identityId } = this.vault.dekFor(token);
    validateMemoryType(input.type);
    validateKey(input.key);
    const scope = validateScope(input.scope);
    return this.store.transaction(() => {
      const rows = scope !== null
        ? this.store.query<{ id: string }>(
            `SELECT id FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND scope = ?`,
            [identityId, input.type, input.key, scope],
          )
        : input.scope !== undefined
          ? this.store.query<{ id: string }>(
              `SELECT id FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND scope IS NULL`,
              [identityId, input.type, input.key],
            )
          : this.store.query<{ id: string }>(
              `SELECT id FROM memories WHERE identity_id = ? AND type = ? AND key = ?`,
              [identityId, input.type, input.key],
            );
      // Tombstone FIRST, inside the same transaction — the deletion is auditable.
      this.store.appendEvent(identityId, null, "forgotten", {
        type: input.type,
        key: input.key,
        versionsDeleted: rows.length,
      });
      if (scope !== null) {
        this.store.run(`DELETE FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND scope = ?`, [identityId, input.type, input.key, scope]);
      } else if (input.scope !== undefined) {
        this.store.run(`DELETE FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND scope IS NULL`, [identityId, input.type, input.key]);
      } else {
        this.store.run(`DELETE FROM memories WHERE identity_id = ? AND type = ? AND key = ?`, [identityId, input.type, input.key]);
      }
      return { deleted: rows.length };
    });
  }

  forgetIdentity(token: string): { deletedMemories: number } {
    const { identityId } = this.vault.dekFor(token);
    return this.store.transaction(() => {
      const count = this.store.queryOne<{ n: number }>(
        `SELECT COUNT(*) AS n FROM memories WHERE identity_id = ?`,
        [identityId],
      );
      const deletedMemories = Number(count?.n ?? 0);
      // Tombstone survives: it is written before the identity rows are deleted,
      // and memory_events rows are NOT deleted with the identity.
      this.store.appendEvent(identityId, null, "forgotten", {
        identityForgotten: true,
        memoriesDeleted: deletedMemories,
      });
      this.store.run(`DELETE FROM workflow_steps WHERE execution_id IN (SELECT id FROM workflow_executions WHERE identity_id = ?)`, [identityId]);
      this.store.run(`DELETE FROM workflow_events WHERE execution_id IN (SELECT id FROM workflow_executions WHERE identity_id = ?)`, [identityId]);
      this.store.run(`DELETE FROM workflow_executions WHERE identity_id = ?`, [identityId]);
      this.store.run(`DELETE FROM idempotency_keys WHERE identity_id = ?`, [identityId]);
      this.store.run(`DELETE FROM memories WHERE identity_id = ?`, [identityId]);
      this.store.run(`DELETE FROM identities WHERE id = ?`, [identityId]);
      return { deletedMemories };
    });
  }

  /** Raw current rows for export — values stay encrypted; export re-encrypts them. */
  exportRows(identityId: string): MemoryRow[] {
    return this.store.query<MemoryRow>(
      `SELECT * FROM memories WHERE identity_id = ? AND is_current = 1 ORDER BY type, key`,
      [identityId],
    );
  }

  /** All current memories for one identity, decrypted (for sync / signature). */
  listCurrentDecrypted(token: string): MemoryRecord[] {
    return this.listMemories(token, { limit: 500 });
  }

  /** Content hash of current memories — used for export integrity checks. */
  contentHash(identityId: string): string {
    const rows = this.store.query<{ id: string; version: number; value_enc: Buffer }>(
      `SELECT id, version, value_enc FROM memories WHERE identity_id = ? AND is_current = 1 ORDER BY id`,
      [identityId],
    );
    return sha256Hex(rows.map((r) => `${r.id}:${r.version}:${r.value_enc.toString("hex")}`).join("|"));
  }
}

/** Re-export for callers that need the row type in tests. */
export type { MemoryRow };
