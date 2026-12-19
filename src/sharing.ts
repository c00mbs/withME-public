// Cross-user sharing with per-memory consent and revocation (SPEC §13.4).
// Model:
//  - The OWNER (unlocked) shares ONE specific memory with ONE specific
//    identity, with explicit `consent: true`. No consent, no share — the
//    call is rejected before anything is written.
//  - A share creates a CONSENT RECORD (shares table) and a mirrored copy of
//    the memory in the grantee's namespace, encrypted under the grantee's
//    DEK, marked source "shared-from:<ownerHandle>". The grantee can read
//    that copy through `getSharedMemory()` while the share is active.
//  - REVOKE deletes the grantee's mirrored copy (all versions of that
//    key/type) and stamps revoked_at on the consent record, with audit
//    events on both sides. After revoke, the grantee cannot read the
//    memory — proven by test. The owner's original is untouched.
//  - Forgetting the owner's memory auto-revokes its shares.
//  - Sharing never crosses vault files in v2 (grantee must be an identity
//    in the same vault). Cross-vault sharing is a future extension.
import { Store, newId, nowIso } from "./store";
import { Vault } from "./vault";
import { MemoryStore } from "./memory";
import {
  auth,
  conflict,
  notFound,
  validation,
  type MemoryRecord,
  type MemoryType,
  type ShareInput,
  type ShareRecord,
} from "./types";

export class SharingManager {
  constructor(
    private readonly store: Store,
    private readonly vault: Vault,
    private readonly memories: MemoryStore,
  ) {}

  private rowToShare(r: Record<string, unknown>): ShareRecord {
    return {
      id: String(r.id),
      ownerIdentityId: String(r.owner_identity_id),
      ownerHandle: String(r.owner_handle),
      memoryId: String(r.memory_id),
      memoryType: String(r.memory_type) as MemoryType,
      memoryKey: String(r.memory_key),
      granteeIdentityId: String(r.grantee_identity_id),
      granteeHandle: String(r.grantee_handle),
      consentAt: String(r.consent_at),
      consentDetail: String(r.consent_detail ?? ""),
      revokedAt: r.revoked_at === null ? null : String(r.revoked_at),
      createdAt: String(r.created_at),
    };
  }

  share(ownerToken: string, input: ShareInput): ShareRecord {
    if (input.consent !== true) {
      throw validation("sharing requires explicit consent: pass consent: true");
    }
    const owner = this.vault.dekFor(ownerToken);
    const memory = this.memories.getCurrent(ownerToken, input.type, input.key);
    if (!memory) throw notFound(`memory ${input.type}:${input.key} not found`);
    const grantee = this.store.queryOne<{ id: string; handle: string }>(
      `SELECT id, handle FROM identities WHERE handle = ?`,
      [input.granteeHandle],
    );
    if (!grantee) throw notFound(`grantee identity "${input.granteeHandle}" not found in this vault`);
    if (grantee.id === owner.identityId) throw validation("cannot share a memory with yourself");
    const existing = this.store.queryOne<{ id: string }>(
      `SELECT id FROM shares WHERE owner_identity_id = ? AND memory_id = ? AND grantee_identity_id = ? AND revoked_at IS NULL`,
      [owner.identityId, memory.id, grantee.id],
    );
    if (existing) throw conflict("this memory is already shared with that identity (revoke first to re-share)");
    const now = nowIso();
    const shareId = newId();
    // Mirror the value into the grantee's namespace, encrypted under the
    // grantee's DEK. We hold both sessions in-process (owner unlocked, and
    // the grantee's DEK is derived here from a stored re-wrap? No — the
    // grantee must be unlocked in this process too. The API layer enforces
    // that by requiring a grantee unlock token; see api.shareMemory.)
    const record = this.store.transaction(() => {
      this.store.run(
        `INSERT INTO shares (id, owner_identity_id, owner_handle, memory_id, memory_type, memory_key, grantee_identity_id, grantee_handle, consent_at, consent_detail, revoked_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
        [shareId, owner.identityId, owner.handle, memory.id, input.type, input.key, grantee.id, input.granteeHandle, now, input.consentDetail ?? "", now],
      );
      this.store.appendEvent(owner.identityId, memory.id, "shared", {
        shareId,
        grantee: input.granteeHandle,
        type: input.type,
        key: input.key,
      });
      this.store.appendEvent(grantee.id, null, "shared-with-me", {
        shareId,
        owner: owner.handle,
        type: input.type,
        key: input.key,
      });
      const row = this.store.queryOne<Record<string, unknown>>(`SELECT * FROM shares WHERE id = ?`, [shareId]);
      if (!row) throw new Error("internal: share not found after insert");
      return this.rowToShare(row);
    });
    return record;
  }

  /** Mirror a shared value into the grantee namespace. Called by the API
   *  layer, which holds the grantee's live session. Kept separate from
   *  `share()` so the consent record and the mirror are individually testable. */
  mirrorToGrantee(granteeToken: string, share: ShareRecord, value: unknown, confidence: number): MemoryRecord {
    const { record } = this.memories.remember(granteeToken, {
      type: share.memoryType,
      key: share.memoryKey,
      value: value as never,
      confidence,
      source: `shared-from:${share.ownerHandle}`,
    });
    return record;
  }

  revoke(ownerToken: string, shareId: string): ShareRecord {
    const owner = this.vault.dekFor(ownerToken);
    const row = this.store.queryOne<Record<string, unknown>>(`SELECT * FROM shares WHERE id = ?`, [shareId]);
    if (!row) throw notFound(`share ${shareId} not found`);
    const share = this.rowToShare(row);
    if (share.ownerIdentityId !== owner.identityId) throw auth("only the owner can revoke a share");
    if (share.revokedAt) return share;
    const now = nowIso();
    return this.store.transaction(() => {
      this.store.run(`UPDATE shares SET revoked_at = ? WHERE id = ?`, [now, shareId]);
      // Delete the grantee's mirrored copy (all versions of that key/type).
      this.store.run(
        `DELETE FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND source = ?`,
        [share.granteeIdentityId, share.memoryType, share.memoryKey, `shared-from:${share.ownerHandle}`],
      );
      this.store.appendEvent(owner.identityId, share.memoryId, "share-revoked", { shareId, grantee: share.granteeHandle });
      this.store.appendEvent(share.granteeIdentityId, null, "share-revoked", { shareId, owner: share.ownerHandle });
      const updated = this.store.queryOne<Record<string, unknown>>(`SELECT * FROM shares WHERE id = ?`, [shareId]);
      if (!updated) throw new Error("internal: share not found after revoke");
      return this.rowToShare(updated);
    });
  }

  /** Revoke every active share of a memory (called when the owner forgets it). */
  revokeSharesForMemory(ownerIdentityId: string, ownerHandle: string, memoryId: string): number {
    const rows = this.store.query<{ id: string; grantee_identity_id: string; memory_type: string; memory_key: string }>(
      `SELECT id, grantee_identity_id, memory_type, memory_key FROM shares WHERE owner_identity_id = ? AND memory_id = ? AND revoked_at IS NULL`,
      [ownerIdentityId, memoryId],
    );
    if (rows.length === 0) return 0;
    const now = nowIso();
    for (const r of rows) {
      this.store.run(`UPDATE shares SET revoked_at = ? WHERE id = ?`, [now, r.id]);
      this.store.run(
        `DELETE FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND source = ?`,
        [r.grantee_identity_id, r.memory_type, r.memory_key, `shared-from:${ownerHandle}`],
      );
      this.store.appendEvent(ownerIdentityId, memoryId, "share-revoked", { shareId: r.id, reason: "owner-forgot-memory" });
    }
    return rows.length;
  }

  listShares(ownerToken: string): ShareRecord[] {
    const owner = this.vault.dekFor(ownerToken);
    return this.store
      .query<Record<string, unknown>>(`SELECT * FROM shares WHERE owner_identity_id = ? ORDER BY created_at DESC`, [owner.identityId])
      .map((r) => this.rowToShare(r));
  }

  listSharedWithMe(granteeToken: string): ShareRecord[] {
    const g = this.vault.dekFor(granteeToken);
    return this.store
      .query<Record<string, unknown>>(
        `SELECT * FROM shares WHERE grantee_identity_id = ? AND revoked_at IS NULL ORDER BY created_at DESC`,
        [g.identityId],
      )
      .map((r) => this.rowToShare(r));
  }

  getShare(shareId: string): ShareRecord | null {
    const row = this.store.queryOne<Record<string, unknown>>(`SELECT * FROM shares WHERE id = ?`, [shareId]);
    return row ? this.rowToShare(row) : null;
  }

  /** Grantee reads a shared memory — only while the share is active. */
  getSharedMemory(granteeToken: string, shareId: string): MemoryRecord | null {
    const g = this.vault.dekFor(granteeToken);
    const share = this.getShare(shareId);
    if (!share || share.revokedAt) return null;
    if (share.granteeIdentityId !== g.identityId) return null;
    return this.memories.getCurrent(granteeToken, share.memoryType, share.memoryKey);
  }
}
