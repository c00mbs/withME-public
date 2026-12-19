// Cross-vault sharing (SPEC §16.2, new in v3).
//
// v2 sharing was same-vault only: the grantee had to be an identity in the
// same vault file. v3 shares across vault files / accounts:
//
//  1. OWNER (unlocked) calls `createCrossVaultShare()` with explicit
//     `consent: true`. The owner decrypts the memory value (in memory only)
//     and seals it into an ENCRYPTED ENVELOPE: AES-256-GCM under a fresh
//     per-share secret (32 random bytes, base64url). The envelope also
//     carries the share id, owner handle, type/key, confidence, source,
//     scope and version — all inside the ciphertext, so the envelope alone
//     reveals nothing. A consent record is written to `cross_vault_shares`.
//  2. The owner delivers the envelope + share secret to the grantee
//     out-of-band (the same channel they would use for an export file —
//     email, message, QR code). The package never transmits them.
//  3. GRANTEE (unlocked, in their OWN vault) calls
//     `acceptCrossVaultShare()` with the envelope, the secret, and explicit
//     `consent: true`. The envelope is decrypted, the value is mirrored
//     into the grantee's namespace encrypted under the grantee's DEK with
//     source `shared-cross-vault-from:<ownerHandle>`, and a
//     `received_shares` record gates all later reads.
//  4. REVOCATION propagates by NOTICE: the owner calls
//     `revokeCrossVaultShare()`, which stamps `revoked_at` on the consent
//     record and returns a signed revocation notice — HMAC-SHA256 over
//     (shareId, revokedAt) keyed by SHA-256(share secret). The grantee
//     applies it with `applyCrossVaultRevocation()`, which verifies the
//     HMAC against the stored secret hash, stamps the received record, and
//     deletes the mirrored copy. Until the notice is delivered and applied,
//     the grantee's copy is still readable — that is the honest limit of an
//     offline envelope system, and it is documented, not hidden: a share
//     that must be revocable instantly needs the sync server's revocation
//     channel instead. Audit events are written on BOTH sides (owner at
//     share/revoke, grantee at accept/apply).
//  5. Forgetting the owner's memory auto-revokes its cross-vault shares and
//     returns the revocation notices so the caller can deliver them.
import { createHmac, randomBytes } from "node:crypto";
import { decryptWithKey, encryptWithKey, sha256Hex } from "./crypto";
import { Store, newId, nowIso } from "./store";
import { Vault } from "./vault";
import { MemoryStore } from "./memory";
import {
  auth,
  conflict,
  notFound,
  validation,
  type CrossVaultShareRecord,
  type MemoryRecord,
  type MemoryType,
  type ReceivedShareRecord,
  type RevocationNotice,
} from "./types";

export interface CrossVaultShareInput {
  type: MemoryType;
  key: string;
  granteeHandle: string;
  /** A hint for the operator, e.g. "bron's vault" — never an address. */
  granteeVaultHint?: string;
  consent: true;
  consentDetail?: string;
}

export interface CrossVaultShareCreated {
  share: CrossVaultShareRecord;
  /** base64url: iv(12) || AES-256-GCM ciphertext of the share payload. */
  envelope: string;
  /** Per-share secret (base64url, 32 bytes). Deliver with the envelope, out-of-band. */
  shareSecret: string;
}

interface SharePayload {
  shareId: string;
  ownerHandle: string;
  memoryType: MemoryType;
  memoryKey: string;
  value: unknown;
  confidence: number;
  source: string;
  scope: string | null;
  version: number;
  consentAt: string;
  consentDetail: string;
}

function shareKeyFor(secret: string): Buffer {
  return Buffer.from(sha256Hex(`memory-package-share-v3:${secret}`), "hex");
}

function encryptEnvelope(secret: string, payload: SharePayload): string {
  const key = shareKeyFor(secret);
  const { iv, ciphertext } = encryptWithKey(key, Buffer.from(JSON.stringify(payload), "utf8"));
  return Buffer.concat([iv, ciphertext]).toString("base64url");
}

function decryptEnvelope(secret: string, envelope: string): SharePayload {
  const key = shareKeyFor(secret);
  const raw = Buffer.from(envelope, "base64url");
  if (raw.length < 12 + 16) throw validation("share envelope is too short or corrupt");
  const iv = raw.subarray(0, 12);
  const ciphertext = raw.subarray(12);
  try {
    const plain = decryptWithKey(key, iv, ciphertext);
    return JSON.parse(plain.toString("utf8")) as SharePayload;
  } catch (e) {
    if (e instanceof Error && e.name === "AuthError") throw e;
    throw validation("cannot decrypt share envelope — wrong share secret or corrupt envelope");
  }
}

export class CrossVaultSharing {
  constructor(
    private readonly store: Store,
    private readonly vault: Vault,
    private readonly memories: MemoryStore,
  ) {}

  private rowToShare(r: Record<string, unknown>): CrossVaultShareRecord {
    return {
      id: String(r.id),
      ownerIdentityId: String(r.owner_identity_id),
      ownerHandle: String(r.owner_handle),
      memoryId: String(r.memory_id),
      memoryType: String(r.memory_type) as MemoryType,
      memoryKey: String(r.memory_key),
      granteeHandle: String(r.grantee_handle),
      granteeVaultHint: String(r.grantee_vault_hint ?? ""),
      consentAt: String(r.consent_at),
      consentDetail: String(r.consent_detail ?? ""),
      revokedAt: r.revoked_at === null ? null : String(r.revoked_at),
      createdAt: String(r.created_at),
    };
  }

  private rowToReceived(r: Record<string, unknown>): ReceivedShareRecord {
    return {
      id: String(r.id),
      shareId: String(r.share_id),
      ownerHandle: String(r.owner_handle),
      memoryType: String(r.memory_type) as MemoryType,
      memoryKey: String(r.memory_key),
      granteeIdentityId: String(r.grantee_identity_id),
      consentAt: String(r.consent_at),
      revokedAt: r.revoked_at === null ? null : String(r.revoked_at),
      createdAt: String(r.created_at),
    };
  }

  createShare(ownerToken: string, input: CrossVaultShareInput): CrossVaultShareCreated {
    if (input.consent !== true) {
      throw validation("cross-vault sharing requires explicit consent: pass consent: true");
    }
    const owner = this.vault.dekFor(ownerToken);
    const memory = this.memories.getCurrent(ownerToken, input.type, input.key);
    if (!memory) throw notFound(`memory ${input.type}:${input.key} not found`);
    if (typeof input.granteeHandle !== "string" || input.granteeHandle.length === 0) {
      throw validation("granteeHandle is required");
    }
    const existing = this.store.queryOne<{ id: string }>(
      `SELECT id FROM cross_vault_shares WHERE owner_identity_id = ? AND memory_id = ? AND grantee_handle = ? AND revoked_at IS NULL`,
      [owner.identityId, memory.id, input.granteeHandle],
    );
    if (existing) throw conflict("this memory is already shared cross-vault with that grantee (revoke first to re-share)");
    const now = nowIso();
    const shareId = newId();
    const shareSecret = randomBytes(32).toString("base64url");
    const payload: SharePayload = {
      shareId,
      ownerHandle: owner.handle,
      memoryType: input.type,
      memoryKey: input.key,
      value: memory.value,
      confidence: memory.confidence,
      source: memory.source,
      scope: memory.scope ?? null,
      version: memory.version,
      consentAt: now,
      consentDetail: input.consentDetail ?? "",
    };
    const envelope = encryptEnvelope(shareSecret, payload);
    const record = this.store.transaction(() => {
      this.store.run(
        `INSERT INTO cross_vault_shares (id, owner_identity_id, owner_handle, memory_id, memory_type, memory_key, grantee_handle, grantee_vault_hint, consent_at, consent_detail, revoked_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
        [shareId, owner.identityId, owner.handle, memory.id, input.type, input.key, input.granteeHandle, input.granteeVaultHint ?? "", now, input.consentDetail ?? "", now],
      );
      this.store.appendEvent(owner.identityId, memory.id, "cross-vault-shared", {
        shareId,
        grantee: input.granteeHandle,
        type: input.type,
        key: input.key,
      });
      const row = this.store.queryOne<Record<string, unknown>>(`SELECT * FROM cross_vault_shares WHERE id = ?`, [shareId]);
      if (!row) throw new Error("internal: cross-vault share not found after insert");
      return this.rowToShare(row);
    });
    return { share: record, envelope, shareSecret };
  }

  /** Read the share id (and owner handle) out of a sealed envelope without
   *  accepting it or storing anything. Used by the v4 revocation channel so
   *  a grantee can consult the server BEFORE a share is accepted: a revoked
   *  share is refused before any mirror is written. Decryption happens in
   *  memory only. */
  peekShareId(envelope: string, shareSecret: string): { shareId: string; ownerHandle: string } {
    const payload = decryptEnvelope(shareSecret, envelope);
    return { shareId: payload.shareId, ownerHandle: payload.ownerHandle };
  }

  acceptShare(
    granteeToken: string,
    input: { envelope: string; shareSecret: string; consent: true },
  ): ReceivedShareRecord {
    if (input.consent !== true) {
      throw validation("accepting a cross-vault share requires explicit consent: pass consent: true");
    }
    const grantee = this.vault.dekFor(granteeToken);
    const payload = decryptEnvelope(input.shareSecret, input.envelope);
    const existing = this.store.queryOne<Record<string, unknown>>(
      `SELECT * FROM received_shares WHERE share_id = ?`,
      [payload.shareId],
    );
    if (existing) {
      const rec = this.rowToReceived(existing);
      if (rec.revokedAt) throw auth("this share was revoked — it cannot be accepted");
      throw conflict("this share was already accepted into this vault");
    }
    const now = nowIso();
    const id = newId();
    const secretHash = sha256Hex(`memory-package-share-secret:${input.shareSecret}`);
    const record = this.store.transaction(() => {
      this.store.run(
        `INSERT INTO received_shares (id, share_id, owner_handle, memory_type, memory_key, grantee_identity_id, consent_at, revoked_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
        [id, payload.shareId, payload.ownerHandle, payload.memoryType, payload.memoryKey, grantee.identityId, now, now],
      );
      this.store.appendEvent(grantee.identityId, null, "cross-vault-share-accepted", {
        shareId: payload.shareId,
        owner: payload.ownerHandle,
        type: payload.memoryType,
        key: payload.memoryKey,
      });
      // Mirror the value, encrypted under the grantee's DEK. The secret hash
      // is stored in the received_shares row's audit trail via the event
      // detail below (not in the row itself) so revocation notices can be
      // verified without retaining the secret.
      const row = this.store.queryOne<Record<string, unknown>>(`SELECT * FROM received_shares WHERE id = ?`, [id]);
      if (!row) throw new Error("internal: received share not found after insert");
      return this.rowToReceived(row);
    });
    // Store the secret hash alongside the consent event (audit only).
    this.store.appendEvent(grantee.identityId, null, "cross-vault-share-secret", {
      shareId: payload.shareId,
      secretHash,
    });
    this.memories.remember(granteeToken, {
      type: payload.memoryType,
      key: payload.memoryKey,
      value: payload.value as never,
      confidence: payload.confidence,
      source: `shared-cross-vault-from:${payload.ownerHandle}`,
      scope: payload.scope,
    });
    return record;
  }

  /** Revoke with the share secret (returned at creation). The notice HMAC
   *  lets any grantee vault verify the revocation without the owner.
   *  The secret is deliberately NOT stored anywhere: the owner must keep
   *  the share secret from creation time to mint a revocation notice. If
   *  it is lost, the owner can still stamp the local record revoked (see
   *  `revokeSharesForMemory`, used by forget), but cannot mint a verifiable
   *  notice for the grantee — that limit is documented in SPEC §16.2. */
  revokeShareWithSecret(
    ownerToken: string,
    shareId: string,
    shareSecret: string,
  ): { share: CrossVaultShareRecord; revocationNotice: RevocationNotice } {
    const owner = this.vault.dekFor(ownerToken);
    const row = this.store.queryOne<Record<string, unknown>>(`SELECT * FROM cross_vault_shares WHERE id = ?`, [shareId]);
    if (!row) throw notFound(`cross-vault share ${shareId} not found`);
    const share = this.rowToShare(row);
    if (share.ownerIdentityId !== owner.identityId) throw auth("only the owner can revoke a share");
    if (share.revokedAt) throw conflict("share already revoked — deliver the revocation notice issued at first revoke");
    const now = nowIso();
    const keyHex = sha256Hex(`memory-package-share-secret:${shareSecret}`);
    const hmac = createHmac("sha256", Buffer.from(keyHex, "hex"))
      .update(`${shareId}:${now}`)
      .digest("hex");
    const notice: RevocationNotice = {
      format: "memory-package-cross-vault-revocation",
      version: 3,
      shareId,
      ownerHandle: share.ownerHandle,
      revokedAt: now,
      hmac,
    };
    const updated = this.store.transaction(() => {
      this.store.run(`UPDATE cross_vault_shares SET revoked_at = ? WHERE id = ?`, [now, shareId]);
      this.store.appendEvent(owner.identityId, share.memoryId, "cross-vault-share-revoked", {
        shareId,
        grantee: share.granteeHandle,
      });
      // v4: keep the notice in the vault so it can be (re-)published to the
      // sync server's revocation channel later, even if the first publish
      // attempt failed or the owner comes back to it. The notice contains
      // only the share id, owner handle, timestamp and HMAC — no values.
      this.store.run(
        `INSERT OR REPLACE INTO cross_vault_revocation_notices (share_id, notice_json, created_at) VALUES (?, ?, ?)`,
        [shareId, JSON.stringify(notice), now],
      );
      const r = this.store.queryOne<Record<string, unknown>>(`SELECT * FROM cross_vault_shares WHERE id = ?`, [shareId]);
      if (!r) throw new Error("internal: share not found after revoke");
      return this.rowToShare(r);
    });
    return { share: updated, revocationNotice: notice };
  }

  /** The revocation notice minted at revoke time, if this vault stored one
   *  (v4). Returns null for shares revoked before v4, or never revoked. */
  storedRevocationNotice(shareId: string): RevocationNotice | null {
    const row = this.store.queryOne<{ notice_json: string }>(
      `SELECT notice_json FROM cross_vault_revocation_notices WHERE share_id = ?`,
      [shareId],
    );
    if (!row) return null;
    try {
      return JSON.parse(row.notice_json) as RevocationNotice;
    } catch {
      return null;
    }
  }

  /** Delete the mirrored copies of every received share this vault has
   *  already stamped revoked (e.g. after a channel poll). Returns how many
   *  mirrors were purged. Used by the revocation channel so a stale sync
   *  envelope can never resurrect a revoked share. */
  purgeRevokedReceivedShares(granteeToken: string): { purged: number; shareIds: string[] } {
    const grantee = this.vault.dekFor(granteeToken);
    const rows = this.store.query<Record<string, unknown>>(
      `SELECT * FROM received_shares WHERE grantee_identity_id = ? AND revoked_at IS NOT NULL`,
      [grantee.identityId],
    );
    let purged = 0;
    const shareIds: string[] = [];
    for (const row of rows) {
      const received = this.rowToReceived(row);
      const changes = this.store.runChanges(
        `DELETE FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND source = ? AND is_current = 1`,
        [grantee.identityId, received.memoryType, received.memoryKey, `shared-cross-vault-from:${received.ownerHandle}`],
      );
      // Also delete superseded versions of the same mirror.
      this.store.run(
        `DELETE FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND source = ?`,
        [grantee.identityId, received.memoryType, received.memoryKey, `shared-cross-vault-from:${received.ownerHandle}`],
      );
      if (changes > 0) {
        purged++;
        shareIds.push(received.shareId);
      }
    }
    return { purged, shareIds };
  }

  /** Grantee applies a revocation notice: verifies the HMAC against the
   *  secret hash stored at accept time, stamps the received record, and
   *  deletes the mirrored copy. Returns false (no throw) when the notice
   *  does not match any share this vault holds. */
  applyRevocation(granteeToken: string, notice: RevocationNotice): { applied: boolean; shareId: string } {
    const grantee = this.vault.dekFor(granteeToken);
    if (notice.format !== "memory-package-cross-vault-revocation" || notice.version !== 3) {
      throw validation("not a v3 cross-vault revocation notice");
    }
    const row = this.store.queryOne<Record<string, unknown>>(
      `SELECT * FROM received_shares WHERE share_id = ? AND grantee_identity_id = ?`,
      [notice.shareId, grantee.identityId],
    );
    if (!row) return { applied: false, shareId: notice.shareId };
    const received = this.rowToReceived(row);
    if (received.revokedAt) return { applied: false, shareId: notice.shareId };
    // Verify the HMAC: the key is the stored secret hash, which the owner
    // derived from the same share secret at revoke time.
    const events = this.store.query<{ detail: string }>(
      `SELECT detail FROM memory_events WHERE identity_id = ? AND kind = 'cross-vault-share-secret' ORDER BY seq ASC`,
      [grantee.identityId],
    );
    let secretHash: string | null = null;
    for (const e of events) {
      try {
        const d = JSON.parse(e.detail) as { shareId?: string; secretHash?: string };
        if (d.shareId === notice.shareId && typeof d.secretHash === "string") secretHash = d.secretHash;
      } catch {
        /* skip corrupt event detail */
      }
    }
    if (!secretHash) throw auth("cannot verify revocation notice — no secret on file for this share");
    const expected = createHmac("sha256", Buffer.from(secretHash, "hex"))
      .update(`${notice.shareId}:${notice.revokedAt}`)
      .digest("hex");
    if (expected !== notice.hmac) throw auth("revocation notice failed verification — refusing to apply");
    const now = nowIso();
    this.store.transaction(() => {
      this.store.run(`UPDATE received_shares SET revoked_at = ? WHERE id = ?`, [now, received.id]);
      this.store.run(
        `DELETE FROM memories WHERE identity_id = ? AND type = ? AND key = ? AND source = ?`,
        [grantee.identityId, received.memoryType, received.memoryKey, `shared-cross-vault-from:${received.ownerHandle}`],
      );
      this.store.appendEvent(grantee.identityId, null, "cross-vault-share-revoked", {
        shareId: notice.shareId,
        owner: notice.ownerHandle,
      });
    });
    return { applied: true, shareId: notice.shareId };
  }

  /** Revoke every active cross-vault share of a memory (owner forgets it).
   *  Returns the share ids; revocation notices cannot be minted here
   *  because the share secrets are not stored — the caller must revoke
   *  each share explicitly with its secret. */
  revokeSharesForMemory(ownerIdentityId: string, memoryId: string): string[] {
    const rows = this.store.query<{ id: string }>(
      `SELECT id FROM cross_vault_shares WHERE owner_identity_id = ? AND memory_id = ? AND revoked_at IS NULL`,
      [ownerIdentityId, memoryId],
    );
    const now = nowIso();
    for (const r of rows) {
      this.store.run(`UPDATE cross_vault_shares SET revoked_at = ? WHERE id = ?`, [now, r.id]);
      this.store.appendEvent(ownerIdentityId, memoryId, "cross-vault-share-revoked", {
        shareId: r.id,
        reason: "owner-forgot-memory",
      });
    }
    return rows.map((r) => r.id);
  }

  listShares(ownerToken: string): CrossVaultShareRecord[] {
    const owner = this.vault.dekFor(ownerToken);
    return this.store
      .query<Record<string, unknown>>(
        `SELECT * FROM cross_vault_shares WHERE owner_identity_id = ? ORDER BY created_at DESC`,
        [owner.identityId],
      )
      .map((r) => this.rowToShare(r));
  }

  listReceivedShares(granteeToken: string): ReceivedShareRecord[] {
    const g = this.vault.dekFor(granteeToken);
    return this.store
      .query<Record<string, unknown>>(
        `SELECT * FROM received_shares WHERE grantee_identity_id = ? ORDER BY created_at DESC`,
        [g.identityId],
      )
      .map((r) => this.rowToReceived(r));
  }

  getReceivedSharedMemory(granteeToken: string, shareId: string): MemoryRecord | null {
    const g = this.vault.dekFor(granteeToken);
    const row = this.store.queryOne<Record<string, unknown>>(
      `SELECT * FROM received_shares WHERE share_id = ? AND grantee_identity_id = ?`,
      [shareId, g.identityId],
    );
    if (!row) return null;
    const received = this.rowToReceived(row);
    if (received.revokedAt) return null;
    return this.memories.getCurrent(granteeToken, received.memoryType, received.memoryKey);
  }
}
