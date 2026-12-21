// Cloud sync / hosted vault, end-to-end encrypted (SPEC §13.3, §16.3).
// v3: the reference server is DURABLE — envelopes and device registrations
// live in a SQLite file (or :memory: when no path is given), so a server
// restart preserves everything. The server is still dumb storage: it stores
// opaque envelopes only and performs no decryption.
// Design:
//  - The SERVER is dumb storage. It stores opaque envelopes
//    (iv || AES-256-GCM ciphertext) keyed by (identityId, deviceId, seq).
//    It never sees plaintext values, passphrases, DEKs, or sync keys.
//    A test proves the server's stored bytes contain no plaintext.
//  - The CLIENT encrypts a batch of current memories with a sync key
//    derived from the identity DEK (SHA-256(DEK) — the DEK never leaves
//    the client, the sync key is derived in memory only) and pushes
//    envelopes; pulling decrypts them and applies them via the normal
//    `remember()` path, so versioning/supersede rules and conflict
//    handling are identical to local writes.
//  - Devices: a device must be registered (local devices table + server
//    registry) before it can push/pull; revocation blocks it on both sides.
//  - Offline-first: push/pull are explicit operations. The local vault
//    works with no server at all; sync is a convenience, never a
//    requirement. Conflict resolution: last-write-wins by (updatedAt,
//    version) per (type, key), with supersede semantics — the same rule
//    as import with policy "supersede".
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { DatabaseSync } from "node:sqlite";
import { decryptWithKey, encryptWithKey, sha256Hex } from "./crypto";
import { canonicalJson, type ChannelRevocationRecord, type RevocationNotice, type SyncEnvelope } from "./types";

/**
 * Sync key: derived from a PAIRING SECRET the user shares out-of-band
 * between their own devices (e.g. shown once as a pairing code). It is
 * deliberately NOT derived from the per-device DEK: each vault file has
 * its own random DEK, so a DEK-derived key could never be decrypted by a
 * second device. The server never receives the secret, the passphrase,
 * or the DEK — only opaque envelopes.
 */
export function syncKeyFor(secret: string): Buffer {
  return Buffer.from(sha256Hex(`memory-package-sync-v2:${secret}`), "hex");
}

export function encryptSyncBatch(secret: string, payload: unknown): string {
  const key = syncKeyFor(secret);
  const { iv, ciphertext } = encryptWithKey(key, Buffer.from(JSON.stringify(payload), "utf8"));
  return Buffer.concat([iv, ciphertext]).toString("base64url");
}

export function decryptSyncBatch<T>(secret: string, blob: string): T {
  const key = syncKeyFor(secret);
  const raw = Buffer.from(blob, "base64url");
  if (raw.length < 12 + 16) throw new Error("sync payload too short");
  const iv = raw.subarray(0, 12);
  const ciphertext = raw.subarray(12);
  const plain = decryptWithKey(key, iv, ciphertext);
  return JSON.parse(plain.toString("utf8")) as T;
}

export interface SyncBatchMemory {
  type: string;
  key: string;
  value: unknown;
  confidence: number;
  source: string;
  version: number;
  scope: string | null;
  updatedAt: string;
}

export interface SyncBatch {
  identityHandle: string;
  memories: SyncBatchMemory[];
  exportedAt: string;
}

/** Reference sync server: DURABLE (SQLite-backed), localhost, HTTP/JSON.
 *  `dbPath` is the server's storage file; omit it for an in-memory server
 *  (tests). A file-backed server survives restarts: envelopes and device
 *  registrations are reloaded from disk on construction. It stores envelopes
 *  only and performs no decryption. Production hosts would use the same wire
 *  contract with their own storage. */
export class MemorySyncServer {
  private readonly db: DatabaseSync;
  private server: ReturnType<typeof createServer> | null = null;

  constructor(opts?: { dbPath?: string }) {
    const path = opts?.dbPath ?? ":memory:";
    this.db = new DatabaseSync(path);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.db.exec(`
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
      -- v4: instant revocation channel (SPEC §13b). One row per revoked
      -- cross-vault share, keyed by share id. The notice is the same signed
      -- v3 notice (HMAC over shareId + revokedAt); the server stores it
      -- durably and hands it to any grantee that polls, so revocation no
      -- longer depends on the owner delivering a notice out-of-band.
      -- The server never sees the share secret or the shared value.
      CREATE TABLE IF NOT EXISTS sync_revocations (
        share_id TEXT PRIMARY KEY,
        owner_handle TEXT NOT NULL,
        revoked_at TEXT NOT NULL,
        hmac TEXT NOT NULL,
        notice_json TEXT NOT NULL,
        seq INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sync_rev_seq ON sync_revocations(seq);
      -- v4.4+: device -> handle bindings (2026-12-05). A device registered
      -- for one identity handle may not push/pull envelopes for another.
      CREATE TABLE IF NOT EXISTS sync_device_handles (
        device_id TEXT NOT NULL,
        identity_handle TEXT NOT NULL,
        PRIMARY KEY (device_id, identity_handle)
      );
    `);
  }

  /** Handles a device is bound to (empty = legacy unbound registration). */
  deviceHandles(deviceId: string): string[] {
    const rows = this.db
      .prepare(`SELECT identity_handle AS h FROM sync_device_handles WHERE device_id = ? ORDER BY identity_handle ASC`)
      .all(deviceId) as Array<Record<string, unknown>>;
    return rows.map((r) => String(r.h));
  }

  /** True when the device may act for `identityHandle`: it must be
   *  registered and not revoked, and — once it has any handle binding —
   *  the handle must be one of its bindings. A device registered for
   *  handle A cannot read or publish for handle B. */
  isDeviceAllowedForHandle(deviceId: string, identityHandle: string): boolean {
    if (!this.isDeviceAllowed(deviceId)) return false;
    const handles = this.deviceHandles(deviceId);
    return handles.length === 0 || handles.includes(identityHandle);
  }

  /** Highest revocation-channel sequence published so far (0 = empty). */
  revocationChannelSeq(): number {
    const row = this.db.prepare(`SELECT COALESCE(MAX(seq), 0) AS m FROM sync_revocations`).get() as { m?: number };
    return Number(row?.m ?? 0);
  }

  registerDevice(deviceId: string, identityHandle?: string): void {
    // INSERT OR IGNORE: re-registering a device never un-revokes it.
    // Revocation is permanent — a revoked device stays revoked even if a
    // client re-sends a registration (syncPush/syncPull do this on every
    // call). This was a v2 bug: re-registration reset revoked to false.
    this.db
      .prepare(
        `INSERT OR IGNORE INTO sync_devices (device_id, revoked, registered_at, revoked_at)
         VALUES (?, 0, ?, NULL)`,
      )
      .run(deviceId, new Date().toISOString());
    if (identityHandle) {
      this.db
        .prepare(`INSERT OR IGNORE INTO sync_device_handles (device_id, identity_handle) VALUES (?, ?)`)
        .run(deviceId, identityHandle);
    }
  }

  revokeDevice(deviceId: string): void {
    this.db
      .prepare(`UPDATE sync_devices SET revoked = 1, revoked_at = ? WHERE device_id = ?`)
      .run(new Date().toISOString(), deviceId);
  }

  isDeviceAllowed(deviceId: string): boolean {
    const row = this.db
      .prepare(`SELECT revoked FROM sync_devices WHERE device_id = ?`)
      .get(deviceId) as { revoked?: number } | undefined;
    return Boolean(row && row.revoked === 0);
  }

  /** Direct inspection for tests: the raw stored envelopes. */
  storedEnvelopes(identityHandle: string): SyncEnvelope[] {
    const rows = this.db
      .prepare(
        `SELECT identity_id AS identityId, identity_handle AS identityHandle, device_id AS deviceId, seq, payload, created_at AS createdAt
         FROM sync_envelopes WHERE identity_handle = ? ORDER BY seq ASC`,
      )
      .all(identityHandle) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      format: "memory-package-sync" as const,
      version: 2 as const,
      identityId: String(r.identityId),
      identityHandle: String(r.identityHandle),
      deviceId: String(r.deviceId),
      seq: Number(r.seq),
      payload: String(r.payload),
      createdAt: String(r.createdAt),
    }));
  }

  /** Number of envelopes stored for an identity (test/diagnostics helper). */
  envelopeCount(identityHandle: string): number {
    const row = this.db
      .prepare(`SELECT COUNT(*) AS n FROM sync_envelopes WHERE identity_handle = ?`)
      .get(identityHandle) as { n?: number } | undefined;
    return Number(row?.n ?? 0);
  }

  // -- v4 instant revocation channel -------------------------------------------

  private rowToChannelRecord(r: Record<string, unknown>): ChannelRevocationRecord {
    const notice = JSON.parse(String(r.notice_json)) as RevocationNotice;
    return {
      shareId: String(r.share_id),
      ownerHandle: String(r.owner_handle),
      revokedAt: String(r.revoked_at),
      hmac: String(r.hmac),
      notice,
      seq: Number(r.seq),
      createdAt: String(r.created_at),
    };
  }

  /** Publish a signed revocation notice to the channel. Idempotent: the
   *  first publication wins; re-publishing the same share returns the
   *  original record and sequence (the notice is immutable once published).
   *  A notice with a mismatched HMAC for an already-published share is
   *  rejected — the channel never overwrites a published revocation. */
  publishRevocation(notice: RevocationNotice): ChannelRevocationRecord {
    if (
      !notice ||
      notice.format !== "memory-package-cross-vault-revocation" ||
      notice.version !== 3 ||
      typeof notice.shareId !== "string" ||
      notice.shareId.length === 0 ||
      typeof notice.hmac !== "string" ||
      notice.hmac.length === 0
    ) {
      throw new Error("invalid revocation notice");
    }
    const existing = this.db
      .prepare(`SELECT * FROM sync_revocations WHERE share_id = ?`)
      .get(notice.shareId) as Record<string, unknown> | undefined;
    if (existing) {
      const rec = this.rowToChannelRecord(existing);
      if (rec.hmac !== notice.hmac || rec.revokedAt !== notice.revokedAt) {
        throw new Error("a different revocation notice is already published for this share");
      }
      return rec;
    }
    const seqRow = this.db.prepare(`SELECT COALESCE(MAX(seq), 0) AS m FROM sync_revocations`).get() as { m?: number };
    const seq = Number(seqRow?.m ?? 0) + 1;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO sync_revocations (share_id, owner_handle, revoked_at, hmac, notice_json, seq, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(notice.shareId, notice.ownerHandle, notice.revokedAt, notice.hmac, JSON.stringify(notice), seq, now);
    const row = this.db.prepare(`SELECT * FROM sync_revocations WHERE share_id = ?`).get(notice.shareId) as Record<string, unknown>;
    return this.rowToChannelRecord(row);
  }

  /** Revocations with seq > `since`, in channel order (the grantee poll cursor). */
  storedRevocations(since = 0): ChannelRevocationRecord[] {
    const rows = this.db
      .prepare(`SELECT * FROM sync_revocations WHERE seq > ? ORDER BY seq ASC`)
      .all(since) as Array<Record<string, unknown>>;
    return rows.map((r) => this.rowToChannelRecord(r));
  }

  /** The channel record for one share, or null when nothing is published. */
  revocationFor(shareId: string): ChannelRevocationRecord | null {
    const row = this.db.prepare(`SELECT * FROM sync_revocations WHERE share_id = ?`).get(shareId) as
      | Record<string, unknown>
      | undefined;
    return row ? this.rowToChannelRecord(row) : null;
  }

  isShareRevoked(shareId: string): boolean {
    return this.revocationFor(shareId) !== null;
  }

  revocationCount(): number {
    const row = this.db.prepare(`SELECT COUNT(*) AS n FROM sync_revocations`).get() as { n?: number } | undefined;
    return Number(row?.n ?? 0);
  }

  listen(port = 0, host = "127.0.0.1"): Promise<{ host: string; port: number }> {
    this.server = createServer((req, res) => {
      void this.handle(req, res).catch(() => {
        sendJson(res, 500, { error: { code: "StorageError", message: "Internal error" } });
      });
    });
    return new Promise((resolve) => {
      this.server?.listen(port, host, () => {
        const addr = this.server?.address();
        const actual = typeof addr === "object" && addr !== null ? addr.port : port;
        resolve({ host, port: actual });
      });
    });
  }

  close(): Promise<void> {
    return new Promise((resolve) => {
      const finish = () => {
        try {
          this.db.close();
        } catch {
          /* already closed */
        }
        resolve();
      };
      if (!this.server) return finish();
      this.server.close(() => finish());
    });
  }

  private async readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    if (chunks.length === 0) return {};
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://localhost");
    const deviceId = String(req.headers["x-device-id"] ?? "");
    if (req.method === "GET" && url.pathname === "/health") {
      sendJson(res, 200, { ok: true, package: "memory-package-sync", version: "4.5.0" });
      return;
    }
    if (req.method === "POST" && url.pathname === "/sync/revocations") {
      // Publishing a revocation requires a registered, non-revoked device —
      // the same gate as push/pull, so a revoked device cannot publish.
      if (!this.isDeviceAllowed(deviceId)) {
        return sendJson(res, 401, { error: { code: "AuthError", message: "device not registered or revoked" } });
      }
      const body = await this.readBody(req);
      const notice = body.notice as RevocationNotice | undefined;
      if (!notice || typeof notice !== "object") {
        return sendJson(res, 400, { error: { code: "ValidationError", message: "notice required" } });
      }
      if (!this.isDeviceAllowedForHandle(deviceId, notice.ownerHandle)) {
        return sendJson(res, 401, { error: { code: "AuthError", message: "device not registered for this handle" } });
      }
      try {
        const record = this.publishRevocation(notice);
        sendJson(res, 200, { ok: true, revocation: record });
      } catch (e) {
        sendJson(res, 400, { error: { code: "ValidationError", message: e instanceof Error ? e.message : "invalid revocation notice" } });
      }
      return;
    }
    if (req.method === "GET" && url.pathname === "/sync/revocations") {
      if (!this.isDeviceAllowed(deviceId)) {
        return sendJson(res, 401, { error: { code: "AuthError", message: "device not registered or revoked" } });
      }
      const since = Number(url.searchParams.get("since") ?? 0);
      const shareId = url.searchParams.get("shareId");
      const list = shareId ? (this.revocationFor(shareId) ? [this.revocationFor(shareId) as ChannelRevocationRecord] : []) : this.storedRevocations(since);
      // channelSeq + serverTime let clients detect a stale channel view:
      // if their last successful check is old, checkRevocations() warns.
      sendJson(res, 200, { revocations: list, channelSeq: this.revocationChannelSeq(), serverTime: new Date().toISOString() });
      return;
    }
    if (req.method === "POST" && url.pathname === "/sync/devices/register") {
      const body = await this.readBody(req);
      const deviceId = String(body.deviceId ?? "");
      if (!deviceId) return sendJson(res, 400, { error: { code: "ValidationError", message: "deviceId required" } });
      this.registerDevice(deviceId, body.identityHandle ? String(body.identityHandle) : undefined);
      sendJson(res, 200, { ok: true, deviceId });
      return;
    }
    if (req.method === "POST" && url.pathname === "/sync/devices/revoke") {
      const body = await this.readBody(req);
      this.revokeDevice(String(body.deviceId ?? ""));
      sendJson(res, 200, { ok: true });
      return;
    }
    if (req.method === "POST" && url.pathname === "/sync/push") {
      if (!this.isDeviceAllowed(deviceId)) {
        return sendJson(res, 401, { error: { code: "AuthError", message: "device not registered or revoked" } });
      }
      const body = await this.readBody(req);
      const env = body.envelope as SyncEnvelope | undefined;
      if (!env || env.format !== "memory-package-sync" || typeof env.payload !== "string") {
        return sendJson(res, 400, { error: { code: "ValidationError", message: "invalid sync envelope" } });
      }
      if (!this.isDeviceAllowedForHandle(deviceId, env.identityHandle || env.identityId)) {
        return sendJson(res, 401, { error: { code: "AuthError", message: "device not registered for this handle" } });
      }
      const key = env.identityHandle || env.identityId;
      this.db
        .prepare(
          `INSERT INTO sync_envelopes (identity_handle, identity_id, device_id, seq, payload, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(key, env.identityId, deviceId, env.seq, env.payload, env.createdAt ?? new Date().toISOString());
      sendJson(res, 200, { ok: true, seq: env.seq });
      return;
    }
    if (req.method === "GET" && url.pathname === "/sync/pull") {
      if (!this.isDeviceAllowed(deviceId)) {
        return sendJson(res, 401, { error: { code: "AuthError", message: "device not registered or revoked" } });
      }
      const identityHandle = url.searchParams.get("identityHandle") ?? url.searchParams.get("identityId") ?? "";
      if (!this.isDeviceAllowedForHandle(deviceId, identityHandle)) {
        return sendJson(res, 401, { error: { code: "AuthError", message: "device not registered for this handle" } });
      }
      const since = Number(url.searchParams.get("since") ?? 0);
      const rows = this.db
        .prepare(
          `SELECT identity_id AS identityId, identity_handle AS identityHandle, device_id AS deviceId, seq, payload, created_at AS createdAt
           FROM sync_envelopes WHERE identity_handle = ? AND seq > ? ORDER BY seq ASC`,
        )
        .all(identityHandle, since) as Array<Record<string, unknown>>;
      const list: SyncEnvelope[] = rows.map((r) => ({
        format: "memory-package-sync" as const,
        version: 2 as const,
        identityId: String(r.identityId),
        identityHandle: String(r.identityHandle),
        deviceId: String(r.deviceId),
        seq: Number(r.seq),
        payload: String(r.payload),
        createdAt: String(r.createdAt),
      }));
      // v4: every pull also carries the revocation channel state, so a
      // grantee that pulls can never miss a revocation published before it.
      sendJson(res, 200, { envelopes: list, revocations: this.storedRevocations(0), channelSeq: this.revocationChannelSeq(), serverTime: new Date().toISOString() });
      return;
    }
    sendJson(res, 404, { error: { code: "NotFoundError", message: "No route" } });
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
  res.end(text);
}

export function envelopeChecksum(env: SyncEnvelope): string {
  return sha256Hex(canonicalJson({ identityId: env.identityId, seq: env.seq, payload: env.payload }));
}
