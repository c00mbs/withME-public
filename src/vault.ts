// Identity vault: creation, unlock, lock, and multi-user isolation.
// Keys live only in memory, in a VaultSession. Locking discards them.
// The passphrase is never stored. A wrong passphrase fails GCM authentication
// exactly like an unknown handle — no user-enumeration oracle (SPEC §4.2).
import { createHmac, randomBytes } from "node:crypto";
import {
  argon2Available,
  availableKdfs,
  deriveKek,
  deriveKekWithParams,
  deriveKekWithParamsSync,
  newDek,
  parseKekParams,
  resolveKdf,
  sha256Hex,
  unwrapDek,
  wrapDek,
} from "./crypto";
import { Store, newId, nowIso } from "./store";
import {
  auth,
  conflict,
  locked,
  storage,
  validation,
  type BiometricFactor,
  type BiometricProvider,
  type Identity,
  type IdentitySummary,
  type KdfKind,
  type KekParams,
  type UnlockToken,
} from "./types";

export const HANDLE_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
export const DEFAULT_TOKEN_TTL_MINUTES = 15;

export function validateHandle(handle: string): void {
  if (!HANDLE_RE.test(handle)) {
    throw validation(
      "handle must be 2-64 chars, lowercase letters, digits, '.', '_' or '-', starting with a letter or digit",
    );
  }
}

/** Minimum passphrase length for NEW identities (2026-12-05: raised from
 *  8 to 14 — an 8-character floor was too weak for a lifetime vault whose
 *  guessing resistance rests on KDF cost). Unlock of existing identities is
 *  NOT length-checked: a vault created under the old floor still opens. */
export const MIN_PASSPHRASE_LENGTH = 14;

export function validatePassphrase(passphrase: string): void {
  if (typeof passphrase !== "string" || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw validation(`passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
  }
}

/** A coarse, honest strength estimate for user feedback at creation time.
 *  Not a security proof — length and character variety only. */
export function passphraseStrength(passphrase: string): { score: number; label: "weak" | "fair" | "strong" | "excellent" } {
  if (typeof passphrase !== "string" || passphrase.length === 0) return { score: 0, label: "weak" };
  let score = Math.min(40, passphrase.length * 2);
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((re) => re.test(passphrase)).length;
  score += classes * 10;
  if (passphrase.length >= 20) score += 10;
  if (passphrase.length >= 28) score += 10;
  score = Math.min(100, score);
  const label = score >= 85 ? "excellent" : score >= 65 ? "strong" : score >= 45 ? "fair" : "weak";
  return { score, label };
}

/** Plaintext-metadata warning surfaced at identity creation (SPEC §5.1):
 *  handles, display names, memory keys/types, scopes and timestamps are
 *  NOT encrypted in the vault file. */
export const METADATA_WARNING =
  "Metadata warning: your handle, display name, memory keys, types, scopes and timestamps are stored as plaintext in the vault file (values are encrypted). Never put sensitive data in a memory key name.";

interface Session {
  identityId: string;
  handle: string;
  dek: Buffer;
  expiresAt: number;
  token: string;
}

export class Vault {
  private readonly store: Store;
  private readonly tokenKey: Buffer;
  private readonly sessions = new Map<string, Session>();
  private readonly revoked = new Set<string>();
  private readonly tokenTtlMs: number;

  constructor(store: Store, opts?: { tokenTtlMinutes?: number; tokenKey?: Buffer }) {
    this.store = store;
    const ttl = opts?.tokenTtlMinutes ?? DEFAULT_TOKEN_TTL_MINUTES;
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 1440) {
      throw validation("tokenTtlMinutes must be an integer between 1 and 1440");
    }
    this.tokenTtlMs = ttl * 60_000;
    // Token-signing key: per-process, per-vault-file. Never persisted.
    this.tokenKey =
      opts?.tokenKey ?? createHmac("sha256", randomBytes(32)).update(store.path).digest();
  }

  /** The KDF actually in use for an identity (from its stored kek_params). */
  kekParamsFor(identityId: string): KekParams {
    const row = this.store.queryOne<{ kek_params: string }>(
      `SELECT kek_params FROM identities WHERE id = ?`, [identityId]);
    if (!row) throw new Error(`identity ${identityId} not found`);
    return parseKekParams(row.kek_params);
  }

  createIdentity(input: { displayName: string; handle: string; passphrase: string; kdf?: KdfKind }): Identity {
    const displayName = input.displayName.trim();
    if (displayName.length === 0 || displayName.length > 200) {
      throw validation("displayName must be 1-200 characters");
    }
    validateHandle(input.handle);
    validatePassphrase(input.passphrase);
    const existing = this.store.queryOne<{ id: string }>(
      `SELECT id FROM identities WHERE handle = ?`,
      [input.handle],
    );
    if (existing) throw conflict(`handle "${input.handle}" is already taken`);
    // v3: the DEFAULT KDF is Argon2id. Sync creation derives it through the
    // sync bridge (child process); if the native module is absent, creation
    // falls back to PBKDF2 and the fallback is RECORDED — in the stored
    // kek_params AND as an explicit `kdf-fallback` audit event — never silent.
    const { params, fellBack } = resolveKdf(input.kdf);
    const salt = randomBytes(16);
    const kek = deriveKekWithParamsSync(input.passphrase, salt, params);
    const dek = newDek();
    const { iv, wrapped } = wrapDek(dek, kek);
    const id = newId();
    const now = nowIso();
    this.store.transaction(() => {
      this.store.run(
        `INSERT INTO identities (id, display_name, handle, salt, wrapped_dek, dek_iv, kek_params, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          id,
          displayName,
          input.handle,
          salt,
          wrapped,
          iv,
          JSON.stringify(params),
          now,
          now,
        ],
      );
      this.store.appendEvent(id, null, "created", { handle: input.handle, kdf: params.kdf, kdfFallback: fellBack });
      if (fellBack) {
        this.store.appendEvent(id, null, "kdf-fallback", {
          requested: input.kdf ?? "argon2id (default)",
          used: params.kdf,
          reason: "argon2 native module unavailable on this runtime",
        });
      }
    });
    // Zero the KEK/DEK buffers as soon as we are done with them.
    kek.fill(0);
    dek.fill(0);
    return { id, displayName, handle: input.handle, createdAt: now, updatedAt: now, warnings: [METADATA_WARNING], passphraseStrength: passphraseStrength(input.passphrase).label };
  }

  /** Async creation that honours Argon2id when the native package is present. */
  async createIdentityAsync(input: { displayName: string; handle: string; passphrase: string; kdf?: KdfKind }): Promise<Identity> {
    const displayName = input.displayName.trim();
    if (displayName.length === 0 || displayName.length > 200) throw validation("displayName must be 1-200 characters");
    validateHandle(input.handle);
    validatePassphrase(input.passphrase);
    const existing = this.store.queryOne<{ id: string }>(`SELECT id FROM identities WHERE handle = ?`, [input.handle]);
    if (existing) throw conflict(`handle "${input.handle}" is already taken`);
    const { params, fellBack } = resolveKdf(input.kdf);
    const salt = randomBytes(16);
    const kek = await deriveKekWithParams(input.passphrase, salt, params);
    const dek = newDek();
    const { iv, wrapped } = wrapDek(dek, kek);
    const id = newId();
    const now = nowIso();
    this.store.transaction(() => {
      this.store.run(
        `INSERT INTO identities (id, display_name, handle, salt, wrapped_dek, dek_iv, kek_params, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [id, displayName, input.handle, salt, wrapped, iv, JSON.stringify(params), now, now],
      );
      this.store.appendEvent(id, null, "created", { handle: input.handle, kdf: params.kdf, kdfFallback: fellBack });
      if (fellBack) {
        this.store.appendEvent(id, null, "kdf-fallback", {
          requested: input.kdf ?? "argon2id (default)",
          used: params.kdf,
          reason: "argon2 native module unavailable on this runtime",
        });
      }
    });
    kek.fill(0);
    dek.fill(0);
    return { id, displayName, handle: input.handle, createdAt: now, updatedAt: now, warnings: [METADATA_WARNING], passphraseStrength: passphraseStrength(input.passphrase).label };
  }

  /**
   * Migrate an identity's KDF (PBKDF2 -> Argon2id) on re-unlock, explicit
   * opt-in only. Requires a live session AND the passphrase re-entered.
   * If Argon2id is unavailable on this runtime the migration is a safe
   * no-op that reports fellBack: true and leaves PBKDF2 in place.
   */
  async migrateKdf(token: string, passphrase: string, targetKdf: KdfKind): Promise<{ kdf: KdfKind; fellBack: boolean; migrated: boolean }> {
    const session = this.requireSession(token);
    const row = this.store.queryOne<{ salt: Buffer; wrapped_dek: Buffer; dek_iv: Buffer; kek_params: string }>(
      `SELECT salt, wrapped_dek, dek_iv, kek_params FROM identities WHERE id = ?`, [session.identityId]);
    if (!row) throw auth();
    const current = parseKekParams(row.kek_params);
    // Re-verify the passphrase against the CURRENT params first.
    const currentKek = await deriveKekWithParams(passphrase, row.salt, current);
    let dek: Buffer;
    try {
      dek = unwrapDek(row.wrapped_dek, row.dek_iv, currentKek);
    } catch {
      throw auth();
    } finally {
      currentKek.fill(0);
    }
    const { params, fellBack } = resolveKdf(targetKdf);
    if (params.kdf === current.kdf && !fellBack) {
      dek.fill(0);
      return { kdf: current.kdf, fellBack: false, migrated: false };
    }
    if (fellBack) {
      dek.fill(0);
      return { kdf: current.kdf, fellBack: true, migrated: false };
    }
    const newSalt = randomBytes(16);
    const newKek = await deriveKekWithParams(passphrase, newSalt, params);
    const { iv, wrapped } = wrapDek(dek, newKek);
    newKek.fill(0);
    dek.fill(0);
    this.store.transaction(() => {
      this.store.run(
        `UPDATE identities SET salt = ?, wrapped_dek = ?, dek_iv = ?, kek_params = ?, updated_at = ? WHERE id = ?`,
        [newSalt, wrapped, iv, JSON.stringify(params), nowIso(), session.identityId],
      );
      this.store.appendEvent(session.identityId, null, "kdf-migrated", { from: current.kdf, to: params.kdf });
    });
    return { kdf: params.kdf, fellBack: false, migrated: true };
  }

  // -- biometric (additional factor only) ------------------------------------
  enrollBiometricFactor(token: string, provider: BiometricProvider, factorRef: string): BiometricFactor {
    const session = this.requireSession(token);
    const now = nowIso();
    const id = newId();
    this.store.transaction(() => {
      this.store.run(
        `INSERT INTO biometric_factors (id, identity_id, provider_id, factor_ref, enrolled_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, NULL)`,
        [id, session.identityId, provider.providerId, factorRef, now],
      );
      this.store.appendEvent(session.identityId, null, "biometric-enrolled", { providerId: provider.providerId });
    });
    return { id, identityId: session.identityId, providerId: provider.providerId, factorRef, enrolledAt: now, revokedAt: null };
  }

  listBiometricFactors(token: string): BiometricFactor[] {
    const session = this.requireSession(token);
    return this.store
      .query<Record<string, unknown>>(`SELECT * FROM biometric_factors WHERE identity_id = ? ORDER BY enrolled_at ASC`, [session.identityId])
      .map((r) => ({
        id: String(r.id), identityId: String(r.identity_id), providerId: String(r.provider_id),
        factorRef: String(r.factor_ref), enrolledAt: String(r.enrolled_at),
        revokedAt: r.revoked_at === null ? null : String(r.revoked_at),
      }));
  }

  revokeBiometricFactor(token: string, factorId: string): void {
    const session = this.requireSession(token);
    this.store.transaction(() => {
      this.store.run(`UPDATE biometric_factors SET revoked_at = ? WHERE id = ? AND identity_id = ? AND revoked_at IS NULL`, [nowIso(), factorId, session.identityId]);
      this.store.appendEvent(session.identityId, null, "biometric-revoked", { factorId });
    });
  }

  /** Biometric alone can NEVER unlock. This always throws AuthError — by design. */
  unlockWithBiometric(_handle: string, _provider: BiometricProvider): never {
    throw auth("biometric alone cannot unlock — passphrase required");
  }

  /** Passphrase + biometric: the passphrase still derives the KEK; the
   *  biometric gate must also pass. Either failing -> AuthError. */
  async unlockWithPassphraseAndBiometric(
    input: { handle: string; passphrase: string },
    provider: BiometricProvider,
  ): Promise<UnlockToken> {
    const ok = await provider.verify();
    if (!ok) throw auth("biometric verification failed");
    const session = this.store.queryOne<{ id: string }>(`SELECT id FROM identities WHERE handle = ?`, [input.handle]);
    if (!session) throw auth();
    const factors = this.store.query<{ revoked_at: string | null }>(
      `SELECT revoked_at FROM biometric_factors WHERE identity_id = ? AND provider_id = ?`,
      [session.id, provider.providerId],
    );
    if (factors.length === 0 || factors.every((f) => f.revoked_at !== null)) {
      throw auth("no active biometric factor enrolled for this provider");
    }
    return this.unlock(input);
  }

  unlock(input: { handle: string; passphrase: string }): UnlockToken {
    validateHandle(input.handle);
    if (typeof input.passphrase !== "string" || input.passphrase.length === 0) {
      throw auth();
    }
    // One query, one code path for unknown handle and wrong passphrase.
    const row = this.store.queryOne<{
      id: string;
      display_name: string;
      salt: Buffer;
      wrapped_dek: Buffer;
      dek_iv: Buffer;
      kek_params: string;
    }>(`SELECT id, display_name, salt, wrapped_dek, dek_iv, kek_params FROM identities WHERE handle = ?`, [
      input.handle,
    ]);
    if (!row) throw auth();
    const kekParams = parseKekParams(row.kek_params);
    if (kekParams.kdf === "argon2id" && !argon2Available()) {
      // Fail closed: never silently derive with the wrong KDF.
      throw storage("identity uses Argon2id but the argon2 package is not installed on this runtime");
    }
    let dek: Buffer;
    try {
      // Sync derivation honours the stored KDF: PBKDF2 directly, Argon2id
      // through the sync bridge (v3). A wrong passphrase fails GCM auth
      // exactly like an unknown handle — no user-enumeration oracle.
      const kek = deriveKekWithParamsSync(input.passphrase, row.salt, kekParams);
      dek = unwrapDek(row.wrapped_dek, row.dek_iv, kek);
      kek.fill(0);
    } catch (e) {
      if (e instanceof Error && (e.name === "AuthError" || e.name === "StorageError")) throw e;
      throw auth();
    }
    const issuedAt = Date.now();
    const expiresAt = issuedAt + this.tokenTtlMs;
    const nonce = randomBytes(16).toString("hex");
    const payload = `${row.id}.${issuedAt}.${expiresAt}.${nonce}`;
    const sig = createHmac("sha256", this.tokenKey).update(payload).digest("hex");
    const token = Buffer.from(`${payload}.${sig}`, "utf8").toString("base64url");
    this.sessions.set(token, {
      identityId: row.id,
      handle: input.handle,
      dek,
      expiresAt,
      token,
    });
    this.store.appendEvent(row.id, null, "unlocked", {});
    return {
      token,
      identityId: row.id,
      handle: input.handle,
      issuedAt: new Date(issuedAt).toISOString(),
      expiresAt: new Date(expiresAt).toISOString(),
    };
  }

  /** Async unlock honouring the identity's stored KDF (incl. Argon2id). */
  async unlockAsync(input: { handle: string; passphrase: string }): Promise<UnlockToken> {
    validateHandle(input.handle);
    if (typeof input.passphrase !== "string" || input.passphrase.length === 0) throw auth();
    const row = this.store.queryOne<{
      id: string; display_name: string; salt: Buffer; wrapped_dek: Buffer; dek_iv: Buffer; kek_params: string;
    }>(`SELECT id, display_name, salt, wrapped_dek, dek_iv, kek_params FROM identities WHERE handle = ?`, [input.handle]);
    if (!row) throw auth();
    const kekParams = parseKekParams(row.kek_params);
    if (kekParams.kdf === "argon2id" && !argon2Available()) {
      throw storage("identity uses Argon2id but the argon2 package is not installed on this runtime");
    }
    let dek: Buffer;
    try {
      const kek = await deriveKekWithParams(input.passphrase, row.salt, kekParams);
      dek = unwrapDek(row.wrapped_dek, row.dek_iv, kek);
      kek.fill(0);
    } catch (e) {
      if (e instanceof Error && (e.name === "AuthError" || e.name === "StorageError")) throw e;
      throw auth();
    }
    const issuedAt = Date.now();
    const expiresAt = issuedAt + this.tokenTtlMs;
    const nonce = randomBytes(16).toString("hex");
    const payload = `${row.id}.${issuedAt}.${expiresAt}.${nonce}`;
    const sig = createHmac("sha256", this.tokenKey).update(payload).digest("hex");
    const token = Buffer.from(`${payload}.${sig}`, "utf8").toString("base64url");
    this.sessions.set(token, { identityId: row.id, handle: input.handle, dek, expiresAt, token });
    this.store.appendEvent(row.id, null, "unlocked", {});
    return { token, identityId: row.id, handle: input.handle, issuedAt: new Date(issuedAt).toISOString(), expiresAt: new Date(expiresAt).toISOString() };
  }

  /** Resolve a token to its live session. Throws AuthError / LockedError. */
  requireSession(token: string): Session {
    if (typeof token !== "string" || token.length === 0) throw auth("Missing unlock token");
    if (this.revoked.has(token)) throw auth("Unlock token has been revoked");
    const session = this.sessions.get(token);
    if (!session) throw auth("Invalid or expired unlock token");
    if (Date.now() > session.expiresAt) {
      this.sessions.delete(token);
      throw auth("Unlock token has expired — unlock again");
    }
    // Verify the HMAC so a forged token can never create a session.
    let payload: string;
    try {
      payload = Buffer.from(token, "base64url").toString("utf8");
    } catch {
      throw auth();
    }
    const lastDot = payload.lastIndexOf(".");
    if (lastDot < 0) throw auth();
    const body = payload.slice(0, lastDot);
    const sig = payload.slice(lastDot + 1);
    const expected = createHmac("sha256", this.tokenKey).update(body).digest("hex");
    if (sig.length !== expected.length || sig !== expected) throw auth();
    return session;
  }

  /** The DEK for a live session. Callers must never persist or log it. */
  dekFor(token: string): { identityId: string; handle: string; dek: Buffer } {
    const s = this.requireSession(token);
    return { identityId: s.identityId, handle: s.handle, dek: s.dek };
  }

  identityIdFor(token: string): string {
    return this.requireSession(token).identityId;
  }

  lock(token: string): void {
    const session = this.sessions.get(token);
    if (session) {
      session.dek.fill(0);
      this.sessions.delete(token);
      this.revoked.add(token);
      this.store.appendEvent(session.identityId, null, "locked", {});
      return;
    }
    // Locking an unknown token is a no-op (idempotent), never an error leak.
    this.revoked.add(token);
  }

  lockAll(): void {
    for (const [token, session] of [...this.sessions.entries()]) {
      session.dek.fill(0);
      this.sessions.delete(token);
      this.revoked.add(token);
    }
  }

  listIdentities(): IdentitySummary[] {
    const rows = this.store.query<{
      id: string;
      display_name: string;
      handle: string;
      created_at: string;
      memoryCount: number;
    }>(
      `SELECT i.id, i.display_name, i.handle, i.created_at,
              (SELECT COUNT(*) FROM memories m WHERE m.identity_id = i.id AND m.is_current = 1) AS memoryCount
       FROM identities i ORDER BY i.created_at ASC`,
    );
    return rows.map((r) => ({
      id: r.id,
      displayName: r.display_name,
      handle: r.handle,
      createdAt: r.created_at,
      memoryCount: Number(r.memoryCount),
    }));
  }

  getIdentity(identityId: string): Identity | null {
    const row = this.store.queryOne<{
      id: string;
      display_name: string;
      handle: string;
      created_at: string;
      updated_at: string;
    }>(`SELECT id, display_name, handle, created_at, updated_at FROM identities WHERE id = ?`, [
      identityId,
    ]);
    if (!row) return null;
    return {
      id: row.id,
      displayName: row.display_name,
      handle: row.handle,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  availableKdfs(): KdfKind[] {
    return availableKdfs();
  }

  /** Hash used only for diagnostics — never for authentication. */
  static fingerprint(handle: string): string {
    return sha256Hex(`identity:${handle}`).slice(0, 16);
  }
}

export function ensureUnlocked(vault: Vault, token: string): string {
  try {
    return vault.identityIdFor(token);
  } catch (e) {
    if (e instanceof Error && e.name === "AuthError") throw locked("Unlock required — call unlock() first");
    throw e;
  }
}
