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
  base64urlEncode,
  importSpkiPublicKey,
  validateRpAndOrigins,
  validateTimeoutMs,
  verifyAssertion,
  verifyRegistration,
  webAuthnUserHandle,
  WEBAUTHN_ALGORITHMS,
} from "./webauthn";
import {
  auth,
  conflict,
  locked,
  storage,
  validation,
  type BiometricFactor,
  type BiometricProvider,
  type Identity,
  type HeyItsMeBeginInput,
  type HeyItsMeBeginResult,
  type IdentitySummary,
  type KdfKind,
  type KekParams,
  type UnlockToken,
  type WebAuthnAssertionInput,
  type WebAuthnCredentialRecord,
  type WebAuthnRegistrationBeginInput,
  type WebAuthnRegistrationBeginResult,
  type WebAuthnRegistrationCredentialInput,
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

interface PendingWebAuthnRegistration {
  identityId: string;
  challenge: string;
  rpId: string;
  origins: string[];
  userHandle: string;
  expiresAt: number;
}

interface PendingHeyItsMeApproval {
  identityId: string;
  handle: string;
  /** DEK unwrapped by the (already verified) passphrase, held in memory
   *  only until biometric approval completes, fails, expires, or is
   *  cancelled — then zeroed. Never persisted, never returned. */
  dek: Buffer;
  challenge: string;
  rpId: string;
  origins: string[];
  credentialIds: Set<string>;
  context: string | null;
  expiresAt: number;
}

function rowToWebAuthnCredential(r: Record<string, unknown>): WebAuthnCredentialRecord {
  let transports: string[] = [];
  try {
    const parsed = JSON.parse(String(r.transports_json ?? "[]")) as unknown;
    if (Array.isArray(parsed)) transports = parsed.filter((t): t is string => typeof t === "string");
  } catch {
    transports = [];
  }
  return {
    id: String(r.id),
    identityId: String(r.identity_id),
    credentialId: String(r.credential_id),
    publicKey: String(r.public_key),
    algorithm: Number(r.algorithm),
    rpId: String(r.rp_id),
    userHandle: String(r.user_handle),
    transports,
    signCount: Number(r.sign_count),
    backupEligible: Number(r.backup_eligible) !== 0,
    backupState: Number(r.backup_state) !== 0,
    enrolledAt: String(r.enrolled_at),
    lastUsedAt: r.last_used_at === null ? null : String(r.last_used_at),
    revokedAt: r.revoked_at === null ? null : String(r.revoked_at),
  };
}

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
  private readonly pendingRegistrations = new Map<string, PendingWebAuthnRegistration>();
  private readonly pendingApprovals = new Map<string, PendingHeyItsMeApproval>();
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


  // -- WebAuthn / passkey biometric approval ("hey it's me") -----------------
  // Enrollment requires an already-unlocked session (a thief with only the
  // passphrase on a NEW account cannot enroll their own face: enrollment is
  // only reachable from a live session, and approval requires a credential
  // enrolled BEFORE the ceremony). Approval requires BOTH factors, in
  // order: passphrase verified first (no token issued yet), then a fresh
  // single-use assertion with user verification from an enrolled device.

  private prunePendingCeremonies(): void {
    const now = Date.now();
    for (const [id, pending] of [...this.pendingRegistrations.entries()]) {
      if (now > pending.expiresAt) this.pendingRegistrations.delete(id);
    }
    for (const [id, pending] of [...this.pendingApprovals.entries()]) {
      if (now > pending.expiresAt) {
        pending.dek.fill(0);
        this.pendingApprovals.delete(id);
      }
    }
  }

  beginWebAuthnRegistration(
    token: string,
    input: WebAuthnRegistrationBeginInput,
  ): WebAuthnRegistrationBeginResult {
    const session = this.requireSession(token);
    this.prunePendingCeremonies();
    const { rpId, origins } = validateRpAndOrigins(input.rpId, input.expectedOrigins);
    if (typeof input.rpName !== "string" || input.rpName.trim().length === 0 || input.rpName.length > 128) {
      throw validation("rpName must be 1-128 characters");
    }
    if (
      input.authenticatorAttachment !== undefined &&
      input.authenticatorAttachment !== "platform" &&
      input.authenticatorAttachment !== "cross-platform"
    ) {
      throw validation('authenticatorAttachment must be "platform" or "cross-platform"');
    }
    const timeout = validateTimeoutMs(input.timeoutMs);
    const identity = this.getIdentity(session.identityId);
    const userHandle = webAuthnUserHandle(session.identityId);
    const challenge = base64urlEncode(randomBytes(32));
    const registrationId = newId();
    const expiresAt = Date.now() + timeout;
    this.pendingRegistrations.set(registrationId, {
      identityId: session.identityId,
      challenge,
      rpId,
      origins,
      userHandle,
      expiresAt,
    });
    const existing = this.store.query<Record<string, unknown>>(
      `SELECT * FROM webauthn_credentials WHERE identity_id = ? AND rp_id = ?`,
      [session.identityId, rpId],
    ).map(rowToWebAuthnCredential);
    return {
      registrationId,
      expiresAt: new Date(expiresAt).toISOString(),
      publicKey: {
        challenge,
        rp: { id: rpId, name: input.rpName.trim() },
        user: {
          id: userHandle,
          name: input.userName ?? session.handle,
          displayName: input.userDisplayName ?? identity?.displayName ?? session.handle,
        },
        pubKeyCredParams: WEBAUTHN_ALGORITHMS.map((alg) => ({ type: "public-key" as const, alg })),
        timeout,
        attestation: "none",
        authenticatorSelection: {
          userVerification: "required",
          residentKey: "preferred",
          requireResidentKey: false,
          ...(input.authenticatorAttachment
            ? { authenticatorAttachment: input.authenticatorAttachment }
            : {}),
        },
        excludeCredentials: existing.map((c) => ({
          type: "public-key" as const,
          id: c.credentialId,
          ...(c.transports.length ? { transports: c.transports } : {}),
        })),
      },
    };
  }

  completeWebAuthnRegistration(
    token: string,
    input: { registrationId: string; credential: WebAuthnRegistrationCredentialInput },
  ): WebAuthnCredentialRecord {
    const session = this.requireSession(token);
    this.prunePendingCeremonies();
    const pending = this.pendingRegistrations.get(input.registrationId);
    // Single-use: the ceremony is consumed whether it succeeds or fails.
    this.pendingRegistrations.delete(input.registrationId);
    if (!pending) throw auth("WebAuthn registration ceremony is unknown or expired");
    if (pending.identityId !== session.identityId) {
      throw auth("WebAuthn registration ceremony belongs to a different identity");
    }
    const verified = verifyRegistration(input.credential, {
      challenge: pending.challenge,
      rpId: pending.rpId,
      origins: pending.origins,
    });
    const clash = this.store.queryOne<{ identity_id: string }>(
      `SELECT identity_id FROM webauthn_credentials WHERE credential_id = ?`,
      [verified.credentialId],
    );
    if (clash) throw conflict("this WebAuthn credential is already enrolled");
    const now = nowIso();
    const record: WebAuthnCredentialRecord = {
      id: newId(),
      identityId: session.identityId,
      credentialId: verified.credentialId,
      publicKey: verified.publicKeySpki,
      algorithm: verified.algorithm,
      rpId: pending.rpId,
      userHandle: pending.userHandle,
      transports: verified.transports,
      signCount: verified.signCount,
      backupEligible: verified.backupEligible,
      backupState: verified.backupState,
      enrolledAt: now,
      lastUsedAt: null,
      revokedAt: null,
    };
    this.store.transaction(() => {
      this.store.run(
        `INSERT INTO webauthn_credentials
           (id, identity_id, credential_id, public_key, algorithm, rp_id, user_handle,
            transports_json, sign_count, backup_eligible, backup_state, enrolled_at, last_used_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
        [
          record.id, record.identityId, record.credentialId, record.publicKey, record.algorithm,
          record.rpId, record.userHandle, JSON.stringify(record.transports), record.signCount,
          record.backupEligible ? 1 : 0, record.backupState ? 1 : 0, now,
        ],
      );
      this.store.appendEvent(session.identityId, null, "webauthn-credential-enrolled", {
        rpId: record.rpId,
        algorithm: record.algorithm,
        attestationFormat: verified.attestationFormat,
      });
    });
    return record;
  }

  listWebAuthnCredentials(token: string): WebAuthnCredentialRecord[] {
    const session = this.requireSession(token);
    return this.store
      .query<Record<string, unknown>>(
        `SELECT * FROM webauthn_credentials WHERE identity_id = ? ORDER BY enrolled_at ASC`,
        [session.identityId],
      )
      .map(rowToWebAuthnCredential);
  }

  /** Revoke by record id or credential id. Revocation is a timestamp. */
  revokeWebAuthnCredential(token: string, credentialIdOrRecordId: string): void {
    const session = this.requireSession(token);
    const changed = this.store.runChanges(
      `UPDATE webauthn_credentials SET revoked_at = ?
        WHERE identity_id = ? AND (id = ? OR credential_id = ?) AND revoked_at IS NULL`,
      [nowIso(), session.identityId, credentialIdOrRecordId, credentialIdOrRecordId],
    );
    if (changed === 0) throw validation("no active WebAuthn credential with that id for this identity");
    this.store.appendEvent(session.identityId, null, "webauthn-credential-revoked", {});
  }

  /** Step 1 of "hey it's me": verify the passphrase WITHOUT issuing a
   *  session, then mint a single-use biometric-approval challenge bound to
   *  this identity, relying party, origins, context, and expiry. Fails
   *  closed when no active credential is enrolled for the relying party. */
  beginHeyItsMeUnlock(input: HeyItsMeBeginInput): HeyItsMeBeginResult {
    this.prunePendingCeremonies();
    const { rpId, origins } = validateRpAndOrigins(input.rpId, input.expectedOrigins);
    const timeout = validateTimeoutMs(input.timeoutMs);
    if (input.context !== undefined && (typeof input.context !== "string" || input.context.length > 200)) {
      throw validation("context must be a string of at most 200 characters");
    }
    const verified = this.verifyPassphraseSync(input.handle, input.passphrase);
    const credentials = this.store
      .query<Record<string, unknown>>(
        `SELECT * FROM webauthn_credentials
          WHERE identity_id = ? AND rp_id = ? AND revoked_at IS NULL
          ORDER BY enrolled_at ASC`,
        [verified.identityId, rpId],
      )
      .map(rowToWebAuthnCredential);
    if (credentials.length === 0) {
      verified.dek.fill(0);
      throw auth("no active WebAuthn biometric credential is enrolled for this relying party");
    }
    // Bound pending ceremonies per identity so a stolen passphrase cannot
    // be used to pile up live approval challenges.
    let pendingForIdentity = 0;
    for (const pending of this.pendingApprovals.values()) {
      if (pending.identityId === verified.identityId) pendingForIdentity++;
    }
    if (pendingForIdentity >= 5) {
      verified.dek.fill(0);
      throw auth("too many pending biometric approvals for this identity — complete or cancel one first");
    }
    const challenge = base64urlEncode(randomBytes(32));
    const approvalId = newId();
    const expiresAt = Date.now() + timeout;
    this.pendingApprovals.set(approvalId, {
      identityId: verified.identityId,
      handle: verified.handle,
      dek: verified.dek,
      challenge,
      rpId,
      origins,
      credentialIds: new Set(credentials.map((c) => c.credentialId)),
      context: input.context ?? null,
      expiresAt,
    });
    this.store.appendEvent(verified.identityId, null, "hey-its-me-approval-requested", { rpId });
    return {
      approvalId,
      expiresAt: new Date(expiresAt).toISOString(),
      context: input.context ?? null,
      publicKey: {
        challenge,
        rpId,
        timeout,
        userVerification: "required",
        allowCredentials: credentials.map((c) => ({
          type: "public-key" as const,
          id: c.credentialId,
          ...(c.transports.length ? { transports: c.transports } : {}),
        })),
      },
    };
  }

  /** Step 2: verify the enrolled device's biometric assertion and only
   *  then issue the session. The approval is consumed on ANY attempt. */
  completeHeyItsMeUnlock(input: { approvalId: string; assertion: WebAuthnAssertionInput }): UnlockToken {
    this.prunePendingCeremonies();
    const pending = this.pendingApprovals.get(input.approvalId);
    this.pendingApprovals.delete(input.approvalId);
    if (!pending) throw auth("biometric approval is unknown, expired, or already used");
    try {
      const credentialId = input.assertion?.rawId ?? input.assertion?.id;
      if (typeof credentialId !== "string" || !pending.credentialIds.has(credentialId)) {
        throw auth("biometric approval came from a credential that was not asked to approve");
      }
      const row = this.store.queryOne<Record<string, unknown>>(
        `SELECT * FROM webauthn_credentials WHERE credential_id = ?`,
        [credentialId],
      );
      if (!row) throw auth("biometric credential is not enrolled");
      const credential = rowToWebAuthnCredential(row);
      if (
        credential.identityId !== pending.identityId ||
        credential.rpId !== pending.rpId ||
        credential.revokedAt !== null
      ) {
        throw auth("biometric credential is not active for this identity and relying party");
      }
      const verified = verifyAssertion(input.assertion, {
        challenge: pending.challenge,
        rpId: pending.rpId,
        origins: pending.origins,
        algorithm: credential.algorithm,
        publicKeySpki: credential.publicKey,
      });
      if (verified.userHandle !== null && verified.userHandle !== credential.userHandle) {
        throw auth("biometric assertion user handle does not match the enrolled credential");
      }
      // Cloned-authenticator check: a counter that does not advance (when
      // the authenticator maintains one) means a copied private key.
      if (credential.signCount > 0 && verified.signCount > 0 && verified.signCount <= credential.signCount) {
        throw auth("biometric credential signature counter did not advance — possible cloned authenticator");
      }
      const now = nowIso();
      this.store.transaction(() => {
        this.store.run(
          `UPDATE webauthn_credentials
              SET sign_count = ?, backup_state = ?, last_used_at = ?
            WHERE credential_id = ?`,
          [
            Math.max(credential.signCount, verified.signCount),
            verified.backupState ? 1 : 0,
            now,
            credentialId,
          ],
        );
        this.store.appendEvent(pending.identityId, null, "hey-its-me-biometric-approved", {
          rpId: pending.rpId,
        });
      });
      const token = this.issueSession(pending.identityId, pending.handle, pending.dek, {
        method: "passphrase+webauthn-biometric",
      });
      // issueSession now owns the DEK buffer; do not zero it here.
      return token;
    } catch (e) {
      pending.dek.fill(0);
      this.store.appendEvent(pending.identityId, null, "hey-its-me-biometric-failed", {
        rpId: pending.rpId,
      });
      throw e;
    }
  }

  cancelHeyItsMeUnlock(approvalId: string): boolean {
    const pending = this.pendingApprovals.get(approvalId);
    if (!pending) return false;
    this.pendingApprovals.delete(approvalId);
    pending.dek.fill(0);
    return true;
  }

  /** Credential public keys for inclusion in an encrypted export, so an
   *  imported identity can still require approval from the enrolled
   *  device. Revoked credentials travel too, marked revoked. */
  exportWebAuthnCredentials(identityId: string): WebAuthnCredentialRecord[] {
    return this.store
      .query<Record<string, unknown>>(
        `SELECT * FROM webauthn_credentials WHERE identity_id = ? ORDER BY enrolled_at ASC`,
        [identityId],
      )
      .map(rowToWebAuthnCredential);
  }

  /** Restore exported credential public keys onto an identity. Existing
   *  credential ids (bound to ANY identity in this vault) are skipped —
   *  a credential binding is never silently transferred inside one vault. */
  importWebAuthnCredentials(identityId: string, records: unknown, opts?: { dryRun?: boolean }): number {
    if (records === undefined || records === null) return 0;
    if (!Array.isArray(records) || records.length > 64) {
      throw validation("export webauthnCredentials must be an array of at most 64 records");
    }
    // Validate everything before writing anything.
    const validated: WebAuthnCredentialRecord[] = records.map((raw) => {
      if (typeof raw !== "object" || raw === null) throw validation("export WebAuthn credential is malformed");
      const r = raw as Record<string, unknown>;
      const rec: WebAuthnCredentialRecord = {
        id: newId(),
        identityId,
        credentialId: String(r.credentialId ?? ""),
        publicKey: String(r.publicKey ?? ""),
        algorithm: Number(r.algorithm),
        rpId: String(r.rpId ?? ""),
        userHandle: String(r.userHandle ?? ""),
        transports: Array.isArray(r.transports)
          ? r.transports.filter((t): t is string => typeof t === "string")
          : [],
        signCount: Number.isInteger(r.signCount) && Number(r.signCount) >= 0 ? Number(r.signCount) : 0,
        backupEligible: r.backupEligible === true,
        backupState: r.backupState === true,
        enrolledAt: typeof r.enrolledAt === "string" ? r.enrolledAt : nowIso(),
        lastUsedAt: typeof r.lastUsedAt === "string" ? r.lastUsedAt : null,
        revokedAt: typeof r.revokedAt === "string" ? r.revokedAt : null,
      };
      if (!rec.credentialId || !rec.publicKey || !rec.userHandle) {
        throw validation("export WebAuthn credential is missing required fields");
      }
      if (![-7, -35, -36, -257, -8].includes(rec.algorithm)) {
        throw validation("export WebAuthn credential has an unsupported algorithm");
      }
      validateRpAndOrigins(rec.rpId, [`https://${rec.rpId}`]);
      importSpkiPublicKey(rec.publicKey); // throws unless a real public key
      return rec;
    });
    if (opts?.dryRun) return 0; // validation only; caller applies later
    let imported = 0;
    this.store.transaction(() => {
      for (const rec of validated) {
        const existing = this.store.queryOne<{ id: string }>(
          `SELECT id FROM webauthn_credentials WHERE credential_id = ?`,
          [rec.credentialId],
        );
        if (existing) continue;
        this.store.run(
          `INSERT INTO webauthn_credentials
             (id, identity_id, credential_id, public_key, algorithm, rp_id, user_handle,
              transports_json, sign_count, backup_eligible, backup_state, enrolled_at, last_used_at, revoked_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            rec.id, identityId, rec.credentialId, rec.publicKey, rec.algorithm, rec.rpId,
            rec.userHandle, JSON.stringify(rec.transports), rec.signCount,
            rec.backupEligible ? 1 : 0, rec.backupState ? 1 : 0,
            rec.enrolledAt, rec.lastUsedAt, rec.revokedAt,
          ],
        );
        imported++;
      }
      if (imported > 0) {
        this.store.appendEvent(identityId, null, "webauthn-credentials-imported", { imported });
      }
    });
    return imported;
  }

  unlock(input: { handle: string; passphrase: string }): UnlockToken {
    const verified = this.verifyPassphraseSync(input.handle, input.passphrase);
    return this.issueSession(verified.identityId, verified.handle, verified.dek, {});
  }

  /** Async unlock honouring the identity's stored KDF (incl. Argon2id). */
  async unlockAsync(input: { handle: string; passphrase: string }): Promise<UnlockToken> {
    const verified = await this.verifyPassphraseAsync(input.handle, input.passphrase);
    return this.issueSession(verified.identityId, verified.handle, verified.dek, {});
  }

  /** Verify handle + passphrase and unwrap the DEK WITHOUT issuing a
   *  session. One code path for unknown handle and wrong passphrase — no
   *  user-enumeration oracle. Caller owns (and must zero or hand off) dek. */
  private identityRowForUnlock(handle: string): {
    id: string; salt: Buffer; wrapped_dek: Buffer; dek_iv: Buffer; kek_params: string;
  } {
    validateHandle(handle);
    const row = this.store.queryOne<{
      id: string; salt: Buffer; wrapped_dek: Buffer; dek_iv: Buffer; kek_params: string;
    }>(`SELECT id, salt, wrapped_dek, dek_iv, kek_params FROM identities WHERE handle = ?`, [handle]);
    if (!row) throw auth();
    return row;
  }

  private verifyPassphraseSync(
    handle: string,
    passphrase: string,
  ): { identityId: string; handle: string; dek: Buffer } {
    if (typeof passphrase !== "string" || passphrase.length === 0) throw auth();
    const row = this.identityRowForUnlock(handle);
    const kekParams = parseKekParams(row.kek_params);
    if (kekParams.kdf === "argon2id" && !argon2Available()) {
      // Fail closed: never silently derive with the wrong KDF.
      throw storage("identity uses Argon2id but the argon2 package is not installed on this runtime");
    }
    try {
      // Sync derivation honours the stored KDF: PBKDF2 directly, Argon2id
      // through the sync bridge (v3). A wrong passphrase fails GCM auth
      // exactly like an unknown handle.
      const kek = deriveKekWithParamsSync(passphrase, row.salt, kekParams);
      const dek = unwrapDek(row.wrapped_dek, row.dek_iv, kek);
      kek.fill(0);
      return { identityId: row.id, handle, dek };
    } catch (e) {
      if (e instanceof Error && (e.name === "AuthError" || e.name === "StorageError")) throw e;
      throw auth();
    }
  }

  private async verifyPassphraseAsync(
    handle: string,
    passphrase: string,
  ): Promise<{ identityId: string; handle: string; dek: Buffer }> {
    if (typeof passphrase !== "string" || passphrase.length === 0) throw auth();
    const row = this.identityRowForUnlock(handle);
    const kekParams = parseKekParams(row.kek_params);
    if (kekParams.kdf === "argon2id" && !argon2Available()) {
      throw storage("identity uses Argon2id but the argon2 package is not installed on this runtime");
    }
    try {
      const kek = await deriveKekWithParams(passphrase, row.salt, kekParams);
      const dek = unwrapDek(row.wrapped_dek, row.dek_iv, kek);
      kek.fill(0);
      return { identityId: row.id, handle, dek };
    } catch (e) {
      if (e instanceof Error && (e.name === "AuthError" || e.name === "StorageError")) throw e;
      throw auth();
    }
  }

  /** Issue a session for an already-verified identity. Takes ownership of
   *  the DEK buffer (zeroed on lock/expiry handling by the session map). */
  private issueSession(
    identityId: string,
    handle: string,
    dek: Buffer,
    eventDetail: Record<string, unknown>,
  ): UnlockToken {
    const issuedAt = Date.now();
    const expiresAt = issuedAt + this.tokenTtlMs;
    const nonce = randomBytes(16).toString("hex");
    const payload = `${identityId}.${issuedAt}.${expiresAt}.${nonce}`;
    const sig = createHmac("sha256", this.tokenKey).update(payload).digest("hex");
    const token = Buffer.from(`${payload}.${sig}`, "utf8").toString("base64url");
    this.sessions.set(token, { identityId, handle, dek, expiresAt, token });
    this.store.appendEvent(identityId, null, "unlocked", eventDetail);
    return {
      token,
      identityId,
      handle,
      issuedAt: new Date(issuedAt).toISOString(),
      expiresAt: new Date(expiresAt).toISOString(),
    };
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
    for (const pending of this.pendingApprovals.values()) pending.dek.fill(0);
    this.pendingApprovals.clear();
    this.pendingRegistrations.clear();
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
