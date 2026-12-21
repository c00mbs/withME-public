// Public facade: MemoryPackage. The only entry point integrators need.
// Owns the Store, Vault, MemoryStore and WorkflowEngine, enforces idempotency,
// and exposes export/import for portability across accounts, bots and machines.
import { randomBytes } from "node:crypto";
import { factorRef } from "./biometric";
import { calibrateRecognition, type CalibrationReport } from "./calibration";
import { CrossVaultSharing, type CrossVaultShareCreated, type CrossVaultShareInput } from "./cross-vault";
import { createLocalEmbeddingScorer, LOCAL_EMBED_MODEL_ID } from "./embeddings";
import {
  TransformerEmbeddingModel,
  createTransformerEmbeddingScorer,
  transformerStatus,
  TRANSFORMER_MODEL_ID,
  type TransformerLoadOptions,
  type TransformerLoadStatus,
} from "./transformer";
import { argon2Available, availableKdfs, decryptWithKey, deriveKek, encryptWithKey, randomSalt, sha256Hex } from "./crypto";
import {
  dedupeTraits,
  extractStyleTraits,
  extractTraitsFromMemories,
  fingerprintTraits,
  recognize,
  scoreStability,
} from "./identity";
import { migrateVault, type MigrationReport } from "./migrate";
import { detectHeyItsMe, detectHeyItsMeDetailed } from "./recall";
import { MemoryStore } from "./memory";
import { SharingManager } from "./sharing";
import { Store, newId, nowIso } from "./store";
import { decryptSyncBatch, encryptSyncBatch, type SyncBatch, type SyncBatchMemory } from "./sync";
import { Vault } from "./vault";
import { WorkflowEngine, definitionHash } from "./workflow";
import {
  auth,
  canonicalJson,
  conflict,
  notFound,
  validation,
  type BiometricFactor,
  type BiometricProvider,
  type HeyItsMeBeginInput,
  type HeyItsMeBeginResult,
  type WebAuthnAssertionInput,
  type WebAuthnCredentialRecord,
  type WebAuthnRegistrationBeginInput,
  type WebAuthnRegistrationBeginResult,
  type WebAuthnRegistrationCredentialInput,
  type DeviceRecord,
  type IdentitySignature,
  type IdentityTrait,
  type KdfKind,
  type KekParams,
  type RecognitionResult,
  type ConflictPolicy,
  type CorrectInput,
  type CreateIdentityInput,
  type ExportFile,
  type Identity,
  type IdentitySummary,
  type ImportResult,
  type MemoryRecord,
  type MemoryType,
  type RecallQuery,
  type RecallResult,
  type RememberInput,
  type ShareInput,
  type ShareRecord,
  type UnlockInput,
  type UnlockToken,
  type VectorScorer,
  type AsyncVectorScorer,
  type ChannelRevocationRecord,
  type RevocationNotice,
  type WorkflowDefinition,
  type WorkflowExecution,
  type WorkflowResult,
  type WorkflowStatus,
} from "./types";

export interface MemoryPackageOptions {
  path: string;
  tokenTtlMinutes?: number;
}

export class MemoryPackage {
  private readonly store: Store;
  private readonly vault: Vault;
  private readonly memories: MemoryStore;
  private readonly workflows: WorkflowEngine;
  private readonly sharing: SharingManager;
  private readonly crossVault: CrossVaultSharing;
  private vectorScorer: VectorScorer | null = null;
  private asyncVectorScorer: AsyncVectorScorer | null = null;
  private transformerModel: TransformerEmbeddingModel | null = null;
  private closed = false;

  constructor(opts: MemoryPackageOptions) {
    if (!opts.path || typeof opts.path !== "string") {
      throw validation("MemoryPackage requires a vault path");
    }
    this.store = new Store(opts.path);
    this.vault = new Vault(this.store, { tokenTtlMinutes: opts.tokenTtlMinutes });
    this.memories = new MemoryStore(this.store, this.vault);
    this.workflows = new WorkflowEngine(this.store);
    this.sharing = new SharingManager(this.store, this.vault, this.memories);
    this.crossVault = new CrossVaultSharing(this.store, this.vault, this.memories);
  }

  schemaVersion(): number {
    this.assertOpen();
    return this.store.schemaVersion();
  }

  static migrateVault(path: string): MigrationReport {
    return migrateVault(path);
  }

  // -- identity ---------------------------------------------------------------

  createIdentity(input: CreateIdentityInput): Identity {
    this.assertOpen();
    return this.vault.createIdentity(input);
  }

  unlock(input: UnlockInput): UnlockToken {
    this.assertOpen();
    return this.vault.unlock(input);
  }

  lock(token: string): void {
    this.assertOpen();
    this.vault.lock(token);
  }

  listIdentities(): IdentitySummary[] {
    this.assertOpen();
    return this.vault.listIdentities();
  }

  detectHeyItsMe(text: string): boolean {
    return detectHeyItsMe(text);
  }

  detectHeyItsMeDetailed(text: string, token?: string): ReturnType<typeof detectHeyItsMeDetailed> {
    this.assertOpen();
    if (!token) return detectHeyItsMeDetailed(text);
    const identityId = this.vault.identityIdFor(token);
    const sig = this.getStoredSignature(identityId);
    return detectHeyItsMeDetailed(text, sig?.traits);
  }

  // -- KDF (v2) ---------------------------------------------------------------
  createIdentityAsync(input: CreateIdentityInput): Promise<Identity> {
    this.assertOpen();
    return this.vault.createIdentityAsync(input);
  }

  unlockAsync(input: UnlockInput): Promise<UnlockToken> {
    this.assertOpen();
    return this.vault.unlockAsync(input);
  }

  availableKdfs(): KdfKind[] {
    return availableKdfs();
  }

  argon2Available(): boolean {
    return argon2Available();
  }

  kekParamsFor(token: string): KekParams {
    this.assertOpen();
    return this.vault.kekParamsFor(this.vault.identityIdFor(token));
  }

  migrateKdf(token: string, passphrase: string, targetKdf: KdfKind): Promise<{ kdf: KdfKind; fellBack: boolean; migrated: boolean }> {
    this.assertOpen();
    return this.vault.migrateKdf(token, passphrase, targetKdf);
  }

  // -- biometric (v2, additional factor only) ---------------------------------
  enrollBiometricFactor(token: string, provider: BiometricProvider): BiometricFactor {
    this.assertOpen();
    return this.vault.enrollBiometricFactor(token, provider, factorRef(provider.providerId));
  }

  listBiometricFactors(token: string): BiometricFactor[] {
    this.assertOpen();
    return this.vault.listBiometricFactors(token);
  }

  revokeBiometricFactor(token: string, factorId: string): void {
    this.assertOpen();
    this.vault.revokeBiometricFactor(token, factorId);
  }

  unlockWithBiometric(handle: string, provider: BiometricProvider): never {
    this.assertOpen();
    return this.vault.unlockWithBiometric(handle, provider);
  }

  unlockWithPassphraseAndBiometric(input: UnlockInput, provider: BiometricProvider): Promise<UnlockToken> {
    this.assertOpen();
    return this.vault.unlockWithPassphraseAndBiometric(input, provider);
  }

  // -- WebAuthn / passkey biometric approval ("hey it's me") -----------------
  // Enroll an already-unlocked identity's device credential, then require
  // passphrase + enrolled-device biometric approval for hey-its-me unlock.
  // See docs/BIOMETRIC_APPROVAL.md. No biometric template is ever stored.

  beginWebAuthnRegistration(
    token: string,
    input: WebAuthnRegistrationBeginInput,
  ): WebAuthnRegistrationBeginResult {
    this.assertOpen();
    return this.vault.beginWebAuthnRegistration(token, input);
  }

  completeWebAuthnRegistration(
    token: string,
    input: { registrationId: string; credential: WebAuthnRegistrationCredentialInput },
  ): WebAuthnCredentialRecord {
    this.assertOpen();
    return this.vault.completeWebAuthnRegistration(token, input);
  }

  listWebAuthnCredentials(token: string): WebAuthnCredentialRecord[] {
    this.assertOpen();
    return this.vault.listWebAuthnCredentials(token);
  }

  revokeWebAuthnCredential(token: string, credentialIdOrRecordId: string): void {
    this.assertOpen();
    this.vault.revokeWebAuthnCredential(token, credentialIdOrRecordId);
  }

  /** "Hey it's me", step 1: passphrase verified, NO session yet — returns
   *  the biometric-approval challenge for the enrolled device. */
  beginHeyItsMeUnlock(input: HeyItsMeBeginInput): HeyItsMeBeginResult {
    this.assertOpen();
    return this.vault.beginHeyItsMeUnlock(input);
  }

  /** "Hey it's me", step 2: enrolled-device biometric assertion verified,
   *  session issued. The approval is single-use. */
  completeHeyItsMeUnlock(input: { approvalId: string; assertion: WebAuthnAssertionInput }): UnlockToken {
    this.assertOpen();
    return this.vault.completeHeyItsMeUnlock(input);
  }

  cancelHeyItsMeUnlock(approvalId: string): boolean {
    this.assertOpen();
    return this.vault.cancelHeyItsMeUnlock(approvalId);
  }

  // -- memory -----------------------------------------------------------------

  remember(
    token: string,
    input: RememberInput,
    opts?: { idempotencyKey?: string },
  ): MemoryRecord {
    this.assertOpen();
    if (opts?.idempotencyKey) {
      const prior = this.checkIdempotency(token, opts.idempotencyKey, "remember", input);
      if (prior) return prior as MemoryRecord;
    }
    const { record } = this.memories.remember(token, input);
    if (opts?.idempotencyKey) this.storeIdempotency(token, opts.idempotencyKey, "remember", record, input);
    return record;
  }

  recall(token: string, query: RecallQuery): RecallResult[] {
    this.assertOpen();
    return this.memories.recall(token, query, this.vectorScorer);
  }

  /** Opt-in vector scorer. `null` restores exact v1 deterministic recall. */
  setVectorScorer(scorer: VectorScorer | null): void {
    this.vectorScorer = scorer;
  }

  getVectorScorer(): VectorScorer | null {
    return this.vectorScorer;
  }

  getMemory(token: string, memoryId: string): MemoryRecord | null {
    this.assertOpen();
    return this.memories.getMemory(token, memoryId);
  }

  listMemories(token: string, opts?: { type?: MemoryType; limit?: number; scope?: string | null }): MemoryRecord[] {
    this.assertOpen();
    return this.memories.listMemories(token, opts);
  }

  history(token: string, memoryId: string): MemoryRecord[] {
    this.assertOpen();
    return this.memories.history(token, memoryId);
  }

  correct(token: string, input: CorrectInput): MemoryRecord {
    this.assertOpen();
    return this.memories.correct(token, input).record;
  }

  forget(token: string, input: { type: MemoryType; key: string; scope?: string | null }): {
    deleted: number;
    crossVaultSharesRevoked: string[];
  } {
    this.assertOpen();
    const { identityId, handle } = this.vault.dekFor(token);
    const current = this.memories.getCurrent(token, input.type, input.key, input.scope);
    const out = this.memories.forget(token, input);
    let crossVaultSharesRevoked: string[] = [];
    if (current) {
      this.sharing.revokeSharesForMemory(identityId, handle, current.id);
      // Cross-vault shares are stamped revoked locally. A verifiable
      // revocation notice still needs the share secret (see
      // revokeCrossVaultShare) — the ids are returned so the caller can
      // mint and deliver notices for each one.
      crossVaultSharesRevoked = this.crossVault.revokeSharesForMemory(identityId, current.id);
    }
    return { ...out, crossVaultSharesRevoked };
  }

  forgetIdentity(token: string): { deletedMemories: number } {
    this.assertOpen();
    const out = this.memories.forgetIdentity(token);
    this.vault.lock(token);
    return out;
  }

  events(token: string, limit = 100): Array<Record<string, unknown>> {
    this.assertOpen();
    const identityId = this.vault.identityIdFor(token);
    return this.store.listEvents(identityId, limit).map((e) => ({
      ...e,
      detail: JSON.parse(String(e.detail ?? "{}")) as Record<string, unknown>,
    }));
  }

  // -- idempotency ------------------------------------------------------------

  private checkIdempotency(
    token: string,
    key: string,
    operation: string,
    input: unknown,
  ): unknown | null {
    const identityId = this.vault.identityIdFor(token);
    const row = this.store.queryOne<{ result_json: string }>(
      `SELECT result_json FROM idempotency_keys WHERE key = ? AND identity_id = ? AND operation = ?`,
      [key, identityId, operation],
    );
    if (!row) return null;
    // Stored payload is {result, inputHash}. Same key + different input is a
    // conflict — the caller must use a fresh key. Same key + same input replays
    // the exact first result.
    let stored: { result: unknown; inputHash: string };
    try {
      stored = JSON.parse(row.result_json) as typeof stored;
    } catch {
      throw conflict(`idempotency key "${key}" is corrupt — use a fresh key`);
    }
    const inputHash = sha256Hex(canonicalJson(input));
    if (stored.inputHash !== inputHash) {
      throw conflict(`idempotency key "${key}" was already used with different input`);
    }
    return stored.result;
  }

  private storeIdempotency(token: string, key: string, operation: string, result: unknown, input: unknown): void {
    const identityId = this.vault.identityIdFor(token);
    const inputHash = sha256Hex(canonicalJson(input));
    const payload = JSON.stringify({ result, inputHash });
    this.store.run(
      `INSERT OR IGNORE INTO idempotency_keys (key, identity_id, operation, result_hash, result_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [key, identityId, operation, inputHash, payload, new Date().toISOString()],
    );
  }

  // -- export / import --------------------------------------------------------

  exportIdentity(token: string, input: { exportPassphrase: string; confirm: true }): ExportFile {
    this.assertOpen();
    if (input.confirm !== true) throw validation("export requires confirm: true");
    if (typeof input.exportPassphrase !== "string" || input.exportPassphrase.length < 14) {
      throw validation("exportPassphrase must be at least 14 characters");
    }
    const { identityId, dek } = this.vault.dekFor(token);
    const identity = this.vault.getIdentity(identityId);
    if (!identity) throw notFound(`identity ${identityId} not found`);
    const rows = this.memories.exportRows(identityId);
    const payload = {
      identity: { id: identity.id, displayName: identity.displayName, handle: identity.handle },
      memories: rows.map((r) => ({
        id: r.id,
        type: r.type,
        key: r.key,
        // Re-encrypt the plaintext value under the export key at export time
        // is not possible without decrypting first — so decrypt with the DEK
        // here (in memory only), then encrypt with the export key below.
        value: JSON.parse(decryptWithKey(dek, r.value_iv, r.value_enc).toString("utf8")) as unknown,
        confidence: r.confidence,
        source: r.source,
        version: r.version,
        scope: r.scope ?? null,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
      })),
      contentHash: this.memories.contentHash(identityId),
      // Credential PUBLIC keys travel inside the encrypted payload so an
      // imported identity can still require enrolled-device biometric
      // approval. Older importers ignore this field; no private key or
      // biometric material exists to export.
      webauthnCredentials: this.vault.exportWebAuthnCredentials(identityId),
      exportedAt: new Date().toISOString(),
    };
    const salt = randomSalt();
    const exportKey = deriveKek(input.exportPassphrase, salt);
    const { iv, ciphertext } = encryptWithKey(exportKey, Buffer.from(JSON.stringify(payload), "utf8"));
    exportKey.fill(0);
    const blob = Buffer.concat([salt, iv, ciphertext]).toString("base64url");
    this.store.appendEvent(identityId, null, "exported", { memories: rows.length });
    return {
      format: "memory-package-export",
      version: 2,
      exportedAt: payload.exportedAt,
      identity: { id: identity.id, displayName: identity.displayName, handle: identity.handle },
      payload: blob,
    };
  }

  importIdentity(
    token: string,
    input: {
      exportData: string | ExportFile;
      exportPassphrase: string;
      conflictPolicy?: ConflictPolicy;
    },
  ): ImportResult {
    this.assertOpen();
    const policy: ConflictPolicy = input.conflictPolicy ?? "supersede";
    if (!["supersede", "keep-existing", "error"].includes(policy)) {
      throw validation(`conflictPolicy must be supersede, keep-existing, or error`);
    }
    const file: ExportFile = typeof input.exportData === "string" ? JSON.parse(input.exportData) as ExportFile : input.exportData;
    if (file.format !== "memory-package-export" || (file.version !== 1 && file.version !== 2) || typeof file.payload !== "string") {
      throw validation("not a memory-package export file (expected version 1 or 2)");
    }
    const blob = Buffer.from(file.payload, "base64url");
    if (blob.length < 16 + 12 + 16) throw validation("export payload is too short or corrupt");
    const salt = blob.subarray(0, 16);
    const iv = blob.subarray(16, 28);
    const ciphertext = blob.subarray(28);
    let payload: { memories: Array<Record<string, unknown>>; webauthnCredentials?: unknown };
    try {
      const exportKey = deriveKek(input.exportPassphrase, salt);
      const plain = decryptWithKey(exportKey, iv, ciphertext);
      exportKey.fill(0);
      payload = JSON.parse(plain.toString("utf8")) as typeof payload;
    } catch (e) {
      if (e instanceof Error && e.name === "AuthError") throw e;
      throw validation("cannot decrypt export — wrong export passphrase or corrupt file");
    }
    if (!Array.isArray(payload.memories)) throw validation("export payload has no memories array");
    const { identityId } = this.vault.dekFor(token);
    // Validate any exported WebAuthn credentials BEFORE applying memories,
    // so a malformed credential payload cannot half-apply an import.
    this.vault.importWebAuthnCredentials(identityId, payload.webauthnCredentials, { dryRun: true });

    // Policy "error": pre-flight the whole import first — nothing is applied on conflict.
    if (policy === "error") {
      for (const m of payload.memories) {
        const existing = this.memories.getCurrent(token, m.type as MemoryType, String(m.key));
        if (existing && canonicalJson(existing.value) !== canonicalJson(m.value)) {
          throw conflict(`import conflict on ${String(m.type)}:${String(m.key)} — use supersede or keep-existing`);
        }
      }
    }

    let imported = 0;
    let superseded = 0;
    let keptExisting = 0;
    let skipped = 0;
    for (const m of payload.memories) {
      const type = m.type as MemoryType;
      const key = String(m.key);
      const existing = this.memories.getCurrent(token, type, key);
      if (existing && canonicalJson(existing.value) === canonicalJson(m.value)) {
        skipped++;
        continue;
      }
      if (existing && policy === "keep-existing") {
        keptExisting++;
        continue;
      }
      const hadExisting = Boolean(existing);
      this.memories.remember(token, {
        type,
        key,
        value: m.value as never,
        confidence: typeof m.confidence === "number" ? m.confidence : 1,
        source: "imported",
        scope: typeof m.scope === "string" ? m.scope : null,
      });
      imported++;
      if (hadExisting) superseded++;
    }
    const webauthnCredentialsImported = this.vault.importWebAuthnCredentials(
      identityId,
      payload.webauthnCredentials,
    );
    this.store.appendEvent(identityId, null, "imported", {
      imported, superseded, keptExisting, skipped, webauthnCredentialsImported,
    });
    return { imported, superseded, keptExisting, skipped, webauthnCredentialsImported };
  }

  // -- sharing (v2) -------------------------------------------------------------
  shareMemory(ownerToken: string, granteeToken: string, input: ShareInput): ShareRecord {
    this.assertOpen();
    const owner = this.vault.dekFor(ownerToken);
    const grantee = this.vault.dekFor(granteeToken);
    if (grantee.handle !== input.granteeHandle) {
      throw auth("grantee token does not belong to the named grantee");
    }
    const memory = this.memories.getCurrent(ownerToken, input.type, input.key);
    if (!memory) throw notFound(`memory ${input.type}:${input.key} not found`);
    const share = this.sharing.share(ownerToken, input);
    this.sharing.mirrorToGrantee(granteeToken, share, memory.value, memory.confidence);
    void owner;
    return share;
  }

  revokeShare(ownerToken: string, shareId: string): ShareRecord {
    this.assertOpen();
    return this.sharing.revoke(ownerToken, shareId);
  }

  listShares(ownerToken: string): ShareRecord[] {
    this.assertOpen();
    return this.sharing.listShares(ownerToken);
  }

  listSharedWithMe(granteeToken: string): ShareRecord[] {
    this.assertOpen();
    return this.sharing.listSharedWithMe(granteeToken);
  }

  getSharedMemory(granteeToken: string, shareId: string): MemoryRecord | null {
    this.assertOpen();
    return this.sharing.getSharedMemory(granteeToken, shareId);
  }

  // -- cross-vault sharing (v3) -------------------------------------------------
  createCrossVaultShare(ownerToken: string, input: CrossVaultShareInput): CrossVaultShareCreated {
    this.assertOpen();
    return this.crossVault.createShare(ownerToken, input);
  }

  acceptCrossVaultShare(
    granteeToken: string,
    input: { envelope: string; shareSecret: string; consent: true },
  ): import("./types").ReceivedShareRecord {
    this.assertOpen();
    return this.crossVault.acceptShare(granteeToken, input);
  }

  revokeCrossVaultShare(
    ownerToken: string,
    shareId: string,
    shareSecret: string,
  ): { share: import("./types").CrossVaultShareRecord; revocationNotice: import("./types").RevocationNotice } {
    this.assertOpen();
    return this.crossVault.revokeShareWithSecret(ownerToken, shareId, shareSecret);
  }

  applyCrossVaultRevocation(
    granteeToken: string,
    notice: import("./types").RevocationNotice,
  ): { applied: boolean; shareId: string } {
    this.assertOpen();
    return this.crossVault.applyRevocation(granteeToken, notice);
  }

  listCrossVaultShares(ownerToken: string): import("./types").CrossVaultShareRecord[] {
    this.assertOpen();
    return this.crossVault.listShares(ownerToken);
  }

  listReceivedShares(granteeToken: string): import("./types").ReceivedShareRecord[] {
    this.assertOpen();
    return this.crossVault.listReceivedShares(granteeToken);
  }

  getReceivedSharedMemory(granteeToken: string, shareId: string): MemoryRecord | null {
    this.assertOpen();
    return this.crossVault.getReceivedSharedMemory(granteeToken, shareId);
  }

  // -- local embeddings (v3) ----------------------------------------------------
  /** Register the built-in local embedding scorer (384-dim, no downloads,
   *  no API key). `null` restores exact v1 deterministic recall. */
  useLocalEmbeddings(): VectorScorer {
    this.assertOpen();
    const scorer = createLocalEmbeddingScorer();
    this.vectorScorer = scorer;
    return scorer;
  }

  localEmbeddingModelId(): string {
    return LOCAL_EMBED_MODEL_ID;
  }

  // -- transformer embeddings (v4, SPEC §13b) -----------------------------------
  /** Load the pretrained MiniLM model (ONNX) and register its async scorer.
   *  Throws a clear error when the runtime or model files are missing —
   *  it never silently falls back. Use `tryUseTransformerEmbeddings()` for
   *  a fall-back-to-local path. */
  async useTransformerEmbeddings(opts: TransformerLoadOptions = {}): Promise<AsyncVectorScorer> {
    this.assertOpen();
    const model = await TransformerEmbeddingModel.load(opts);
    this.transformerModel = model;
    const scorer = createTransformerEmbeddingScorer(model);
    this.asyncVectorScorer = scorer;
    return scorer;
  }

  /** Try the transformer; on any unavailability, register the local model
   *  instead and report the reason. Never throws for a missing runtime or
   *  model — the fallback is explicit and reported, never silent. */
  async tryUseTransformerEmbeddings(opts: TransformerLoadOptions = {}): Promise<{
    scorer: AsyncVectorScorer | VectorScorer;
    modelId: string;
    transformer: boolean;
    fallback: "local" | null;
    reason?: string;
  }> {
    this.assertOpen();
    const { model, status } = await TransformerEmbeddingModel.tryLoad(opts);
    if (model) {
      this.transformerModel = model;
      const scorer = createTransformerEmbeddingScorer(model);
      this.asyncVectorScorer = scorer;
      return { scorer, modelId: TRANSFORMER_MODEL_ID, transformer: true, fallback: null };
    }
    const local = this.useLocalEmbeddings();
    return { scorer: local, modelId: LOCAL_EMBED_MODEL_ID, transformer: false, fallback: "local", reason: status.reason };
  }

  transformerStatus(modelDir?: string): TransformerLoadStatus {
    return transformerStatus(modelDir);
  }

  transformerModelId(): string {
    return TRANSFORMER_MODEL_ID;
  }

  getAsyncVectorScorer(): AsyncVectorScorer | null {
    return this.asyncVectorScorer;
  }

  setAsyncVectorScorer(scorer: AsyncVectorScorer | null): void {
    this.asyncVectorScorer = scorer;
  }

  /** Async recall: deterministic base + the async (transformer) vector
   *  signal when a transformer scorer is registered and `useVector` is set.
   *  With no async scorer registered, this is exactly `recall()` (the
   *  sync local scorer, if set, is NOT applied here — use `recall()` for it). */
  recallAsync(token: string, query: RecallQuery): Promise<RecallResult[]> {
    this.assertOpen();
    return this.memories.recallAsync(token, query, this.asyncVectorScorer);
  }

  // -- instant revocation channel (v4, SPEC §13b) --------------------------------
  private revocationChannelUrl(serverUrl: string): string {
    return serverUrl.replace(/\/$/, "");
  }

  private async fetchJson(url: string, init: RequestInit): Promise<Record<string, unknown>> {
    const res = await fetch(url, { ...init, signal: AbortSignal.timeout(10_000) });
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { error?: { message?: string } };
      throw auth(`revocation channel request rejected (${res.status}): ${body.error?.message ?? "unknown error"}`);
    }
    return (await res.json()) as Record<string, unknown>;
  }

  /** Revoke a cross-vault share AND publish the revocation to the sync
   *  server's revocation channel in one call. From this moment any grantee
   *  that polls the channel (or pulls) can no longer read the share — the
   *  owner no longer has to deliver a notice out-of-band. Returns the
   *  channel sequence assigned by the server. */
  async publishCrossVaultRevocation(
    serverUrl: string,
    deviceId: string,
    ownerToken: string,
    shareId: string,
    shareSecret: string,
  ): Promise<{ share: import("./types").CrossVaultShareRecord; revocationNotice: RevocationNotice; serverSeq: number }> {
    this.assertOpen();
    if (!this.deviceIsActive(ownerToken, deviceId)) throw auth("device not registered or revoked");
    await this.registerDeviceOnServer(serverUrl, deviceId, this.handleForToken(ownerToken));
    // Probe the channel BEFORE stamping anything locally: a device the
    // server has revoked must not revoke the share locally and then fail
    // to publish — the local revoke and the publish must succeed together.
    await this.fetchJson(`${this.revocationChannelUrl(serverUrl)}/sync/revocations?since=0`, {
      headers: { "x-device-id": deviceId },
    });
    const { share, revocationNotice } = this.crossVault.revokeShareWithSecret(ownerToken, shareId, shareSecret);
    const data = await this.fetchJson(`${this.revocationChannelUrl(serverUrl)}/sync/revocations`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-device-id": deviceId },
      body: JSON.stringify({ notice: revocationNotice }),
    });
    const record = data.revocation as ChannelRevocationRecord;
    return { share, revocationNotice, serverSeq: Number(record?.seq ?? 0) };
  }

  /** Re-publish a revocation notice minted earlier (v4 stores it in the
   *  vault at revoke time). Use when the first publish failed, or when a
   *  share was revoked with the v3 offline path and must now reach the
   *  channel. Throws NotFoundError when no stored notice exists for the share. */
  async republishCrossVaultRevocation(
    serverUrl: string,
    deviceId: string,
    ownerToken: string,
    shareId: string,
  ): Promise<{ revocationNotice: RevocationNotice; serverSeq: number }> {
    this.assertOpen();
    if (!this.deviceIsActive(ownerToken, deviceId)) throw auth("device not registered or revoked");
    await this.registerDeviceOnServer(serverUrl, deviceId, this.handleForToken(ownerToken));
    // Same probe as publish: fail before touching anything if the server
    // has revoked this device.
    await this.fetchJson(`${this.revocationChannelUrl(serverUrl)}/sync/revocations?since=0`, {
      headers: { "x-device-id": deviceId },
    });
    const notice = this.crossVault.storedRevocationNotice(shareId);
    if (!notice) throw notFound(`no stored revocation notice for share ${shareId} — revoke it first (v4 stores the notice at revoke time)`);
    const data = await this.fetchJson(`${this.revocationChannelUrl(serverUrl)}/sync/revocations`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-device-id": deviceId },
      body: JSON.stringify({ notice }),
    });
    const record = data.revocation as ChannelRevocationRecord;
    return { revocationNotice: notice, serverSeq: Number(record?.seq ?? 0) };
  }

  /** Poll the revocation channel for notices published since this vault's
   *  last poll, verify each HMAC, stamp the received record and delete the
   *  mirrored copy. Idempotent: re-polling applies nothing twice. The poll
   *  cursor is stored in sync_meta (`last-revocation-seq`). */
  async checkRevocations(
    serverUrl: string,
    deviceId: string,
    granteeToken: string,
    opts?: { staleAfterMs?: number },
  ): Promise<{ checked: number; applied: number; revokedShareIds: string[]; channelSeq: number; lastCheckedAt: string | null; staleWarning: boolean }> {
    this.assertOpen();
    if (!this.deviceIsActive(granteeToken, deviceId)) throw auth("device not registered or revoked");
    await this.registerDeviceOnServer(serverUrl, deviceId, this.handleForToken(granteeToken));
    const sinceRow = this.store.queryOne<{ value: string }>(`SELECT value FROM sync_meta WHERE key = 'last-revocation-seq'`);
    const since = sinceRow ? Number(sinceRow.value) : 0;
    const data = await this.fetchJson(
      `${this.revocationChannelUrl(serverUrl)}/sync/revocations?since=${since}`,
      { headers: { "x-device-id": deviceId } },
    );
    const revocations = (data.revocations ?? []) as ChannelRevocationRecord[];
    // Staleness (2026-12-05): a malicious or broken server can WITHHOLD
    // revocations, so a client whose last successful check is old must be
    // told its channel view is stale instead of silently trusting it.
    const lastCheckRow = this.store.queryOne<{ value: string }>(`SELECT value FROM sync_meta WHERE key = 'last-revocation-check-at'`);
    const lastCheckedAt = lastCheckRow ? lastCheckRow.value : null;
    const staleAfterMs = opts?.staleAfterMs ?? 24 * 60 * 60 * 1000;
    const staleWarning = lastCheckedAt !== null && Date.now() - Date.parse(lastCheckedAt) > staleAfterMs;
    let applied = 0;
    const revokedShareIds: string[] = [];
    let maxSeq = since;
    for (const rec of revocations) {
      maxSeq = Math.max(maxSeq, rec.seq);
      const out = this.crossVault.applyRevocation(granteeToken, rec.notice);
      if (out.applied) {
        applied++;
        revokedShareIds.push(out.shareId);
      }
    }
    // A stale envelope or an earlier mirror can never resurrect a revoked share.
    const purged = this.crossVault.purgeRevokedReceivedShares(granteeToken);
    void purged;
    if (maxSeq > since) {
      this.store.run(`INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('last-revocation-seq', ?, ?)`, [String(maxSeq), nowIso()]);
    }
    this.store.run(`INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('last-revocation-check-at', ?, ?)`, [nowIso(), nowIso()]);
    return {
      checked: revocations.length,
      applied,
      revokedShareIds,
      channelSeq: Number(data.channelSeq ?? maxSeq),
      lastCheckedAt,
      staleWarning,
    };
  }

  /** Check whether one share is revoked on the channel (server-side truth).
   *  Used before accepting a share, so a revoked share cannot be accepted
   *  even if the owner never delivered a notice. */
  async isShareRevokedOnServer(serverUrl: string, deviceId: string, token: string, shareId: string): Promise<boolean> {
    this.assertOpen();
    if (!this.deviceIsActive(token, deviceId)) throw auth("device not registered or revoked");
    await this.registerDeviceOnServer(serverUrl, deviceId, this.handleForToken(token));
    const data = await this.fetchJson(
      `${this.revocationChannelUrl(serverUrl)}/sync/revocations?shareId=${encodeURIComponent(shareId)}`,
      { headers: { "x-device-id": deviceId } },
    );
    const revocations = (data.revocations ?? []) as ChannelRevocationRecord[];
    return revocations.length > 0;
  }

  /** Accept a cross-vault share, but first consult the revocation channel:
   *  a share revoked on the server is refused even before the envelope is
   *  opened. Otherwise identical to `acceptCrossVaultShare()`. */
  async acceptCrossVaultShareViaSync(
    serverUrl: string,
    deviceId: string,
    granteeToken: string,
    input: { envelope: string; shareSecret: string; consent: true },
  ): Promise<import("./types").ReceivedShareRecord> {
    this.assertOpen();
    // The share id is inside the sealed envelope, so the channel check
    // happens after a local accept would have decrypted it — instead, the
    // envelope is decrypted here (in memory only) to read the share id,
    // the channel is consulted, and only then is the share accepted.
    // Decrypting without accepting stores nothing; a revoked share is
    // refused before any mirror is written.
    const { shareId } = this.crossVault.peekShareId(input.envelope, input.shareSecret);
    if (await this.isShareRevokedOnServer(serverUrl, deviceId, granteeToken, shareId)) {
      throw auth("this share was revoked on the sync server — it cannot be accepted");
    }
    return this.crossVault.acceptShare(granteeToken, input);
  }

  // -- recovery kit (2026-12-05) ----------------------------------------------
  // Opt-in, off by default: nothing here runs unless the caller asks.
  // A recovery kit is an ordinary encrypted export whose export passphrase
  // IS a generated high-entropy recovery key (256-bit, base64url). The kit
  // file + the recovery key together recover the identity's memories into
  // a NEW identity (new passphrase) in a fresh vault — the original
  // passphrase is never stored or escrowed, and withME hosts nothing.
  // Losing BOTH the passphrase and the recovery key still loses the vault:
  // that trade-off is recorded in docs/RECOVERY.md.
  createRecoveryKit(token: string): { recoveryKey: string; kit: ExportFile; instructions: string } {
    this.assertOpen();
    const recoveryKey = randomBytes(32).toString("base64url");
    const kit = this.exportIdentity(token, { exportPassphrase: recoveryKey, confirm: true });
    const { identityId } = this.vault.dekFor(token);
    this.store.appendEvent(identityId, null, "recovery-kit-created", { format: "export-v2" });
    return {
      recoveryKey,
      kit,
      instructions:
        "Store the kit file and the recovery key in SEPARATE places (e.g. kit in cloud storage, key printed in a sealed envelope). " +
        "To recover: create a new identity in a fresh vault, unlock it, then call recoverFromKit() with the kit and the recovery key. " +
        "Anyone with both the kit and the key can read these memories — treat the key like a passphrase.",
    };
  }

  /** Recover memories from a recovery kit into the identity behind
   *  `token` (typically a fresh identity created after the original
   *  passphrase was lost). A wrong recovery key fails exactly like a wrong
   *  export passphrase, with nothing imported. */
  recoverFromKit(
    token: string,
    input: { kit: string | ExportFile; recoveryKey: string; conflictPolicy?: ConflictPolicy },
  ): ImportResult {
    this.assertOpen();
    return this.importIdentity(token, {
      exportData: input.kit,
      exportPassphrase: input.recoveryKey,
      conflictPolicy: input.conflictPolicy,
    });
  }

  // -- calibration (v3) ---------------------------------------------------------
  /** Run the recognition calibration harness and return the report. */
  calibrateRecognition(opts?: { personas?: number; seed?: number }): CalibrationReport {
    this.assertOpen();
    return calibrateRecognition(opts);
  }

  // -- devices + sync (v2) --------------------------------------------------------
  registerDevice(token: string, deviceName: string): DeviceRecord {
    this.assertOpen();
    if (typeof deviceName !== "string" || deviceName.trim().length === 0 || deviceName.length > 100) {
      throw validation("deviceName must be 1-100 characters");
    }
    const { identityId } = this.vault.dekFor(token);
    const id = newId();
    const now = nowIso();
    this.store.transaction(() => {
      this.store.run(
        `INSERT INTO devices (id, identity_id, device_name, registered_at, last_seen_at, revoked_at)
         VALUES (?, ?, ?, ?, NULL, NULL)`,
        [id, identityId, deviceName.trim(), now],
      );
      this.store.appendEvent(identityId, null, "device-registered", { deviceId: id, deviceName: deviceName.trim() });
    });
    return { id, identityId, deviceName: deviceName.trim(), registeredAt: now, lastSeenAt: null, revokedAt: null };
  }

  listDevices(token: string): DeviceRecord[] {
    this.assertOpen();
    const { identityId } = this.vault.dekFor(token);
    return this.store
      .query<Record<string, unknown>>(`SELECT * FROM devices WHERE identity_id = ? ORDER BY registered_at ASC`, [identityId])
      .map((r) => ({
        id: String(r.id), identityId: String(r.identity_id), deviceName: String(r.device_name),
        registeredAt: String(r.registered_at),
        lastSeenAt: r.last_seen_at === null ? null : String(r.last_seen_at),
        revokedAt: r.revoked_at === null ? null : String(r.revoked_at),
      }));
  }

  revokeDevice(token: string, deviceId: string): void {
    this.assertOpen();
    const { identityId } = this.vault.dekFor(token);
    this.store.transaction(() => {
      this.store.run(`UPDATE devices SET revoked_at = ? WHERE id = ? AND identity_id = ? AND revoked_at IS NULL`, [nowIso(), deviceId, identityId]);
      this.store.appendEvent(identityId, null, "device-revoked", { deviceId });
    });
  }

  private deviceIsActive(token: string, deviceId: string): boolean {
    const { identityId } = this.vault.dekFor(token);
    const row = this.store.queryOne<{ revoked_at: string | null }>(
      `SELECT revoked_at FROM devices WHERE id = ? AND identity_id = ?`, [deviceId, identityId]);
    return Boolean(row && row.revoked_at === null);
  }

  /** Register a device with a sync server (idempotent; the server keeps a
   *  revocation list — a revoked device is refused on push/pull). */
  private async registerDeviceOnServer(serverUrl: string, deviceId: string, identityHandle?: string): Promise<void> {
    const res = await fetch(`${serverUrl.replace(/\/$/, "")}/sync/devices/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(identityHandle ? { deviceId, identityHandle } : { deviceId }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw auth(`sync device registration rejected (${res.status})`);
  }

  private handleForToken(token: string): string {
    return this.vault.dekFor(token).handle;
  }

  // -- sync conflict handling (2026-12-05) ------------------------------------
  // The last-synced snapshot ("base") per identity handle: key ->
  // {updatedAt, value}. Push and pull both advance it. On pull, if the
  // local current value AND the incoming value both differ from base, the
  // two sides diverged: the incoming value is preserved in sync_conflicts
  // (encrypted) and reported — never silently written over the local value
  // by updatedAt alone (the pre-2026-12-05 last-write-wins rule).
  private syncBaseKey(handle: string): string {
    return `sync-base:${handle}`;
  }

  private getSyncBase(handle: string): Map<string, { updatedAt: string; value: unknown }> {
    const row = this.store.queryOne<{ value: string }>(
      `SELECT value FROM sync_meta WHERE key = ?`, [this.syncBaseKey(handle)]);
    if (!row) return new Map();
    try {
      const obj = JSON.parse(row.value) as Record<string, { updatedAt: string; value: unknown }>;
      return new Map(Object.entries(obj));
    } catch {
      return new Map();
    }
  }

  private setSyncBase(handle: string, base: Map<string, { updatedAt: string; value: unknown }>): void {
    this.store.run(
      `INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES (?, ?, ?)`,
      [this.syncBaseKey(handle), JSON.stringify(Object.fromEntries(base)), nowIso()],
    );
  }

  private static syncKeyOf(m: { type: string; key: string; scope?: string | null }): string {
    return `${m.type}:${m.key}:${m.scope ?? ""}`;
  }

  /** Conflicts preserved by syncPull for this identity, decrypted.
   *  Both versions survive a conflict: the local value stays current in
   *  the vault; the incoming value is returned here for explicit resolution. */
  listSyncConflicts(token: string): Array<{
    id: string; type: string; key: string; scope: string | null;
    localUpdatedAt: string | null; incomingUpdatedAt: string | null;
    incomingValue: unknown; createdAt: string;
  }> {
    this.assertOpen();
    const { identityId, dek } = this.vault.dekFor(token);
    const rows = this.store.query<Record<string, unknown>>(
      `SELECT * FROM sync_conflicts WHERE identity_id = ? ORDER BY created_at ASC`, [identityId]);
    return rows.map((r) => ({
      id: String(r.id),
      type: String(r.type),
      key: String(r.key),
      scope: r.scope === null ? null : String(r.scope),
      localUpdatedAt: r.local_updated_at === null ? null : String(r.local_updated_at),
      incomingUpdatedAt: r.incoming_updated_at === null ? null : String(r.incoming_updated_at),
      incomingValue: JSON.parse(decryptWithKey(dek, r.incoming_value_iv as Buffer, r.incoming_value_enc as Buffer).toString("utf8")) as unknown,
      createdAt: String(r.created_at),
    }));
  }

  /** Push current memories to a sync server as ONE encrypted envelope.
   *  The server stores the envelope only; it never sees plaintext. */
  async syncPush(serverUrl: string, token: string, deviceId: string, opts?: { syncSecret: string }): Promise<{ seq: number; memories: number }> {
    this.assertOpen();
    if (!this.deviceIsActive(token, deviceId)) throw auth("device not registered or revoked");
    await this.registerDeviceOnServer(serverUrl, deviceId, this.handleForToken(token));
    const { identityId, handle, dek } = this.vault.dekFor(token);
    const records = this.memories.listMemories(token, { limit: 500 });
    const batch: SyncBatch = {
      identityHandle: handle,
      memories: records.map((m): SyncBatchMemory => ({
        type: m.type, key: m.key, value: m.value, confidence: m.confidence,
        source: m.source, version: m.version, scope: m.scope ?? null, updatedAt: m.updatedAt,
      })),
      exportedAt: new Date().toISOString(),
    };
    const syncSecret = opts?.syncSecret;
    if (typeof syncSecret !== "string" || syncSecret.length < 8) {
      throw validation("syncPush requires a syncSecret of at least 8 characters (the pairing secret shared between your devices)");
    }
    void dek;
    const payload = encryptSyncBatch(syncSecret, batch);
    const seqRow = this.store.queryOne<{ n: number }>(`SELECT COUNT(*) AS n FROM sync_meta WHERE key = 'push-seq'`);
    void seqRow;
    const seq = Date.now();
    const envelope = {
      format: "memory-package-sync" as const, version: 2 as const,
      identityId, identityHandle: handle, deviceId, seq, payload, createdAt: new Date().toISOString(),
    };
    const res = await fetch(`${serverUrl.replace(/\/$/, "")}/sync/push`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-device-id": deviceId },
      body: JSON.stringify({ envelope }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw auth(`sync push rejected (${res.status})`);
    this.store.run(`INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('last-push-seq', ?, ?)`, [String(seq), nowIso()]);
    const pushBase = this.getSyncBase(handle);
    for (const m of records) {
      pushBase.set(MemoryPackage.syncKeyOf(m), { updatedAt: m.updatedAt, value: m.value });
    }
    this.setSyncBase(handle, pushBase);
    this.store.appendEvent(identityId, null, "sync-pushed", { deviceId, memories: records.length, seq });
    return { seq, memories: records.length };
  }

  /** Pull envelopes from a sync server, decrypt locally, and apply them via
   *  the normal remember() path (supersede rules apply; last-write-wins by
   *  updatedAt per key). Returns counts; the server never saw plaintext.
   *  v4: the revocation channel is checked FIRST, and any revocation the
   *  pull itself carries is applied before envelopes — a revoked share's
   *  mirror is purged and can never be resurrected by a stale envelope. */
  async syncPull(serverUrl: string, token: string, deviceId: string, opts?: { syncSecret: string }): Promise<{ envelopes: number; applied: number; skipped: number; revocationsApplied: number; conflicts: Array<{ key: string; type: string; scope: string | null; localUpdatedAt: string; incomingUpdatedAt: string }> }> {
    this.assertOpen();
    if (!this.deviceIsActive(token, deviceId)) throw auth("device not registered or revoked");
    await this.registerDeviceOnServer(serverUrl, deviceId, this.handleForToken(token));
    const { identityId, handle, dek } = this.vault.dekFor(token);
    const syncSecret = opts?.syncSecret;
    if (typeof syncSecret !== "string" || syncSecret.length < 8) {
      throw validation("syncPull requires a syncSecret of at least 8 characters (the pairing secret shared between your devices)");
    }
    // v4: revocations first — a pull must never re-deliver a revoked share.
    let revocationsApplied = 0;
    try {
      const checked = await this.checkRevocations(serverUrl, deviceId, token);
      revocationsApplied += checked.applied;
    } catch (e) {
      // A channel failure must not silently skip revocations: fail the pull
      // honestly rather than risk resurrecting a revoked share.
      throw e;
    }
    const sinceRow = this.store.queryOne<{ value: string }>(`SELECT value FROM sync_meta WHERE key = 'last-pull-seq'`);
    const since = sinceRow ? Number(sinceRow.value) : 0;
    const res = await fetch(
      `${serverUrl.replace(/\/$/, "")}/sync/pull?identityHandle=${encodeURIComponent(handle)}&since=${since}`,
      { headers: { "x-device-id": deviceId }, signal: AbortSignal.timeout(10_000) },
    );
    if (!res.ok) throw auth(`sync pull rejected (${res.status})`);
    const data = (await res.json()) as { envelopes: Array<{ seq: number; payload: string }>; revocations?: ChannelRevocationRecord[] };
    // Apply any revocation the pull carried (in case the channel poll above
    // raced a publish that landed between the two requests).
    for (const rec of data.revocations ?? []) {
      const out = this.crossVault.applyRevocation(token, rec.notice);
      if (out.applied) revocationsApplied++;
    }
    let applied = 0;
    let skipped = 0;
    let maxSeq = since;
    const conflicts: Array<{ key: string; type: string; scope: string | null; localUpdatedAt: string; incomingUpdatedAt: string }> = [];
    const base = this.getSyncBase(handle);
    for (const env of data.envelopes ?? []) {
      maxSeq = Math.max(maxSeq, env.seq);
      let batch: SyncBatch;
      try {
        batch = decryptSyncBatch<SyncBatch>(syncSecret, env.payload);
      } catch {
        skipped++;
        continue;
      }
      for (const m of batch.memories) {
        const bkey = MemoryPackage.syncKeyOf(m);
        const existing = this.memories.getCurrent(token, m.type as MemoryType, m.key, m.scope);
        if (existing && canonicalJson(existing.value) === canonicalJson(m.value)) {
          skipped++;
          base.set(bkey, { updatedAt: existing.updatedAt, value: existing.value });
          continue;
        }
        if (existing && existing.updatedAt > m.updatedAt) {
          // Stale incoming value: the newer local value wins (unchanged
          // from v2–v4) and becomes the base for this key.
          skipped++;
          base.set(bkey, { updatedAt: existing.updatedAt, value: existing.value });
          continue;
        }
        const baseEntry = base.get(bkey);
        if (
          existing && baseEntry &&
          canonicalJson(existing.value) !== canonicalJson(baseEntry.value) &&
          canonicalJson(m.value) !== canonicalJson(baseEntry.value)
        ) {
          // CONFLICT: both sides changed the same key since the last sync.
          // Do NOT overwrite by updatedAt. Preserve the incoming version
          // (encrypted) in sync_conflicts and report it; the local value
          // stays current and becomes the base.
          const { iv, ciphertext } = encryptWithKey(dek, Buffer.from(JSON.stringify(m.value), "utf8"));
          this.store.run(
            `INSERT INTO sync_conflicts (id, identity_id, type, key, scope, local_updated_at, incoming_updated_at, incoming_value_enc, incoming_value_iv, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [newId(), identityId, m.type, m.key, m.scope ?? null, existing.updatedAt, m.updatedAt, ciphertext, iv, nowIso()],
          );
          conflicts.push({ key: m.key, type: m.type, scope: m.scope ?? null, localUpdatedAt: existing.updatedAt, incomingUpdatedAt: m.updatedAt });
          base.set(bkey, { updatedAt: existing.updatedAt, value: existing.value });
          continue;
        }
        this.memories.remember(token, {
          type: m.type as MemoryType, key: m.key, value: m.value as never,
          confidence: m.confidence, source: m.source, scope: m.scope,
        });
        applied++;
        base.set(bkey, { updatedAt: m.updatedAt, value: m.value });
      }
    }
    this.setSyncBase(handle, base);
    if (maxSeq > since) {
      this.store.run(`INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('last-pull-seq', ?, ?)`, [String(maxSeq), nowIso()]);
    }
    // Final sweep: no envelope applied above may leave a revoked mirror behind.
    this.crossVault.purgeRevokedReceivedShares(token);
    this.store.appendEvent(identityId, null, "sync-pulled", { deviceId, envelopes: (data.envelopes ?? []).length, applied, skipped, revocationsApplied, conflicts: conflicts.length });
    return { envelopes: (data.envelopes ?? []).length, applied, skipped, revocationsApplied, conflicts };
  }

  // -- identity signature (v2) ----------------------------------------------------
  private getStoredSignature(identityId: string): IdentitySignature | null {
    const row = this.store.queryOne<Record<string, unknown>>(
      `SELECT * FROM identity_signatures WHERE identity_id = ?`, [identityId]);
    if (!row) return null;
    return {
      identityId: String(row.identity_id),
      handle: String(row.handle),
      fingerprint: String(row.fingerprint),
      traits: JSON.parse(String(row.traits_json)) as IdentityTrait[],
      observations: Number(row.observations),
      updatedAt: String(row.updated_at),
    };
  }

  /** Record an identity observation: traits from the caller's own current
   *  memories plus optional consented interaction text. Traits are hashed;
   *  no plaintext values and no raw text are stored. Returns the signature. */
  recordIdentityObservation(token: string, samples?: { texts?: string[] }): IdentitySignature {
    this.assertOpen();
    const { identityId, handle } = this.vault.dekFor(token);
    const memories = this.memories.listMemories(token, { limit: 500 });
    const traits = dedupeTraits([
      ...extractTraitsFromMemories(memories),
      ...(samples?.texts ? extractStyleTraits(samples.texts) : []),
    ]);
    const existing = this.getStoredSignature(identityId);
    const merged = dedupeTraits([...(existing?.traits ?? []), ...traits]);
    const fingerprint = fingerprintTraits(merged);
    const now = nowIso();
    const observations = (existing?.observations ?? 0) + 1;
    this.store.transaction(() => {
      this.store.run(
        `INSERT INTO identity_signatures (identity_id, handle, fingerprint, traits_json, observations, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(identity_id) DO UPDATE SET fingerprint = excluded.fingerprint, traits_json = excluded.traits_json, observations = excluded.observations, updated_at = excluded.updated_at`,
        [identityId, handle, fingerprint, JSON.stringify(merged), observations, now],
      );
      this.store.appendEvent(identityId, null, "signature-observed", { traits: merged.length, observations });
    });
    return { identityId, handle, fingerprint, traits: merged, observations, updatedAt: now };
  }

  getIdentitySignature(token: string): IdentitySignature | null {
    this.assertOpen();
    return this.getStoredSignature(this.vault.identityIdFor(token));
  }

  /** Build an observation's traits from another session's memories + texts
   *  (e.g. a second account's vault, with consent) and rank stored
   *  signatures against it. Signal only — never a credential. */
  recognizeFromTraits(traits: IdentityTrait[]): RecognitionResult {
    this.assertOpen();
    const rows = this.store.query<Record<string, unknown>>(`SELECT * FROM identity_signatures`);
    const candidates = rows.map((r) => ({
      identityId: String(r.identity_id),
      handle: String(r.handle),
      traits: JSON.parse(String(r.traits_json)) as IdentityTrait[],
    }));
    const ranked = recognize(traits, candidates);
    return { intent: false, candidates: ranked, best: ranked[0] ?? null, isCredential: false };
  }

  recognizeFromText(text: string): RecognitionResult {
    this.assertOpen();
    const traits = extractStyleTraits([text]);
    const result = this.recognizeFromTraits(traits);
    return { ...result, intent: detectHeyItsMe(text) };
  }

  /** Explain a stability comparison between two trait sets (research helper). */
  explainStability(a: IdentityTrait[], b: IdentityTrait[]): ReturnType<typeof scoreStability> {
    return scoreStability(a, b);
  }

  // -- workflows --------------------------------------------------------------

  runWorkflow(token: string, def: WorkflowDefinition, input: unknown, opts?: { idempotencyKey?: string }): Promise<WorkflowResult> {
    this.assertOpen();
    const identityId = this.vault.identityIdFor(token);
    // Idempotency for workflows is keyed on definition hash + input.
    if (opts?.idempotencyKey) {
      const row = this.store.queryOne<{ result_json: string }>(
        `SELECT result_json FROM idempotency_keys WHERE key = ? AND identity_id = ? AND operation = ?`,
        [opts.idempotencyKey, identityId, `workflow:${def.name}:${definitionHash(def)}`],
      );
      if (row) return Promise.resolve(JSON.parse(row.result_json) as WorkflowResult);
    }
    return this.workflows.run(identityId, def, input).then((result) => {
      if (opts?.idempotencyKey) {
        this.store.run(
          `INSERT OR IGNORE INTO idempotency_keys (key, identity_id, operation, result_hash, result_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
          [
            opts.idempotencyKey,
            identityId,
            `workflow:${def.name}:${definitionHash(def)}`,
            sha256Hex(JSON.stringify(result)),
            JSON.stringify(result),
            new Date().toISOString(),
          ],
        );
      }
      return result;
    });
  }

  /** Resume a failed (or interrupted) execution from its first incomplete
   *  step. Completed steps are never re-run. Under concurrency, only one
   *  worker can claim the execution's next step — the others fail honestly
   *  with WorkflowError ("already running / already claimed"). */
  resumeWorkflow(token: string, executionId: string, def: WorkflowDefinition, input: unknown): Promise<WorkflowResult> {
    this.assertOpen();
    return this.workflows.resume(this.vault.identityIdFor(token), executionId, def, input);
  }

  getWorkflow(token: string, executionId: string): WorkflowExecution | null {
    this.assertOpen();
    return this.workflows.getExecution(this.vault.identityIdFor(token), executionId);
  }

  listWorkflows(token: string, opts?: { status?: WorkflowStatus; limit?: number }): WorkflowExecution[] {
    this.assertOpen();
    return this.workflows.listExecutions(this.vault.identityIdFor(token), opts);
  }

  recoverWorkflows(
    token: string,
    defs: Map<string, WorkflowDefinition>,
    inputs?: Map<string, unknown>,
  ): Promise<{ recovered: number; failed: number }> {
    this.assertOpen();
    return this.workflows.recover(this.vault.identityIdFor(token), defs, inputs ?? new Map());
  }

  // -- lifecycle ---------------------------------------------------------------

  private assertOpen(): void {
    if (this.closed) throw new Error("MemoryPackage is closed");
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.vault.lockAll();
    this.store.close();
  }
}
