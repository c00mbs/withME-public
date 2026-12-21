// Shared types and error taxonomy for memory-package v1.
// Every error carries a stable `code` (see SPEC.md §7). No error ever
// includes a memory value, a passphrase, or key material.

export type MemoryType = "fact" | "preference" | "commitment" | "correction";
export const MEMORY_TYPES: readonly MemoryType[] = [
  "fact",
  "preference",
  "commitment",
  "correction",
];

export type WorkflowStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed"
  | "cancelled";
export type StepStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed"
  | "skipped";

export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

export interface Identity {
  id: string;
  displayName: string;
  handle: string;
  createdAt: string;
  updatedAt: string;
  /** Advisory warnings returned at creation (e.g. the plaintext-metadata
   *  warning). Optional: identities read back from storage do not carry it. */
  warnings?: string[];
  /** Coarse passphrase strength label at creation ("weak".."excellent"). */
  passphraseStrength?: "weak" | "fair" | "strong" | "excellent";
}

export interface IdentitySummary {
  id: string;
  displayName: string;
  handle: string;
  createdAt: string;
  memoryCount: number;
}

export type KdfKind = "pbkdf2-sha256" | "argon2id";
export interface KekParams {
  kdf: KdfKind;
  iterations?: number;
  /** Argon2id memory cost in KiB. */
  memoryCost?: number;
  /** Argon2id time cost. */
  timeCost?: number;
  /** Argon2id parallelism. */
  parallelism?: number;
}
export interface CreateIdentityInput {
  displayName: string;
  handle: string;
  passphrase: string;
  /** Requested KDF. Default in v3 is "argon2id" (hard native dependency);
   *  pass "pbkdf2-sha256" explicitly for the legacy KDF. If the native
   *  argon2 module cannot load, creation falls back to PBKDF2 and the
   *  fallback is recorded (stored kek_params + a `kdf-fallback` audit
   *  event) — never silent. */
  kdf?: KdfKind;
}

export interface UnlockInput {
  handle: string;
  passphrase: string;
}

export interface UnlockToken {
  token: string;
  identityId: string;
  handle: string;
  issuedAt: string;
  expiresAt: string;
}

export interface MemoryRecord {
  id: string;
  identityId: string;
  type: MemoryType;
  key: string;
  value: JsonValue;
  confidence: number;
  source: string;
  version: number;
  supersededBy: string | null;
  isCurrent: boolean;
  /** Per-project / per-bot scope, e.g. "echo", "ccp", "portfolio". Null = unscoped (portable). */
  scope?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface RememberInput {
  type: MemoryType;
  key: string;
  value: JsonValue;
  confidence?: number;
  source: string;
  /** Optional per-project / per-bot scope. Must match /^[a-z0-9][a-z0-9._-]{0,63}$/ when present. */
  scope?: string | null;
  detail?: Record<string, JsonValue>;
}

export interface CorrectInput {
  type: MemoryType;
  key: string;
  value: JsonValue;
  reason: string;
  confidence?: number;
}

export interface RecallQuery {
  type?: MemoryType;
  key?: string;
  text?: string;
  limit?: number;
  /** Restrict results to one scope (e.g. "echo"). Omit = all scopes. */
  scope?: string | null;
  /** Opt-in vector recall: only used when a VectorScorer is registered. */
  useVector?: boolean;
  /** Optional query embedding for a registered VectorScorer. */
  vector?: number[];
}

export interface RecallResult {
  memory: MemoryRecord;
  score: number;
  matchedOn: Array<"key" | "type" | "text" | "vector">;
  /** Present only when a VectorScorer contributed (opt-in). Deterministic score is unchanged when absent. */
  vectorScore?: number;
}

export interface MemoryEvent {
  seq: number;
  id: string;
  identityId: string;
  memoryId: string | null;
  kind: string;
  detail: Record<string, JsonValue>;
  createdAt: string;
}

export interface WorkflowStepDef {
  name: string;
  maxAttempts?: number;
  run: (ctx: WorkflowContext) => unknown | Promise<unknown>;
}

export interface WorkflowDefinition {
  name: string;
  version: number;
  steps: WorkflowStepDef[];
}

export interface WorkflowContext {
  executionId: string;
  identityId: string;
  input: unknown;
  stepResults: Map<string, unknown>;
  log: (message: string) => void;
}

export interface WorkflowStepState {
  id: string;
  executionId: string;
  name: string;
  seq: number;
  status: StepStatus;
  attempts: number;
  maxAttempts: number;
  lastError: string | null;
  result: JsonValue | null;
  createdAt: string;
  updatedAt: string;
}

export interface WorkflowExecution {
  id: string;
  identityId: string;
  workflowName: string;
  definitionHash: string;
  definitionVersion: number;
  status: WorkflowStatus;
  input: JsonValue | null;
  output: JsonValue | null;
  error: string | null;
  steps: WorkflowStepState[];
  createdAt: string;
  updatedAt: string;
}

export interface WorkflowResult {
  executionId: string;
  status: WorkflowStatus;
  output: unknown;
  steps: Array<{ name: string; status: StepStatus; attempts: number }>;
}

export type ConflictPolicy = "supersede" | "keep-existing" | "error";

export interface ExportFile {
  format: "memory-package-export";
  version: 1 | 2;
  exportedAt: string;
  identity: { id: string; displayName: string; handle: string };
  payload: string; // base64url: salt(16) || iv(12) || ciphertext(AES-256-GCM)
}

export interface ImportResult {
  imported: number;
  superseded: number;
  keptExisting: number;
  skipped: number;
  /** WebAuthn credential public keys restored from the export (v4.5+ exports
   *  carry them inside the encrypted payload; older exports report 0). */
  webauthnCredentialsImported: number;
}

export type ErrorCode =
  | "ValidationError"
  | "AuthError"
  | "NotFoundError"
  | "ConflictError"
  | "LockedError"
  | "WorkflowError"
  | "StorageError";

export class MemoryPackageError extends Error {
  readonly code: ErrorCode;
  constructor(code: ErrorCode, message: string) {
    super(message);
    this.name = code;
    this.code = code;
  }
}

export function validation(message: string): MemoryPackageError {
  return new MemoryPackageError("ValidationError", message);
}
export function auth(message = "Invalid credentials"): MemoryPackageError {
  return new MemoryPackageError("AuthError", message);
}
export function notFound(message: string): MemoryPackageError {
  return new MemoryPackageError("NotFoundError", message);
}
export function conflict(message: string): MemoryPackageError {
  return new MemoryPackageError("ConflictError", message);
}
export function locked(message = "Vault is locked — unlock first"): MemoryPackageError {
  return new MemoryPackageError("LockedError", message);
}
export function workflowError(message: string): MemoryPackageError {
  return new MemoryPackageError("WorkflowError", message);
}
export function storage(message: string): MemoryPackageError {
  return new MemoryPackageError("StorageError", message);
}

// ---------------------------------------------------------------------------
// v3 types: cross-vault sharing, calibration
// ---------------------------------------------------------------------------

export interface CrossVaultShareRecord {
  id: string;
  ownerIdentityId: string;
  ownerHandle: string;
  memoryId: string;
  memoryType: MemoryType;
  memoryKey: string;
  granteeHandle: string;
  granteeVaultHint: string;
  consentAt: string;
  consentDetail: string;
  revokedAt: string | null;
  createdAt: string;
}

export interface ReceivedShareRecord {
  id: string;
  shareId: string;
  ownerHandle: string;
  memoryType: MemoryType;
  memoryKey: string;
  granteeIdentityId: string;
  consentAt: string;
  revokedAt: string | null;
  createdAt: string;
}

/** A signed cross-vault revocation notice. HMAC-SHA256 over
 *  `${shareId}:${revokedAt}`, keyed by SHA-256(share secret). The grantee
 *  verifies it against the secret hash stored at accept time. */
export interface RevocationNotice {
  format: "memory-package-cross-vault-revocation";
  version: 3;
  shareId: string;
  ownerHandle: string;
  revokedAt: string;
  hmac: string;
}

export interface CalibrationThresholdRow {
  threshold: number;
  falsePositiveRate: number;
  falseNegativeRate: number;
  truePositiveRate: number;
  trueNegativeRate: number;
}

export interface CalibrationKindContribution {
  kind: TraitKind;
  sameUserMeanWithKind: number;
  sameUserMeanWithoutKind: number;
  /** Separation (same-user mean − cross-user mean) with the kind present. */
  separationWithKind: number;
  /** Separation with the kind removed. */
  separationWithoutKind: number;
  /** Drop in SEPARATION when the kind is removed — the kind's signal.
   *  Separation (not same-user mean alone) is the right measure: traits
   *  are redundant, so removing one kind barely moves the same-user mean,
   *  but the kinds that distinguish people move the gap. */
  contribution: number;
}

export interface CalibrationReport {
  version: 3;
  generatedAt: string;
  personas: number;
  sessionsPerPersona: number;
  sameUserPairs: number;
  crossUserPairs: number;
  sameUserMean: number;
  sameUserMin: number;
  crossUserMean: number;
  crossUserMax: number;
  /** The gap between the worst same-user pair and the best cross-user pair. */
  separationGap: number;
  thresholds: CalibrationThresholdRow[];
  atDefaultThreshold: CalibrationThresholdRow;
  recommendedThreshold: number;
  recommendedThresholdReason: string;
  perKindContribution: CalibrationKindContribution[];
  /** Alex's three-account case, run as the primary seed case. */
  demoCase: {
    accounts: string[];
    pairwiseScores: Array<{ a: string; b: string; score: number; recognised: boolean }>;
    controlScore: number;
    controlRecognised: boolean;
  };
  notes: string[];
}

// ---------------------------------------------------------------------------
// v2 types: sharing, devices, sync, biometric, identity signature
// ---------------------------------------------------------------------------

export interface ShareRecord {
  id: string;
  ownerIdentityId: string;
  ownerHandle: string;
  memoryId: string;
  memoryType: MemoryType;
  memoryKey: string;
  granteeIdentityId: string;
  granteeHandle: string;
  consentAt: string;
  consentDetail: string;
  revokedAt: string | null;
  createdAt: string;
}

export interface ShareInput {
  type: MemoryType;
  key: string;
  granteeHandle: string;
  /** Explicit consent is mandatory. Omitting it or passing false rejects the share. */
  consent: true;
  consentDetail?: string;
}

export interface DeviceRecord {
  id: string;
  identityId: string;
  deviceName: string;
  registeredAt: string;
  lastSeenAt: string | null;
  revokedAt: string | null;
}

/** A biometric factor. The package NEVER stores a biometric template — only a
 *  provider reference and an opaque, non-reversible factor id. Verification is
 *  delegated to the provider at unlock time. */
export interface BiometricFactor {
  id: string;
  identityId: string;
  providerId: string;
  factorRef: string;
  enrolledAt: string;
  revokedAt: string | null;
}

export interface BiometricProvider {
  providerId: string;
  /** Verify the live biometric sample. Must be implemented by the host platform;
   *  the package only consumes the boolean. No template ever enters this package. */
  verify: () => boolean | Promise<boolean>;
}

// ---------------------------------------------------------------------------
// WebAuthn / passkey biometric approval (the "hey it's me" second factor).
// The enrolled device holds the private key and performs the biometric /
// device-PIN user-verification check; withME stores only the credential
// PUBLIC key. No biometric template, sample, or private key is ever stored.
// ---------------------------------------------------------------------------

export interface WebAuthnCredentialRecord {
  id: string;
  identityId: string;
  /** base64url credential id assigned by the authenticator. */
  credentialId: string;
  /** SPKI DER public key, base64url. Public material only. */
  publicKey: string;
  /** COSE algorithm: -7 ES256, -35 ES384, -36 ES512, -257 RS256, -8 EdDSA. */
  algorithm: number;
  rpId: string;
  /** Opaque hashed user handle given to the authenticator at enrollment. */
  userHandle: string;
  transports: string[];
  signCount: number;
  backupEligible: boolean;
  backupState: boolean;
  enrolledAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
}

export interface WebAuthnRegistrationBeginInput {
  rpId: string;
  rpName: string;
  expectedOrigins: string[];
  userName?: string;
  userDisplayName?: string;
  timeoutMs?: number;
  authenticatorAttachment?: "platform" | "cross-platform";
}

export interface WebAuthnRegistrationBeginResult {
  registrationId: string;
  expiresAt: string;
  /** JSON-serialisable PublicKeyCredentialCreationOptions (base64url fields);
   *  the host converts challenge/user.id/excludeCredentials ids to buffers
   *  before calling navigator.credentials.create(). */
  publicKey: {
    challenge: string;
    rp: { id: string; name: string };
    user: { id: string; name: string; displayName: string };
    pubKeyCredParams: Array<{ type: "public-key"; alg: number }>;
    timeout: number;
    attestation: "none";
    authenticatorSelection: {
      userVerification: "required";
      residentKey: "preferred";
      requireResidentKey: false;
      authenticatorAttachment?: "platform" | "cross-platform";
    };
    excludeCredentials: Array<{ type: "public-key"; id: string; transports?: string[] }>;
  };
}

export interface WebAuthnRegistrationCredentialInput {
  id?: string;
  rawId?: string;
  type: "public-key";
  response: {
    clientDataJSON: string;
    attestationObject: string;
    transports?: string[];
  };
  authenticatorAttachment?: string;
}

export interface WebAuthnAssertionInput {
  id?: string;
  rawId?: string;
  type: "public-key";
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle?: string | null;
  };
  authenticatorAttachment?: string;
}

export interface HeyItsMeBeginInput {
  handle: string;
  passphrase: string;
  rpId: string;
  expectedOrigins: string[];
  timeoutMs?: number;
  /** Human-readable context the host MUST show on the enrolled device
   *  before asking for biometric approval (e.g. "New account sign-in").
   *  Bound to this single approval; never stored. */
  context?: string;
}

export interface HeyItsMeBeginResult {
  approvalId: string;
  expiresAt: string;
  context: string | null;
  /** JSON-serialisable PublicKeyCredentialRequestOptions (base64url fields). */
  publicKey: {
    challenge: string;
    rpId: string;
    timeout: number;
    userVerification: "required";
    allowCredentials: Array<{ type: "public-key"; id: string; transports?: string[] }>;
  };
}

export type TraitKind = "fact" | "preference" | "goal" | "style" | "project";
export interface IdentityTrait {
  kind: TraitKind;
  /** Namespaced key, e.g. "education.school" or "style.greeting". */
  key: string;
  /** SHA-256 of the canonical, normalised trait value. The plaintext value is
   *  NEVER stored in a signature — only this hash, so a signature cannot leak
   *  what it recognised. */
  valueHash: string;
  weight: number;
}

export interface IdentitySignature {
  identityId: string;
  handle: string;
  fingerprint: string;
  traits: IdentityTrait[];
  observations: number;
  updatedAt: string;
}

export interface RecognitionCandidate {
  handle: string;
  identityId: string;
  score: number;
  matchedTraits: string[];
  explanation: string[];
}

export interface RecognitionResult {
  intent: boolean;
  candidates: RecognitionCandidate[];
  best: RecognitionCandidate | null;
  /** Recognition is a SIGNAL only. It never unlocks anything. */
  isCredential: false;
}

export interface VectorScorer {
  id: string;
  score: (memory: MemoryRecord, query: RecallQuery) => number;
}

/** Async vector scorer (v4). Transformer inference is async (ONNX session
 *  run), so a transformer scorer cannot implement the synchronous
 *  `VectorScorer.score`. The contract is otherwise identical: same 384-dim
 *  space, same cosine similarity, same 0–30 mapping, fires only on positive
 *  similarity. `recallAsync()` consumes this; sync `recall()` is unchanged
 *  and still takes a synchronous `VectorScorer` (the local model). */
export interface AsyncVectorScorer {
  id: string;
  scoreAsync: (memory: MemoryRecord, query: RecallQuery) => Promise<number>;
}

export function isAsyncVectorScorer(s: unknown): s is AsyncVectorScorer {
  return (
    typeof s === "object" &&
    s !== null &&
    typeof (s as AsyncVectorScorer).id === "string" &&
    typeof (s as AsyncVectorScorer).scoreAsync === "function"
  );
}

// ---------------------------------------------------------------------------
// v4 types: instant revocation channel (sync server)
// ---------------------------------------------------------------------------

/** One revocation published to the sync server's revocation channel (v4).
 *  The notice is the same signed v3 notice (HMAC over shareId + revokedAt,
 *  keyed by SHA-256(share secret)); the channel only changes HOW it is
 *  delivered — durably stored on the server, pollable by any grantee —
 *  instead of relying on the owner delivering it out-of-band. The server
 *  stores the notice as opaque JSON; it never sees the share secret or the
 *  shared value. `seq` is the server's monotonic channel sequence, used as
 *  the grantee's poll cursor. */
export interface ChannelRevocationRecord {
  shareId: string;
  ownerHandle: string;
  revokedAt: string;
  hmac: string;
  notice: RevocationNotice;
  seq: number;
  createdAt: string;
}

export interface SyncEnvelope {
  format: "memory-package-sync";
  version: 2;
  identityId: string;
  /** Stable sync identity: the handle. Identity UUIDs are random per vault
   *  file, so the server indexes envelopes by handle, not by UUID. */
  identityHandle: string;
  deviceId: string;
  seq: number;
  /** base64url: iv(12) || ciphertext(AES-256-GCM). Server never sees plaintext. */
  payload: string;
  createdAt: string;
}

/** Canonical JSON: sorted keys, no whitespace. Used for hashing and equality. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
