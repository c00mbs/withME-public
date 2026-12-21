// Public entry point for memory-package v4.
export { MemoryPackage, type MemoryPackageOptions } from "./api";
export { Vault, DEFAULT_TOKEN_TTL_MINUTES, MIN_PASSPHRASE_LENGTH, passphraseStrength, METADATA_WARNING } from "./vault";
export { MemoryStore } from "./memory";
export { WorkflowEngine, definitionHash } from "./workflow";
export { scoreMemory, detectHeyItsMe, detectHeyItsMeDetailed } from "./recall";
export { MemorySyncServer, encryptSyncBatch, decryptSyncBatch, syncKeyFor } from "./sync";
export { SharingManager } from "./sharing";
export { StubBiometricProvider, factorRef } from "./biometric";
export {
  base64urlEncode,
  base64urlDecode,
  decodeCbor,
  parseCosePublicKey,
  parseAuthenticatorData,
  validateRpAndOrigins,
  verifyRegistration,
  verifyAssertion,
  verifyWebAuthnSignature,
  webAuthnUserHandle,
  WEBAUTHN_ALGORITHMS,
} from "./webauthn";
export { createKeywordVectorScorer, cosineSimilarity, toyEmbed } from "./vector";
export { LocalEmbeddingModel, localEmbed, createLocalEmbeddingScorer, LOCAL_EMBED_DIMS, LOCAL_EMBED_MODEL_ID } from "./embeddings";
export {
  TransformerEmbeddingModel,
  WordPieceTokenizer,
  meanPoolAndNormalize,
  createTransformerEmbeddingScorer,
  transformerStatus,
  transformerUnavailable,
  loadOnnxRuntime,
  TRANSFORMER_EMBED_DIMS,
  TRANSFORMER_MODEL_ID,
  TRANSFORMER_MAX_SEQ_LEN,
  DEFAULT_TRANSFORMER_MODEL_DIR,
  type TransformerLoadOptions,
  type TransformerLoadStatus,
  type OnnxSessionLike,
  type OnnxRuntimeLike,
} from "./transformer";
export { CrossVaultSharing, type CrossVaultShareInput, type CrossVaultShareCreated } from "./cross-vault";
export { calibrateRecognition, generatePersonas, demoSeedCase, seededRandom } from "./calibration";
export { migrateVault, getSchemaVersion, applyMigrations } from "./migrate";
export {
  extractTraitsFromMemories,
  extractStyleTraits,
  fingerprintTraits,
  recognize,
  scoreStability,
  RECOGNITION_THRESHOLD,
  RECOGNITION_MIN_KINDS,
  RECOGNITION_SCORING_KINDS,
  recognitionWeight,
} from "./identity";
export { argon2Available, availableKdfs, resolveKdf, deriveKekWithParams, parseKekParams } from "./crypto";
export { createHttpAdapter, type HttpAdapterOptions } from "./http";
export { Store, SCHEMA_VERSION } from "./store";
export * from "./types";
export * from "./crypto";
