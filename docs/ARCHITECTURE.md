# Architecture — withME

```
┌──────────────────────────────────────────────────────────────┐
│ Integrators: any AI bot / assistant                          │
│   TypeScript API (in-process)  ·  HTTP/JSON (localhost)      │
└───────────────────────┬──────────────────────────────────────┘
                        ▼
┌──────────────────────────────────────────────────────────────┐
│ MemoryPackage facade (src/api.ts)                            │
│   identity · memory · recall · export/import · workflows     │
│   idempotency · kdf · biometric · sharing · devices · sync    │
│   identity signature · vector scorer (opt-in) · transformer  │
│   instant revocation channel (v4) · recallAsync              │
└──────┬───────────────┬───────────────┬───────────────────────┘
       ▼               ▼               ▼
┌────────────┐  ┌─────────────┐  ┌──────────────────┐
│ Vault      │  │ MemoryStore │  │ WorkflowEngine   │
│ (vault.ts) │  │ (memory.ts) │  │ (workflow.ts)    │
│ identities │  │ versions,   │  │ durable steps,   │
│ unlock/    │  │ supersede,  │  │ retries, resume  │
│ tokens     │  │ forget      │  │ recovery         │
└──────┬─────┘  └──────┬──────┘  └────────┬─────────┘
       └───────────────┴──────────────────┘
                        ▼
┌──────────────────────────────────────────────────────────────┐
│ Store (src/store.ts) — SQLite, node:sqlite, WAL              │
│ identities · memories (+scope) · memory_events (append-only) │
│ idempotency_keys · workflow_executions/steps/events           │
│ devices · shares · biometric_factors · identity_signatures   │
│ schema_migrations · sync_meta · user_version = 4             │
│ cross_vault_revocation_notices (v4)                          │
│ Every write inside BEGIN IMMEDIATE / COMMIT, with bounded    │
│ retry on SQLITE_BUSY (multi-writer concurrency).             │
└──────────────────────────────────────────────────────────────┘
                        ▼
┌──────────────────────────────────────────────────────────────┐
│ Crypto (src/crypto.ts) — AES-256-GCM + Argon2id (default)    │
│ Per-identity DEK, wrapped by KEK. Fresh IV per value.        │
│ Argon2id (native package, hard dependency since v3, PBKDF2      │
│ fallback recorded honestly in kek_params).                   │
└──────────────────────────────────────────────────────────────┘
```

## Module map (v4 additions)

| Module | Responsibility |
|---|---|
| `src/transformer.ts` | `TransformerEmbeddingModel` — real pretrained MiniLM-L6-v2 via ONNX (optional peer `onnxruntime-node` + downloaded model files); `WordPieceTokenizer`; mean-pool + L2 normalise; `createTransformerEmbeddingScorer()` → `AsyncVectorScorer`; `transformerStatus()` / `tryLoad()` for honest unavailability. |
| `src/sync.ts` (v4) | `MemorySyncServer` gains the durable revocation channel: `sync_revocations` table, `publishRevocation()` / `storedRevocations()` / `revocationFor()`, POST/GET `/sync/revocations`; `/sync/pull` also returns channel state. |
| `src/cross-vault.ts` (v4) | Revocation notices are stored at revoke time (`cross_vault_revocation_notices`); `peekShareId()` reads a share id from a sealed envelope without accepting; `purgeRevokedReceivedShares()` deletes mirrors of revoked received shares. |
| `src/api.ts` (v4) | `useTransformerEmbeddings()` / `tryUseTransformerEmbeddings()` / `recallAsync()`; `publishCrossVaultRevocation()` / `republishCrossVaultRevocation()` / `checkRevocations()` / `acceptCrossVaultShareViaSync()` / `isShareRevokedOnServer()`; `syncPull()` checks the channel first. |
| `scripts/download-minilm.mjs` | Fetches MiniLM ONNX weights + vocab + config from Hugging Face into `models/all-MiniLM-L6-v2/` (git-ignored, not shipped); verifies hidden_size 384. |

## Module map (v3 additions)

| Module | Responsibility |
|---|---|
| `src/embeddings.ts` | `LocalEmbeddingModel` — 384-dim deterministic local embedding (lexicon-augmented random projection); `createLocalEmbeddingScorer()`; `tokenize()`. Model-shaped so a transformer can replace it. |
| `src/cross-vault.ts` | `CrossVaultSharing` — encrypted share envelopes, accept, signed revocation notices, per-memory revoke-on-forget. |
| `src/calibration.ts` | `calibrateRecognition()` / `generatePersonas()` / `demoSeedCase()` — seeded synthetic personas, ROC table, recommended threshold, per-kind separation contributions. |
| `src/sync.ts` (v3) | `MemorySyncServer` now SQLite-backed when `dbPath` is given; `:memory:` otherwise. Re-registration never un-revokes. |

## Module map

| Module | Responsibility | Depends on |
|---|---|---|
| `src/types.ts` | Types, error taxonomy, canonical JSON, v2 types (shares, devices, traits, sync) | — |
| `src/crypto.ts` | AES-GCM, Argon2id (default), PBKDF2 (recorded fallback), hashing, safe compare | `types` |
| `src/store.ts` | SQLite schema v4, migrations, transactions + busy retry, audit log | `types` |
| `src/migrate.ts` | `migrateVault()`, backup, downgrade guard, rollback | `store`, `types` |
| `src/vault.ts` | Identities, unlock tokens, sessions, KDF migration, WebAuthn enrollment + hey-it's-me approval | `crypto`, `store`, `types` |
| `src/memory.ts` | CRUD, versioning, forget, scopes, vector-aware recall | `crypto`, `store`, `vault`, `recall` |
| `src/recall.ts` | Deterministic scoring, `detectHeyItsMe` (+detailed) | `types`, `identity` |
| `src/vector.ts` | Opt-in vector scorer, cosine, toy embedder (tests) | `types` |
| `src/identity.ts` | Identity traits, fingerprint, stability, recognition | `types`, `crypto` |
| `src/sharing.ts` | Consent records, mirrors, revoke | `store`, `vault`, `memory` |
| `src/sync.ts` | Sync envelopes, reference server (opaque storage) | `crypto`, `types` |
| `src/biometric.ts` | Legacy provider interface + factor refs (additional factor only) | `crypto`, `types` |
| `src/webauthn.ts` | WebAuthn/passkey verification: CBOR, COSE keys, assertion/attestation checks for biometric approval | `crypto`, `types` |
| `src/workflow.ts` | Durable execution, retries, recovery | `crypto`, `store`, `types` |
| `src/api.ts` | Facade: everything above | all of the above |
| `src/http.ts` | HTTP/JSON adapter over the facade (+ `/v2/recognize`, `/v2/share`) | `api`, `types` |
| `src/index.ts` | Public exports | all |
| `src/cli.ts` | `serve` / `seed` / `migrate` commands | `api`, `http`, `examples`, `migrate` |

## Invariants, enforced where

- **Identity isolation:** SQL `WHERE identity_id = ?` on every query
  (`store.ts` call sites) + token-derived identity in `api.ts` + tests
  (`test/api.test.ts`, `test/integration.test.ts`).
- **No silent overwrite:** `remember()` supersedes in one transaction
  (`memory.ts`).
- **No half-done steps:** `Store.transaction()` wraps every multi-write
  operation; workflow step completion is one transaction (`workflow.ts`).
- **No plaintext on disk:** values are encrypted before `INSERT`
  (`memory.ts: encryptValue`); tests assert the vault file contains no
  plaintext value.
- **Deterministic recall:** pure `scoreMemory()`; sorting is total
  (score, updatedAt, key). Vector scoring is additive and opt-in only.
- **No sharing without consent:** `SharingManager.share()` rejects
  `consent !== true` before writing anything; revoke deletes the mirror.
- **Biometric never unlocks alone:** `unlockWithBiometric()` always throws;
  the passphrase still derives the KEK in the combined path.
- **Sync server is blind:** it stores envelopes keyed by handle and never
  decrypts; tests assert stored bytes contain no plaintext.
- **Recognition is not a credential:** `recognize*()` returns a signal with
  `isCredential: false`; unlock paths never consult it.
- **Migration safety:** v1 → v4 runs in one transaction after a file backup;
  `user_version` only advances on commit; newer vaults are refused.
- **Instant revocation:** a published revocation is durable on the server
  (channel sequence, first publication wins, conflicting notices rejected);
  every `syncPull()` checks the channel first and purges revoked mirrors, so
  a stale envelope can never resurrect a revoked share.

## Data flow: remember

```
caller → MemoryPackage.remember(token, input, {idempotencyKey?})
  → checkIdempotency (same key+input → stored result)
  → Vault.dekFor(token)            // AuthError if token invalid/expired
  → validate type/key/confidence/source
  → Store.transaction:
      SELECT current version (identity-scoped)
      if identical → return current (no-op)
      else: UPDATE old SET is_current=0, superseded_by=new
            INSERT new version (value encrypted with DEK)
            appendEvent superseded + created
  → storeIdempotency (key, inputHash, result)
  → return MemoryRecord (decrypted)
```

## Data flow: unlock ("hey it's me")

```
"hey it's me" → detectHeyItsMe() → prompt handle + passphrase
  → Vault.unlock: SELECT identity by handle
  → deriveKek(passphrase, salt) → unwrapDek (GCM verify)
  → on success: session in memory, HMAC token issued (15 min)
  → on failure: AuthError("Invalid credentials") — same as unknown handle
```

## The transformer embedder (v4 — done, was the swap guide above)

The swap guide from v3 is now implemented in `src/transformer.ts` (see
`docs/TRANSFORMER_EMBEDDINGS.md` for the full account). One difference from
the v3 sketch: ONNX inference is async, so the transformer scorer is an
`AsyncVectorScorer` with `scoreAsync()`, consumed by `recallAsync()` — the
sync `VectorScorer` interface is untouched, and the local model remains the
zero-dependency default. The runtime (`onnxruntime-node`) is an optional
peer dependency and the model files are downloaded, never bundled.

## Why these defaults

- **Argon2id (default since v3):** memory-hard modern KDF; `argon2` is a
  hard dependency. The sync API derives through a child-process bridge
  because the native module exposes no sync hash API. If the module cannot
  load, creation falls back to PBKDF2 and records the fallback — never
  silent. (Historical: v1/v2 defaulted to PBKDF2 for zero native deps;
  v2 made Argon2id opt-in.)
- **Sync key from a pairing secret, not the DEK:** DEKs are random per vault
  file, so a DEK-derived key could never decrypt on a second device. The
  pairing secret is shared out-of-band between the user's own devices and
  never reaches the server.
- **SQLite over a server DB:** one file, transactional, durable, no server to
  run — the right default for a local-first v1. The `Store` is the only module
  that knows about SQLite, so a Postgres adapter is a contained v2 change.
- **Vector recall as an additive scorer, not a replacement:** deterministic
  recall stays the default and is proven unchanged when the scorer is off.
  The package ships no embedding model; callers supply `embed(text)`.
