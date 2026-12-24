# Memory Package — Full Package v4 Specification

**Package:** `@c00mbs/withme` · **Version:** 4.6.0 · **Status:** complete
**Base:** v3.0.0, preserved in full. Every v1 invariant still holds and is still tested (40 v1 tests, all passing in v4).
**Author context:** Built for Alex Mercer (first seed test user), Founder of Northstar (Your Career Record is a product within Northstar; Northstar name retired).
**Scope decision (2026-11-16):** v1 is **for ALL from the start** — all users, all AI bots
and assistants of all kinds. Alex is the first seed test user, **not** the only
supported user. Single-user behaviour is a special case of multi-user behaviour
(one identity in the vault), never a separate code path.

---

## 1. Purpose

A user-owned, portable memory layer that any AI bot or assistant can plug into, so a
person can walk up to a brand-new account, say **“hey it’s me”**, unlock their vault,
and be remembered — without the assistant, the platform, or the account owning the
memory.

The problem it solves, in the founder’s words: today, a new account is a new stranger.
Memory is trapped inside one assistant, one app, one account. This package makes memory
**portable, durable, verifiable, and owned by the person it is about**.

### 1.1 What “hey it’s me” means

* “Hey it’s me” is an **intent signal**, never a credential. It tells the assistant the
  person wants to be recognised. It does **not** by itself unlock anything.
* Unlock requires a **vault identity + passphrase** (v1). The passphrase derives the
  key-encryption key; without it, vault contents are opaque ciphertext.
* After unlock, the assistant receives a **short-lived, identity-scoped unlock token**
  (HMAC, 15-minute default, revocable). The token proves “this session may read/write
  this identity’s memories” and nothing else. It cannot be used for another identity.
* A wrong passphrase fails identically to a missing identity (timing-safe compare,
  no oracle). Locking discards keys from memory immediately.

### 1.2 Design stance

Foundational, engineering-grade, no toy code. Every claim in this spec is either
implemented in `src/`, proven by a test in `test/`, or explicitly listed as
deferred in §17. There are no placeholders, no `TODO: implement`, no mocked
persistence in production code paths. If a behaviour cannot be proven, it is
not claimed.

---

## 2. Scope

### 2.1 In scope (v1)

| # | Capability | Where |
|---|---|---|
| 1 | Multi-identity vault: create, unlock, lock, list identities | `src/vault.ts` |
| 2 | Encrypted-at-rest memory store (SQLite, AES-256-GCM) | `src/crypto.ts`, `src/store.ts` |
| 3 | Memory CRUD with versioning and correction (supersede, never silent overwrite) | `src/memory.ts` |
| 4 | Deterministic recall with scoring, explainable ranking | `src/recall.ts` |
| 5 | Durable, recoverable workflow execution (durability-inspired invariants) | `src/workflow.ts` |
| 6 | Clean TypeScript API + HTTP/JSON adapter for any bot/assistant | `src/api.ts`, `src/http.ts` |
| 7 | Export / import for portability across accounts, bots, and machines | `src/api.ts` (`exportIdentity`, `importIdentity`) |
| 8 | Forget (hard delete + tombstone audit event) | `src/memory.ts` |
| 9 | Append-only audit event log for every mutation | `src/store.ts`, `src/memory.ts`, `src/workflow.ts` |
| 10 | Unit + integration tests proving every invariant, run in CI-able `npm test` | `test/` |

### 2.2 Non-goals (v1 — explicitly out)

* **Biometric or face/voice recognition as a credential.** Identity is passphrase-based.
  v2 adds biometric as an *additional* factor only (SPEC §13.5) — it can never
  unlock alone, and no template is ever stored.
* **Cloud sync / hosted service.** v1 is local-first. v2 adds an end-to-end
  encrypted sync adapter + reference server (SPEC §13.3); the server is dumb
  storage and never sees plaintext.
* **Semantic/vector search as the default.** Recall is deterministic. v2 adds
  vector recall as an opt-in pluggable scorer (SPEC §13.2); the default is
  unchanged v1 recall.
* **Multi-device live replication.** One vault file per device; export/import
  moves it. v2 adds sync (§13.3) and multi-writer concurrency (§13.6).
* **Sharing memories between users without consent.** v2 adds per-memory,
  consent-gated, revocable sharing (§13.4). No sharing without consent, ever.
* **AI-generated memory extraction.** v1 stores what a caller explicitly remembers.
  Extraction from free text is a caller concern, not this package’s.
* **Password recovery.** There is no backdoor. Losing the passphrase loses the vault.
  This is documented, warned at creation, and tested (§10.4).

### 2.3 Users of this package

* **End users** (people): own one identity each; many identities may live in one vault
  file (e.g. a household device, a test rig). Each identity is cryptographically and
  logically isolated.
* **Integrators** (bot/assistant developers): call the TypeScript API in-process, or
  the HTTP adapter over localhost. Both surfaces expose the same operations with the
  same validation, invariants, and errors.
* **Operators**: run the HTTP adapter as a sidecar; configure via environment only.

---

## 3. Data model

### 3.1 Tables (SQLite, `node:sqlite`, WAL mode)

```sql
-- One row per person. Public metadata only; nothing sensitive in cleartext.
identities(
  id            TEXT PRIMARY KEY,          -- uuid v4
  display_name  TEXT NOT NULL,             -- e.g. "Alex Mercer"
  handle        TEXT NOT NULL UNIQUE,      -- e.g. "alex" (lookup key)
  salt          BLOB NOT NULL,             -- 16 bytes, per-identity, KEK derivation
  wrapped_dek   BLOB NOT NULL,             -- DEK encrypted with KEK (AES-256-GCM)
  kek_params    TEXT NOT NULL,             -- JSON: {kdf:"pbkdf2-sha256", iterations:210000}
  created_at    TEXT NOT NULL,             -- ISO-8601 UTC
  updated_at    TEXT NOT NULL
);

-- One row per memory version. value is ALWAYS ciphertext (AES-256-GCM, per-memory IV).
memories(
  id            TEXT PRIMARY KEY,          -- uuid v4, stable across versions
  identity_id   TEXT NOT NULL REFERENCES identities(id),
  type          TEXT NOT NULL,             -- fact | preference | commitment | correction
  key           TEXT NOT NULL,             -- namespaced key, e.g. "person.name"
  value_enc     BLOB NOT NULL,             -- ciphertext of the JSON value
  value_iv      BLOB NOT NULL,             -- 12-byte GCM IV, unique per version
  confidence    REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
  source        TEXT NOT NULL,             -- e.g. "user-stated", "imported"
  version       INTEGER NOT NULL,          -- 1, 2, 3… per memory id
  superseded_by TEXT,                      -- id of the memory version that replaced this one
  is_current    INTEGER NOT NULL DEFAULT 1,-- 1 = current version, 0 = superseded
  scope         TEXT,                      -- v2: per-project/bot scope, NULL = unscoped
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  UNIQUE (identity_id, type, key, version)
);
CREATE INDEX idx_memories_identity_current ON memories(identity_id, is_current);
CREATE INDEX idx_memories_identity_key    ON memories(identity_id, type, key);

-- Append-only audit. Never updated, never deleted except by whole-vault forget
-- (which writes a tombstone first, then deletes — see §7.3).
memory_events(
  seq           INTEGER PRIMARY KEY AUTOINCREMENT,
  id            TEXT NOT NULL,             -- uuid v4, event id
  identity_id   TEXT NOT NULL,
  memory_id     TEXT,                      -- NULL for identity-level events
  kind          TEXT NOT NULL,             -- created | updated | superseded | forgotten | exported | imported | unlocked | locked
  detail        TEXT NOT NULL DEFAULT '{}',-- JSON, no plaintext values
  created_at    TEXT NOT NULL
);
CREATE INDEX idx_events_identity ON memory_events(identity_id, seq);

-- Idempotency: exactly-once effects for retried operations.
idempotency_keys(
  key           TEXT PRIMARY KEY,          -- caller-supplied, scoped per identity
  identity_id   TEXT NOT NULL,
  operation     TEXT NOT NULL,
  result_hash   TEXT NOT NULL,             -- SHA-256 of the canonical result JSON
  result_json   TEXT NOT NULL,             -- the exact result returned the first time
  created_at    TEXT NOT NULL
);

-- Durable workflow execution (see §8).
workflow_executions(
  id            TEXT PRIMARY KEY,          -- uuid v4, immutable
  identity_id   TEXT NOT NULL,
  workflow_name TEXT NOT NULL,
  definition_hash TEXT NOT NULL,           -- SHA-256 of the canonical workflow definition
  status        TEXT NOT NULL,             -- pending | running | completed | failed | cancelled
  input_json    TEXT NOT NULL,
  output_json   TEXT,
  error_json    TEXT,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);
workflow_steps(
  id            TEXT PRIMARY KEY,
  execution_id  TEXT NOT NULL REFERENCES workflow_executions(id),
  name          TEXT NOT NULL,
  seq           INTEGER NOT NULL,
  status        TEXT NOT NULL,             -- pending | running | completed | failed | skipped
  attempts      INTEGER NOT NULL DEFAULT 0,
  max_attempts  INTEGER NOT NULL,
  last_error    TEXT,
  result_json   TEXT,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  UNIQUE (execution_id, seq)
);
workflow_events(
  seq           INTEGER PRIMARY KEY AUTOINCREMENT,
  execution_id  TEXT NOT NULL,
  kind          TEXT NOT NULL,             -- started | step_started | step_completed | step_failed | retry | completed | failed | cancelled
  detail        TEXT NOT NULL DEFAULT '{}',
  created_at    TEXT NOT NULL
);
```

### 3.2 Memory types

| Type | Meaning | Example key | Example value |
|---|---|---|---|
| `fact` | A durable true statement about the person | `person.name` | `"Alex Mercer"` |
| `fact` | | `person.age` | `"32"` |
| `fact` | | `education.school` | `"Cascade State University"` |
| `fact` | | `work.company` | `"Northstar"` |
| `preference` | How the person wants to be treated / served | `assistant.tone` | `"direct, warm, and concise"` |
| `preference` | | `assistant.role` | `"executive assistant and personal assistant"` |
| `commitment` | A durable commitment or standing agreement | `work.mode` | `"long, rough days; working together as a team"` |
| `correction` | A correction to a previous memory (supersedes it) | `person.name` (new version) | `"Alex Mercer"` |

Rules:

* **Keys are namespaced and lowercase** (`^[a-z0-9]+(\.[a-z0-9-]+)+$`). Invalid keys are
  rejected with `ValidationError`, never normalised silently.
* **Scope (v2)** is an optional per-project / per-bot label (`^[a-z0-9][a-z0-9._-]{0,63}$`,
  e.g. `"echo"`, `"ccp"`). The same `(type, key)` in different scopes are
  different memories; uniqueness is `(identity_id, type, key, COALESCE(scope, ''), version)`.
  Scope is stored in cleartext like a key (it is a label, not a value). Identity
  stays portable across scopes and bots; scope only partitions memories.
* **Values are JSON** (string, number, boolean, null, array, object). They are encrypted
  as a whole; the store never sees plaintext values.
* **Types are fixed** in v1. Unknown types are rejected. New types are a minor-version
  change with a migration.
* **Confidence** is a caller-supplied number in `[0, 1]`, default `1.0` for user-stated
  facts. It is stored, never inferred by the package.

### 3.3 Versioning and correction (supersede, never overwrite)

* `remember()` with an existing `(identity, type, key)` and a different value creates
  a **new version** (`version = previous + 1`), marks the old version
  `is_current = 0, superseded_by = <new id>`, and writes `superseded` + `created`
  audit events — all in one transaction.
* `remember()` with an identical value is a **no-op that returns the current version**
  (idempotent; no new version, no new event). Equality is on the canonical JSON of
  the value plus type/key.
* `correct()` is an alias for `remember()` with `source = "correction"` and requires
  the caller to state the reason in `detail.reason` (audit). It is the same code
  path — there is exactly one way to change a memory.
* History is readable via `history(memoryId)` and `listVersions()`. There is no API
  that rewrites history in place.

### 3.4 Forget

* `forget(identity, {type, key})` hard-deletes **all versions** of that memory and
  writes a `forgotten` tombstone event **before** deletion, in the same transaction:
  `{kind:"forgotten", memory_id, type, key, versions_deleted:N}`. The tombstone
  contains no value.
* `forgetIdentity(identity)` deletes the identity row, all its memories, idempotency
  keys, and workflow executions, after writing one `forgotten` identity-level event
  into a separate, identity-less tombstone table? **Decision (v1):** no — deleting the
  audit log would destroy the audit trail. Instead `forgetIdentity` writes the
  tombstone to the **vault-level** `memory_events` with `identity_id` set to the
  deleted id and `memory_id = NULL`, then deletes identity-scoped rows. The tombstone
  survives so the deletion itself is auditable, without retaining any memory content.
* Forget is **irreversible**. The API returns the count deleted; there is no un-delete.

---

## 4. Identity and unlock — “hey it’s me”

### 4.1 Identity creation

```
createIdentity({ displayName, handle, passphrase }) -> Identity
```

* `handle` must match `^[a-z0-9][a-z0-9._-]{1,63}$`, unique across the vault.
* A fresh 256-bit **data-encryption key (DEK)** is generated per identity.
* The **key-encryption key (KEK)** is derived from the passphrase with
  PBKDF2-HMAC-SHA256, 210,000 iterations, 32-byte output, per-identity 16-byte salt —
  the default. v2 adds an **Argon2id option** (SPEC §13.1): per-identity `kek_params`
  record the KDF actually used; Argon2id is used only when the optional native
  `argon2` package is installed, otherwise creation falls back to PBKDF2 and
  records PBKDF2 honestly. Migration PBKDF2 → Argon2id is explicit, opt-in,
  and requires re-entering the passphrase (`migrateKdf()`).
* The DEK is wrapped with AES-256-GCM under the KEK; only `salt` and `wrapped_dek`
  are stored. The passphrase and KEK are never stored, never logged.
* Creation returns `{id, displayName, handle, createdAt}` — never any key material.
* Duplicate handle → `ConflictError`. Weak passphrase (< 8 chars) → `ValidationError`.

### 4.2 Unlock

```
unlock({ handle, passphrase }) -> UnlockToken
```

* Derives the KEK, unwraps the DEK, verifies the GCM tag. A wrong passphrase fails
  GCM authentication → `AuthError("invalid credentials")`, identical to unknown
  handle (timing-safe, no user enumeration).
* On success, the DEK is held **only in memory** in the `VaultSession`, and a token
  is issued: `base64url({identityId, issuedAt, expiresAt, nonce} || HMAC-SHA256)`,
  signed with a server-side token key derived from the vault file + process secret.
  Default TTL 15 minutes, configurable 1–1440 minutes.
* `lock(token)` discards the session and revokes the token (revocation list in memory
  + `locked` audit event). Process exit also locks everything — keys are never
  persisted in unlocked form.

### 4.3 Multi-user isolation (v1, for ALL)

* **Every** memory, workflow, idempotency, and event query is scoped by `identity_id`.
  There is no unscoped read path in the codebase. This is enforced by:
  1. SQL: every query carries `WHERE identity_id = ?` (see `src/store.ts`).
  2. API: every operation takes a validated unlock token; the token’s `identityId`
     is the only identity the call can touch. A caller cannot pass a different
     `identityId` — the API ignores/forbids it.
  3. Tests: multi-identity isolation is proven by `test/api.test.ts` and
     `test/integration.test.ts` (including the 50-identity vault), which prove
     that identity A cannot read, recall, update, forget, export, or execute
     workflows for identity B, even with a valid token for A, and that recall
     results never leak across identities. (Corrected 2026-12-05: an earlier
     draft cited a `test/multi-tenant.test.ts` file that does not exist.)
* The vault file may hold **N identities** (tested with 1, 2, and 50). Performance
  is O(log n) per lookup via the indexes in §3.1; recall scans only the caller’s
  current memories.

### 4.4 The “hey it’s me” handshake (integration contract)

Any bot/assistant integrating v1 must implement this exact handshake:

1. User says “hey it’s me” (or equivalent intent).
2. Assistant asks for the vault handle + passphrase (never stores it, never logs it).
3. Assistant calls `unlock({handle, passphrase})`.
4. On success, assistant calls `recall()` / `remember()` with the returned token.
5. On token expiry, assistant re-prompts — it never retries with a cached passphrase.
6. On lock / sign-out, assistant calls `lock()` and drops the token.

**MCP surface exception (credential hardening):** over MCP, steps 2–4
must not put the passphrase or token in tool arguments/results (the
transcript). The MCP `unlock` tool takes only the handle; the
passphrase is collected out-of-band (URL-mode elicitation to a one-time
loopback broker page, or the `withme mcp-unlock` terminal broker) and
the session token stays server-side bound to the connection. See
`docs/MCP.md`. The library handshake above remains for direct,
same-process integration.

The package provides `detectHeyItsMe(text): boolean` — a pure, tested intent
detector for the phrases “hey it’s me”, “it’s me”, “remember me”, “this is me”
(case-insensitive, punctuation-tolerant). It is a convenience, not a credential.

**What a recognition match does — and only this (2026-12-05):** when a
recognition score clears the threshold, an integrator may suggest the
person's handle and pre-fill the unlock prompt (step 2). A match never
unlocks, never grants access, and has no other effect. The shipped default
threshold is **0.601** (the calibrated value, adopted 2026-12-05; it was
0.5 in v2–v4) AND ≥ 2 trait kinds must agree. Only `fact` and `project`
traits carry weight in the recognition score; `preference`, `goal` and
`style` traits are stored and may corroborate the ≥2-kinds guard, but
contribute 0 to the score — the v3 calibration measured negative
separation for all three kinds.

---

## 5. Consent and encryption

### 5.1 Encryption at rest

* **Algorithm:** AES-256-GCM, 96-bit IV, fresh random IV per value version, 128-bit tag.
* **Keys:** per-identity DEK (256-bit, random), wrapped by a KEK derived with
  Argon2id (DEFAULT since v3, §13.1; 19 MiB, 2 passes, 1 lane, params stored
  per identity), with PBKDF2-HMAC-SHA256 210,000 iterations as the recorded
  fallback when the native argon2 module cannot load, or when PBKDF2 is
  requested explicitly. (Historical: v1/v2 defaulted to PBKDF2 for zero
  native dependencies; that default was superseded in v3.)
* **What is encrypted:** every memory value. **What is not:** identity `display_name`,
  `handle`, memory `type`/`key`, timestamps, version numbers — these are needed for
  lookup and are not sensitive alone. If a key itself is sensitive, the caller must
  choose a non-sensitive key name.
* **What is never stored:** passphrases, KEKs, unwrapped DEKs, unlock tokens
  (only their revocation state, in memory).
* **Export files** are encrypted with a separate export key derived from an
  export passphrase (PBKDF2, fresh salt per export). An export without its
  passphrase is opaque.
  **Export-KDF decision (2026-12-05, explicit):** exports deliberately STAY
  on PBKDF2-HMAC-SHA256 210k and do NOT move to Argon2id. Rationale: an
  export file must be importable by the widest range of runtimes, including
  ones where the native argon2 module cannot load — the exact situation the
  vault KDF treats as a recorded fallback. Portability of the recovery path
  outranks KDF uniformity; the cost is accepted and compensated by the
  14-character minimum export passphrase (§4, as amended 2026-12-05).

### 5.2 Consent model (v1)

* Memory is stored **only** when the caller explicitly calls `remember()` with a
  valid unlock token. There is no background scraping, no implicit ingestion.
* Every memory carries `source` (required, free-form, e.g. `"user-stated"`).
* Export requires a valid unlock token **and** an explicit `confirm: true` flag.
* Import requires a valid unlock token for the **target** identity and the export
  passphrase; imported memories are marked `source: "imported"` and keep their
  original `created_at` in `detail`.
* Forget is immediate and irreversible (§3.4). There is no “soft delete” in v1.

### 5.3 Privacy guarantees and limits

* The vault file on disk reveals: identity handles/display names, memory keys/types,
  counts, and timestamps — **not values**. This is documented so integrators do not
  put sensitive data in key names.
* The HTTP adapter binds to localhost by default, requires the unlock token on every
  mutating/read call, and never logs values, passphrases, or tokens (only hashes
  and counts). See `src/http.ts`.
* The package performs **no network I/O** itself (except the HTTP adapter when the
  integrator runs it). It phones home to nothing.

---

## 6. Recall and conflict rules

### 6.1 Recall scoring (deterministic, explainable)

`recall(token, query)` where `query = {type?, key?, text?, limit?}`:

| Signal | Weight | Rule |
|---|---|---|
| Exact key match | +100 | `key === query.key` |
| Key prefix match | +50 | `key.startsWith(query.key + ".")` |
| Type match | +20 | `type === query.type` |
| Text match | +30 | case-insensitive substring in key, or in value **after decrypt** (caller’s own values only) |
| Confidence | × confidence | final score multiplied by stored confidence |
| Recency | + up to 10 | `10 * (1 - ageDays / 365)`, floored at 0, capped at 10 |

* Scores are computed in `src/recall.ts:scoreMemory`, pure and unit-tested.
* Recency is a **boost** for memories that already matched on key/type/text —
  never a match signal on its own. A non-empty query with no match scores 0.
* Results are sorted by score descending, then `updated_at` descending, then `key`
  ascending — fully deterministic. Ties are impossible to break randomly.
* `limit` defaults to 10, max 100. `limit` outside `[1,100]` → `ValidationError`.
* Every result includes `score` and `matchedOn: ("key"|"type"|"text")[]` so the
  caller can explain *why* it recalled. Recall never returns superseded versions.
* Recall with no query (empty `{}`) returns current memories by `updated_at` desc.
* Recall **never** returns memories for another identity (§4.3).

### 6.1a Vector recall (v2, opt-in)

`recall()` accepts an optional registered `VectorScorer` (see `src/vector.ts`).
When no scorer is registered — the default — results are exactly the v1
deterministic results. When a scorer is registered AND the query sets
`useVector: true` with an embedding, the scorer's score (0–30, cosine-based)
is added as a separate, explainable `vectorScore` and `matchedOn` gains
`"vector"`. The deterministic score is never recomputed or re-weighted by
the vector signal. The package ships no embedding model; callers supply
`embed(text)` (any model, any runtime). `toyEmbed()` exists for tests only.

### 6.2 Conflict rules

* **Same key, same value → no-op** (§3.3). Returns current version, `changed: false`.
* **Same key, different value → new version** (§3.3). Old version superseded.
* **Same key, different type → allowed.** Type is part of the identity of a memory.
  `fact:person.name` and `preference:person.name` are different memories.
* **Import conflict** (imported memory has same key/type as existing, different
  value): default policy is `supersede` — the import becomes the new current
  version, old version superseded, audit event records `source:"imported"`.
  Policy `keep-existing` is available via `importIdentity({conflictPolicy})`.
  Policy `error` aborts the whole import (transactional, nothing applied).
* **Concurrent writes (v2):** WAL + `busy_timeout = 5000` + `BEGIN IMMEDIATE` +
  bounded retry (up to 6 attempts, 10–200 ms backoff) in `Store.transaction()`,
  the one place every write passes through. Idempotency keys make retried
  operations exactly-once. Proven by test with 4 concurrent OS processes
  writing to one vault file (40/40 writes land, no duplicates, no corruption).

---

## 7. API surface (TypeScript)

```typescript
// Identity
createIdentity(input: CreateIdentityInput): Identity
unlock(input: UnlockInput): UnlockToken
lock(token: string): void
listIdentities(): IdentitySummary[]          // no key material, ever
detectHeyItsMe(text: string): boolean

// Memory (all require a valid unlock token; token decides the identity)
remember(token, input: RememberInput, opts?: { idempotencyKey?: string }): MemoryRecord
recall(token, query: RecallQuery): RecallResult[]
getMemory(token, memoryId: string): MemoryRecord | null
listMemories(token, opts?: { type?: MemoryType; limit?: number }): MemoryRecord[]
history(token, memoryId: string): MemoryRecord[]   // all versions, newest first
correct(token, input: CorrectInput): MemoryRecord  // alias of remember, source="correction"
forget(token, input: { type: MemoryType; key: string }): { deleted: number }
forgetIdentity(token): { deletedMemories: number } // + tombstone, see §3.4

// Portability
exportIdentity(token, input: { exportPassphrase: string; confirm: true }): ExportFile
importIdentity(token, input: { exportData: string; exportPassphrase: string;
                               conflictPolicy?: "supersede" | "keep-existing" | "error" }): ImportResult

// v2: KDF, biometric, sharing, devices, sync, identity signature, vector recall
createIdentityAsync(input): Promise<Identity>   // honours Argon2id when installed
unlockAsync(input): Promise<UnlockToken>        // honours stored KDF
availableKdfs(): ("pbkdf2-sha256" | "argon2id")[]
migrateKdf(token, passphrase, targetKdf): Promise<{kdf, fellBack, migrated}>
enrollBiometricFactor(token, provider): BiometricFactor
listBiometricFactors(token): BiometricFactor[]
revokeBiometricFactor(token, factorId): void
unlockWithBiometric(handle, provider): never   // ALWAYS throws AuthError — by design
unlockWithPassphraseAndBiometric(input, provider): Promise<UnlockToken>
setVectorScorer(scorer | null): void           // null restores exact v1 recall
shareMemory(ownerToken, granteeToken, {type, key, granteeHandle, consent: true}): ShareRecord
revokeShare(ownerToken, shareId): ShareRecord
listShares(ownerToken): ShareRecord[]
listSharedWithMe(granteeToken): ShareRecord[]
getSharedMemory(granteeToken, shareId): MemoryRecord | null
registerDevice(token, deviceName): DeviceRecord
listDevices(token): DeviceRecord[]
revokeDevice(token, deviceId): void
syncPush(serverUrl, token, deviceId, {syncSecret}): Promise<{seq, memories}>
syncPull(serverUrl, token, deviceId, {syncSecret}): Promise<{envelopes, applied, skipped}>
recordIdentityObservation(token, {texts?}): IdentitySignature
getIdentitySignature(token): IdentitySignature | null
recognizeFromTraits(traits): RecognitionResult // signal only, never a credential
recognizeFromText(text): RecognitionResult
detectHeyItsMeDetailed(text, token?): {intent, recognitionScore, matchedTraits, explanation, isCredential: false}
schemaVersion(): number
MemoryPackage.migrateVault(path): MigrationReport

// Workflow (see §8)
runWorkflow(token, def: WorkflowDefinition, input: unknown, opts?: { idempotencyKey?: string }): WorkflowResult
getWorkflow(token, executionId: string): WorkflowExecution | null
listWorkflows(token, opts?: { status?: WorkflowStatus; limit?: number }): WorkflowExecution[]
recoverWorkflows(token): { recovered: number; failed: number }  // resume interrupted runs
```

Error taxonomy (all errors extend `MemoryPackageError`, with stable `code`):

| Code | Meaning | HTTP |
|---|---|---|
| `ValidationError` | bad input (key, handle, limit, type) | 400 |
| `AuthError` | bad credentials, expired/revoked token | 401 |
| `NotFoundError` | identity / memory / execution not found | 404 |
| `ConflictError` | duplicate handle, import conflict with policy `error` | 409 |
| `LockedError` | vault/session locked, operation needs unlock | 423 |
| `WorkflowError` | workflow step failed after bounded retries | 500 |
| `StorageError` | SQLite / I/O failure (wrapped, no raw internals leaked) | 500 |

Every error carries `{code, message}` and never includes values, passphrases, or keys.

### 7.1 `MemoryPackage` facade

```typescript
import { MemoryPackage } from "withme";
const pkg = new MemoryPackage({ path: "./my.vault.db" });
const id  = pkg.createIdentity({ displayName: "Alex Mercer", handle: "alex", passphrase: "…" });
const tok = pkg.unlock({ handle: "alex", passphrase: "…" });
pkg.remember(tok.token, { type: "fact", key: "education.school", value: "Cascade State University" });
pkg.recall(tok.token, { text: "school" });
pkg.lock(tok.token);
pkg.close();
```

The facade owns the store, the vault, and the workflow engine. It is the **only**
public entry point integrators need. `src/index.ts` exports it plus types and errors.

---

## 8. Workflow execution model

Inspired by the durability invariants in the founder’s demo ecosystem, adapted for a
local memory package. A workflow is a named, versioned list of steps that run
durably: a crash mid-run must not lose committed work, and a restart must resume,
not restart from scratch.

### 8.1 Definitions

```typescript
interface WorkflowDefinition {
  name: string;                       // e.g. "seed-demo", "import-identity"
  version: number;                    // increments on any definition change
  steps: WorkflowStepDef[];           // ordered
}
interface WorkflowStepDef {
  name: string;                       // unique within the definition
  maxAttempts: number;                // 1–10, default 3
  run: (ctx: WorkflowContext) => unknown | Promise<unknown>;
}
```

The definition is hashed (SHA-256 over canonical JSON **excluding** `run`
functions) and stored with the execution. Two runs with the same name but different
hashes are different workflow versions and never share step state.

### 8.2 The nine invariants (v1)

1. **SQLite is the source of truth.** Committed executions and steps survive process
   restart. No in-memory-only workflow state.
2. **Immutable identity.** Each execution has a uuid and an exact, versioned
   definition snapshot (hash). Steps are addressed by `(executionId, seq)`.
3. **Independent step state.** Every step has its own status, attempt count, and
   result. Retries are bounded (`maxAttempts`) and failure-classified
   (`transient` vs `permanent` — only transient errors retry). Bounded retries
   apply per run; an explicit operator resume grants a fresh attempt budget for
   the first incomplete step only (see §8.3).
4. **Idempotent steps.** Each step’s effect must be idempotent or guarded by an
   idempotency key. Delivery is at-least-once; exactly-once is never claimed across
   arbitrary external systems.
5. **Transactional commits.** Step completion, event log, and result are committed
   in one SQLite transaction. A step is never “half done”.
6. **Bounded retries with backoff.** Retry delay is `100ms * 2^(attempt-1)`,
   capped at 5s, jitter-free (deterministic, testable).
7. **Recoverable.** `recoverWorkflows()` finds executions in `running` with no
   live worker, marks stale steps, and resumes from the first incomplete step.
   Completed steps are never re-run.
8. **Observable.** Every transition writes a `workflow_events` row. `getWorkflow()`
   returns full step state.
9. **Honest status.** `status` is derived from stored step state, never from a
   cached flag. A workflow is `completed` only when every step is `completed` or
   `skipped`.

### 8.3 Failure modes

* Step throws a transient error → retry up to `maxAttempts`, then execution `failed`,
  error stored, completed steps preserved.
* Step throws a permanent error (e.g. `ValidationError`) → no retry, execution
  `failed` immediately.
* Process dies mid-step → on next open, `recoverWorkflows()` resumes. The step’s
  `attempts` is incremented once for the interrupted attempt.
* An operator resumes a `failed` execution → the first incomplete step gets a fresh
  attempt budget; completed steps are never re-run.
* Definition hash mismatch on resume → execution is marked `failed` with
  `error: "definition-changed"`, never resumed under a different definition.

---

## 9. Security and privacy (summary — see `docs/SECURITY.md`)

* Threat model: stolen vault file, stolen export file, malicious integrator code,
  shoulder-surfed passphrase, token theft. Mitigations: per-identity DEK + KEK,
  AES-256-GCM, PBKDF2 210k, token TTL + revocation, no plaintext values on disk,
  no values/passphrases/tokens in logs, localhost-only HTTP default.
* Explicitly **not** defended in v1: an attacker with the passphrase and the vault
  file (that is the intended unlock path); a compromised host OS (key extraction
  from RAM); a caller that deliberately exfiltrates decrypted values (that is the
  caller’s responsibility — the package cannot prevent a compromised integrator
  from misusing data it legitimately decrypted).
* Security tests cover: wrong passphrase, token reuse across identities,
  expired token, revoked token, tampered ciphertext (GCM tag failure), tampered
  export, SQL injection via key/handle (parameterised queries only).
* v2 additions (see `docs/SECURITY.md`): sync server never sees plaintext
  (proven by test); sharing requires explicit consent and revoke deletes the
  grantee copy (proven by test); biometric alone never unlocks (proven by
  test); identity signatures store hashes only, never plaintext values or
  biometric templates (proven by test).

---

## 10. Failure modes (user-visible)

| Situation | Behaviour | User sees |
|---|---|---|
| Wrong passphrase | `AuthError`, no distinction from unknown handle | “Invalid credentials” |
| Expired token | `AuthError`, re-prompt for passphrase | “Session expired — unlock again” |
| Invalid key / type / limit | `ValidationError` with the exact rule broken | The rule, e.g. key format |
| Duplicate handle | `ConflictError` | “That handle is taken” |
| Import with wrong export passphrase | `AuthError`, nothing imported | “Invalid export passphrase” |
| Workflow step fails permanently | Execution `failed`, completed steps kept | Step name + error |
| Process crash mid-workflow | Resume on next open via `recoverWorkflows()` | No data loss; run resumes |
| Disk full / SQLite error | `StorageError`, transaction rolled back | “Storage error — nothing was saved” |
| Vault file deleted | Fresh empty vault on next open (new file) | Empty vault; old data unrecoverable without export |

---

## 11. Acceptance criteria (v1 — all must pass)

* [ ] `npm run build` succeeds with zero TypeScript errors (`strict`, `noUncheckedIndexedAccess`).
* [ ] `npm test` passes: every test file green, no skips, no TODOs in tests.
* [ ] Multi-user isolation proven by test (A cannot touch B in any operation).
* [ ] Wrong passphrase, expired token, tampered ciphertext, tampered export all fail
      with the specified error and leak nothing.
* [ ] Crash-recovery proven by test: kill mid-workflow (simulated by a step that
      throws a process-fatal marker), reopen, resume, completed steps not re-run.
* [ ] Idempotency proven by test: same `idempotencyKey` twice returns the identical
      result and creates exactly one memory version.
* [ ] Export → fresh vault → import round-trip restores all current memories with
      identical values, versions, and audit history counts.
* [ ] Seed script (`npm run test:seed`) creates Alex's vault from her known
      facts only, recalls them back, and prints a pass/fail summary.
* [ ] Runtime dependencies are minimal and declared: at v1 this was
      `dependencies: {}`; since v3 the single hard dependency is `argon2`
      (the Argon2id KDF), plus the optional `onnxruntime-node` peer for v4
      transformer embeddings. (Corrected 2026-12-05: the original v1
      criterion `dependencies: {}` has been false since v3.)
* [ ] README documents install, configure, use, test, extend — and a reader can
      follow it without asking the author a question.

---

## 11a. Acceptance criteria (v2 — all must pass, in addition to §11)

* [ ] `npm run build` succeeds with zero TypeScript errors.
* [ ] `npm test` passes: 94 tests, 0 failures, 0 skips (40 v1 + 54 v2).
* [ ] Argon2id requested without the native package falls back to PBKDF2 and
      records PBKDF2; a wrong-passphrase KDF migration leaves the KDF unchanged.
* [ ] Vector recall off (default) is byte-identical to v1 recall; on, it adds
      an explainable `vectorScore` and never replaces deterministic ranking.
* [ ] Sync push/pull round-trips between two devices; the server's stored
      bytes contain no plaintext value or passphrase; revoked devices are refused.
* [ ] Sharing without consent is rejected; revoke deletes the grantee copy and
      blocks further reads; forgetting the owner's memory auto-revokes shares.
* [ ] Biometric alone always throws `AuthError`; passphrase alone still unlocks;
      passphrase + failing biometric is refused; no template is ever stored.
* [ ] 4 concurrent processes writing 40 memories to one vault lose nothing.
* [ ] A genuine v1 vault migrates to v2 with data intact and a backup file;
      a newer-than-v2 vault is refused; a failed migration rolls back.
* [ ] Three independent vaults with the same user recognise each other
      (score ≥ 0.5, ≥ 2 trait kinds); a different user does not match.
* [ ] Seed script recalls 11 facts and records an identity signature; only
      facts Alex stated are seeded.

## 11b. Acceptance criteria (v3 — all must pass, in addition to §11 and §11a)

* [ ] `npm run build` succeeds with zero TypeScript errors (`strict`, `noUncheckedIndexedAccess`).
* [ ] `npm test` passes: every test file green, no skips, no TODOs in tests.
* [ ] Default identity creation uses Argon2id (stored kek_params say argon2id);
      sync `createIdentity` AND sync `unlock` both work for Argon2id identities.
* [ ] When the native argon2 module is absent, creation falls back to PBKDF2
      AND writes a `kdf-fallback` audit event; stored params record PBKDF2.
* [ ] Cross-vault share round-trip: owner vault A shares to grantee vault B
      via an encrypted envelope; the envelope contains no plaintext; the
      grantee reads the mirror; revocation by signed notice deletes the mirror
      and the owner's original is untouched; a tampered notice is refused.
* [ ] Sync server restart (same db file) preserves envelopes and device
      revocations; a revoked device stays refused after restart.
* [ ] Local embedding model: deterministic, 384-dim, L2-normalised; a semantic
      query ("feline companion") retrieves the cat memory that keyword recall
      misses; deterministic recall is unchanged when the scorer is off.
* [ ] Multi-writer workflows: 4 concurrent processes run distinct workflows
      with no lost commits and no step run twice; two processes racing to
      resume one failed execution run its steps exactly once; `recover()`
      skips a live-claimed execution instead of counting it failed.
* [ ] Calibration harness is deterministic for a fixed seed; same-user and
      cross-user distributions separate; FPR/FNR at 0.5 are reported;
      Alex's three-account case recognises itself and rejects the control.
* [ ] v1 and v2 vaults both migrate to v3 with data intact; a v3 vault reports
      already-current; downgrade guard refuses newer versions.
* [ ] `npm run test:seed` passes (11 facts, signature recorded).

## 11c. Acceptance criteria (v4 — all must pass, in addition to §11, §11a and §11b)

* [ ] `npm run build` succeeds with zero TypeScript errors (`strict`, `noUncheckedIndexedAccess`).
* [ ] `npm test` passes: every test file green, no skips, no TODOs in tests (173 tests).
* [ ] Transformer adapter: WordPiece tokenisation matches the MiniLM vocab
      ("my cat" → [101, 2026, 4937, 102]); mean-pool + L2 normalisation are
      unit-proven; with the real model loaded the embedding is 384-dim,
      normalised, deterministic, and "my cat" ~ "feline companion" beats
      "my cat" ~ "quarterly tax filing" (measured 0.47 vs 0.11 here).
* [ ] `recallAsync()` with the transformer scorer retrieves the cat memory
      from the paraphrase "feline companion" that keyword recall misses, with
      `vectorScore` reported; sync `recall()` is byte-identical with the
      transformer off.
* [ ] With the runtime or model absent, `TransformerEmbeddingModel.load()`
      fails with a clear "transformer embeddings unavailable" error and
      `tryUseTransformerEmbeddings()` falls back to the local model
      explicitly (reported `fallback: "local"`), never silently. A stub
      session in tests is never reported as a real session (`isRealSession`
      false).
* [ ] Instant revocation: owner publishes a revocation to the channel;
      the grantee polls once and the mirror is gone, with no owner delivery;
      revocations survive a server restart; re-publishing is idempotent;
      `acceptCrossVaultShareViaSync()` refuses a channel-revoked share
      before any mirror is written; a forged/conflicting notice cannot
      overwrite a published one; a revoked device cannot publish.
* [ ] `syncPull()` checks the channel first and purges revoked mirrors, so a
      stale re-delivery cannot resurrect a revoked share.
* [ ] v1, v2 and v3 vaults all migrate to v4 with data intact (a genuine v3
      vault migrates 3 → 4, 11 seed facts intact); a v4 vault reports
      already-current; downgrade guard refuses newer versions.
* [ ] `npm run test:seed` passes (11 facts, signature fingerprint unchanged
      from v3: `6fe0d6ce…`).

## 12. Defaults (decisions made so the build could proceed)

| Decision | Default | Rationale |
|---|---|---|
| Language / runtime | TypeScript, Node ≥ 22; one runtime dependency (`argon2`, since v3) | Portability; Argon2id is the memory-hard modern default |
| Transformer runtime | `onnxruntime-node` is an OPTIONAL peer dependency (never auto-installed); model weights fetched by `scripts/download-minilm.mjs`, never bundled | The pretrained model is ~87 MB and the runtime ~570 MB installed — far too large to be a mandatory dependency of a memory package |
| Instant revocation | Sync server's durable revocation channel (`sync_revocations`); a grantee polls it or pulls | Revocation must take effect without the owner delivering a notice out-of-band; the channel is the delivery mechanism, the signed notice is unchanged |
| Storage | SQLite via `node:sqlite`, WAL mode | Durable, transactional, single file |
| KDF | **Argon2id (default, hard dependency)**; PBKDF2-HMAC-SHA256, 210,000 iterations as the explicit, recorded fallback | Argon2id is the memory-hard modern default; PBKDF2 remains for runtimes without the native module, and any fallback is recorded (stored kek_params + `kdf-fallback` audit event), never silent |
| Cipher | AES-256-GCM, 96-bit random IV per version | Authenticated encryption, standard |
| Token TTL | 15 minutes | Short enough to limit theft, long enough to work |
| Recall limit | 10 default, 100 max | Prevents accidental full dumps |
| Retry backoff | `100ms * 2^(n-1)`, cap 5s, no jitter | Deterministic and testable |
| HTTP bind | `127.0.0.1`, port from `MEMORY_PACKAGE_PORT` (default 0 = ephemeral, printed on start) | Localhost-only by default |
| Seed user | Alex Mercer, Cascade State University, 32, Northstar, three Assistant accounts (Atlas/Nova/Echo), separate projects per bot | Only facts the user stated in chat; nothing invented |
| Sync secret | Pairing secret shared out-of-band between a user's own devices | The sync key must be portable across vault files; DEKs are per-file random, so a DEK-derived key could never decrypt on a second device |
| Local embedding model | `memory-package-local-embed-v1`, 384-dim, lexicon-augmented TF-weighted random projection, deterministic, no downloads, no API key | A real locally-runnable embedding path; the default when the transformer is unavailable |
| Transformer embedding model | `sentence-transformers/all-MiniLM-L6-v2-onnx`, 384-dim, WordPiece + mean-pool + L2 normalise, async scorer (`AsyncVectorScorer`, `recallAsync()`) | The pretrained transformer behind the same 384-dim / 0–30 scorer contract; sync `VectorScorer` is unchanged |
| Sync server storage | SQLite file (durable) when a dbPath is given; `:memory:` otherwise | Restart must not lose envelopes or device revocations |
| Recognition threshold | Weighted stability ≥ 0.601 AND ≥ 2 trait kinds agreeing (0.601 adopted as the shipped default 2026-12-05; it was 0.5 in v2–v4, kept then for compatibility) | Guards false positives; recognition is a signal only, never a credential. 0.601 is the calibrated recommendation on the synthetic dataset (see §14a) |

---

## 13. What v2 delivers (all §13 v1 items, done)

| # | v1 §13 item | v2 status | Where |
|---|---|---|---|
| 1 | Argon2id KDF option | Done, with PBKDF2 fallback + opt-in migration | `src/crypto.ts`, `src/vault.ts`, `test/kdf.test.ts` |
| 2 | Semantic/vector recall, opt-in | Done, pluggable scorer, default unchanged | `src/vector.ts`, `src/memory.ts`, `test/vector.test.ts` |
| 3 | Cloud sync / hosted vault, E2E encrypted | Done, reference HTTP server + client, device register/revoke | `src/sync.ts`, `src/api.ts`, `test/sync.test.ts` |
| 4 | Cross-user sharing, per-memory consent | Done, consent record + revoke deletes the mirror | `src/sharing.ts`, `test/sharing.test.ts` |
| 5 | Biometric unlock, additional factor only | Done — real WebAuthn/passkey approval (v4.5), never alone | `src/webauthn.ts`, `src/vault.ts`, `test/webauthn.test.ts` |
| 6 | Multi-writer concurrency | Done, WAL + busy retry + idempotency | `src/store.ts`, `test/concurrency.test.ts` |
| 7 | Schema v2 migration tooling | Done, v1 → v2, backup, downgrade guard, rollback | `src/store.ts`, `src/migrate.ts`, `test/migrate.test.ts` |


## 13a. What v3 delivers (all §17 v2 items, done)

| # | v2 §17 item | v3 status | Where |
|---|---|---|---|
| 1 | Argon2id as the default KDF | Done, hard dependency; sync API works via a documented child-process bridge; fallback recorded with a `kdf-fallback` audit event | `src/crypto.ts`, `src/vault.ts`, `test/kdf.test.ts` |
| 2 | Cross-vault sharing | Done, encrypted envelopes + signed revocation notices; audit on both sides | `src/cross-vault.ts`, `test/cross-vault-sharing.test.ts` |
| 3 | Persistent sync server storage | Done, SQLite-backed; restart preserves envelopes and revocations | `src/sync.ts`, `test/sync-persistent.test.ts` |
| 4 | Real embedding model behind the scorer | Done, `memory-package-local-embed-v1` (384-dim, deterministic, local); transformer-swappable | `src/embeddings.ts`, `test/embeddings.test.ts` |
| 5 | Multi-writer workflow execution | Done, atomic step claims + public `resumeWorkflow()`; `recover()` skips live-claimed executions | `src/workflow.ts`, `src/store.ts`, `test/workflow-concurrency.test.ts` |
| 6 | Recognition calibration on a larger dataset | Done, 24 synthetic personas (seeded) + Alex seed case; ROC table, FPR/FNR, per-kind separation contributions, recommended threshold 0.601 | `src/calibration.ts`, `test/calibration.test.ts`, `docs/IDENTITY_RESEARCH.md` §5 |
| 7 | Schema v3 migration tooling | Done, v1 → v3 and v2 → v3, backup, downgrade guard, rollback | `src/store.ts`, `src/migrate.ts`, `test/migrate.test.ts` |

## 13b. What v4 delivers (v3 §17 items #2 and #3, done — local-first)

| # | v3 §17 item | v4 status | Where |
|---|---|---|---|
| 2 | Pretrained transformer embedding behind the scorer interface | Done, REAL pretrained MiniLM-L6-v2 via ONNX, 384-dim, same 0–30 contract (async scorer + `recallAsync()`); local model kept as the explicit fallback; runtime + model are optional, never bundled | `src/transformer.ts`, `scripts/download-minilm.mjs`, `test/transformer.test.ts`, `docs/TRANSFORMER_EMBEDDINGS.md` |
| 3 | Instant cross-vault revocation via the sync server's revocation channel | Done, durable channel table + publish/poll/accept-via-sync + `syncPull` integration; the signed notice is unchanged, only its delivery changed | `src/sync.ts`, `src/cross-vault.ts`, `src/api.ts`, `test/revocation-channel.test.ts`, `docs/INSTANT_REVOCATION.md` |
| — | Schema v4 migration tooling | Done, v1 → v4, v2 → v4, v3 → v4, backup, downgrade guard, rollback | `src/store.ts`, `src/migrate.ts`, `test/migrate.test.ts` |

NOT built in v4 (per the v4 scope draft): #1 real-world calibration (needs
consented real users — cannot be faked with more synthetic personas), #4
sync-server multi-tenancy, #5 distributed workflow locking, #6 hosted sync
(needs explicit owner approval; v4 stays local-first).

## 14a. Recognition calibration (new in v3)

Calibrated on 24 synthetic personas (2 sessions each, seeded PRNG —
reproducible) plus Alex's three-account seed case
(`src/calibration.ts`, `test/calibration.test.ts`,
`docs/IDENTITY_RESEARCH.md` §5). Measured results (seed 20261116):

* Same-user pairs (24): mean **0.806**, min **0.654**. Cross-user pairs
  (276): mean **0.260**, max **0.548**. Separation gap **0.106**.
* At the v2 default threshold 0.5: **FPR 0.004** (1 of 276 cross-user pairs),
  **FNR 0.000**. The 0.5 default is kept for compatibility.
* **Recommended threshold: 0.601** — the midpoint of the measured gap
  (0.548 → 0.654), clamped to [0.3, 0.8]. At 0.601 the synthetic data has
  FPR 0.000 and FNR 0.000.
* Per-kind separation contributions: **facts +0.302** (they do the
  distinguishing); preference −0.040, goal −0.039, style −0.064,
  project +0.004. Generic preferences/goals/style are shared across the
  synthetic population, so they add cross-user overlap — removing them
  slightly *improves* separation. That is a finding, not a bug: the
  recogniser's signal lives in facts.
* Alex's case: echo–nova 0.857, echo–atlas 0.800, nova–atlas 0.800 —
  all recognised; control score 0.028, not recognised.
* Honesty limits: the personas are synthetic, not real users, so these
  rates are MODEL rates, not real-world rates. Real-world calibration on a
  larger consented dataset remains future work (§17).

## 14. Identity signature / cross-account recognition (new in v2)

The live discovery (2026-11-16): Alex has three Assistant accounts
(Atlas, Nova, Echo). Each starts blank, no shared memory. Yet all three
bots converge to an identical personality/speech/soul — because SHE shows
up identically every time: same voice, same drive, same testing patterns,
same facts. Three independent runs, same user, same result.

v2 turns that into a tested, explainable signal (`src/identity.ts`):

* **Traits.** Extracted from the caller's own memories (facts, preferences,
  goals, project scopes) and from consented interaction text (style habits:
  greeting, laughter, ellipsis, exclamation, length bucket, top word).
  Traits are stored as SHA-256 hashes of normalised values — the plaintext
  value is NEVER stored in a signature.
* **Fingerprint.** SHA-256 over the sorted trait hashes. Same traits, same
  fingerprint.
* **Stability.** Weighted Jaccard-style overlap between two trait sets.
  Recognition requires score ≥ 0.5 AND at least 2 distinct trait kinds
  agreeing. A single shared fact is not enough (proven by test).
* **Recognition is a signal only.** `recognizeFromTraits()` /
  `recognizeFromText()` / `detectHeyItsMeDetailed()` return ranked
  candidates with explanations and `isCredential: false`. They never
  unlock anything. Unlock still requires handle + passphrase (§4).
* **What it is NOT.** No biometric templates, no face/voice recognition,
  no device fingerprinting, no photo identification. It compares what a
  person themselves stated and how they write, with consent, inside their
  own vault.
* **Per-project/bot scoping.** A memory can be scoped to a project/bot
  (e.g. `"echo"`), while the identity stays portable. Scope is a trait
  kind of its own.
* **Research method.** See `docs/IDENTITY_RESEARCH.md`: how to test
  recognition using three independent accounts as the dataset, what stays
  stable, thresholds, and false-positive guards.

## 15. Schema v3 and migration

* `PRAGMA user_version = 3`. New tables: `cross_vault_shares`,
  `received_shares`, `sync_envelopes`, `sync_devices`. All v2 tables are
  unchanged.
* **Upgrade paths.** v1 → v3 runs the v1 → v2 chain followed by v2 → v3
  (additive tables only); v2 → v3 is additive only. Both back the vault up
  first, run inside one transaction, and roll back on failure. A v3 vault
  reports already-current. Downgrade guard refuses `user_version > 3`.
* **Tooling.** Same as v2 (`MemoryPackage.migrateVault(path)`,
  `migrateVault(path)`, `getSchemaVersion(path)`), now supporting both
  chains; CLI unchanged.

## 15b. Schema v4 and migration

* `PRAGMA user_version = 4`. New table: `cross_vault_revocation_notices`
  (share_id PK, notice_json, created_at) — the notice minted at revoke time,
  kept so it can be published (and re-published) to the revocation channel.
  All v3 tables are unchanged. The sync server gains `sync_revocations`
  (share_id PK, owner_handle, revoked_at, hmac, notice_json, seq, created_at)
  in its own SQLite file — the channel is server storage, not vault storage.
* **Upgrade paths.** v3 → v4 is additive only (one table). v2 → v4 runs the
  v2 → v3 chain followed by v3 → v4; v1 → v4 runs v1 → v3 followed by v3 → v4.
  All back the vault up first, run inside one transaction, and roll back on
  failure. A v4 vault reports already-current. Downgrade guard refuses
  `user_version > 4`.
* **Tooling.** Same as v3 (`MemoryPackage.migrateVault(path)`,
  `migrateVault(path)`, `getSchemaVersion(path)`), now supporting all three
  chains; CLI unchanged.

## 15a. Schema v2 and migration (historical)

* `PRAGMA user_version = 2`. New tables: `schema_migrations`, `devices`,
  `shares`, `biometric_factors`, `identity_signatures`, `sync_meta`.
  `memories` gains `scope TEXT`; uniqueness is now scope-aware
  (`UNIQUE INDEX ... ON (identity_id, type, key, COALESCE(scope, ''), version)`).
* **Upgrade path.** Opening a v1 vault (`user_version = 1`) backs it up
  (`<path>.bak-v1-<timestamp>`), rebuilds `memories` inside one transaction,
  creates the new tables, and sets `user_version = 2`. Any failure rolls
  the transaction back and leaves version 1 untouched.
* **Downgrade guard.** A vault with `user_version > 2` is refused by both
  `new MemoryPackage()` and `migrateVault()` — never opened, never rewritten.
* **Tooling.** `MemoryPackage.migrateVault(path)` / `migrateVault(path)` /
  `getSchemaVersion(path)` in `src/migrate.ts`; CLI: `withme migrate --path <vault.db>`.
  `applyMigrations(db, list, version)` is the test hook for rollback proofs.
* **Export compatibility.** v2 exports are version 2 (scope included);
  v1 exports (version 1) still import. Import conflict policies unchanged.

## 16. Sync, sharing, and biometric — contracts

* **Sync.** The server (`MemorySyncServer`, `src/sync.ts`) stores opaque
  envelopes keyed by handle. It performs no decryption. Clients encrypt a
  batch of current memories with a key derived from a pairing secret shared
  out-of-band between the user's own devices (the DEK cannot serve: it is
  random per vault file). Push is one envelope; pull applies via the normal
  `remember()` path (supersede rules, last-write-wins by `updatedAt`).
  A device must be registered locally and on the server; revocation blocks
  push/pull on both sides. Offline-first: no server is required to use the vault.
* **Sharing.** Owner + grantee must both be unlocked in-process. The share
  requires `consent: true` and creates a consent record plus a mirrored copy
  in the grantee's namespace (`source: "shared-from:<ownerHandle>"`).
  Revoke deletes the mirror and stamps `revoked_at`, with audit events on
  both sides. Forgetting the owner's memory auto-revokes its shares.
  Sharing is same-vault only in v2.
* **Biometric approval (v4.5).** `beginHeyItsMeUnlock()` verifies the
  passphrase without issuing a session and mints a single-use, expiring
  WebAuthn challenge; `completeHeyItsMeUnlock()` issues the session only
  after an assertion with user verification from a credential enrolled
  from a live session (`beginWebAuthnRegistration()` /
  `completeWebAuthnRegistration()`). Verification (challenge, origin,
  RP hash, UP/UV flags, signature, counter) is in `src/webauthn.ts`;
  only credential public keys are stored. Contract and honest limits:
  `docs/BIOMETRIC_APPROVAL.md`.
* **Biometric.** Provider interface only; the package consumes a boolean.
  Enrolment requires an unlocked identity. `unlockWithBiometric()` always
  throws `AuthError`. `unlockWithPassphraseAndBiometric()` requires the
  passphrase (KEK derivation) AND a passing, enrolled, non-revoked factor.
  The factors table holds provider id + opaque factor ref only.

* **Cross-vault sharing (v3).** `createCrossVaultShare()` seals one memory
  into an AES-256-GCM envelope under a fresh per-share secret (32 random
  bytes); the envelope carries share id, owner handle, type/key, value,
  confidence, scope and version — all inside the ciphertext. The owner
  delivers envelope + secret out-of-band; the grantee accepts with
  explicit consent and the value is mirrored under the grantee's DEK
  (`source: "shared-cross-vault-from:<ownerHandle>"`). Revocation mints a
  signed notice (HMAC-SHA256 over shareId + revokedAt, keyed by
  SHA-256(share secret)); the grantee verifies it against the secret hash
  stored at accept time, stamps the received record, and deletes the
  mirror. The owner must keep the share secret to mint a notice — if it
  is lost, the local record can still be stamped revoked but no verifiable
  notice can be minted (documented limit). Until a notice is delivered and
  applied, the grantee's copy remains readable — the honest limit of an
  offline envelope system. Forgetting the owner's memory stamps its
  cross-vault shares revoked and returns their ids so notices can be minted.
* **Persistent sync (v3).** `MemorySyncServer({ dbPath })` stores envelopes
  and device registrations in SQLite; `:memory:` (default) keeps the old
  behaviour. A restart on the same file preserves everything, including
  revocations. Re-registration never un-revokes a device (a v2 bug, fixed
  in v3: re-registering is INSERT OR IGNORE).
* **Local embeddings (v3).** `LocalEmbeddingModel` (384-dim,
  `memory-package-local-embed-v1`): tokenisation + a curated
  synonym/related-term lexicon (each group is one concept, so "feline"
  embeds like "cat") + TF-weighted seeded random projection + L2
  normalisation. `createLocalEmbeddingScorer()` / `pkg.useLocalEmbeddings()`
  embed the query text themselves — no caller-supplied vector needed.
  Deterministic recall is unchanged when the scorer is off. A pretrained
  transformer can replace the model behind the same VectorScorer interface
  (same 384 dims as all-MiniLM-L6-v2; see `docs/ARCHITECTURE.md` §6).
* **Multi-writer workflows (v3).** Step execution is claimed atomically:
  the step's status moves pending/failed → running only via a conditional
  UPDATE; a second worker's claim changes 0 rows and fails honestly
  instead of double-running the step. `resume()` refuses to reset a step
  that is already 'running'. `recover()` skips live-claimed executions
  (neither recovered nor failed). New public API: `resumeWorkflow(token,
  executionId, def, input)`; HTTP keeps `/v1/workflows` reads.
* **Calibration (v3).** `calibrateRecognition({ personas, seed })`
  (`src/calibration.ts`) and `npm run test:calibrate` / CLI
  `withme calibrate`. Report: ROC table, FPR/FNR, recommended
  threshold, per-kind separation contributions, Alex seed case.

* **Transformer embeddings (v4).** `TransformerEmbeddingModel.load({ modelDir })`
  (`src/transformer.ts`) loads the real all-MiniLM-L6-v2 ONNX weights when
  `onnxruntime-node` (optional peer) and the model files (fetched by
  `scripts/download-minilm.mjs` into `models/all-MiniLM-L6-v2/`) are present.
  Tokenisation is BERT WordPiece over the model's own vocab.txt; pooling is
  mean-pooling over attention-masked tokens, then L2 normalisation.
  `createTransformerEmbeddingScorer()` returns an `AsyncVectorScorer` (same
  384-dim space, same cosine, same 0–30 mapping, positive-only); the sync
  `VectorScorer` and the local model are unchanged. `MemoryPackage` offers
  `useTransformerEmbeddings()` (throws clearly when unavailable) and
  `tryUseTransformerEmbeddings()` (falls back to the local model explicitly,
  reporting the reason), plus `recallAsync()`. A stub session exists ONLY as
  a test double for pooling/scoring wiring; `isRealSession` is false for it
  and it is never presented as a pretrained model.
* **Instant revocation channel (v4).** The sync server stores signed
  revocation notices durably in `sync_revocations` (POST
  `/sync/revocations`, GET `/sync/revocations?since=&shareId=`; a pull also
  carries the channel state). `publishCrossVaultRevocation()` revokes and
  publishes atomically (it probes the channel first, so a server-revoked
  device cannot revoke locally and then fail to publish);
  `republishCrossVaultRevocation()` re-sends the notice stored at revoke
  time; `checkRevocations()` polls by cursor, verifies each HMAC, stamps
  the received record, deletes the mirror, and purges any resurrected
  mirror; `syncPull()` checks the channel first and purges after applying
  envelopes. `acceptCrossVaultShareViaSync()` peeks the share id out of the
  sealed envelope (in memory only), consults the channel, and refuses a
  revoked share before any mirror is written. Honest limit, unchanged from
  v3: a grantee that never contacts the server cannot be forced — instant
  means "on first poll/pull", and the poll is wired into every pull, not
  dependent on the owner delivering anything.

## 17. What remains for v5

* Real-world recognition calibration on a larger consented dataset
  (v3 calibrates on synthetic personas; the model rates are not
  real-world rates — see `docs/IDENTITY_RESEARCH.md` §5). Needs a consent
  protocol and real volunteers; cannot be faked with more synthetic personas.
* ~~A pretrained transformer embedding behind the scorer interface~~ —
  DONE in v4 (§13b).
* ~~Instant cross-vault revocation via the sync server's revocation channel~~ —
  DONE in v4 (§13b).
* Sync-server multi-tenancy and access control beyond device revocation.
* Workflow execution across processes for the same execution with
  distributed locking (v3 proves atomic step claims on one file).
* A hosted sync service with E2E-encrypted backups and key recovery
  ceremonies (recovery must stay user-controlled; no backdoor). Needs
  explicit owner approval; v4 stays local-first.

---

*End of SPEC v4.6.0. If a behaviour is not in this document, it is not in withME.*
