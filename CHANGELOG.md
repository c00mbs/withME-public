# Changelog

## 4.6.0 — 2026-12-24

- npm + MCP Registry packaging: scoped package `@c00mbs/withme`, `withme`/`withme-mcp` bins, `exports` map, `prepublishOnly` release check + tests, `server.json` matching `mcpName` (`io.github.c00mbs/withme`), `withme setup`/`withme doctor` commands, npx install docs.
- MCP credential hardening (premium #1): passphrase and bearer token removed from ordinary MCP tool arguments/results. `unlock({handle})` collects the passphrase out-of-band — MCP URL-mode elicitation to a one-time loopback broker page when the client supports it, otherwise a local socket broker completed with `withme mcp-unlock` in the user's terminal (hidden prompt). Sessions are held server-side bound to the MCP connection per handle; tools select by `handle`/`ownerHandle`/`granteeHandle`. Legacy `passphrase`/`token` arguments are rejected by default and require explicit operator opt-in (`WITHME_MCP_ALLOW_LEGACY_CREDENTIALS=1` / `--allow-legacy-credentials`) with transcript-exposure warning in docs/MCP.md. Per-handle unlock rate limiting with exponential lockout (5 failures/10min → 30s doubling, 15min cap). New `test/mcp-unlock.test.ts`; consent + stdio MCP tests moved to session-bound flow. Honest limits documented in docs/MCP.md.
- MCP tool annotations: explicit readOnly/destructive/idempotent/openWorld hints on all 11 tools (M8ven quality suggestion), with annotation tests.
- M8ven Trust Index: listing claimed, Verified Publisher badge in README, Live Monitored connected (read-only, single repo).
- Repo hygiene: package license metadata corrected to proprietary notice; MCP client config example in docs/MCP.md.
- MCP inspect-act-verify: typed permissioned share/list/get/revoke/verify_revocation tools, explicit consent, fail-closed validation, adversarial consent tests, docs/MCP.md + demo.

## 4.5.0 — 2026-12-20

- **Biometric approval for "hey it's me" (the trust decision).** A fresh
  account must now prove it is really you, not somebody holding your export
  file and passphrase: `beginHeyItsMeUnlock()` verifies the passphrase
  **without issuing a session** and mints a single-use, expiring approval
  challenge; `completeHeyItsMeUnlock()` issues the session only after a
  WebAuthn/passkey assertion with user verification (fingerprint / face /
  device PIN) from a device enrolled earlier. Enrollment
  (`beginWebAuthnRegistration()` / `completeWebAuthnRegistration()`) is
  reachable only from a live session, so a thief with only the passphrase
  cannot enroll their own face on a new account.
- **Real WebAuthn verification, zero new dependencies** (`src/webauthn.ts`):
  bounded CBOR decoder, COSE public-key parsing, ES256/384/512 + RS256 +
  EdDSA signature verification, client-data challenge/origin/ceremony
  checks, RP-ID hash, user-presence + user-verification flags, signature
  counter clone detection, `none` and packed self-attestation
  (certificate-chain attestation refused honestly). Only credential
  **public keys** are stored — no biometric template, sample, or private
  key ever reaches withME.
- **Portable approval:** credential public keys travel inside the encrypted
  export payload (revoked ones marked revoked); import restores them and
  reports `webauthnCredentialsImported`, so the enrolled device still
  approves after import into a fresh account. Older exports import as
  before (0 credentials).
- **HTTP:** `/v5/webauthn/register/begin|complete`,
  `GET /v5/webauthn/credentials`, `/v5/webauthn/credentials/revoke`,
  `/v5/hey-its-me/begin|complete|cancel`. Health endpoints report 4.5.0.
- **Storage:** additive `webauthn_credentials` table created idempotently
  when any v4 vault opens; no schema-version bump, older code ignores it.
- **Honest limits** documented in `docs/BIOMETRIC_APPROVAL.md`: user
  verification may be a device PIN (WebAuthn does not say which); the host
  must show the approval context; export + export passphrase still decrypts
  offline outside withME; regular `unlock()` remains passphrase-only for
  local use/recovery; pending ceremonies are in-memory only.
- **Verification:** 11 new adversarial tests (`test/webauthn.test.ts`,
  software authenticator with real signatures: replay, tampering, wrong
  origin/RP, missing UV/UP, cross-origin, expiry, cancel, revocation,
  counter rollback, duplicate enrollment, export/import approval, full
  HTTP flow). Full suite: **173 tests, 173 pass, 0 fail** locally;
  `npm run check:release` passes. This release also ships the previously
  unreleased public-showcase sanitization & integrity fixes below.

## Unreleased — public showcase sanitization & integrity fixes

- **Public demo fixtures:** Replaced personal seed facts and account names with a
  fictional 21-fact demo fixture (`examples/seed-demo.ts`, persona `Alex Mercer` /
  project `Northstar`) and removed an internal-only copy-paste note from `docs/`.
  Builder credit remains with Stephanie Coombs (`github.com/c00mbs`).
- **Release & CI alignment:** Reconciled the seed allowlist in
  `test/integration.test.ts` to all 21 keys (adding `work.build-freeze` and
  `records.standard`), updated the demo `person.age` assertion, guarded the
  6 sibling-directory migration tests in `test/migrate.test.ts` so they skip
  cleanly in standalone clones, activated `.github/workflows/ci.yml`, and fixed
  the unclosed code fence in `README.md`.
- **Integrity & hardening fixes (from `fix/all-recommended-fixes`, 2026-12-05):**
  - **Release integrity:** version unified at `4.4.0` across `package.json`,
    `README.md`, `SPEC.md`, `CHANGELOG.md`, and both health endpoints (`src/http.ts`,
    `src/sync.ts`); export-KDF decision documented in `SPEC.md` §5.1 (exports stay
    PBKDF2, deliberately).
  - **Recognition:** shipped default threshold `0.5` → **`0.601`** (the measured
    value); preference/goal/style traits contribute **`0`** to the recognition
    score (negative measured separation) while remaining stored traits with
    ≥2-kinds corroboration. Protocol for the real-world study:
    `docs/CALIBRATION_STUDY.md`.
  - **Recovery (opt-in, off by default):** `createRecoveryKit()` /
    `recoverFromKit()` — encrypted-export kit keyed by a generated 256-bit
    recovery key. Decision record: `docs/RECOVERY.md`.
  - **Passphrases:** minimum **14 characters** at identity creation and for
    export passphrases (unlock of existing identities is unchanged); creation
    returns a strength label and plaintext-metadata warning.
  - **Sync:** diverged values are no longer silently overwritten — `syncPull()`
    preserves incoming conflicts encrypted (`listSyncConflicts()`) and reports
    them; sync devices are bound to identity handles on the server; revocation
    responses carry `channelSeq`/`serverTime` and `checkRevocations()` warns on
    stale views.
  - **Transformer supply chain:** `scripts/download-minilm.mjs` pins SHA-256
    hashes of all four model files and fails closed on mismatch; weekly/manual
    CI job runs real-model verification.
  - **MCP adapter prototype:** `src/mcp-server.ts` + `withme mcp` CLI — stdio
    JSON-RPC tools (`list_identities`, `unlock`, `remember`, `recall`, `lock`),
    smoke-tested. Labelled prototype.
  - **Governance docs:** first-users section in `README.md`;
    `docs/HOSTED_SYNC_DECISION.md` — hosted sync NOT approved, gates listed.

## 4.4.0 — 2026-12-04

- Seed-only update prior to the 2026-12-05 seed split (extended personal facts
  were subsequently removed from the public repository and replaced with the
  21-fact fictional demo seed). No API or behaviour changes.
- **Verification (recorded 2026-12-05):** in a clean local copy of this commit,
  `npm install && npm run build && node --test dist/test/*.test.js` ran 149
  tests: 142 pass, 7 fail — 6 migration tests required sibling v1/v2/v3
  checkouts absent in standalone environments (now cleanly skipped), and 1
  seed-allowlist test failed before being reconciled.

## 4.3.0 — 2026-11-28

- Seed-only update prior to the 2026-12-05 seed split. No API or behaviour changes.

## 4.2.0 — 2026-11-25

- Seed-only update prior to the 2026-12-05 seed split. No API or behaviour changes.

## 4.1.0 — 2026-11-23

- Seed-only expansion prior to the 2026-12-05 seed split. No API or behaviour
  changes; 149/149 tests passed at release time.

## 4.0.0 — 2026-11-17

Full package v4. v1–v3 behaviour preserved (all 125 v3 tests still pass);
24 new tests prove every v4 invariant. Total: 149 tests, 0 failures,
0 skips. `npm run build` clean.

- **Pretrained transformer embeddings** (`src/transformer.ts`,
  `scripts/download-minilm.mjs`): real `all-MiniLM-L6-v2` weights run locally
  via ONNX Runtime — WordPiece tokenisation over the model's own `vocab.txt`,
  mean-pooling over attention-masked tokens, L2 normalisation, 384-dim.
  Verified: "my cat" ~ "feline companion" 0.47 vs "quarterly tax filing" 0.11,
  deterministic (cosine 1.0000), norm 1.0.
  `createTransformerEmbeddingScorer()` returns an `AsyncVectorScorer`
  (same 384-dim / cosine / 0–30 contract, positive-only); `recallAsync()`
  consumes it; sync `VectorScorer` and the local model are unchanged.
  `onnxruntime-node` is an optional peer dependency and the ~87 MB model is
  fetched by `npm run download-minilm` into `models/all-MiniLM-L6-v2/`.
  `tryUseTransformerEmbeddings()` falls back to the local model explicitly,
  never silently.
- **Instant cross-vault revocation** (`src/sync.ts`, `src/cross-vault.ts`,
  `src/api.ts`): the sync server gains a durable revocation channel
  (`sync_revocations`, POST/GET `/sync/revocations`; pulls carry channel
  state). `publishCrossVaultRevocation()` revokes and publishes atomically;
  `republishCrossVaultRevocation()` re-sends the stored notice
  (`cross_vault_revocation_notices`); `checkRevocations()` polls by cursor,
  verifies each HMAC, stamps the received record, deletes the mirror, and
  purges resurrected mirrors; `syncPull()` checks the channel first.
  `acceptCrossVaultShareViaSync()` refuses a channel-revoked share before
  any mirror is written.
- **Schema v4 migration** (`src/store.ts`, `src/migrate.ts`): v1 → v4,
  v2 → v4 and v3 → v4, backup, downgrade guard, rollback.
- **Not built in v4** (per `docs/V4_SCOPE_DRAFT.md`): real-world calibration
  (#1, needs consented real users), sync-server multi-tenancy (#4), distributed
  workflow locking (#5), hosted sync (#6, needs explicit approval).

## 3.0.0 — 2026-11-16

Full package v3. v1+v2 behaviour preserved (all 94 v2 tests still pass);
31 new tests prove every v3 invariant. Total: 125 tests, 0 failures,
0 skips. `npm run build` clean.

- **Argon2id as DEFAULT KDF** (`src/crypto.ts`, `src/vault.ts`):
  `argon2@^0.41.1` is now a hard dependency; `createIdentity()` defaults to
  Argon2id (m19,456 / t2 / p1). The sync API derives through a documented
  child-process bridge (`deriveArgon2Sync()`, passphrase on stdin only,
  ~50–150 ms per derivation). Falls back to PBKDF2 with a recorded
  `kdf-fallback` audit event if the native module cannot load. `migrateKdf()`
  moves PBKDF2 → Argon2id, opt-in. Bug fixed during v3: `node:sqlite` returns
  BLOBs as `Uint8Array`, so salt is now normalised to a real `Buffer` on every
  derivation path.
- **Cross-vault sharing** (`src/cross-vault.ts`): per-memory consent record +
  AES-256-GCM envelope sealed under a fresh per-share secret;
  `createCrossVaultShare()` / `acceptCrossVaultShare()` across different vault
  files; revocation mints a signed notice (HMAC-SHA256) and
  `applyCrossVaultRevocation()` verifies and deletes the grantee's mirror;
  `forget()` stamps cross-vault shares revoked and returns their ids.
- **Persistent sync server** (`src/sync.ts`): `MemorySyncServer({ dbPath })`
  stores envelopes and device registrations in SQLite. Re-registration never
  un-revokes a device (v2 bug fixed).
- **Local embedding model** (`src/embeddings.ts`):
  `memory-package-local-embed-v1`, 384-dim, deterministic, no downloads,
  no API key — lexicon-augmented TF-weighted random projection with L2
  normalisation. `useLocalEmbeddings()` / `createLocalEmbeddingScorer()`.
- **Multi-writer workflow execution** (`src/workflow.ts`, `src/store.ts`):
  atomic step claims via conditional UPDATE; `resume()` refuses to reset a
  running step; `recover()` skips live-claimed executions; new public
  `resumeWorkflow()` API.
- **Recognition calibration** (`src/calibration.ts`, `docs/IDENTITY_RESEARCH.md` §5):
  24 synthetic personas (seeded, reproducible), 2 sessions each; same-user mean
  0.806 (min 0.654), cross-user mean 0.260 (max 0.548), gap 0.106; recommended
  threshold **0.601**.
- **Schema v3 + migration** (`src/store.ts`, `src/migrate.ts`):
  `user_version = 3`; new tables `cross_vault_shares`, `received_shares`,
  `sync_envelopes`, `sync_devices`; v1 → v3 and v2 → v3 with backup,
  downgrade guard, rollback.
- **HTTP** (`src/http.ts`): health reported `3.0.0` (now `4.4.0`); added
  `POST /v3/cross-vault/share|accept|revoke|apply-revocation` and
  `POST /v3/calibrate`.
- **Breaking changes**: default KDF is now Argon2id (PBKDF2 identities still
  unlock); `forget()` returns `{ deleted, crossVaultSharesRevoked }`.

## 2.0.0 — 2026-11-16

Full package v2. v1 behaviour preserved (all 40 v1 tests still pass); 54 new
tests prove every v2 invariant. Total: 94 tests, 0 failures, 0 skips.

- **Argon2id KDF option** (`src/crypto.ts`, `src/vault.ts`).
- **Vector recall, opt-in** (`src/vector.ts`): pluggable `VectorScorer`,
  cosine similarity, `createKeywordVectorScorer()`.
- **Device registration & E2E encrypted sync** (`src/sync.ts`).
- **Consent-gated same-vault sharing** (`src/sharing.ts`).
- **Biometric second-factor refs** (`src/biometric.ts`).
- **Multi-process WAL concurrency + busy retry** (`src/store.ts`).
- **Schema v2 migration + backup + downgrade guard** (`src/migrate.ts`).
- **Identity signatures** (`src/identity.ts`): hashed traits only,
  explainable scores, never a credential.
- **Per-project/bot scopes** (`scope` field on memories).

## 1.0.0 — 2026-11-16

Initial release. 40 tests, 40 pass.

- Multi-identity encrypted SQLite vault (AES-256-GCM, PBKDF2 default in v1).
- Versioned memory (`fact`, `preference`, `commitment`, `correction`), idempotency,
  append-only audit log, tombstone forget.
- Deterministic explainable recall and `detectHeyItsMe()`.
- Durable resumable workflow engine.
- Encrypted export/import with conflict policies.
- TypeScript API, localhost HTTP/JSON adapter, and CLI.
