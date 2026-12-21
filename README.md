# withME

**W**herever **I** **T**ravel, **H**ave **M**y **E**verything.

▶ **2-minute demo:** [https://www.loom.com/share/53d0986b12c44c63b627e3fb1ec669b2](https://www.loom.com/share/53d0986b12c44c63b627e3fb1ec669b2)

Built by **Stephanie Coombs** ([github.com/c00mbs](https://github.com/c00mbs)) · MIT License.

withME is a foundational, local-first, user-owned memory layer for **all** AI
bots and assistants. A person says **“hey it’s me”** on a brand-new account,
unlocks their encrypted vault, and is remembered — without the assistant, the
platform, or the account owning the memory.

What makes withME stand out:
- **Multi-identity encrypted vault** — AES-256-GCM per memory value with per-identity keys wrapped by Argon2id (PBKDF2 fallback recorded explicitly, never silent) and SQLite WAL isolation proven across 50-identity vaults.
- **Strict signal-not-credential handshake** — hashed-trait recognition (`recognizeFromTraits()`) may only suggest a handle and pre-fill the unlock prompt. It never unlocks a vault. "Hey it's me" unlock requires the passphrase **plus biometric approval from an enrolled device** (WebAuthn/passkey, user verification required); biometric alone always throws by design, and no biometric template is ever stored.
- **Two-sided consent sharing & instant revocation** — share a single memory inside one vault or across separate vault files via encrypted envelopes. Revocation publishes HMAC-signed notices to a durable sync revocation channel checked automatically before every `syncPull()`.
- **Resumable SQLite workflow engine** — crash-safe, idempotent steps with atomic conditional claims, bounded retries, exponential backoff, and recovery across multi-writer processes.
- **Portable interfaces** — TypeScript in-process API, localhost HTTP/JSON adapter (`/v1`–`/v5`), and a stdio JSON-RPC **MCP adapter prototype** (`withme mcp`).

**v4.5.0** (2026-12-20) ships **biometric approval for "hey it's me"**:
passphrase first (no session issued), then a single-use, expiring WebAuthn/
passkey assertion with user verification from a device enrolled earlier —
verified in-process with zero new dependencies (CBOR, COSE keys,
ES256/384/512 + RS256 + EdDSA signatures, counter/clone checks). Credential
public keys travel inside encrypted exports so the enrolled device still
approves after import into a fresh account. See
[`docs/BIOMETRIC_APPROVAL.md`](docs/BIOMETRIC_APPROVAL.md), including its
honest limits. 173/173 tests pass, locally and in CI (see CHANGELOG).

**v4.4.0** (2026-12-04, with subsequent public-showcase cleanup & integrity fixes)
ships pretrained local ONNX MiniLM-L6-v2 transformer embeddings (optional),
instant cross-vault revocation via the sync server's revocation channel,
opt-in local recovery kits, handle-scoped sync devices with encrypted conflict
preservation, and a **21-fact** fictional demo seed (`examples/seed-demo.ts`).
See [`CHANGELOG.md`](CHANGELOG.md) for full release history.

> **Scope decision (2026-11-16):** v1 is for ALL from the start. Single-user use
> is one identity in the vault, never a separate code path.

## What it does

- **Multi-identity vault** — many people, one vault file, each cryptographically
  and logically isolated.
- **Encrypted at rest** — AES-256-GCM per memory value; per-identity keys wrapped
  by an Argon2id-derived key (PBKDF2 fallback when the native module is absent). No plaintext values on disk.
- **Versioned memory** — corrections supersede, never silently overwrite. Full
  history, append-only audit log.
- **Deterministic recall** — scored, explainable, identity-scoped.
- **Durable workflows** — crash-safe, resumable, bounded retries, idempotent steps.
- **Portable** — encrypted export/import moves an identity between accounts,
  bots, and machines. v2 exports are version 2; v1 exports still import.
  Exports also carry WebAuthn credential public keys (inside the encrypted
  payload) so biometric approval survives the move.
- **Syncable** — end-to-end encrypted sync to a reference server that never
  sees plaintext; devices register and can be revoked; offline-first.
- **Shareable, with consent** — share one memory with one person — same vault
  or a different vault file — revoke it and the copy is deleted. No sharing
  without explicit consent.
- **Recognisable** — identity signatures (hashed traits only) let three
  independent accounts running the same user recognise each other.
- **Biometric approval** — `beginHeyItsMeUnlock()` verifies the passphrase
  without issuing a session; `completeHeyItsMeUnlock()` requires a fresh
  WebAuthn assertion (user verification required) from an enrolled device.
  Single-use, expiring, replay- and clone-checked. No template stored.
- **Three ways in** — TypeScript API in-process, HTTP/JSON on localhost, or
  stdio MCP prototype (`withme mcp`).

## What's new in v4

| Feature | One-liner |
|---|---|
| Pretrained transformer embeddings | `useTransformerEmbeddings()` — sentence-transformers/all-MiniLM-L6-v2, run locally via ONNX Runtime, 384-dim, same 0–30 scorer contract as the local model (async: `recallAsync()`). Verified: "my cat" ~ "feline companion" 0.47 vs "quarterly tax filing" 0.11, deterministic. `onnxruntime-node` is an OPTIONAL peer dependency and the ~87 MB model is fetched by `npm run download-minilm` (SHA-256 pinned, fail closed) — neither is bundled, and the package installs/tests cleanly without them. Missing runtime or model fails clearly; `tryUseTransformerEmbeddings()` falls back to the local model explicitly, never silently. See `docs/TRANSFORMER_EMBEDDINGS.md`. |
| Instant revocation channel | `publishCrossVaultRevocation()` revokes a cross-vault share AND publishes the signed notice to the sync server's durable revocation channel in one call. Any grantee that polls (`checkRevocations()`) or pulls (`syncPull()`, which checks first) loses the mirror immediately — no owner delivery needed. `acceptCrossVaultShareViaSync()` refuses a share already revoked on the channel before any mirror is written. The notice is unchanged (same HMAC scheme); the channel only changes delivery. `republishCrossVaultRevocation()` re-sends a stored notice. See `docs/INSTANT_REVOCATION.md`. |
| Migration | `migrateVault()` now handles v1 → v4, v2 → v4 and v3 → v4; backup, downgrade guard, rollback. New table: `cross_vault_revocation_notices` (stored notices, minted at revoke time). |

## What's new in v3

| Feature | One-liner |
|---|---|
| Argon2id default | `argon2` is now a hard dependency. `createIdentity()` / `unlock()` use Argon2id (m19,456 / t2 / p1) out of the box; the sync API derives through a documented child-process bridge. If the native module can't load, creation falls back to PBKDF2 and records a `kdf-fallback` audit event — never silent. `migrateKdf()` moves PBKDF2 → Argon2id, opt-in. |
| Cross-vault sharing | `createCrossVaultShare()` seals one memory into an AES-256-GCM envelope; `acceptCrossVaultShare()` mirrors it into a different vault file. Revocation mints a signed notice (`revokeCrossVaultShare()`), `applyCrossVaultRevocation()` verifies and deletes the mirror. Consent is mandatory on both sides. |
| Persistent sync | `new MemorySyncServer({ dbPath })` — SQLite-backed. Restart the server on the same file and envelopes + device revocations survive. Re-registration never un-revokes (v2 bug, fixed). |
| Local embeddings | `useLocalEmbeddings()` — `memory-package-local-embed-v1`, 384-dim, deterministic, no downloads, no API key. "feline companion" now finds the cat memory keyword recall misses. Default recall is unchanged when the scorer is off. A transformer (e.g. ONNX all-MiniLM-L6-v2) can replace it behind the same interface. |
| Multi-writer workflows | Atomic step claims (conditional UPDATE); two processes racing to resume one failed execution run each step exactly once. `recover()` skips live-claimed executions. New `resumeWorkflow()` API. |
| Calibration | `calibrateRecognition()` — 24 synthetic personas, ROC table, FPR/FNR, per-kind separation contributions, recommended threshold **0.601** (measured). Three-account demo case: all pairs recognised, control rejected. `npm run test:calibrate`. |
| Migration | `migrateVault()` now handles v1 → v3 and v2 → v3; backup, downgrade guard, rollback. |

## What's new in v2

| Feature | One-liner |
|---|---|
| Argon2id KDF | `createIdentityAsync({kdf: "argon2id"})` when the optional `argon2` package is installed; otherwise PBKDF2, recorded honestly. `migrateKdf()` moves PBKDF2 → Argon2id on re-unlock, opt-in. |
| Vector recall | `setVectorScorer(createKeywordVectorScorer("toy", embed))` + `recall(token, {useVector: true, vector})`. Default recall is exactly v1. |
| Sync | `MemorySyncServer` (reference, in-memory in v2, SQLite-backed in v3) + `syncPush` / `syncPull` with a pairing `syncSecret` shared between your own devices. Server stores opaque envelopes only. |
| Sharing | `shareMemory(ownerToken, granteeToken, {consent: true, ...})`; `revokeShare()` deletes the grantee's copy. |
| Biometric | `enrollBiometricFactor()` + `unlockWithPassphraseAndBiometric()`. `unlockWithBiometric()` always throws — by design. No template is ever stored. (Superseded for "hey it's me" by real WebAuthn approval in v4.5 — see top of this README.) |
| Concurrency | WAL + busy-retry; 4 concurrent processes writing one vault lose nothing. |
| Migration | `MemoryPackage.migrateVault(path)` / CLI `withme migrate --path <vault.db>`; backup before migrate, downgrade guard, rollback on failure. |
| Identity signature | `recordIdentityObservation()` / `recognizeFromTraits()` — hashed traits, explainable scores, threshold 0.601 + ≥2 trait kinds. See `docs/IDENTITY_RESEARCH.md`. |
| Scopes | `remember(..., {scope: "echo"})` — per-project/bot partitioning; identity stays portable. |

## Install

Requires Node.js ≥ 22 (uses built-in `node:sqlite`).

```bash
npm install
npm run build
npm run check:release
npm test
```

Runtime dependencies: `argon2` only (hard dependency since v3 — the Argon2id
KDF). `onnxruntime-node` is an OPTIONAL peer dependency for the v4 transformer
embeddings: it is never auto-installed (`peerDependenciesMeta.optional`) and
nothing in v1–v3 behaviour needs it. Dev dependencies add TypeScript and
`onnxruntime-node` so the real-model tests can run where the model is downloaded.

## Quick start (TypeScript)

```typescript
import { MemoryPackage } from "withme";

const pkg = new MemoryPackage({ path: "./my.vault.db" });

// 1. Create an identity (once per person; min 14-character passphrase)
pkg.createIdentity({
  displayName: "Alex Mercer",
  handle: "alex",
  passphrase: "a-long-passphrase-only-you-know",
});

// 2. "Hey, it's me" — unlock
const tok = pkg.unlock({ handle: "alex", passphrase: "a-long-passphrase-only-you-know" });

// 3. Remember
pkg.remember(tok.token, {
  type: "fact",
  key: "education.school",
  value: "Cascade State University",
  source: "user-stated",
});

// 4. Recall
const results = pkg.recall(tok.token, { text: "school" });
// → [{ memory: { key: "education.school", value: "Cascade State University", ... },
//      score: 40, matchedOn: ["text"] }]

// 5. Lock when done
pkg.lock(tok.token);
pkg.close();
```

## The “hey it’s me” handshake

**What a recognition match does — and only this:** it may suggest the
person's handle and pre-fill the unlock prompt. It never unlocks anything,
never grants access, and has no other effect. Anything more is a bug.

Recognition is a **signal**, never a credential: `detectHeyItsMeDetailed()`
and `recognizeFromTraits()` can say "this looks like alex", but recognition
alone unlocks nothing.

1. User says “hey it’s me” (or equivalent). `pkg.detectHeyItsMe(text)` can detect it.
2. Assistant asks for handle + passphrase. It never stores or logs them.
3. Assistant calls `beginHeyItsMeUnlock()`. The passphrase is verified
   **without issuing a session**; a wrong passphrase fails exactly like an
   unknown handle — no user-enumeration oracle. A single-use, expiring
   approval challenge is minted.
4. The user's enrolled device approves with fingerprint/face (WebAuthn user
   verification). The host shows what is being approved before prompting.
5. Assistant calls `completeHeyItsMeUnlock()` with the signed assertion;
   only then is the short-lived unlock token issued (15 min default).
6. On expiry, re-prompt. On sign-out, call `lock()`.

Enrollment happens once, from an already-unlocked session
(`beginWebAuthnRegistration()` / `completeWebAuthnRegistration()`), so
holding only the passphrase is never enough to enroll a new device.
Regular local `unlock()` remains passphrase-only for same-device use and
recovery; the biometric gate guards the cross-account "hey it's me" path.
Full contract and honest limits: [`docs/BIOMETRIC_APPROVAL.md`](docs/BIOMETRIC_APPROVAL.md).

## HTTP adapter

```bash
npm run serve -- --path ./my.vault.db --port 0   # localhost only, ephemeral port
# (runs: node dist/src/cli.js serve)
```

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | — | Liveness |
| POST | `/v1/identities` | — | Create identity |
| POST | `/v1/unlock` | — | Unlock → token |
| POST | `/v1/lock` | Bearer token | Lock / revoke |
| GET | `/v1/identities` | Bearer token | List identities |
| POST | `/v1/remember` | Bearer token | Remember a memory |
| GET | `/v1/recall?text=…&type=…&key=…&limit=…` | Bearer token | Recall |
| GET | `/v1/memories` | Bearer token | List current memories |
| POST | `/v1/forget` | Bearer token | Forget a memory |
| POST | `/v1/export` | Bearer token | Export (needs `confirm: true`) |
| POST | `/v1/import` | Bearer token | Import an export file |
| POST | `/v4/cross-vault/publish-revocation` | Bearer token | Revoke + publish to the revocation channel |
| POST | `/v4/cross-vault/republish-revocation` | Bearer token | Re-publish a stored revocation notice |
| POST | `/v4/revocations/check` | Bearer token | Poll the revocation channel and apply notices |
| POST | `/v4/cross-vault/accept-via-sync` | Bearer token | Accept a share, refusing channel-revoked ones |
| POST | `/v4/recall-async` | Bearer token | Async recall (transformer vector signal) |
| GET | `/v4/transformer-status` | — | Transformer availability (runtime + model files) |
| POST | `/v5/webauthn/register/begin` | Bearer | Begin passkey enrollment (live session) |
| POST | `/v5/webauthn/register/complete` | Bearer | Complete passkey enrollment |
| GET | `/v5/webauthn/credentials` | Bearer | List enrolled credentials (public keys) |
| POST | `/v5/webauthn/credentials/revoke` | Bearer | Revoke a credential |
| POST | `/v5/hey-its-me/begin` | — | Passphrase verified; biometric-approval challenge issued, no session yet |
| POST | `/v5/hey-its-me/complete` | — | Enrolled-device assertion verified; session issued |
| POST | `/v5/hey-its-me/cancel` | — | Cancel a pending approval |

Errors are always `{ error: { code, message } }` with the HTTP status from
`SPEC.md` §7. Values, passphrases, and tokens are never logged.

## Demo seed user

```bash
npm run test:seed
```

Creates a demo vault using **21 fictional facts** (`examples/seed-demo.ts`,
persona `Alex Mercer` / project `Northstar`), records an identity signature
(hashed traits only), recalls sample facts back, and prints a pass/fail summary.
No real personal data is committed in this repository; `npm run check:release`
enforces that `SEED_FACTS` matches the allowlist in `test/integration.test.ts`.

## Memory types and keys

| Type | Meaning |
|---|---|
| `fact` | A durable true statement (`person.name`, `education.school`) |
| `preference` | How the person wants to be treated (`assistant.tone`) |
| `commitment` | A standing agreement (`work.mode`) |
| `correction` | A correction — same code path as `remember`, `source: "correction"` |

Keys are lowercase dot-namespaced: `^[a-z0-9]+(\.[a-z0-9-]+)+$`.

## Versioning, correction, forget

- Same key + same value → idempotent no-op, no new version.
- Same key + different value → new version; old version superseded, history kept.
- `correct()` requires a non-empty `reason` and is audited.
- `forget()` hard-deletes all versions and writes a tombstone audit event first
  (the tombstone contains no value). Forget is irreversible.

## Workflows

```typescript
const result = await pkg.runWorkflow(tok.token, {
  name: "seed-demo",
  version: 1,
  steps: [
    { name: "remember-name", run: () => pkg.remember(tok.token, { /* … */ }) },
    { name: "remember-school", run: () => pkg.remember(tok.token, { /* … */ }) },
  ],
}, { seed: true });
```

- SQLite is the source of truth; committed steps survive restarts.
- Steps have independent state, bounded retries (transient only), exponential
  backoff, and transactional commits.
- `recoverWorkflows()` resumes interrupted runs; completed steps are never re-run.
- Resuming a `failed` execution grants a fresh attempt budget for the first
  incomplete step only. A changed definition can never resume an old execution.

## Export / import

```typescript
const file = pkg.exportIdentity(tok.token, {
  exportPassphrase: "export-passphrase",
  confirm: true, // required
});
// …move `file` to a new account, bot, or machine…
pkg2.importIdentity(tok2.token, {
  exportData: file,
  exportPassphrase: "export-passphrase",
  conflictPolicy: "supersede", // or "keep-existing" | "error"
});
```

Exports are encrypted with a separate export passphrase. Import conflicts are
handled by explicit policy; `error` aborts the whole import transactionally.

## Who withME is for first

The data model is for ALL users from v1 — that is a design principle, not a
go-to-market claim. The first external users are **AI power users with
multiple assistants/accounts** — people who feel the "starting blank" pain on
every new account, and who are technical enough to manage a passphrase and a
recovery kit. They are also the recruitment pool for the real-world
recognition calibration study (see `docs/CALIBRATION_STUDY.md`). Broad
consumer release waits on the recovery and hosted-sync gates in
`docs/HOSTED_SYNC_DECISION.md`.

## Testing

```bash
npm test                 # build + full suite (unit + integration)
npm run check:release    # version + seed/allowlist consistency check
npm run test:seed        # fictional demo-user end-to-end check
npm run test:calibrate   # synthetic persona ROC calibration
npm run download-minilm  # fetch the MiniLM ONNX model (optional, v4)
npm run test:transformer # real-model demo (needs the model + onnxruntime-node)
```

Tests prove: vault auth and token rules, versioning and idempotency, deterministic
recall, multi-user isolation (including a 50-identity vault), export/import
round-trips and conflict policies, workflow retries/resume/recovery, HTTP
end-to-end, tampered ciphertext/export rejection, and SQL-injection neutralisation.
Sibling-version migration tests skip cleanly when prior `memory-package-v1/v2/v3`
checkouts are absent in a standalone clone.

## Extending

- **New memory type:** add it to `MEMORY_TYPES` in `src/types.ts` (minor version).
- **New recall signal:** add it to `scoreMemory()` in `src/recall.ts` with a test
  proving determinism.
- **New workflow:** define a `WorkflowDefinition` and run it via
  `pkg.runWorkflow()` — no engine changes needed.
- **New transport:** implement the same operations as `src/http.ts` against
  `MemoryPackage`; the facade is transport-agnostic.

See [`SPEC.md`](SPEC.md) for the full specification and [`docs/SECURITY.md`](docs/SECURITY.md)
for the threat model.
