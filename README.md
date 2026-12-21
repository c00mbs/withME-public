# withME

**W**herever **I** **T**ravel, **H**ave **M**y **E**verything.

[![CI](https://github.com/c00mbs/withME-public/actions/workflows/ci.yml/badge.svg)](https://github.com/c00mbs/withME-public/actions/workflows/ci.yml)
![Tests](https://img.shields.io/badge/tests-173%2F173_passing-brightgreen)
![Node](https://img.shields.io/badge/node-%E2%89%A522-339933)
![License](https://img.shields.io/badge/license-MIT-blue)

▶ **2-minute demo:** [loom.com/share/53d0986b](https://www.loom.com/share/53d0986b12c44c63b627e3fb1ec669b2)

Built by **Stephanie Coombs** ([github.com/c00mbs](https://github.com/c00mbs)) · MIT License.

withME is a foundational, local-first, user-owned memory layer for **all** AI
bots and assistants. A person says **“hey it’s me”** on a brand-new account,
proves it, unlocks their encrypted vault, and is remembered — without the
assistant, the platform, or the account owning the memory.

## “Hey, it’s me” — how trust works

Recognition is a **signal**, never a credential. Hashed-trait recognition may
suggest a handle and pre-fill the unlock prompt; it never unlocks anything.
Unlocking a fresh account takes two factors:

```text
"hey it's me" + passphrase   →  verified, NO session issued yet
        ↓
enrolled phone approves      →  fingerprint / face (WebAuthn user verification)
        ↓
signed assertion verified    →  session issued (15 min default)
```

- **Enrollment only from a live session** — holding only the passphrase is
  never enough to enroll a new device, so a thief cannot enroll their own face.
- **Single-use, expiring challenges** — replay, tampering, wrong origin/RP,
  missing user verification, and cloned-authenticator counters are all refused.
- **No biometric template is ever stored** — only the credential public key,
  which travels inside encrypted exports so the enrolled device still approves
  after import into a fresh account.
- Biometric alone always throws, by design. Regular local `unlock()` remains
  passphrase-only for same-device use and recovery.

Full contract and honest limits: [`docs/BIOMETRIC_APPROVAL.md`](docs/BIOMETRIC_APPROVAL.md).

## What makes withME stand out

- **Multi-identity encrypted vault** — AES-256-GCM per memory value,
  per-identity keys wrapped by Argon2id (PBKDF2 fallback recorded explicitly,
  never silent), SQLite WAL isolation proven across 50-identity vaults.
- **Versioned, auditable memory** — corrections supersede, never silently
  overwrite; full history and an append-only audit log.
- **Deterministic recall** — scored, explainable, identity-scoped, with
  optional local embeddings and pretrained ONNX MiniLM transformer embeddings.
- **Two-sided consent sharing & instant revocation** — share one memory
  inside a vault or across vault files via encrypted envelopes; revocation
  publishes HMAC-signed notices to a durable sync channel checked before
  every `syncPull()`.
- **Resumable workflow engine** — crash-safe, idempotent steps with atomic
  claims, bounded retries, and recovery across multi-writer processes.
- **Portable interfaces** — TypeScript in-process API, localhost HTTP/JSON
  adapter (`/v1`–`/v5`), and a stdio JSON-RPC MCP adapter prototype
  (`withme mcp`).

## Latest release

**v4.5.0** (2026-12-20) ships **biometric approval for “hey it’s me”**:
passphrase first (no session issued), then a single-use, expiring WebAuthn/
passkey assertion with user verification from a device enrolled earlier —
verified in-process with zero new dependencies (CBOR, COSE keys,
ES256/384/512 + RS256 + EdDSA signatures, counter/clone checks).
**173/173 tests pass, locally and in CI.** See [`CHANGELOG.md`](CHANGELOG.md).

> **Scope decision (2026-11-16):** v1 is for ALL from the start. Single-user
> use is one identity in the vault, never a separate code path.

## Install

Requires Node.js ≥ 22 (uses built-in `node:sqlite`).

```bash
npm install
npm run build
npm run check:release
npm test
```

Runtime dependencies: `argon2` only. `onnxruntime-node` is an **optional**
peer dependency for transformer embeddings — never auto-installed, and the
package installs and tests cleanly without it.

## Quick start

```typescript
import { MemoryPackage } from "withme";

const pkg = new MemoryPackage({ path: "./my.vault.db" });

// 1. Create an identity (once per person; min 14-character passphrase)
pkg.createIdentity({
  displayName: "Alex Mercer",
  handle: "alex",
  passphrase: "a-long-passphrase-only-you-know",
});

// 2. Unlock (same-device; cross-account unlock adds biometric approval —
//    beginHeyItsMeUnlock() → enrolled-device assertion → completeHeyItsMeUnlock())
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

// 5. Lock when done
pkg.lock(tok.token);
pkg.close();
```

## Core guarantees

| Area | Guarantee |
|---|---|
| Encryption | AES-256-GCM per value; Argon2id-wrapped per-identity keys; no plaintext values on disk |
| Memory | Versioned; corrections supersede with reason; `forget()` hard-deletes with a value-free tombstone |
| Recall | Deterministic, scored, explainable, identity-scoped |
| Portability | Encrypted export/import between accounts, bots, machines; v1 exports still import |
| Sync | End-to-end encrypted; reference server never sees plaintext; devices register and can be revoked |
| Sharing | Explicit consent on both sides; revoke and the copy is deleted |
| Recognition | Hashed traits only; a match may suggest a handle, never grant access |
| Workflows | SQLite-backed, resumable, bounded retries, completed steps never re-run |

Memory types: `fact`, `preference`, `commitment`, `correction`. Keys are
lowercase dot-namespaced: `^[a-z0-9]+(\.[a-z0-9-]+)+$`.

## HTTP adapter

```bash
npm run serve -- --path ./my.vault.db --port 0   # localhost only, ephemeral port
```

<details>
<summary>Endpoints (/v1–/v5)</summary>

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | — | Liveness |
| POST | `/v1/identities` | — | Create identity |
| POST | `/v1/unlock` | — | Unlock → token |
| POST | `/v1/lock` | Bearer | Lock / revoke |
| GET | `/v1/identities` | Bearer | List identities |
| POST | `/v1/remember` | Bearer | Remember a memory |
| GET | `/v1/recall?text=…` | Bearer | Recall |
| GET | `/v1/memories` | Bearer | List current memories |
| POST | `/v1/forget` | Bearer | Forget a memory |
| POST | `/v1/export` | Bearer | Export (needs `confirm: true`) |
| POST | `/v1/import` | Bearer | Import an export file |
| POST | `/v4/cross-vault/publish-revocation` | Bearer | Revoke + publish to revocation channel |
| POST | `/v4/cross-vault/republish-revocation` | Bearer | Re-publish a stored notice |
| POST | `/v4/revocations/check` | Bearer | Poll revocation channel and apply |
| POST | `/v4/cross-vault/accept-via-sync` | Bearer | Accept a share, refusing channel-revoked ones |
| POST | `/v4/recall-async` | Bearer | Async recall (transformer vector signal) |
| GET | `/v4/transformer-status` | — | Transformer availability |
| POST | `/v5/webauthn/register/begin` | Bearer | Begin passkey enrollment (live session) |
| POST | `/v5/webauthn/register/complete` | Bearer | Complete passkey enrollment |
| GET | `/v5/webauthn/credentials` | Bearer | List enrolled credentials (public keys) |
| POST | `/v5/webauthn/credentials/revoke` | Bearer | Revoke a credential |
| POST | `/v5/hey-its-me/begin` | — | Passphrase verified; approval challenge issued, no session yet |
| POST | `/v5/hey-its-me/complete` | — | Enrolled-device assertion verified; session issued |
| POST | `/v5/hey-its-me/cancel` | — | Cancel a pending approval |

Errors are always `{ error: { code, message } }` with the HTTP status from
`SPEC.md` §7. Values, passphrases, and tokens are never logged.

</details>

## Demo & testing

```bash
npm run test:seed        # 21-fact fictional demo user (Alex Mercer / Northstar)
npm test                 # build + full suite — 173 tests
npm run check:release    # version + seed/allowlist consistency
npm run test:calibrate   # synthetic persona ROC calibration (threshold 0.601)
npm run download-minilm  # fetch the MiniLM ONNX model (optional)
npm run test:transformer # real-model demo (needs model + onnxruntime-node)
```

No real personal data is committed in this repository; `check:release`
enforces that the demo seed matches its allowlist. Tests prove vault auth and
token rules, versioning, deterministic recall, 50-identity isolation,
export/import round-trips, workflow recovery, HTTP end-to-end, biometric
approval adversarial cases, and tamper rejection.

## Release history

| Version | Headline |
|---|---|
| **v4.5.0** | Biometric approval for “hey it’s me” — passphrase + WebAuthn enrolled-device assertion |
| v4.4.0 | Pretrained ONNX MiniLM embeddings, instant cross-vault revocation, recovery kits, 21-fact demo seed |
| v4.0.0 | Transformer embeddings, revocation channel, multi-writer workflows |
| v3 | Argon2id default, cross-vault sharing, persistent sync, local embeddings, calibration |
| v2 | Vector recall, sync, consent sharing, identity signatures, scopes |
| v1 | Encrypted multi-identity vault, versioned memory, deterministic recall, export/import |

Full history: [`CHANGELOG.md`](CHANGELOG.md) · Specification: [`SPEC.md`](SPEC.md) ·
Threat model: [`docs/SECURITY.md`](docs/SECURITY.md) ·
Architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## Who withME is for first

The data model is for ALL users from v1 — that is a design principle, not a
go-to-market claim. The first external users are **AI power users with
multiple assistants/accounts** — people who feel the “starting blank” pain on
every new account, and who are technical enough to manage a passphrase and a
recovery kit. Broad consumer release waits on the recovery and hosted-sync
gates in [`docs/HOSTED_SYNC_DECISION.md`](docs/HOSTED_SYNC_DECISION.md).
