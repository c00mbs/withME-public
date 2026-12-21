# Security — Memory Package v4

## Threat model

| Threat | Mitigation in v1 | Residual risk |
|---|---|---|
| Vault file stolen | Per-identity DEK wrapped by an Argon2id-derived KEK (PBKDF2-derived only as the recorded fallback, or for export files — see SPEC §5.1); values AES-256-GCM. Without the passphrase the file is opaque. | None without the passphrase; see below. |
| Export file stolen | Separate export passphrase, fresh salt per export. | None without the export passphrase. |
| Wrong passphrase / guessing | Argon2id (memory-hard) makes guessing expensive; PBKDF2 210k iterations is the recorded fallback. Identical error for unknown handle vs wrong passphrase (no oracle). | A weak passphrase is still guessable — since 2026-12-05 creation enforces ≥ 14 chars; users should use a long passphrase. |
| Unlock token stolen | 15-min TTL, HMAC-signed, revocable, identity-scoped. | Usable until expiry/revocation — keep TTL short. |
| Tampered ciphertext | GCM authentication tag fails → `AuthError`, nothing decrypted. | None. |
| Tampered export | Same GCM failure → rejected, nothing imported. | None. |
| Cross-identity access | Every query scoped by `identity_id`; token decides the identity; tests prove isolation (including 50 identities). | None in tested paths. |
| SQL injection | Parameterised queries only; validated keys/handles. Tested. | None in tested paths. |
| Logs leaking secrets | Values, passphrases, tokens are never logged. Only counts, hashes, and key names appear in logs/events. | Integrators must not log values themselves. |
| Sync server compromised | Server stores opaque AES-GCM envelopes only; it has no sync secret, passphrase, or DEK. Plaintext absence is proven by test. | An attacker with the pairing secret AND the envelopes can decrypt the synced batch — guard the secret like a passphrase. |
| Shared memory leaked after revoke | Revoke deletes the grantee's mirrored copy in the same transaction that stamps `revoked_at`; reads after revoke return null (proven by test). In v4 the revocation is also published to the sync server's channel, and every `syncPull()` checks the channel first, so a stale envelope cannot resurrect a revoked share (proven by test). | A grantee who copied a value out-of-band while the share was active keeps that copy — sharing is trust, not DRM. A grantee that never contacts the server cannot be forced to apply a revocation — instant means "on first poll/pull". |
| Revocation channel tampering | Channel records are the same HMAC-signed notices as v3; the server stores them opaquely and refuses a conflicting notice for an already-published share (first publication wins). Clients verify the HMAC against the secret hash stored at accept time before applying. | A server that drops (never stores) a revocation delays it until it is stored — the channel is a delivery mechanism, not a guarantee against a malicious server. A grantee that already applied a notice is unaffected. |
| Transformer model supply chain | The model is fetched from Hugging Face by a script the operator runs, into a local directory; the package never downloads anything at runtime. `onnxruntime-node` is an optional peer dependency, loaded only when the caller asks for the transformer. | A tampered model file or runtime could produce wrong embeddings (a correctness/availability issue, not a vault breach — embeddings never touch keys or plaintext values; the scorer only ranks memories the caller is already authorised to read). Verify model provenance (Hugging Face repo + config hidden_size check in the download script) before use in production. |
| Biometric spoofing / stolen passphrase on a new account | "Hey it's me" unlock requires passphrase **plus** a fresh WebAuthn assertion with user verification from a credential enrolled from a live session (`docs/BIOMETRIC_APPROVAL.md`). Challenges are single-use and expiring; origin/RP/flags/signature/counter are verified; biometric alone always throws `AuthError`; only credential public keys are stored. | User verification may be a device PIN (WebAuthn does not say which). Export + export passphrase still decrypts offline outside withME. Regular local `unlock()` remains passphrase-only. |
| Identity-signature misuse | Signatures store SHA-256 hashes of normalised trait values only — no plaintext values, no raw text, no biometric templates. Recognition is a signal, never a credential. | A signature cannot unlock anything and cannot reconstruct what it recognised. |
| Concurrent-write corruption | WAL + `BEGIN IMMEDIATE` + bounded busy-retry; idempotency keys make retries exactly-once. Proven with 4 concurrent processes. | None in tested paths. |
| Half-migrated vault | v1 → v2 runs in one transaction after a file backup; failure rolls back and leaves `user_version = 1`. | Keep the backup file until the migrated vault is verified. |

## What changed in v4

* **Instant revocation channel.** Revocation no longer depends on the owner
  delivering a notice out-of-band. The owner publishes the SAME signed
  notice (HMAC-SHA256, keyed by SHA-256 of the share secret) to the sync
  server's durable `sync_revocations` channel; the server stores it
  opaquely (share id, owner handle, timestamp, HMAC — no values, no share
  secrets, proven by test) and hands it to any grantee that polls. The
  channel refuses a conflicting notice for an already-published share, so
  a forged notice cannot overwrite a genuine one. `syncPull()` checks the
  channel first and purges revoked mirrors, so a stale envelope cannot
  resurrect a revoked share. The v3 notice path still works unchanged.
  Honest limit: a grantee that never contacts the server cannot be forced;
  instant means "on first poll/pull".
* **Transformer embeddings are optional and inert by default.** The
  pretrained model and its runtime are never downloaded, loaded, or
  executed unless the caller explicitly asks (`useTransformerEmbeddings()`
  / `tryUseTransformerEmbeddings()`). The model runs locally on CPU; no
  text, embedding, or memory value leaves the machine for inference. A
  missing runtime or model fails clearly and falls back to the local model
  only when the caller asks for the fallback explicitly.

## What changed in v3

* **Argon2id is the default KDF.** The native `argon2` package is a hard
  dependency. The sync API derives through a child-process bridge
  (`deriveArgon2Sync()`): the passphrase travels on the child process's
  stdin as JSON, never argv or environment, and the raw 32-byte KEK comes
  back base64 on stdout. The bridge fails closed (throws `StorageError`).
  If the native module cannot load, creation falls back to PBKDF2 and the
  fallback is recorded twice: in the stored `kek_params` and as a
  `kdf-fallback` audit event. A silent downgrade is impossible by
  construction — every creation path either uses Argon2id or records
  that it did not.
* **Cross-vault revocation is notice-based.** A revocation is a signed
  notice (HMAC-SHA256, keyed by SHA-256 of the share secret) that must be
  delivered to the grantee and applied. Until delivery, the grantee's
  mirrored copy remains readable — that is the honest limit of an offline
  envelope system, and it is documented in SPEC §16. The share secret is
  deliberately never stored; the owner must keep it from creation to
  mint a notice. If it is lost, the local record can still be stamped
  revoked but no verifiable notice can be minted.
* **Sync server persistence.** Envelopes and device registrations now live
  in SQLite when a `dbPath` is given. A restart preserves revocations.
  Re-registration never un-revokes (a v2 bug, fixed in v3). The server
  still stores opaque envelopes only and performs no decryption.
* **Salt handling.** `node:sqlite` returns BLOB columns as `Uint8Array`,
  not `Buffer`, and `Uint8Array.toString("base64")` ignores the encoding
  (it returns a comma-joined decimal string). In v3 this caused unlock to
  derive a different KEK than creation. Fixed: every derivation path
  normalises the salt to a real `Buffer`. Contributors: never call
  `.toString("base64")` on a value that might be a `Uint8Array`.

## Explicitly NOT defended in v3 (unchanged from v1/v2, plus)

- **An attacker with both the vault file and the passphrase.** That *is* the
  intended unlock path. There is no backdoor and no recovery.
- **A compromised host OS.** Keys live in RAM while unlocked; a host-level
  attacker can extract them. Use full-disk encryption and lock when done.
- **A malicious integrator.** Once a bot legitimately decrypts a value (because
  the user unlocked for it), the package cannot stop that bot misusing it.
  Choose integrators you trust; use short token TTLs and lock often.
- **Passphrase loss.** There is no recovery. Losing the passphrase loses the
  vault. Export regularly and keep the export passphrase separately.
- **Pairing-secret loss.** Losing the sync secret means synced envelopes
  cannot be decrypted on a new device (the local vault is unaffected).
  There is no recovery for the secret either — re-pair devices with a new one.
- **A revoked device that kept a local copy.** Revocation blocks future
  sync; it cannot delete data already on the device.
- **A grantee that never polls the revocation channel.** Instant revocation
  is server-mediated: it takes effect on the grantee's first poll or pull
  after publication. An offline grantee keeps its mirror until then — the
  same honest limit v3 had for undelivered notices, now bounded by the
  next server contact instead of by the owner's delivery.

## Key handling rules (for contributors)

1. Passphrases and KEKs are never stored, never logged, never returned.
2. DEKs live only in `VaultSession` memory; `lock()` / `close()` zeroes them.
3. A fresh random IV is used for every encrypted value version.
4. Export keys are derived per export with a fresh salt and zeroed after use.
5. Never add a `console.log` of a value, token, passphrase, or key. Tests
   (`test/memory.test.ts`, `test/api.test.ts`) assert plaintext values do not
   appear in the vault file; the same discipline applies to logs.
6. Never store a biometric template, embedding, or sample. Factors hold a
   provider id + opaque hash-like ref only. If a provider hands you a
   template, do not persist it — verify and discard.
7. Never put a plaintext value in a sync envelope, a share record, or a
   signature trait. Envelopes carry ciphertext; shares carry key names;
   signatures carry hashes.

## Reporting

If you find a vulnerability, do not open a public issue with a proof of
concept. Contact the package owner privately first.
