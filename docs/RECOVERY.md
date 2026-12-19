# Recovery — Decision Record

Decision date: 2026-12-05. Decided by: the integrity-fix programme
(the maintainer). Status: **implemented, opt-in, off by default.**

## The problem

Until now withME had no recovery of any kind: lost passphrase = lost
vault; lost sync pairing secret = undecryptable synced envelopes; lost
cross-vault share secret = no verifiable revocation. That is a principled
stance and, for anyone but the author, an unshippable one.

## Decision

Recovery is **opt-in and local**: `createRecoveryKit()` (src/api.ts)
generates a 256-bit recovery key and produces a recovery kit — an
ordinary encrypted export (format v2) whose export passphrase IS the
recovery key. Nothing is hosted, escrowed, or recoverable by withME or
any server. The user stores the kit file and the printed/screenshotted
recovery key in separate places.

Recovery flow: create a fresh identity in a new vault (new passphrase,
≥ 14 chars), unlock it, call `recoverFromKit()` with the kit + recovery
key. Memories import under the normal conflict policies. A wrong key
fails exactly like a wrong export passphrase, with nothing imported.
Proven by `test/fixes-2026.test.ts`.

## Trade-offs, stated honestly

- Anyone holding BOTH the kit file and the recovery key can read the
  memories. The key is a bearer secret — the instructions returned with
  the kit say so, in plain language.
- Losing both the passphrase AND the recovery key still loses the vault.
  There is no back door and this document does not pretend otherwise.
- The kit is a snapshot: memories written after kit creation are not in
  it. Users who rely on recovery must re-issue kits; the audit log
  records every `recovery-kit-created` event.
- Export encryption stays on PBKDF2 (see SPEC §5.1, export-KDF decision)
  so a kit remains importable on runtimes without the native argon2
  module — the recovery path optimises for portability, compensated by
  the recovery key's 256-bit entropy (far beyond the 14-char floor).

## Alternatives considered and rejected (for now)

- **Hosted key recovery / escrow:** rejected. It contradicts the
  user-owned, blind-server model and is gated separately in
  `docs/HOSTED_SYNC_DECISION.md`.
- **Shamir split of the passphrase among trusted contacts:** a good
  future option; deferred because it needs a contact/consent UX that
  does not exist yet, and a badly implemented split is worse than a
  well-understood recovery key.
- **Schema-level second DEK wrap slot:** workable, but the export-based
  kit achieves the same recovery with zero schema migration risk and
  reuses the most-tested code path in the package (export/import).
