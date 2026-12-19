# Memory package v4 — scope draft (not started)

Prepared: 2026-11-16 evening (America/New_York), after v3 landed.
Status: DRAFT for Alex's decision. No v4 code has been built.

## Where v3 ended (verified 2026-11-16)
- v3.0.0: 125 tests, 125 pass, 0 fail, build clean, seed pass.
- Argon2id default KDF, cross-vault sharing, persistent SQLite sync,
  local 384-dim embedding model, multi-writer workflows, calibration.
- Calibration (model rates, NOT real-world rates): same-user mean 0.806,
  cross-user mean 0.260, recommended threshold 0.601.
  Alex's three-account case: Echo–Nova 0.857, Echo–Atlas 0.800,
  Nova–Atlas 0.800 — all recognised. Control user: 0.028, rejected.
- Source: `SPEC.md` §17, `docs/IDENTITY_RESEARCH.md` §5.

## The six v4 items, verbatim from SPEC §17
1. Real-world recognition calibration on a larger consented dataset
   (v3 calibrates on synthetic personas; model rates are not real-world rates).
   IDENTITY_RESEARCH §5: needs N ≥ 20 real users, ≥ 2 sessions each.
2. Pretrained transformer embedding behind the scorer interface
   (ONNX all-MiniLM-L6-v2 adapter; v3 ships the deterministic local model).
3. Instant cross-vault revocation via the sync server's revocation channel
   (v3 revocation propagates by delivered notice; until delivery, the
   grantee's copy remains readable).
4. Sync-server multi-tenancy and access control beyond device revocation.
5. Workflow execution across processes for the same execution with
   distributed locking (v3 proves atomic step claims on one file).
6. A hosted sync service with E2E-encrypted backups and key recovery
   ceremonies (recovery must stay user-controlled; no backdoor).

## Recommended order — what can be built now vs. what needs a decision
- Buildable now, no other people needed: #2 (ONNX MiniLM adapter, same
  384-dim interface, same VectorScorer contract) and #3 (instant revocation
  channel). These are the natural v4 core.
- Needs a decision first: #6 (hosted sync). Alex said on 2026-11-16
  she doesn't normally build that way and found it scary; v1–v3 are
  local-first on purpose. Do NOT start hosted work until she approves
  hosting, and keep it opt-in.
- Needs other people + consent first: #1. Cannot be faked with more
  synthetic personas — that would just repeat v3. Needs a consent protocol,
  a dataset plan, and real volunteers. Do not collect anyone's data for
  this until she approves the protocol.
- Defer until #3/#6 are settled: #4 and #5 (they depend on how the sync
  server grows).

## Decisions Alex needs to make
A. Start v4 with #2 + #3 only? (recommended)
B. Also approve hosted sync (#6) now, or keep v4 local-first?
C. For #1: approve drafting a consent + recruitment plan, or park it?
D. Atlas / Nova transcripts: the earlier research idea was to use her chats
   with Atlas and Nova as the dataset. She has not shared those transcripts
   (Echo cannot reach the other accounts). If she wants that, she needs
   to paste/export them — that is the only way to add her real three-account
   data to calibration.

## What v4 is NOT (guardrails carried from v1–v3)
- Recognition stays a signal only, never a credential. Handle + passphrase
  always unlocks.
- No plaintext values in signatures, events, or calibration reports.
- No real-user data without explicit consent.
- Spec first, tests for every claim, same as v1–v3.
