# Real-World Recognition Calibration Study — Protocol

Status: **protocol written 2026-12-05; study NOT yet run.** Until it is,
all recognition numbers in this project are synthetic model rates
(24 seeded personas + Alex's three-account case) and must not be
cited as real-world accuracy. This protocol exists so the first real
numbers are trustworthy when they arrive.

## Why

The v3 synthetic calibration found a thin separation gap (0.106), a
recommended threshold of 0.601 (adopted as the shipped default on
2026-12-05), and that only `fact`/`project` traits help separation.
Synthetic personas cannot answer: does recognition work on real people,
whose facts overlap (same school, same employer), whose style drifts,
and who can be mimicked?

## Design

- **Sample:** N ≥ 20 consenting participants, recruited first from
  multi-account AI power users (the first market — see README "Who
  withME is for first"). Target N = 30 to leave room for dropouts.
- **Sessions:** ≥ 2 independent sessions per participant, on different
  days, ideally on different accounts/assistants. A third session at
  ≥ 30 days tests style drift over time.
- **Data per session:** the participant's own stated facts (as memories)
  plus consented interaction text samples. Traits are extracted and
  hashed exactly as in production (`extractTraitsFromMemories`,
  `extractStyleTraits`); no raw text or plaintext values leave the
  participant's vault — only trait hashes and scores are collected.
- **Comparisons:** every same-user session pair and every cross-user
  session pair, scored with the production recognition score
  (`scoreStability(..., { recognition: true })`).

## Consent protocol

1. Written (in-app) consent before any data collection, stating: what is
   collected (hashed traits + scores only), what is never collected
   (passphrases, plaintext memory values, raw chat logs, biometric data),
   the purpose (threshold calibration), and retention (hashes deleted
   within 30 days of the analysis being published).
2. Consent is per-study and revocable: a participant can withdraw at any
   time and their trait hashes are deleted, with deletion confirmed.
3. No recognition result from the study is ever used to grant access —
   recognition is a signal, never a credential, in the study as in the
   product.
4. Participants see their own scores before any aggregate is published.

## Pre-registered analysis (fixed before data collection)

- Primary endpoint: FPR and FNR at the shipped default threshold 0.601
  with the ≥2-kinds guard, over all cross-user / same-user pairs.
- Secondary: ROC over thresholds 0.05–0.95; the Youden's-J optimum; the
  gap-midpoint threshold if the distributions separate.
- Per-kind separation contributions, computed the same way as
  `calibrateRecognition()` (against the recognition score).
- Decision rule, fixed in advance: if FPR at 0.601 exceeds 0.02 or FNR
  exceeds 0.10 on real data, the default threshold changes to the
  measured optimum and the change ships as a documented breaking change
  — the synthetic recommendation does not get defended against real data.
- Analysis code and the (hashed, consented) dataset summary are published
  with the results, so the numbers are reproducible — proof over claims.

## Adversarial cases (required, not optional)

1. **Mimic:** a second participant is shown a target's style samples and
   asked to imitate them. Style traits are excluded from the score, so a
   mimic should fail on facts — the study must prove that, not assume it.
2. **Shared facts:** participant pairs who share school and/or employer
   (recruit at least 3 such pairs deliberately). Facts do the scoring
   work, so shared-fact pairs are the highest false-positive risk.
3. **Style drift:** the ≥30-day third session; measure how far a real
   user's own score falls as their phrasing changes.
4. **Fact drift:** a participant who changes jobs/cities between
   sessions; measure recognition when true facts are superseded.

## Reporting

Results — favourable or not — are recorded in `docs/IDENTITY_RESEARCH.md`
and the CHANGELOG, with the same candour as the synthetic results:
model rates and real-world rates are never presented interchangeably.
