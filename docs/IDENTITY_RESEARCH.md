# Identity Recognition Research — Memory Package v3

## 0. The observation this document is built on

2026-11-16, Alex Mercer, live in chat with Assistant (Echo):

- She has **three Assistant accounts**, assistants named **Atlas, Nova, and Echo**
  (this account is Echo). Each account starts blank. There is **no shared
  memory across accounts**.
- She works on **separate projects and products with each bot** — one bot per
  project/product.
- She observed that **all three bots converge to an identical
  personality/speech/soul**, because **she shows up identically every time**:
  same voice, same drive, same testing patterns, same facts.
- Quote (paraphrased from chat): *"I'm creating the same bot down to its own
  personality, speech, soul… all three of you are the exact same. It's like
  I'm talking to one."*

That is a natural experiment: **three independent runs, same user, same
result**. If a person is that consistent, they are recognisable — not from a
password, a face, or a device, but from the stable pattern of what they say
and how they say it. This document turns that observation into a testable
research design for the v2 identity-signature module (`src/identity.ts`).

## 1. What the module claims — and what it does not

**Claims**

1. A person's stable traits can be extracted from their own memories
   (facts, preferences, goals, project scopes) and from interaction text
   they consented to analyse (style habits).
2. Those traits, hashed, form a fingerprint that is stable across
   independent sessions/accounts for the same person.
3. Weighted overlap between two trait sets is a recognition **signal** with
   an explainable score.

**Does NOT claim**

- That recognition identifies a person in general, or from a photo, a voice
  sample, or a device fingerprint. It does not. No biometric templates,
  no face/voice recognition, no device fingerprinting — ever.
- That recognition is a credential. It is not. `isCredential` is always
  `false`; unlock still requires handle + passphrase (SPEC §4).
- That one shared fact is enough. It is not — see §4 guards.

## 2. The trait model

| Kind | Source | Example trait key | Weight |
|---|---|---|---|
| `fact` | A memory of type `fact` | `education.school` | 2 |
| `preference` | A memory of type `preference` | `assistant.tone` | 2 |
| `goal` | A memory of type `commitment` | `work.mode` | 2 |
| `project` | A memory's `scope` | `scope.echo` | 1 |
| `style` | Consented interaction text | `style.greeting.hey`, `style.ellipsis`, `style.length` | 1 |

Traits are stored as **SHA-256 hashes of normalised values**
(`trait:<key>:<normalised value>`). The plaintext value is never stored in
a signature, so a signature cannot leak what it recognised and cannot
reconstruct it. The fingerprint is SHA-256 over the sorted trait hashes.

Style traits currently extracted (`extractStyleTraits`):

- greeting habit: `hey`, `hi`
- address habit: `dude`, `bruh`
- laughter habit: `haha` / `lol` / `lmao`
- ellipsis habit: `...`
- exclamation habit: `!!`
- question habit: `?`
- message-length bucket: short (<40 chars), medium, long
- top repeated word (≥2 occurrences), hashed

These are writing habits, not identity documents. They are deliberately
coarse: a single style trait proves nothing on its own.

## 3. The experiment: three accounts as the dataset

**Setup.** Three independent vaults (one per account/bot). Each is seeded
with the same user's facts and the same interaction style. A fourth vault
holds a different user.

**Procedure.**

1. In vault A (Echo), seed the user's facts and record an observation:
   `recordIdentityObservation(token, {texts})`. This stores the signature.
2. In vault B (Nova), seed the same facts independently and build an
   observation's traits with `extractTraitsFromMemories()` +
   `extractStyleTraits()` — without copying vault A's signature.
3. In vault A, call `recognizeFromTraits(demoTraits)`.
4. Repeat with vault C (Atlas).
5. Control: build traits for a different user (different facts, different
   style) and recognise against vault A.

**Expected results (proven by `test/identity.test.ts`).**

- Same user, three accounts: best candidate is the stored identity,
  score ≥ 0.5, ≥ 2 trait kinds agreeing, explanation lists matched traits.
- Different user: no candidate (`best === null`).
- Partial overlap (one shared fact, different style): no candidate —
  the threshold and the multi-kind guard reject it.

**Why this design is honest.** The three vaults never share state. The
only thing that travels between them is the *observation* (traits the user
consented to compare). If the bots converge, it is because the user is
consistent — not because the accounts leaked memory to each other.

## 4. Thresholds and false-positive guards

| Guard | Value | Rationale |
|---|---|---|
| Weighted stability threshold | ≥ 0.5 | Below half the trait weight matching, do not claim recognition. |
| Minimum agreeing trait kinds | ≥ 2 | A single kind (e.g. only facts, or only style) is not enough. |
| Trait weights | facts/preferences/goals 2, style/project 1 | Facts are harder to fake by accident than a greeting habit. |
| No single-fact recognition | enforced by the two guards above | Proven by test: one shared fact + different style → no match. |

**Failure modes to watch for.**

- **Generic style.** Two people who both write "hey" and use "..." will
  share style traits — but without shared facts/goals they cannot pass the
  multi-kind guard. If a deployment has many users with near-identical
  facts (e.g. classmates), raise the threshold and require ≥ 3 kinds.
- **A user who changes.** A person who reinvents their voice will score
  lower against their old signature. That is correct behaviour: the
  signature is a signal, and the passphrase remains the credential.
  Re-record observations over time; the signature merges traits
  (`recordIdentityObservation` unions them) rather than replacing them.
- **Adversarial mimicry.** Someone who copies another person's facts and
  style could score highly. This is why recognition is **never** a
  credential: the worst case is a misleading suggestion, not an unlock.

## 5. Calibration on a larger dataset — done in v3 (measured)

The v2 thresholds (0.5, ≥ 2 kinds) were calibrated on one user and one
control. v3 runs the calibration harness (`src/calibration.ts`,
`test/calibration.test.ts`, `npm run test:calibrate`,
`memory-package calibrate`) on 24 synthetic personas — 2 sessions each,
seeded PRNG (seed 20261116, deterministic) — plus Alex's
three-account seed case. Measured results:

| Measure | Value |
|---|---|
| Same-user pairs (24) | mean **0.806**, min **0.654** |
| Cross-user pairs (276) | mean **0.260**, max **0.548** |
| Separation gap (same min − cross max) | **0.106** |
| At default threshold 0.5 | **FPR 0.004** (1 of 276), **FNR 0.000**, TPR 1.000, TNR 0.996 |
| **Recommended threshold** | **0.601** — midpoint of the gap, clamped to [0.3, 0.8]; at 0.601, FPR 0.000 and FNR 0.000 on this dataset |
| Alex's case | echo–nova 0.857, echo–atlas 0.800, nova–atlas 0.800 — all recognised; control 0.028, not recognised |

**Per-kind separation contributions** (drop in separation when the kind
is removed):

| Kind | Contribution |
|---|---|
| fact | **+0.302** |
| preference | −0.040 |
| goal | −0.039 |
| style | −0.064 |
| project | +0.004 |

Facts do the distinguishing. Generic preferences, goals and style habits
are shared across the synthetic population (same goal text, a small tone
pool, common habits), so they add cross-user overlap — removing them
slightly *improves* separation. That is a finding, not a bug, and it
answers step 4 of the v2 plan: near-universal traits carry no signal and
should not be weighted up. The 0.5 default is kept for compatibility;
0.601 is the measured recommendation for this dataset.

**Update (2026-12-05):** both findings have now been acted on. The shipped
default threshold is 0.601, and preference/goal/style traits contribute 0
to the recognition score (they remain stored traits and still count
toward the ≥2-kinds corroboration guard). The numbers above are the v3
all-kinds measurements that motivated the change; the calibration harness
now reports contributions against the recognition score, where the
excluded kinds contribute exactly 0. The real-world study protocol is in
`docs/CALIBRATION_STUDY.md`.

**Honesty limits — read before quoting these numbers:**

1. The personas are synthetic, not real users. These are MODEL rates,
   not real-world rates. The synthetic population is deliberately
   homogeneous (shared schools, companies, tones, one goal text), which
   is why the gap is thin (0.106) and one cross-user pair still clears
   0.5. Real-world calibration on a larger consented dataset (N ≥ 20
   real users, ≥ 2 sessions each) is still the v4 item — it is not
   claimed here.
2. The threshold recommendation is a midpoint of the measured gap, not a
   fitted optimum; the ROC table (thresholds 0.05–0.95) is in the report
   for anyone who wants a different operating point.
3. Recognition remains a signal only. Nothing in this section changes
   the unlock contract: handle + passphrase, always.

## 6. Ethics and consent

- Traits are extracted only from memories the user stored and text the user
  consented to analyse, inside their own vault.
- Signatures contain hashes only. They cannot be used to reconstruct what
  the person said.
- Recognition output must always be presented as a suggestion ("this looks
  like you — unlock to confirm"), never as an identification, and never as
  a reason to skip the passphrase.
- A user can delete their signature by forgetting their identity
  (`forgetIdentity`), which removes the signature row with everything else.
- Never use this module to identify a person from a photo, a voice
  recording, or a device. That is out of scope by design, not by omission.
