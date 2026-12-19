// Identity signature / cross-account recognition (SPEC §14, new in v2).
//
// The live discovery (2026-11-16): Alex has three Assistant accounts
// (Atlas, Nova, Echo). Each starts blank, no shared memory. Yet all three
// bots converge to an identical personality/speech/soul — because SHE shows
// up identically every time: same voice, same drive, same testing patterns,
// same facts. Three independent runs, same user, same result.
//
// This module turns that observation into a tested, explainable signal:
//  - Extract STABLE TRAITS from interactions: facts, preferences, goals,
//    projects, and interaction STYLE (phrasing habits, greeting patterns,
//    punctuation habits, message-length bucket). Traits are hashed, never
//    stored as plaintext values.
//  - Score STABILITY across independent sessions/accounts (Jaccard-style
//    overlap over trait hashes, weighted). A high score is a recognition
//    SIGNAL, never a credential: unlock still requires the passphrase
//    (SPEC §4). No biometric templates, no face/voice recognition, ever.
//  - Per-project/bot scoping: a memory can be scoped to a project/bot
//    (e.g. "echo" = CCP / Northstar / memory), while the identity stays
//    portable across bots. Scope is a trait kind of its own.
//
// What this module is NOT: it does not identify a person from a photo,
// a voice sample, or a device fingerprint. It compares what a person
// themselves stated and how they write, with their consent, inside their
// own vault. False positives are guarded by a threshold and by requiring
// multiple independent trait kinds to agree (see `recognize`).
import { canonicalJson, type IdentityTrait, type MemoryRecord, type RecognitionCandidate, type TraitKind } from "./types";
import { sha256Hex } from "./crypto";

/** Minimum weighted overlap to call two observations "the same person".
 *  0.601 since 2026-12-05: the value the v3 calibration measured as optimal
 *  on the synthetic dataset. It shipped as 0.5 in v2–v4 "for compatibility";
 *  with no external users depending on the old default, the measured value
 *  is now the default. Still configurable via scoreStability's options and
 *  recognize()'s threshold parameter. */
export const RECOGNITION_THRESHOLD = 0.601;

/** Trait kinds that carry weight in the RECOGNITION score. The v3
 *  calibration measured per-kind separation: fact +0.302, project +0.004,
 *  preference −0.040, goal −0.039, style −0.064. Kinds with negative
 *  measured separation (preference, goal, style) are still extracted,
 *  stored, fingerprinted and counted toward the ≥2-kinds corroboration
 *  guard — but they contribute 0 to the recognition score, because the
 *  project's own measurement says they make recognition worse. */
export const RECOGNITION_SCORING_KINDS: readonly TraitKind[] = ["fact", "project"];

/** Weight a trait carries in the recognition score (0 for non-scoring kinds). */
export function recognitionWeight(t: IdentityTrait): number {
  return RECOGNITION_SCORING_KINDS.includes(t.kind) ? t.weight : 0;
}
/** At least this many distinct trait kinds must agree for a match. */
export const RECOGNITION_MIN_KINDS = 2;

export function traitHash(key: string, value: unknown): string {
  const norm =
    typeof value === "string"
      ? value.trim().toLowerCase().replace(/\s+/g, " ")
      : canonicalJson(value);
  return sha256Hex(`trait:${key}:${norm}`);
}

export function makeTrait(kind: TraitKind, key: string, value: unknown, weight = 1): IdentityTrait {
  return { kind, key, valueHash: traitHash(key, value), weight };
}

/** Extract traits from decrypted memories the caller already owns. */
export function extractTraitsFromMemories(memories: MemoryRecord[]): IdentityTrait[] {
  const traits: IdentityTrait[] = [];
  for (const m of memories) {
    const kind: TraitKind = m.type === "preference" ? "preference" : m.type === "commitment" ? "goal" : "fact";
    traits.push(makeTrait(kind, m.key, m.value, 2));
    if (m.scope) traits.push(makeTrait("project", `scope.${m.scope}`, m.scope, 1));
  }
  return dedupeTraits(traits);
}

/**
 * Extract STYLE traits from raw interaction text the user consented to
 * analyse. These are writing habits, not identity documents:
 *  - greeting habit ("hey", "hi", "yo", "dude", "bruh")
 *  - laughter habit ("haha", "lol", "lmao")
 *  - ellipsis habit ("..." / "....")
 *  - exclamation habit, question habit
 *  - message-length bucket (short < 40 chars, medium, long)
 *  - repeated signature phrases (top normalised 3-grams, capped)
 * No raw text is retained — only hashed trait keys.
 */
export function extractStyleTraits(texts: string[]): IdentityTrait[] {
  const joined = texts.join("\n").toLowerCase();
  const traits: IdentityTrait[] = [];
  const has = (re: RegExp) => re.test(joined);
  if (has(/\bhey\b/)) traits.push(makeTrait("style", "style.greeting.hey", "hey", 1));
  if (has(/\bhi\b/)) traits.push(makeTrait("style", "style.greeting.hi", "hi", 1));
  if (has(/\bdude\b/)) traits.push(makeTrait("style", "style.address.dude", "dude", 1));
  if (has(/\bbruh\b/)) traits.push(makeTrait("style", "style.address.bruh", "bruh", 1));
  if (has(/haha+|lol|lmao/)) traits.push(makeTrait("style", "style.laughter", "laughter", 1));
  if (has(/\.\.\.+/)) traits.push(makeTrait("style", "style.ellipsis", "ellipsis", 1));
  if (has(/!{2,}/)) traits.push(makeTrait("style", "style.exclamation", "exclamation", 1));
  if (has(/\?/)) traits.push(makeTrait("style", "style.question", "question", 1));
  const avgLen = texts.length ? texts.reduce((s, t) => s + t.length, 0) / texts.length : 0;
  const bucket = avgLen < 40 ? "short" : avgLen < 160 ? "medium" : "long";
  traits.push(makeTrait("style", "style.length", bucket, 1));
  // Top repeated normalised word (a stable phrasing habit), hashed.
  const words = joined.split(/[^a-z0-9']+/).filter((w) => w.length > 2);
  const counts = new Map<string, number>();
  for (const w of words) counts.set(w, (counts.get(w) ?? 0) + 1);
  const top = [...counts.entries()].sort((a, b) => b[1] - a[1])[0];
  if (top && top[1] >= 2) traits.push(makeTrait("style", "style.top-word", top[0], 1));
  return dedupeTraits(traits);
}

export function dedupeTraits(traits: IdentityTrait[]): IdentityTrait[] {
  const seen = new Map<string, IdentityTrait>();
  for (const t of traits) {
    const k = `${t.kind}:${t.key}:${t.valueHash}`;
    if (!seen.has(k)) seen.set(k, t);
  }
  return [...seen.values()];
}

/** Fingerprint = SHA-256 over the sorted trait hashes. Same traits, same fingerprint. */
export function fingerprintTraits(traits: IdentityTrait[]): string {
  const hashes = traits.map((t) => `${t.kind}:${t.key}:${t.valueHash}`).sort();
  return sha256Hex(`identity-signature:${hashes.join("|")}`);
}

export interface StabilityScore {
  score: number;
  matched: string[];
  matchedKinds: TraitKind[];
  totalWeight: number;
  matchedWeight: number;
  explanation: string[];
}

/** Weighted Jaccard-style stability between two trait sets.
 *  With `opts.recognition: true`, weights come from `recognitionWeight()`:
 *  only fact/project traits score, other kinds contribute 0 (they still
 *  appear in `matched`/`matchedKinds`, so the ≥2-kinds guard keeps its
 *  corroboration meaning). The plain (non-recognition) score is unchanged
 *  from v2–v4 and remains what `explainStability` and style-signal callers
 *  see. */
export function scoreStability(
  a: IdentityTrait[],
  b: IdentityTrait[],
  opts?: { recognition?: boolean; threshold?: number },
): StabilityScore {
  const weightOf = (t: IdentityTrait): number => (opts?.recognition ? recognitionWeight(t) : t.weight);
  const keyOf = (t: IdentityTrait) => `${t.kind}:${t.key}:${t.valueHash}`;
  const mapA = new Map(a.map((t) => [keyOf(t), t]));
  const mapB = new Map(b.map((t) => [keyOf(t), t]));
  const allKeys = new Set([...mapA.keys(), ...mapB.keys()]);
  let totalWeight = 0;
  let matchedWeight = 0;
  const matched: string[] = [];
  const matchedKinds = new Set<TraitKind>();
  const explanation: string[] = [];
  for (const k of allKeys) {
    const ta = mapA.get(k);
    const tb = mapB.get(k);
    const w = Math.max(ta ? weightOf(ta) : 0, tb ? weightOf(tb) : 0);
    totalWeight += w;
    if (ta && tb) {
      matchedWeight += w;
      matched.push(ta.key);
      matchedKinds.add(ta.kind);
    }
  }
  const score = totalWeight === 0 ? 0 : Math.round((matchedWeight / totalWeight) * 1000) / 1000;
  if (matched.length) explanation.push(`matched ${matched.length} stable trait(s): ${matched.slice(0, 8).join(", ")}`);
  explanation.push(
    `kinds agreeing: ${[...matchedKinds].join(", ") || "none"} (need >= ${RECOGNITION_MIN_KINDS} for recognition)`,
  );
  explanation.push(`weighted stability ${score} (threshold ${opts?.threshold ?? RECOGNITION_THRESHOLD})`);
  return { score, matched, matchedKinds: [...matchedKinds], totalWeight, matchedWeight, explanation };
}

/** Rank stored signatures against an observation. Returns candidates above
 *  threshold with at least RECOGNITION_MIN_KINDS kinds agreeing — a signal
 *  only, never a credential. */
export function recognize(
  observation: IdentityTrait[],
  candidates: Array<{ identityId: string; handle: string; traits: IdentityTrait[] }>,
  threshold: number = RECOGNITION_THRESHOLD,
): RecognitionCandidate[] {
  const out: RecognitionCandidate[] = [];
  for (const c of candidates) {
    const s = scoreStability(observation, c.traits, { recognition: true, threshold });
    if (s.score >= threshold && s.matchedKinds.length >= RECOGNITION_MIN_KINDS) {
      out.push({
        handle: c.handle,
        identityId: c.identityId,
        score: s.score,
        matchedTraits: s.matched,
        explanation: s.explanation,
      });
    }
  }
  return out.sort((x, y) => y.score - x.score);
}
