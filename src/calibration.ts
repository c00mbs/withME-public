// Recognition calibration harness (SPEC §16.6, new in v3).
//
// v2 shipped thresholds (0.5, ≥ 2 kinds) calibrated on ONE user and ONE
// (2026-12-05: the shipped default is now the measured 0.601, and the
// scores below are RECOGNITION scores — fact/project kinds only; see
// RECOGNITION_SCORING_KINDS in src/identity.ts.)
// control. This module calibrates them on a larger dataset — synthetic
// personas built from the same trait model (`src/identity.ts`), plus
// Alex's three-account case as the primary seed case — and reports
// ROC-style threshold analysis, false-positive / false-negative rates,
// and per-trait-kind contributions, so the production threshold is chosen
// from measured separation, not from fiat.
//
// Honesty notes (read before citing the numbers):
//  - Personas are SYNTHETIC but trait-shaped: facts/preferences/goals/
//    projects/styles drawn from fixed pools with a seeded PRNG, so every
//    run is reproducible (default seed 20261116). They are not real users.
//  - "Consented" here means the seed case is Alex's own stated facts
//    and chat style, which they consented to use as the seed case, and the
//    synthetic personas are invented, so no real person's data is involved.
//  - Traits are hashed only; no plaintext values, no biometric templates,
//    no face/voice recognition, ever. Recognition stays a SIGNAL —
//    `isCredential` is always false and unlock still needs the passphrase.
//  - A synthetic calibration cannot prove real-world rates. It CAN prove
//    the harness works, the separation exists in the trait model, and which
//    threshold the model itself recommends. Real-world calibration on a
//    larger consented dataset remains future work (SPEC §17).
import {
  dedupeTraits,
  extractStyleTraits,
  makeTrait,
  RECOGNITION_THRESHOLD,
  scoreStability,
} from "./identity";
export type { CalibrationReport } from "./types";
import type {
  CalibrationKindContribution,
  CalibrationReport,
  CalibrationThresholdRow,
  IdentityTrait,
  TraitKind,
} from "./types";

/** Deterministic PRNG (mulberry32) — reproducible calibration runs. */
export function seededRandom(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const FIRST_NAMES = [
  "Alicia", "Marcus", "Priya", "Jordan", "Sofia", "Derek", "Maya", "Tyler",
  "Nadia", "Chris", "Elena", "Sam", "Rosa", "Kevin", "Tara", "Omar",
  "Grace", "Leo", "Ivy", "Noah", "Zoe", "Ethan", "Lena", "Hugo",
];
const SCHOOLS = ["Cascade State University", "Harbor State University", "Northfield University", "Summit College", "Riverbend University", "Alder State University", "Beacon University", "Willow Creek College"];
const COMPANIES = ["Northstar", "Pacific Health Group", "Acme Retail", "Bluebird Foods", "Summit Electronics", "Harbor Logistics", "Beacon Travel", "Willow Health", "Cedar Finance", "Atlas Media"];
const CITIES = ["Portland, Oregon", "Austin, Texas", "Denver, Colorado", "Chicago, Illinois", "Seattle, Washington", "Boston, Massachusetts", "Phoenix, Arizona", "Nashville, Tennessee", "Columbus, Ohio", "Raleigh, North Carolina"];
const ROLES = ["Program Manager", "Data Analyst", "Operations Manager", "Product Manager", "Team Lead", "Systems Administrator", "Project Coordinator", "Support Specialist"];
const CERTS = ["CAPM", "PMP", "Data Analyst Associate", "Office Specialist", "Project Coordinator"];
const TONES = ["direct, warm, and concise", "direct and professional", "warm and encouraging", "short and to the point"];
const SCOPES = ["echo", "nova", "atlas", "ccp", "northstar", "project-zero"];

export interface SyntheticPersona {
  label: string;
  sessionA: IdentityTrait[];
  sessionB: IdentityTrait[];
}

/** Build N synthetic personas, each with two independent sessions.
 *  Session B keeps each trait with probability 0.85 and gains 0–2 noise
 *  traits (a trait from another persona's pool — realistic drift). */
export function generatePersonas(count: number, seed = 20261116): SyntheticPersona[] {
  const rand = seededRandom(seed);
  const pick = <T>(arr: readonly T[]): T => arr[Math.floor(rand() * arr.length)] as T;
  const personas: SyntheticPersona[] = [];
  for (let i = 0; i < count; i++) {
    const name = `${FIRST_NAMES[i % FIRST_NAMES.length]} ${String.fromCharCode(65 + (i % 26))}.`;
    const facts: Array<[string, string]> = [
      ["person.name", name],
      ["education.school", pick(SCHOOLS)],
      ["work.company", pick(COMPANIES)],
      ["person.location", pick(CITIES)],
      ["work.role", pick(ROLES)],
      ["cert.top", pick(CERTS)],
    ];
    const base: IdentityTrait[] = [
      ...facts.map(([k, v]) => makeTrait("fact", k, v, 2)),
      makeTrait("preference", "assistant.tone", pick(TONES), 2),
      makeTrait("preference", "assistant.role", "executive assistant and personal assistant", 2),
      makeTrait("goal", "work.mode", "long, rough days; working together as a team", 2),
      makeTrait("project", `scope.${pick(SCOPES)}`, pick(SCOPES), 1),
      ...extractStyleTraits([
        rand() < 0.7 ? "hey it's me" : "hi there",
        rand() < 0.5 ? "haha that's funny" : "lol ok",
        rand() < 0.6 ? "wait... really?" : "wait, really?",
        rand() < 0.4 ? "Boom!! let's go!!" : "Let's go",
      ]),
    ];
    const sessionA = dedupeTraits(base);
    const kept = base.filter(() => rand() < 0.85);
    // Noise mimics realistic drift: a changed preference, a new project,
    // a different habit — spread across kinds, NOT concentrated in facts
    // (concentrating it there would confound the per-kind analysis).
    const noise: IdentityTrait[] = [];
    const noiseKinds: Array<{ kind: "fact" | "preference" | "style" | "project"; weight: number }> = [
      { kind: "fact", weight: 2 },
      { kind: "preference", weight: 2 },
      { kind: "style", weight: 1 },
      { kind: "project", weight: 1 },
    ];
    const noiseCount = Math.floor(rand() * 3);
    for (let n = 0; n < noiseCount; n++) {
      const nk = noiseKinds[Math.floor(rand() * noiseKinds.length)] as { kind: "fact" | "preference" | "style" | "project"; weight: number };
      noise.push(makeTrait(nk.kind, `noise.${nk.kind}${n}`, `noise-value-${i}-${n}-${Math.floor(rand() * 1000)}`, nk.weight));
    }
    const sessionB = dedupeTraits([...kept, ...noise]);
    personas.push({ label: `persona-${i + 1}`, sessionA, sessionB });
  }
  return personas;
}

/** Alex's three-account seed case, built from facts stated for the demo persona and
 *  style from her chat. Three independent sessions (Echo / Nova / Atlas),
 *  same user, plus a different-user control. */
export function demoSeedCase(): {
  sessions: Array<{ account: string; traits: IdentityTrait[] }>;
  control: IdentityTrait[];
} {
  const facts: Array<[string, string]> = [
    ["person.name", "Alex Mercer"],
    ["person.age", "32"],
    ["person.location", "Portland, Oregon"],
    ["education.school", "Cascade State University"],
    ["work.company", "Northstar"],
    ["work.brand", "Northstar"],
    ["accounts.assistant", "Atlas, Nova, Echo — three accounts"],
  ];
  const prefs: Array<[string, string]> = [
    ["assistant.role", "executive assistant and personal assistant"],
    ["assistant.tone", "direct, warm, and concise"],
    ["work.projects-per-bot", "separate projects and products with each bot"],
  ];
  const build = (account: string, texts: string[]): IdentityTrait[] =>
    dedupeTraits([
      ...facts.map(([k, v]) => makeTrait("fact", k, v, 2)),
      ...prefs.map(([k, v]) => makeTrait("preference", k, v, 2)),
      makeTrait("goal", "work.mode", "long, rough days; working together as a team", 2),
      makeTrait("project", `scope.${account}`, account, 1),
      ...extractStyleTraits(texts),
    ]);
  const sessions = [
    { account: "echo", traits: build("echo", ["hey it's me", "Hey there", "Ship it and verify the tests", "Nice progress were really on to something rn"]) },
    { account: "nova", traits: build("nova", ["hey it's me", "Quick status check — keeping the same workflow", "Ready for v2 testing", "Looks good yes you're understanding perfectly"]) },
    { account: "atlas", traits: build("atlas", ["hey it's me", "Nice progress", "That matches the target design", "What is the latest status!!"]) },
  ];
  const control = dedupeTraits([
    makeTrait("fact", "person.name", "Jordan Lee", 2),
    makeTrait("fact", "education.school", "Harbor State University", 2),
    makeTrait("fact", "work.company", "Summit Electronics", 2),
    makeTrait("preference", "assistant.tone", "direct and professional", 2),
    makeTrait("goal", "work.mode", "nine to five, weekends off", 2),
    ...extractStyleTraits(["Hello.", "Good morning. Please proceed.", "Thank you for the update."]),
  ]);
  return { sessions, control };
}

const KINDS: TraitKind[] = ["fact", "preference", "goal", "style", "project"];

function mean(xs: number[]): number {
  return xs.length === 0 ? 0 : xs.reduce((s, x) => s + x, 0) / xs.length;
}

function round3(x: number): number {
  return Math.round(x * 1000) / 1000;
}

/** Run the full calibration and return the report. Deterministic for a
 *  fixed seed. */
export function calibrateRecognition(opts?: { personas?: number; seed?: number }): CalibrationReport {
  const count = opts?.personas ?? 24;
  const seed = opts?.seed ?? 20261116;
  const personas = generatePersonas(count, seed);

  const recScore = (x: IdentityTrait[], y: IdentityTrait[]): number =>
    scoreStability(x, y, { recognition: true }).score;
  const sameScores: number[] = [];
  for (const p of personas) sameScores.push(recScore(p.sessionA, p.sessionB));
  const crossScores: number[] = [];
  for (let i = 0; i < personas.length; i++) {
    for (let j = i + 1; j < personas.length; j++) {
      crossScores.push(recScore((personas[i] as SyntheticPersona).sessionA, (personas[j] as SyntheticPersona).sessionA));
    }
  }
  const sameMean = mean(sameScores);
  const sameMin = Math.min(...sameScores);
  const crossMean = mean(crossScores);
  const crossMax = Math.max(...crossScores);
  const separationGap = round3(sameMin - crossMax);

  const thresholds: CalibrationThresholdRow[] = [];
  const grid: number[] = [];
  for (let t = 0.05; t <= 0.951; t += 0.05) grid.push(round3(t));
  if (!grid.includes(RECOGNITION_THRESHOLD)) grid.push(RECOGNITION_THRESHOLD);
  grid.sort((x, y) => x - y);
  for (const threshold of grid) {
    const fp = crossScores.filter((s) => s >= threshold).length;
    const fn = sameScores.filter((s) => s < threshold).length;
    const fpr = crossScores.length ? fp / crossScores.length : 0;
    const fnr = sameScores.length ? fn / sameScores.length : 0;
    thresholds.push({
      threshold,
      falsePositiveRate: round3(fpr),
      falseNegativeRate: round3(fnr),
      truePositiveRate: round3(1 - fnr),
      trueNegativeRate: round3(1 - fpr),
    });
  }
  const atDefault =
    thresholds.find((r) => r.threshold === RECOGNITION_THRESHOLD) ??
    thresholds[Math.floor(thresholds.length / 2)] as CalibrationThresholdRow;

  // Recommended threshold: the midpoint of the measured gap when the two
  // distributions separate; otherwise the threshold maximising
  // (TPR - FPR) — Youden's J — i.e. the best measured trade-off.
  let recommendedThreshold: number;
  let recommendedThresholdReason: string;
  if (separationGap > 0) {
    recommendedThreshold = round3((sameMin + crossMax) / 2);
    recommendedThreshold = Math.min(0.8, Math.max(0.3, recommendedThreshold));
    recommendedThresholdReason = `distributions separate: worst same-user score ${sameMin} vs best cross-user score ${crossMax} (gap ${separationGap}); midpoint ${round3((sameMin + crossMax) / 2)} clamped to [0.3, 0.8]`;
  } else {
    const best = thresholds.reduce((bestRow, row) =>
      row.truePositiveRate - row.falsePositiveRate > bestRow.truePositiveRate - bestRow.falsePositiveRate ? row : bestRow,
    );
    recommendedThreshold = best.threshold;
    recommendedThresholdReason = `distributions overlap (gap ${separationGap}); threshold maximising TPR - FPR (Youden's J) at ${best.threshold}`;
  }

  // Per-kind contribution: how much SEPARATION (same-user mean minus
  // cross-user mean) each kind carries. Removing a kind barely moves the
  // same-user mean — traits are redundant — but the kinds that distinguish
  // people (facts) move the gap; generic kinds (style) do not.
  // NOTE (2026-12-05): contributions are computed against the RECOGNITION
  // score. Kinds excluded from that score (preference, goal, style) have a
  // contribution of exactly 0 by construction — that is the point of the
  // change: the v3 all-kinds analysis measured them as negative, so they no
  // longer participate. fact/project contributions remain measured.
  const separationFull = sameMean - crossMean;
  const perKindContribution: CalibrationKindContribution[] = KINDS.map((kind) => {
    const strip = (traits: IdentityTrait[]) => traits.filter((t) => t.kind !== kind);
    const sameWithout = mean(
      personas.map((p) => recScore(strip(p.sessionA), strip(p.sessionB))),
    );
    const crossWithoutScores: number[] = [];
    for (let i = 0; i < personas.length; i++) {
      for (let j = i + 1; j < personas.length; j++) {
        crossWithoutScores.push(
          recScore(strip((personas[i] as SyntheticPersona).sessionA), strip((personas[j] as SyntheticPersona).sessionA)),
        );
      }
    }
    const crossWithout = mean(crossWithoutScores);
    const separationWithout = sameWithout - crossWithout;
    return {
      kind,
      sameUserMeanWithKind: round3(sameMean),
      sameUserMeanWithoutKind: round3(sameWithout),
      separationWithKind: round3(separationFull),
      separationWithoutKind: round3(separationWithout),
      contribution: round3(separationFull - separationWithout),
    };
  });

  // Alex seed case.
  const { sessions, control } = demoSeedCase();
  const pairwiseScores: Array<{ a: string; b: string; score: number; recognised: boolean }> = [];
  for (let i = 0; i < sessions.length; i++) {
    for (let j = i + 1; j < sessions.length; j++) {
      const a = sessions[i] as { account: string; traits: IdentityTrait[] };
      const b = sessions[j] as { account: string; traits: IdentityTrait[] };
      const s = scoreStability(a.traits, b.traits, { recognition: true });
      pairwiseScores.push({
        a: a.account,
        b: b.account,
        score: s.score,
        recognised: s.score >= RECOGNITION_THRESHOLD && s.matchedKinds.length >= 2,
      });
    }
  }
  const controlScore = scoreStability((sessions[0] as { traits: IdentityTrait[] }).traits, control, { recognition: true }).score;
  const controlKinds = scoreStability((sessions[0] as { traits: IdentityTrait[] }).traits, control, { recognition: true }).matchedKinds.length;

  return {
    version: 3,
    generatedAt: new Date().toISOString(),
    personas: count,
    sessionsPerPersona: 2,
    sameUserPairs: sameScores.length,
    crossUserPairs: crossScores.length,
    sameUserMean: round3(sameMean),
    sameUserMin: round3(sameMin),
    crossUserMean: round3(crossMean),
    crossUserMax: round3(crossMax),
    separationGap,
    thresholds,
    atDefaultThreshold: atDefault,
    recommendedThreshold,
    recommendedThresholdReason,
    perKindContribution,
    demoCase: {
      accounts: sessions.map((s) => s.account),
      pairwiseScores,
      controlScore: round3(controlScore),
      controlRecognised: controlScore >= RECOGNITION_THRESHOLD && controlKinds >= 2,
    },
    notes: [
      "Synthetic personas (seeded, reproducible) — not real users; rates are model rates, not real-world rates.",
      "Recognition is a signal only; unlock still requires handle + passphrase.",
      "Style traits alone cannot pass the multi-kind guard; facts carry the most weight.",
      "Since 2026-12-05 the shipped default threshold is 0.601 and only fact/project traits score; preference/goal/style contribute 0 (their v3 measured separation was negative).",
    ],
  };
}
