// v3 calibration tests: the recognition calibration harness must be
// deterministic, must separate same-user from cross-user pairs, must report
// honest FPR/FNR at the default threshold, and must prove Alex's
// three-account case.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  calibrateRecognition,
  generatePersonas,
  demoSeedCase,
} from "../src/calibration";
import { RECOGNITION_THRESHOLD, scoreStability } from "../src/identity";
import { cleanupVault, makePkg } from "./helpers";

describe("calibration: recognition thresholds from measured data", () => {
  it("is deterministic for a fixed seed", () => {
    const a = calibrateRecognition({ personas: 24, seed: 20261116 });
    const b = calibrateRecognition({ personas: 24, seed: 20261116 });
    // generatedAt is the only non-deterministic field (a wall-clock stamp).
    const strip = (r: ReturnType<typeof calibrateRecognition>) => ({ ...r, generatedAt: "stripped" });
    assert.deepEqual(strip(a), strip(b), "same seed, same report");
    const c = calibrateRecognition({ personas: 24, seed: 7 });
    assert.notDeepEqual(a.thresholds, c.thresholds, "a different seed gives a different sample");
  });

  it("same-user pairs score far above cross-user pairs", () => {
    const report = calibrateRecognition({ personas: 24, seed: 20261116 });
    assert.equal(report.personas, 24);
    assert.equal(report.sameUserPairs, 24);
    assert.equal(report.crossUserPairs, (24 * 23) / 2);
    assert.ok(report.sameUserMean > 0.5, `same-user mean must clear the threshold, got ${report.sameUserMean}`);
    assert.ok(report.crossUserMean < report.sameUserMean, "cross-user mean must be well below same-user mean");
    assert.ok(report.separationGap > 0, `distributions must separate, gap ${report.separationGap}`);
    assert.ok(report.crossUserMax < report.sameUserMin, "worst same-user pair beats the best cross-user pair");
  });

  it("reports honest FPR/FNR at the default 0.601 threshold", () => {
    const report = calibrateRecognition({ personas: 24, seed: 20261116 });
    const atDefault = report.atDefaultThreshold;
    assert.equal(atDefault.threshold, RECOGNITION_THRESHOLD);
    assert.ok(atDefault.falsePositiveRate >= 0 && atDefault.falsePositiveRate <= 1);
    assert.ok(atDefault.falseNegativeRate >= 0 && atDefault.falseNegativeRate <= 1);
    assert.ok(atDefault.truePositiveRate + atDefault.falseNegativeRate === 1 || Math.abs(atDefault.truePositiveRate + atDefault.falseNegativeRate - 1) < 0.001);
    // With separation, the default threshold should be clean on this data.
    assert.ok(atDefault.falsePositiveRate <= 0.05, `FPR at 0.601 must be small, got ${atDefault.falsePositiveRate}`);
    assert.ok(atDefault.falseNegativeRate <= 0.2, `FNR at 0.601 must be small, got ${atDefault.falseNegativeRate}`);
    // The ROC table is monotonic in the right directions.
    for (let i = 1; i < report.thresholds.length; i++) {
      const prev = report.thresholds[i - 1] as { falsePositiveRate: number; falseNegativeRate: number };
      const cur = report.thresholds[i] as { falsePositiveRate: number; falseNegativeRate: number };
      assert.ok(cur.falsePositiveRate <= prev.falsePositiveRate, "FPR must not rise as the threshold rises");
      assert.ok(cur.falseNegativeRate >= prev.falseNegativeRate, "FNR must not fall as the threshold rises");
    }
  });

  it("recommends a threshold inside the measured gap", () => {
    const report = calibrateRecognition({ personas: 24, seed: 20261116 });
    assert.ok(report.recommendedThreshold >= 0.3 && report.recommendedThreshold <= 0.8);
    assert.ok(report.recommendedThreshold >= report.crossUserMax, "recommended threshold must clear the best cross-user score");
    assert.ok(report.recommendedThreshold <= report.sameUserMin, "recommended threshold must keep the worst same-user pair");
    assert.ok(report.recommendedThresholdReason.length > 0);
  });

  it("per-kind contributions show facts carrying the separation", () => {
    const report = calibrateRecognition({ personas: 24, seed: 20261116 });
    assert.equal(report.perKindContribution.length, 5, "one row per trait kind");
    const byKind = new Map(report.perKindContribution.map((r) => [r.kind, r]));
    const fact = byKind.get("fact");
    const style = byKind.get("style");
    assert.ok(fact && style, "fact and style rows present");
    // Facts are what distinguish people: removing them shrinks the gap.
    // (Measured 0.049 under the recognition score — smaller than the old
    // all-kinds 0.302, because project traits alone also separate the
    // synthetic personas; the honest number is reported, not inflated.)
    assert.ok((fact?.contribution ?? 0) > 0, `facts must carry real separation, got ${fact?.contribution}`);
    // Kinds excluded from the recognition score (2026-12-05) contribute
    // exactly 0 — by construction, and the report must say so.
    for (const kind of ["preference", "goal", "style"] as const) {
      assert.equal(byKind.get(kind)?.contribution, 0, `${kind} is excluded from the recognition score, so its contribution must be 0`);
    }
    assert.ok(
      (fact?.contribution ?? 0) > (style?.contribution ?? 0),
      `facts must contribute more separation than style (${fact?.contribution} vs ${style?.contribution})`,
    );
    // Generic kinds (shared tones, the same goal text, common style
    // habits) add cross-user overlap, so removing them can slightly
    // IMPROVE separation — a real, reportable finding, not a bug.
    for (const row of report.perKindContribution) {
      assert.ok(row.contribution >= -0.1, `no kind may improve separation by more than 0.1 when removed (${row.kind}: ${row.contribution})`);
      assert.ok(
        Math.abs(row.separationWithKind - row.separationWithoutKind - row.contribution) < 0.002,
        "contribution must equal the separation drop",
      );
    }
  });

  it("Alex's three-account seed case recognises itself and rejects the control", () => {
    const report = calibrateRecognition({ personas: 24, seed: 20261116 });
    const steph = report.demoCase;
    assert.deepEqual(steph.accounts, ["echo", "nova", "atlas"]);
    assert.equal(steph.pairwiseScores.length, 3, "three pairwise comparisons");
    for (const pair of steph.pairwiseScores) {
      assert.equal(pair.recognised, true, `${pair.a} vs ${pair.b} must recognise (score ${pair.score})`);
      assert.ok(pair.score >= RECOGNITION_THRESHOLD);
    }
    assert.equal(steph.controlRecognised, false, "the different-user control must not recognise");
    assert.ok(steph.controlScore < RECOGNITION_THRESHOLD, `control score ${steph.controlScore} must be below threshold`);
  });

  it("the seed case built directly from the trait model agrees with the report", () => {
    const { sessions, control } = demoSeedCase();
    assert.equal(sessions.length, 3);
    for (let i = 0; i < sessions.length; i++) {
      for (let j = i + 1; j < sessions.length; j++) {
        const a = sessions[i] as { traits: ReturnType<typeof demoSeedCase>["sessions"][number]["traits"] };
        const b = sessions[j] as { traits: ReturnType<typeof demoSeedCase>["sessions"][number]["traits"] };
        const s = scoreStability(a.traits, b.traits);
        assert.ok(s.score >= RECOGNITION_THRESHOLD, `seed sessions must recognise each other, got ${s.score}`);
        assert.ok(s.matchedKinds.length >= 2, "at least two trait kinds must agree");
      }
    }
    const first = sessions[0] as { traits: ReturnType<typeof demoSeedCase>["sessions"][number]["traits"] };
    const controlScore = scoreStability(first.traits, control);
    assert.ok(controlScore.score < RECOGNITION_THRESHOLD, "control must not match");
  });

  it("personas are stable trait sets, not identical copies", () => {
    const personas = generatePersonas(24, 20261116);
    assert.equal(personas.length, 24);
    for (const p of personas) {
      assert.ok(p.sessionA.length > 0 && p.sessionB.length > 0);
      assert.ok(p.sessionA.length !== p.sessionB.length || JSON.stringify(p.sessionA) !== JSON.stringify(p.sessionB),
        "sessions must differ (drift + noise), or the calibration would be trivial");
    }
    const fingerprints = new Set(personas.map((p) => JSON.stringify(p.sessionA.map((t) => t.valueHash).sort())));
    assert.equal(fingerprints.size, 24, "every persona must be distinct");
  });

  it("calibrateRecognition is reachable through the API facade", () => {
    const { pkg, path } = makePkg();
    try {
      const report = pkg.calibrateRecognition({ personas: 8, seed: 42 });
      assert.equal(report.personas, 8);
      assert.equal(report.version, 3);
      assert.ok(report.sameUserMean > report.crossUserMean);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
