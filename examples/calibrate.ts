// Calibration example: run the recognition calibration harness and print
// the report. Run: npm run test:calibrate [-- --personas 24 --seed 20261116]
// Deterministic for a fixed seed. See docs/IDENTITY_RESEARCH.md §5.
import { calibrateRecognition } from "../src/calibration";

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? (process.argv[i + 1] as string) : fallback;
}

if (require.main === module) {
  const report = calibrateRecognition({
    personas: Number(arg("--personas", "24")),
    seed: Number(arg("--seed", "20261116")),
  });
  console.log(JSON.stringify(report, null, 2));
  console.log(
    `\nSummary: ${report.personas} personas, same-user mean ${report.sameUserMean} (min ${report.sameUserMin}), ` +
      `cross-user mean ${report.crossUserMean} (max ${report.crossUserMax}), gap ${report.separationGap}. ` +
      `At default threshold 0.5: FPR ${report.atDefaultThreshold.falsePositiveRate}, FNR ${report.atDefaultThreshold.falseNegativeRate}. ` +
      `Recommended threshold: ${report.recommendedThreshold} — ${report.recommendedThresholdReason}`,
  );
}

export { calibrateRecognition };
