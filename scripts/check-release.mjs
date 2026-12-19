// Release consistency check (2026-12-05, integrity fixes).
// Fails (exit 1) when any of these disagree — the exact drift found between
// the v4.4.0 commit message, package.json (4.2.0), CHANGELOG (ends 4.2.0),
// SPEC (4.0.0) and README, and the seed-count/allowlist mismatch that left
// a test red through two seed-only releases:
//   1. package.json version == first CHANGELOG heading == SPEC Version
//      == first **vX.Y.Z** in README == health-endpoint version strings in
//      src/http.ts and src/sync.ts
//   2. SEED_FACTS length (examples/seed-demo.ts) == the seed allowlist
//      in test/integration.test.ts, with identical key sets.
// Run: node scripts/check-release.mjs   (also wired into CI and `npm run check:release`)
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");
const errors = [];

const version = JSON.parse(read("package.json")).version;
if (!/^\d+\.\d+\.\d+$/.test(version)) errors.push(`package.json version "${version}" is not semver`);

const changelog = read("CHANGELOG.md");
const clFirst = changelog.match(/^## (\d+\.\d+\.\d+) —/m)?.[1];
if (clFirst !== version) errors.push(`CHANGELOG first heading is ${clFirst}, package.json is ${version}`);

const spec = read("SPEC.md");
const specVersion = spec.match(/\*\*Version:\*\* (\d+\.\d+\.\d+)/)?.[1];
if (specVersion !== version) errors.push(`SPEC Version is ${specVersion}, package.json is ${version}`);

const readme = read("README.md");
const readmeVersion = readme.match(/\*\*v(\d+\.\d+\.\d+)\*\*/)?.[1];
if (readmeVersion !== version) errors.push(`README first version mention is ${readmeVersion}, package.json is ${version}`);

for (const f of ["src/http.ts", "src/sync.ts"]) {
  if (!read(f).includes(`version: "${version}"`)) {
    errors.push(`${f} health endpoint does not report version "${version}"`);
  }
}

// Seed count + allowlist
const seedSrc = read("examples/seed-demo.ts");
const seedSection = seedSrc.slice(seedSrc.indexOf("export const SEED_FACTS"), seedSrc.indexOf("] as const;"));
const seedKeys = [...seedSection.matchAll(/key: "([^"]+)"/g)].map((m) => m[1]).sort();

const integration = read("test/integration.test.ts");
const allowStart = integration.indexOf("seed facts contain only stated facts");
const allowSection = integration.slice(allowStart, integration.indexOf("]);", allowStart));
const allowKeys = [...allowSection.matchAll(/"([a-z0-9]+(?:\.[a-z0-9-]+)+)"/g)].map((m) => m[1]).sort();

if (seedKeys.length !== allowKeys.length) {
  errors.push(`seed count ${seedKeys.length} != allowlist count ${allowKeys.length}`);
} else if (JSON.stringify(seedKeys) !== JSON.stringify(allowKeys)) {
  errors.push(`seed keys and allowlist keys differ:\n  seed:      ${seedKeys.join(", ")}\n  allowlist: ${allowKeys.join(", ")}`);
}

if (errors.length) {
  console.error("release check FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}
console.log(`release check OK: version ${version} everywhere, seed ${seedKeys.length} facts, allowlist matches`);
