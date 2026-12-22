// withME micro-benchmark — measures the REAL built code (dist/), no network,
// no model download. Build first: npm run build && npm run bench
// Numbers are this machine's; docs/BENCHMARKS.md explains method and limits.
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
let crypto, vector;
try {
  crypto = require("../dist/src/crypto.js");
  vector = require("../dist/src/vector.js");
} catch {
  console.error("dist/ not found — run `npm run build` first.");
  process.exit(1);
}

function bench(label, fn, iterations) {
  fn();
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) fn();
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  console.log(`${label.padEnd(34)} ${iterations.toLocaleString()} ops  ${ms.toFixed(1)} ms  ${Math.round(iterations / (ms / 1000)).toLocaleString()} ops/sec`);
}

const key = crypto.newDek();
const plaintext = Buffer.from("benchmark memory value — fictional, no user data", "utf8");
bench("encryptWithKey (AES-256-GCM)", () => crypto.encryptWithKey(key, plaintext), 20000);
const blob = crypto.encryptWithKey(key, plaintext);
bench("decryptWithKey (AES-256-GCM)", () => crypto.decryptWithKey(key, blob.iv, blob.ciphertext), 20000);
bench("sha256Hex", () => crypto.sha256Hex(plaintext), 50000);
const a = vector.toyEmbed("education school university degree", 64);
const b = vector.toyEmbed("work company employer job", 64);
bench("cosineSimilarity (64-dim)", () => vector.cosineSimilarity(a, b), 100000);
bench("toyEmbed (64-dim)", () => vector.toyEmbed("a memory about school and work", 64), 20000);
console.log("\nNote: passphrase KDF (Argon2id/PBKDF2) is deliberately slow and excluded; see docs/BENCHMARKS.md.");
