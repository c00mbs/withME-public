# Benchmarks — method, and what they do not prove

Run them yourself:

```bash
npm run build
npm run bench   # scripts/bench.mjs, measures dist/ — the real built code
```

## Method
- No network, no model download, fictional plaintext only.
- Each operation is warmed up once, then timed over a fixed iteration count
  with `process.hrtime.bigint()`; ops/sec is derived from that single run.
- Covered: AES-256-GCM seal/open (`encryptWithKey`/`decryptWithKey`),
  `sha256Hex`, 64-dim `cosineSimilarity`, `toyEmbed`.
- **Excluded on purpose:** passphrase KDF (Argon2id / PBKDF2 fallback).
  Key derivation is deliberately expensive; benchmarking it for speed would
  reward weakening it. Its parameters live in `src/crypto.ts`
  (`ARGON2_MEMORY_COST`, `KDF_ITERATIONS`) and are covered by `test/kdf.test.ts`.

## Limits
Single-machine micro-benchmarks. They show the vault primitives are not the
bottleneck for interactive recall; they are not a throughput claim, not a
security audit, and not comparable across machines without re-running.
Record your machine, Node version, and date beside any number you quote.
No benchmark number is published in the README until it is measured on a
named machine — run the script and quote your own run.
