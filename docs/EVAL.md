# Retrieval evaluation — local embedding model

Measured 2026-12-22 with `npm run eval:retrieval`
(`scripts/eval-retrieval.mjs` over `eval/retrieval-dataset.json`).

## Method
- Model: `memory-package-local-embed-v1`, 384 dimensions, deterministic
  lexicon-augmented TF-weighted random projection (see `src/embeddings.ts`).
  It is not a pretrained transformer; the optional MiniLM path is separate
  (`docs/TRANSFORMER_EMBEDDINGS.md`).
- Dataset: 24 fictional documents, 16 paraphrase queries with labeled
  relevant document ids. Queries deliberately use synonyms (feline/cat,
  career/job, physician/doctor) so keyword overlap alone cannot pass.
- Ranking: cosine similarity, ties broken by document id. Metrics:
  precision@k and recall@k for k = 1, 3, 5, plus mean reciprocal rank.

## Measured results (2026-12-22)
```
model=memory-package-local-embed-v1 dims=384 documents=24 queries=16
precision@1=0.9375 recall@1=0.8125
precision@3=0.3958 recall@3=0.9688
precision@5=0.2375 recall@5=0.9688
MRR=0.9688
bootstrap 95% CI MRR: [0.9063, 1.0000] (2000 seeded query resamples)
bootstrap 95% CI top-1 hit rate: [0.8125, 1.0000] (2000 seeded query resamples)
top-1 misses: q01 (first relevant at rank 2, top-1 was d07)
```

## Limits
- Intervals are a seeded bootstrap over the 16 queries (mulberry32,
  seed 20261222, in `scripts/eval-retrieval.mjs`): they show how much
  these point estimates could move under query resampling, and the
  script names every top-1 miss instead of hiding it in the average.
- Tiny hand-built set (24 docs / 16 queries): useful as a regression gate,
  not a benchmark claim. No comparison against external models is made.
- Synonym coverage is bounded by the curated lexicon; out-of-vocabulary
  paraphrase relies on character 3-grams at half weight and will miss.
- Re-run after any lexicon/model change and update this file with the new
  measured numbers and date. Never edit numbers without running the script.
