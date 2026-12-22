// Retrieval eval for the local embedding model (dist build required).
// Computes precision@k, recall@k, MRR over eval/retrieval-dataset.json.
// Deterministic: same dataset + model => same numbers. Fictional data only.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { LocalEmbeddingModel } = require("../dist/src/embeddings.js");
const { cosineSimilarity } = require("../dist/src/vector.js");

const data = JSON.parse(readFileSync(new URL("../eval/retrieval-dataset.json", import.meta.url), "utf8"));
const model = new LocalEmbeddingModel();
const docVecs = data.documents.map((d) => ({ id: d.id, vec: model.embed(d.text) }));
const KS = [1, 3, 5];
const agg = Object.fromEntries(KS.map((k) => [k, { p: 0, r: 0 }]));
let rrSum = 0;
const perQuery = [];
for (const q of data.queries) {
  const qv = model.embed(q.text);
  const ranked = docVecs
    .map((d) => ({ id: d.id, sim: cosineSimilarity(qv, d.vec) }))
    .sort((a, b) => b.sim - a.sim || a.id.localeCompare(b.id))
    .map((d) => d.id);
  const rel = new Set(q.relevant);
  const firstRel = ranked.findIndex((id) => rel.has(id));
  const rr = firstRel === -1 ? 0 : 1 / (firstRel + 1);
  rrSum += rr;
  perQuery.push({ id: q.id, rr, top1Hit: rel.has(ranked[0]) ? 1 : 0,
    firstRelevantRank: firstRel === -1 ? null : firstRel + 1, top1: ranked[0] });
  for (const k of KS) {
    const hits = ranked.slice(0, k).filter((id) => rel.has(id)).length;
    agg[k].p += hits / k;
    agg[k].r += hits / rel.size;
  }
}
const n = data.queries.length;
console.log(`model=${model.modelId} dims=${model.dims} documents=${data.documents.length} queries=${n}`);
for (const k of KS) {
  console.log(`precision@${k}=${(agg[k].p / n).toFixed(4)} recall@${k}=${(agg[k].r / n).toFixed(4)}`);
}
console.log(`MRR=${(rrSum / n).toFixed(4)}`);

// Seeded bootstrap over queries: sampling uncertainty on this tiny set,
// printed beside the point estimates so 16 queries are never read as a
// benchmark. Deterministic (mulberry32, fixed seed).
function mulberry32(seed) {
  return () => {
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rng = mulberry32(20261222);
const REPS = 2000;
const boot = { mrr: [], top1: [] };
for (let i = 0; i < REPS; i++) {
  let mrr = 0, top1 = 0;
  for (let j = 0; j < n; j++) {
    const q = perQuery[Math.floor(rng() * n)];
    mrr += q.rr; top1 += q.top1Hit;
  }
  boot.mrr.push(mrr / n); boot.top1.push(top1 / n);
}
for (const [key, label] of [["mrr", "MRR"], ["top1", "top-1 hit rate"]]) {
  const vals = boot[key].sort((a, b) => a - b);
  console.log(`bootstrap 95% CI ${label}: [${vals[Math.floor(0.025 * REPS)].toFixed(4)}, ${vals[Math.min(REPS - 1, Math.floor(0.975 * REPS))].toFixed(4)}] (${REPS} seeded query resamples)`);
}
const misses = perQuery.filter((q) => !q.top1Hit);
console.log(misses.length
  ? `top-1 misses: ${misses.map((q) => `${q.id} (first relevant at rank ${q.firstRelevantRank}, top-1 was ${q.top1})`).join("; ")}`
  : "top-1 misses: none");
