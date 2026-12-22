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
for (const q of data.queries) {
  const qv = model.embed(q.text);
  const ranked = docVecs
    .map((d) => ({ id: d.id, sim: cosineSimilarity(qv, d.vec) }))
    .sort((a, b) => b.sim - a.sim || a.id.localeCompare(b.id))
    .map((d) => d.id);
  const rel = new Set(q.relevant);
  const firstRel = ranked.findIndex((id) => rel.has(id));
  rrSum += firstRel === -1 ? 0 : 1 / (firstRel + 1);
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
