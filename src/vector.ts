// Vector / semantic recall as an OPT-IN pluggable scorer (SPEC §13.2).
// Deterministic recall from v1 stays the default and is byte-for-byte
// unchanged when no scorer is registered. A scorer is an extension point:
// the package ships NO embedding model and NO mandatory dependency. A
// caller supplies embeddings (any model, any runtime) and registers a
// scorer; recall then adds the vector signal as an extra, explainable
// `vectorScore` on top of the deterministic score — it never replaces it
// and never changes ranking when it is off.
import type { MemoryRecord, RecallQuery, VectorScorer } from "./types";

/** Cosine similarity in [-1, 1]. Zero vectors score 0 (no signal). */
export function cosineSimilarity(a: number[], b: number[]): number {
  if (a.length === 0 || b.length === 0 || a.length !== b.length) return 0;
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i++) {
    const x = a[i] as number;
    const y = b[i] as number;
    dot += x * y;
    na += x * x;
    nb += y * y;
  }
  if (na === 0 || nb === 0) return 0;
  return dot / (Math.sqrt(na) * Math.sqrt(nb));
}

/**
 * Build a VectorScorer from a caller-supplied embedding function.
 * `embed(text)` is called on the memory's key + canonical value and on the
 * query text. The scorer maps cosine similarity to a 0–30 boost (the same
 * magnitude as the v1 text signal, so vector recall can never drown out
 * deterministic recall) and only fires when similarity is positive.
 */
export function createKeywordVectorScorer(
  id: string,
  embed: (text: string) => number[],
): VectorScorer {
  return {
    id,
    score: (memory: MemoryRecord, query: RecallQuery): number => {
      if (!query.vector || query.vector.length === 0) return 0;
      if (!query.text && !query.key) return 0;
      const haystack = `${memory.key} ${JSON.stringify(memory.value)}`;
      const vec = embed(haystack);
      const sim = cosineSimilarity(query.vector, vec);
      if (sim <= 0) return 0;
      return Math.round(sim * 30 * 100) / 100;
    },
  };
}

/** A tiny deterministic toy embedder for tests/examples ONLY: hashes words
 *  into a fixed 16-dim vector. Never used in production recall — it exists
 *  so the opt-in path can be exercised with zero dependencies. */
export function toyEmbed(text: string, dims = 16): number[] {
  const vec = new Array<number>(dims).fill(0);
  for (const word of text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)) {
    let h = 0;
    for (let i = 0; i < word.length; i++) h = (h * 31 + word.charCodeAt(i)) >>> 0;
    vec[h % dims] = (vec[h % dims] as number) + 1;
  }
  const norm = Math.sqrt(vec.reduce((s, v) => s + v * v, 0)) || 1;
  return vec.map((v) => v / norm);
}
