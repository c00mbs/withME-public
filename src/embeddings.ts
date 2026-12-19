// Local embedding model for memory-package v3 (SPEC §16.4).
//
// A REAL, locally-runnable embedding path behind the VectorScorer
// interface — no cloud API key, no download, no mandatory dependency.
//
// What it is, honestly:
//  - A deterministic 384-dimensional embedding (the same dimensionality as
//    `all-MiniLM-L6-v2`, so a caller can swap in that model later without
//    changing the interface or the stored vectors' shape).
//  - Tokenisation + a curated synonym/related-term lexicon: tokens that
//    mean the same thing (cat/feline/kitten, job/career/work, ...) map to
//    the SAME concept id, so "feline companion" is near "my cat" even
//    though the strings share no words. That is the semantic generalisation
//    keyword recall cannot do.
//  - Each concept id is projected to a fixed pseudo-random unit vector by
//    a seeded PRNG (mulberry32 over the concept hash) — a Johnson–
//    Lindenstrauss-style random projection, deterministic across runs and
//    machines. Out-of-vocabulary tokens fall back to a hashed character
//    3-gram projection at lower weight, so unseen words still contribute
//    without dominating.
//  - TF weighting (1 + log count) and L2 normalisation.
//
// What it is NOT: it is not a pretrained transformer. It does not learn
// from data and it will not match a transformer on hard paraphrase. The
// interface is deliberately model-shaped so a real transformer can be
// plugged in: `createLocalEmbeddingScorer` is one VectorScorer; a caller
// can register any other scorer (e.g. an ONNX all-MiniLM-L6-v2 embedder —
// see docs/ARCHITECTURE.md §6) and recall behaves identically. The
// deterministic v1 recall is unchanged when no scorer is registered.
import type { MemoryRecord, RecallQuery, VectorScorer } from "./types";
import { cosineSimilarity } from "./vector";

/** Embedding dimensionality (MiniLM-L6-v2 compatible). */
export const LOCAL_EMBED_DIMS = 384;
/** Model identifier, stamped on scorers so results are attributable. */
export const LOCAL_EMBED_MODEL_ID = "memory-package-local-embed-v1";

/** Curated synonym/related-term groups. Each group is one concept id:
 *  every word in a group embeds identically, which is what makes
 *  "feline" match "cat". Groups are deliberately everyday English plus
 *  the founder's domain (careers, education, operations) — nothing
 *  sensitive, nothing personal. */
export const SYNONYM_GROUPS: ReadonlyArray<ReadonlyArray<string>> = [
  ["cat", "feline", "kitten", "kitty"],
  ["dog", "canine", "puppy", "pup"],
  ["bird", "avian", "parrot", "sparrow"],
  ["pet", "companion", "animal"],
  ["job", "career", "work", "employment", "occupation", "position", "role"],
  ["school", "university", "college", "campus", "education", "academy"],
  ["student", "pupil", "learner"],
  ["teacher", "professor", "instructor", "educator"],
  ["doctor", "physician", "clinician"],
  ["manager", "supervisor", "boss", "lead", "director"],
  ["assistant", "aide", "secretary", "support"],
  ["money", "pay", "salary", "wage", "income", "earnings", "compensation"],
  ["house", "home", "residence", "apartment", "dwelling"],
  ["car", "vehicle", "automobile", "truck"],
  ["food", "meal", "cuisine", "dinner", "lunch", "breakfast"],
  ["book", "novel", "textbook", "manual"],
  ["computer", "laptop", "machine", "pc"],
  ["phone", "telephone", "mobile", "cellphone", "smartphone"],
  ["happy", "joyful", "glad", "pleased", "delighted"],
  ["sad", "unhappy", "down", "blue", "depressed"],
  ["big", "large", "huge", "enormous", "massive"],
  ["small", "little", "tiny", "miniature"],
  ["fast", "quick", "rapid", "speedy"],
  ["slow", "sluggish", "gradual"],
  ["buy", "purchase", "acquire", "shop"],
  ["sell", "vend", "trade"],
  ["start", "begin", "commence", "launch"],
  ["end", "finish", "complete", "conclude"],
  ["help", "assist", "aid", "support"],
  ["learn", "study", "master", "absorb"],
  ["teach", "instruct", "educate", "train"],
  ["build", "construct", "create", "make", "develop"],
  ["run", "operate", "manage", "administer"],
  ["health", "wellness", "fitness", "wellbeing"],
  ["data", "information", "records", "analytics"],
  ["code", "program", "software", "script"],
  ["project", "initiative", "venture", "program"],
  ["team", "group", "crew", "staff", "colleagues"],
  ["meeting", "gathering", "session", "conference"],
  ["email", "mail", "message", "letter"],
  ["resume", "cv", "curriculum", "vitae"],
  ["interview", "hiring", "recruitment"],
  ["application", "submission", "filing"],
  ["certificate", "certification", "credential", "license", "diploma"],
  ["exam", "test", "assessment", "quiz"],
  ["travel", "trip", "journey", "vacation", "tour"],
  ["city", "town", "municipality"],
  ["family", "relatives", "kin"],
  ["friend", "buddy", "pal", "mate"],
  ["music", "song", "melody", "tune"],
  ["movie", "film", "cinema", "picture"],
  ["game", "play", "sport", "match"],
  ["garden", "yard", "lawn"],
  ["kitchen", "cooking", "chef"],
  ["store", "shop", "market", "retail"],
  ["bank", "finance", "financial"],
  ["law", "legal", "attorney", "lawyer"],
  ["child", "kid", "youngster", "toddler"],
  ["parent", "mother", "father", "mom", "dad"],
  ["morning", "dawn", "sunrise"],
  ["night", "evening", "midnight"],
  ["water", "drink", "beverage"],
  ["love", "adore", "cherish", "affection"],
  ["hate", "dislike", "despise"],
  ["idea", "concept", "notion", "thought"],
  ["plan", "strategy", "scheme", "roadmap"],
  ["goal", "target", "objective", "aim"],
  ["success", "achievement", "triumph"],
  ["problem", "issue", "challenge", "difficulty"],
  ["solution", "answer", "fix", "resolution"],
  ["safe", "secure", "protected"],
  ["danger", "risk", "hazard", "threat"],
  ["new", "fresh", "novel", "recent"],
  ["old", "ancient", "aged", "elderly"],
  ["good", "great", "excellent", "fine", "wonderful"],
  ["bad", "poor", "terrible", "awful"],
  ["easy", "simple", "straightforward"],
  ["hard", "difficult", "tough", "challenging"],
  ["important", "crucial", "vital", "essential"],
  ["different", "distinct", "separate", "unique"],
  ["same", "identical", "equal", "equivalent"],
  ["remember", "recall", "recollect", "memorise"],
  ["forget", "overlook", "neglect"],
  ["speak", "talk", "say", "tell", "chat"],
  ["write", "compose", "author", "draft"],
  ["read", "peruse", "study"],
  ["listen", "hear", "attend"],
  ["watch", "view", "observe", "see"],
  ["walk", "stroll", "hike"],
  ["drive", "operate", "steer"],
  ["fly", "soar", "glide"],
  ["swim", "dive", "float"],
  ["cook", "bake", "prepare"],
  ["clean", "wash", "tidy", "scrub"],
  ["open", "unlock", "unfold"],
  ["close", "shut", "lock", "seal"],
  ["light", "bright", "luminous", "shining"],
  ["dark", "dim", "shadowy", "gloomy"],
  ["hot", "warm", "heated", "boiling"],
  ["cold", "chilly", "freezing", "frosty"],
];

const WORD_TO_GROUP = new Map<string, number>();
for (let i = 0; i < SYNONYM_GROUPS.length; i++) {
  for (const w of SYNONYM_GROUPS[i] as ReadonlyArray<string>) WORD_TO_GROUP.set(w, i);
}

function hashString(s: string): number {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

/** Deterministic PRNG (mulberry32) seeded from a concept id. */
function conceptVector(conceptId: string, dims: number): number[] {
  let seed = hashString(conceptId);
  const vec = new Array<number>(dims);
  for (let i = 0; i < dims; i++) {
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    vec[i] = ((t ^ (t >>> 14)) >>> 0) / 4294967296 - 0.5;
  }
  const norm = Math.sqrt(vec.reduce((s, v) => s + v * v, 0)) || 1;
  return vec.map((v) => v / norm);
}

export function tokenize(text: string): string[] {
  return text.toLowerCase().split(/[^a-z0-9']+/).filter((w) => w.length > 1);
}

/** Local embedding model: lexicon-augmented TF-weighted random projection. */
export class LocalEmbeddingModel {
  readonly dims = LOCAL_EMBED_DIMS;
  readonly modelId = LOCAL_EMBED_MODEL_ID;

  embed(text: string): number[] {
    const tokens = tokenize(text);
    if (tokens.length === 0) return new Array<number>(this.dims).fill(0);
    const counts = new Map<string, number>();
    for (const t of tokens) counts.set(t, (counts.get(t) ?? 0) + 1);
    const out = new Array<number>(this.dims).fill(0);
    for (const [token, count] of counts) {
      const tf = 1 + Math.log(count);
      const group = WORD_TO_GROUP.get(token);
      if (group !== undefined) {
        // Full weight: the token maps to a shared concept.
        const vec = conceptVector(`concept:${group}`, this.dims);
        for (let i = 0; i < this.dims; i++) out[i] = (out[i] as number) + (vec[i] ?? 0) * tf;
      } else {
        // Out-of-vocabulary: hashed character 3-grams at half weight, so
        // unseen words still contribute but never dominate a concept.
        const grams = new Set<string>();
        const padded = `#${token}#`;
        for (let i = 0; i + 3 <= padded.length; i++) grams.add(padded.slice(i, i + 3));
        for (const g of grams) {
          const vec = conceptVector(`gram:${g}`, this.dims);
          const w = (tf * 0.5) / grams.size;
          for (let i = 0; i < this.dims; i++) out[i] = (out[i] as number) + (vec[i] ?? 0) * w;
        }
      }
    }
    const norm = Math.sqrt(out.reduce((s, v) => s + v * v, 0)) || 1;
    return out.map((v) => v / norm);
  }

  similarity(a: string, b: string): number {
    return cosineSimilarity(this.embed(a), this.embed(b));
  }
}

/** The shared default model instance (stateless, thread-safe). */
export const defaultLocalEmbeddingModel = new LocalEmbeddingModel();

/** Embed text with the default local model. */
export function localEmbed(text: string): number[] {
  return defaultLocalEmbeddingModel.embed(text);
}

/**
 * A VectorScorer backed by the local embedding model. Unlike the keyword
 * scorer, it embeds the QUERY TEXT itself (no caller-supplied vector
 * needed): `recall(token, { text: "feline companion", useVector: true })`.
 * Score is cosine similarity mapped to 0–30 (same magnitude as the v1
 * text signal), firing only on positive similarity.
 */
export function createLocalEmbeddingScorer(
  model: LocalEmbeddingModel = defaultLocalEmbeddingModel,
): VectorScorer {
  return {
    id: LOCAL_EMBED_MODEL_ID,
    score: (memory: MemoryRecord, query: RecallQuery): number => {
      if (!query.text && !query.vector) return 0;
      const queryVec = query.vector && query.vector.length > 0 ? query.vector : model.embed(query.text ?? "");
      const haystack = `${memory.key} ${JSON.stringify(memory.value)}`;
      const sim = cosineSimilarity(queryVec, model.embed(haystack));
      if (sim <= 0) return 0;
      return Math.round(sim * 30 * 100) / 100;
    },
  };
}
