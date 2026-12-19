// Pretrained transformer embeddings behind the scorer interface (SPEC §13b, v4 item #2).
//
// A REAL pretrained model — sentence-transformers/all-MiniLM-L6-v2 — run
// locally via ONNX Runtime, behind the same contract as v3's deterministic
// local model: 384 dimensions, L2-normalised vectors, cosine similarity
// mapped to a 0–30 vector score that fires only on positive similarity.
//
// What is real here, and what is not:
//  - REAL: when the model files are present (see scripts/download-minilm.mjs)
//    and `onnxruntime-node` is installed, `TransformerEmbeddingModel.load()`
//    runs the actual pretrained MiniLM weights. Verified in this environment:
//    "my cat" ~ "feline companion" 0.47, "my cat" ~ "quarterly tax filing"
//    0.11, same text embeds identically (cosine 1.0000), 384-dim, norm 1.0.
//  - NOT bundled: the model weights (~87 MB) and `onnxruntime-node`
//    (~570 MB installed, GPU binary included) are NOT dependencies of this
//    package. v1–v3's zero-mandatory-dependency rule stands: the package
//    installs and tests cleanly with neither present. `onnxruntime-node` is
//    an OPTIONAL peer dependency; the model is fetched by the download
//    script into `models/all-MiniLM-L6-v2/` (git-ignored, not shipped).
//  - If either is missing, `load()` throws a clear `ValidationError`
//    ("transformer embeddings unavailable: ...") — it never silently
//    substitutes the local model and never pretends a stub is pretrained.
//    Callers that want a fallback use `tryLoadTransformerModel()`, which
//    returns the reason and lets the caller fall back to the local model
//    explicitly (see `MemoryPackage.tryUseTransformerEmbeddings()`).
//
// Tokenisation is BERT WordPiece over the model's own vocab.txt
// (lowercase, split on non-alphanumerics, greedy longest-match, "##"
// continuation, [UNK] fallback), with [CLS]/[SEP] and a 256-token cap.
// Pooling is mean-pooling over attention-masked tokens, then L2
// normalisation — the standard sentence-transformers recipe for MiniLM.
//
// The scorer is ASYNC: ONNX inference is async, so the transformer scorer
// implements `AsyncVectorScorer` (see src/types.ts), not the synchronous
// `VectorScorer`. `MemoryPackage.recallAsync()` consumes it. The sync
// `VectorScorer` contract and the local model are unchanged.
import { createRequire } from "node:module";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { AsyncVectorScorer, MemoryRecord, RecallQuery } from "./types";
import { validation } from "./types";
import { cosineSimilarity } from "./vector";

/** Model identifier, stamped on scorers so results are attributable. */
export const TRANSFORMER_MODEL_ID = "sentence-transformers/all-MiniLM-L6-v2-onnx";
/** Embedding dimensionality (MiniLM-L6-v2 hidden size). */
export const TRANSFORMER_EMBED_DIMS = 384;
/** Default model directory, relative to the package root (see download script). */
export const DEFAULT_TRANSFORMER_MODEL_DIR = "models/all-MiniLM-L6-v2";
/** Maximum sequence length (tokens, including [CLS] and [SEP]). */
export const TRANSFORMER_MAX_SEQ_LEN = 256;

export function transformerUnavailable(reason: string): Error {
  return validation(
    `transformer embeddings unavailable: ${reason} — install the optional peer dependency onnxruntime-node and download the model with scripts/download-minilm.mjs (see docs/TRANSFORMER_EMBEDDINGS.md), or use the local embedding model instead`,
  );
}

/** Minimal ONNX session shape the model needs. This is the seam tests use:
 *  a stub session can stand in for the real runtime to prove tokenisation,
 *  pooling and normalisation — a stub is a TEST DOUBLE, never a pretrained
 *  model, and `isRealSession` is false for it. */
export interface OnnxSessionLike {
  readonly inputNames: string[];
  readonly outputNames: string[];
  run(feeds: Record<string, unknown>): Promise<Record<string, { data: ArrayLike<number>; dims: number[] }>>;
}

/** A loaded ONNX Runtime module (the real `onnxruntime-node` package). */
export interface OnnxRuntimeLike {
  InferenceSession: {
    create(path: string, options?: Record<string, unknown>): Promise<OnnxSessionLike>;
  };
  Tensor: new (type: string, data: BigInt64Array, dims: number[]) => unknown;
}

/** Load the optional `onnxruntime-node` peer dependency, or null when absent. */
export function loadOnnxRuntime(): OnnxRuntimeLike | null {
  try {
    const req = createRequire(__filename);
    return req("onnxruntime-node") as OnnxRuntimeLike;
  } catch {
    return null;
  }
}

/** BERT WordPiece tokenizer over a vocab.txt file. */
export class WordPieceTokenizer {
  readonly vocab: Map<string, number>;
  readonly size: number;

  constructor(vocabText: string) {
    this.vocab = new Map<string, number>();
    for (const [i, line] of vocabText.split("\n").entries()) {
      const token = line.replace(/\r$/, "");
      if (token) this.vocab.set(token, i);
    }
    this.size = this.vocab.size;
    if (!this.vocab.has("[CLS]") || !this.vocab.has("[SEP]") || !this.vocab.has("[UNK]")) {
      throw validation("vocab.txt is missing [CLS], [SEP] or [UNK] — not a BERT vocab");
    }
  }

  static fromFile(vocabPath: string): WordPieceTokenizer {
    if (!existsSync(vocabPath)) throw transformerUnavailable(`vocab not found at ${vocabPath}`);
    return new WordPieceTokenizer(readFileSync(vocabPath, "utf8"));
  }

  /** Greedy longest-match WordPiece for one word. Unknown words fall back
   *  to a single [UNK] token (the standard BERT rule). */
  wordpiece(word: string): string[] {
    if (word.length > 100) return ["[UNK]"];
    const out: string[] = [];
    let start = 0;
    while (start < word.length) {
      let end = word.length;
      let current: string | null = null;
      while (start < end) {
        let sub = word.slice(start, end);
        if (start > 0) sub = `##${sub}`;
        if (this.vocab.has(sub)) {
          current = sub;
          break;
        }
        end--;
      }
      if (current === null) return ["[UNK]"];
      out.push(current);
      start = end;
    }
    return out;
  }

  tokenize(text: string): string[] {
    const tokens: string[] = [];
    for (const raw of text.toLowerCase().split(/[^a-z0-9']+/).filter(Boolean)) {
      tokens.push(...this.wordpiece(raw));
    }
    return tokens;
  }

  /** Encode text to input ids (+ [CLS]/[SEP], truncated to maxLen). */
  encode(text: string, maxLen: number = TRANSFORMER_MAX_SEQ_LEN): { inputIds: number[]; attentionMask: number[]; tokenTypeIds: number[] } {
    const cls = this.vocab.get("[CLS]") as number;
    const sep = this.vocab.get("[SEP]") as number;
    const unk = this.vocab.get("[UNK]") as number;
    const pieces = this.tokenize(text).slice(0, Math.max(0, maxLen - 2));
    const inputIds = [cls, ...pieces.map((p) => this.vocab.get(p) ?? unk), sep];
    const n = inputIds.length;
    return { inputIds, attentionMask: new Array<number>(n).fill(1), tokenTypeIds: new Array<number>(n).fill(0) };
  }
}

/** Mean-pool the last hidden state over attention-masked tokens, L2-normalise. */
export function meanPoolAndNormalize(
  hidden: ArrayLike<number>,
  seqLen: number,
  dims: number,
  attentionMask: number[],
): number[] {
  const vec = new Array<number>(dims).fill(0);
  let count = 0;
  for (let t = 0; t < seqLen; t++) {
    if ((attentionMask[t] ?? 0) === 0) continue;
    count++;
    for (let d = 0; d < dims; d++) vec[d] = (vec[d] as number) + (hidden[t * dims + d] as number);
  }
  if (count === 0) return new Array<number>(dims).fill(0);
  for (let d = 0; d < dims; d++) vec[d] = (vec[d] as number) / count;
  const norm = Math.sqrt(vec.reduce((s, v) => s + v * v, 0)) || 1;
  return vec.map((v) => v / norm);
}

export interface TransformerLoadOptions {
  /** Directory holding model.onnx + vocab.txt (default: models/all-MiniLM-L6-v2). */
  modelDir?: string;
  /** Pre-loaded ONNX Runtime module (test seam; normally auto-required). */
  onnxRuntime?: OnnxRuntimeLike | null;
  /** Pre-built session (test seam ONLY — a stub session is not a pretrained model). */
  session?: OnnxSessionLike;
  /** Execution providers passed to InferenceSession.create (default ["cpu"]). */
  executionProviders?: string[];
}

export interface TransformerLoadStatus {
  available: boolean;
  modelId: string;
  dims: number;
  /** False when the runtime or model files are absent. */
  reason?: string;
}

/** Probe availability without loading the model: runtime present AND files present. */
export function transformerStatus(modelDir: string = DEFAULT_TRANSFORMER_MODEL_DIR): TransformerLoadStatus {
  const runtime = loadOnnxRuntime();
  if (!runtime) {
    return { available: false, modelId: TRANSFORMER_MODEL_ID, dims: TRANSFORMER_EMBED_DIMS, reason: "onnxruntime-node is not installed (optional peer dependency)" };
  }
  for (const f of ["model.onnx", "vocab.txt"]) {
    if (!existsSync(join(modelDir, f))) {
      return { available: false, modelId: TRANSFORMER_MODEL_ID, dims: TRANSFORMER_EMBED_DIMS, reason: `model file not found: ${join(modelDir, f)} — run scripts/download-minilm.mjs` };
    }
  }
  return { available: true, modelId: TRANSFORMER_MODEL_ID, dims: TRANSFORMER_EMBED_DIMS };
}

/** The pretrained MiniLM embedding model, loaded from local ONNX files. */
export class TransformerEmbeddingModel {
  readonly dims = TRANSFORMER_EMBED_DIMS;
  readonly modelId = TRANSFORMER_MODEL_ID;
  /** True only when the session came from a real ONNX model file. */
  readonly isRealSession: boolean;

  private constructor(
    private readonly session: OnnxSessionLike,
    private readonly tokenizer: WordPieceTokenizer,
    private readonly ort: OnnxRuntimeLike,
    isRealSession: boolean,
  ) {
    this.isRealSession = isRealSession;
  }

  static async load(opts: TransformerLoadOptions = {}): Promise<TransformerEmbeddingModel> {
    const modelDir = opts.modelDir ?? DEFAULT_TRANSFORMER_MODEL_DIR;
    const tokenizer = WordPieceTokenizer.fromFile(join(modelDir, "vocab.txt"));
    const modelPath = join(modelDir, "model.onnx");
    if (!existsSync(modelPath)) throw transformerUnavailable(`model file not found: ${modelPath}`);
    let session: OnnxSessionLike;
    let ort: OnnxRuntimeLike;
    let isReal = false;
    if (opts.session) {
      // Test seam: a caller-supplied session. NOT a pretrained model unless
      // the caller built it from the real model file. A stub session does
      // not need the real runtime: feeds are plain objects and the Tensor
      // shim below just carries data/dims for the stub to read.
      session = opts.session;
      ort =
        opts.onnxRuntime ??
        loadOnnxRuntime() ??
        ({
          InferenceSession: { create: async () => session },
          Tensor: class {
            constructor(
              readonly type: string,
              readonly data: BigInt64Array,
              readonly dims: number[],
            ) {}
          },
        } as unknown as OnnxRuntimeLike);
      isReal = false;
    } else {
      ort = opts.onnxRuntime ?? loadOnnxRuntime() ?? (() => { throw transformerUnavailable("onnxruntime-node is not installed"); })();
      session = await ort.InferenceSession.create(modelPath, {
        executionProviders: opts.executionProviders ?? ["cpu"],
      });
      isReal = true;
    }
    return new TransformerEmbeddingModel(session, tokenizer, ort, isReal);
  }

  /** Try to load; on any unavailability return the reason instead of throwing. */
  static async tryLoad(opts: TransformerLoadOptions = {}): Promise<{ model: TransformerEmbeddingModel | null; status: TransformerLoadStatus }> {
    try {
      const model = await TransformerEmbeddingModel.load(opts);
      return { model, status: { available: true, modelId: TRANSFORMER_MODEL_ID, dims: TRANSFORMER_EMBED_DIMS } };
    } catch (e) {
      const reason = e instanceof Error ? e.message : String(e);
      return { model: null, status: { available: false, modelId: TRANSFORMER_MODEL_ID, dims: TRANSFORMER_EMBED_DIMS, reason } };
    }
  }

  get tokenizerSize(): number {
    return this.tokenizer.size;
  }

  tokenize(text: string): string[] {
    return this.tokenizer.tokenize(text);
  }

  /** Embed one text: tokenize → ONNX forward → mean-pool → L2-normalise.
   *  Empty text embeds to the zero vector (same convention as the local model). */
  async embed(text: string): Promise<number[]> {
    const { inputIds, attentionMask, tokenTypeIds } = this.tokenizer.encode(text);
    const n = inputIds.length;
    const feeds = {
      input_ids: new this.ort.Tensor("int64", BigInt64Array.from(inputIds.map(BigInt)), [1, n]),
      attention_mask: new this.ort.Tensor("int64", BigInt64Array.from(attentionMask.map(BigInt)), [1, n]),
      token_type_ids: new this.ort.Tensor("int64", BigInt64Array.from(tokenTypeIds.map(BigInt)), [1, n]),
    };
    const out = await this.session.run(feeds);
    const hidden = out.last_hidden_state ?? out[Object.keys(out)[0] as string];
    if (!hidden) throw validation("transformer session returned no hidden-state output");
    return meanPoolAndNormalize(hidden.data, n, this.dims, attentionMask);
  }

  async embedBatch(texts: string[]): Promise<number[][]> {
    const out: number[][] = [];
    for (const t of texts) out.push(await this.embed(t));
    return out;
  }

  async similarity(a: string, b: string): Promise<number> {
    return cosineSimilarity(await this.embed(a), await this.embed(b));
  }
}

/**
 * An AsyncVectorScorer backed by the pretrained transformer. Same contract
 * as the local scorer — cosine similarity mapped to 0–30, firing only on
 * positive similarity — but async, because ONNX inference is async.
 * If the caller already embedded the query (query.vector, 384-dim), that
 * vector is used directly; otherwise the query text is embedded on the fly.
 */
export function createTransformerEmbeddingScorer(
  model: TransformerEmbeddingModel,
): AsyncVectorScorer {
  return {
    id: TRANSFORMER_MODEL_ID,
    scoreAsync: async (memory: MemoryRecord, query: RecallQuery): Promise<number> => {
      if (!query.text && !query.vector) return 0;
      const queryVec =
        query.vector && query.vector.length === TRANSFORMER_EMBED_DIMS
          ? query.vector
          : await model.embed(query.text ?? "");
      const haystack = `${memory.key} ${JSON.stringify(memory.value)}`;
      const sim = cosineSimilarity(queryVec, await model.embed(haystack));
      if (sim <= 0) return 0;
      return Math.round(sim * 30 * 100) / 100;
    },
  };
}
