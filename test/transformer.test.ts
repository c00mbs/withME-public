// v4 transformer tests: the pretrained all-MiniLM-L6-v2 ONNX adapter behind
// the scorer interface. Three layers, each honest about what it proves:
//  1. Tokeniser + pooling units (no model, no runtime): WordPiece rules and
//     mean-pool/normalise math, with a stub session for the scorer contract.
//     A stub session is a TEST DOUBLE — it proves wiring, never that a
//     pretrained model works.
//  2. Unavailability: with no runtime/model, load() fails clearly and
//     tryUseTransformerEmbeddings() falls back to the local model explicitly.
//  3. Real model (gated): when `models/all-MiniLM-L6-v2/model.onnx` AND
//     onnxruntime-node are present, the actual pretrained weights run and
//     must show genuine semantic signal. When absent, the test SKIPS with a
//     recorded reason — it never fakes a pretrained result.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { join } from "node:path";
import {
  createTransformerEmbeddingScorer,
  meanPoolAndNormalize,
  transformerStatus,
  TransformerEmbeddingModel,
  TRANSFORMER_EMBED_DIMS,
  TRANSFORMER_MODEL_ID,
  WordPieceTokenizer,
  type OnnxSessionLike,
} from "../src/transformer";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

const MODEL_DIR = join(__dirname, "..", "..", "models", "all-MiniLM-L6-v2");
const MODEL_ONNX = join(MODEL_DIR, "model.onnx");

function realModelAvailable(): boolean {
  if (!existsSync(MODEL_ONNX)) return false;
  try {
    require.resolve("onnxruntime-node");
    return true;
  } catch {
    return false;
  }
}

/** A stub ONNX session: returns a deterministic hidden state derived from
 *  the input ids, so pooling/normalisation/scoring can be exercised with
 *  zero dependencies. It is NOT a pretrained model and `isRealSession`
 *  must be false for it. */
function stubSession(): OnnxSessionLike {
  return {
    inputNames: ["input_ids", "attention_mask", "token_type_ids"],
    outputNames: ["last_hidden_state"],
    async run(feeds) {
      const ids = feeds.input_ids as { data: BigInt64Array; dims: number[] };
      const n = Number(ids.dims[1] ?? 0);
      const data = new Float32Array(n * TRANSFORMER_EMBED_DIMS);
      for (let t = 0; t < n; t++) {
        const tokenId = Number(ids.data[t] ?? 0n);
        // Deterministic pseudo-vector per token id (seeded sine hash).
        for (let d = 0; d < TRANSFORMER_EMBED_DIMS; d++) {
          data[t * TRANSFORMER_EMBED_DIMS + d] = Math.sin(tokenId * 0.37 + d * 0.11) * 0.5;
        }
      }
      return { last_hidden_state: { data, dims: [1, n, TRANSFORMER_EMBED_DIMS] } };
    },
  };
}

const TINY_VOCAB = [
  "[PAD]",
  "[UNK]",
  "[CLS]",
  "[SEP]",
  "[MASK]",
  "hello",
  "world",
  "cat",
  "feline",
  "##s",
  "##ing",
  "play",
].join("\n");

describe("transformer: WordPiece tokeniser", () => {
  it("tokenises, splits subwords, and falls back to [UNK]", () => {
    const tok = new WordPieceTokenizer(TINY_VOCAB);
    assert.equal(tok.size, 12);
    assert.deepEqual(tok.tokenize("hello world"), ["hello", "world"]);
    assert.deepEqual(tok.wordpiece("cats"), ["cat", "##s"]);
    assert.deepEqual(tok.wordpiece("playing"), ["play", "##ing"]);
    assert.deepEqual(tok.wordpiece("zzzzz"), ["[UNK]"]);
    assert.deepEqual(tok.wordpiece(""), []);
    const enc = tok.encode("hello world");
    assert.equal(enc.inputIds[0], 2, "first id is [CLS]");
    assert.equal(enc.inputIds[enc.inputIds.length - 1], 3, "last id is [SEP]");
    assert.equal(enc.inputIds.length, 4);
    assert.deepEqual(enc.attentionMask, [1, 1, 1, 1]);
    assert.deepEqual(enc.tokenTypeIds, [0, 0, 0, 0]);
    // Truncation keeps [CLS]/[SEP] and caps the length.
    const long = tok.encode("hello ".repeat(300), 8);
    assert.equal(long.inputIds.length, 8);
    assert.equal(long.inputIds[0], 2);
    assert.equal(long.inputIds[7], 3);
  });

  it("rejects a vocab missing the special tokens", () => {
    assert.throws(() => new WordPieceTokenizer("hello\nworld\n"), /\[CLS\]/);
  });

  it("the real MiniLM vocab tokenises 'my cat' to [CLS] my cat [SEP]", async () => {
    if (!existsSync(join(MODEL_DIR, "vocab.txt"))) {
      console.log("  (skip: MiniLM vocab not downloaded — run npm run download-minilm)");
      return;
    }
    const { WordPieceTokenizer: T } = await import("../src/transformer");
    const { readFileSync } = await import("node:fs");
    const tok = new T(readFileSync(join(MODEL_DIR, "vocab.txt"), "utf8"));
    assert.equal(tok.size, 30522);
    const enc = tok.encode("my cat");
    assert.deepEqual(enc.inputIds, [101, 2026, 4937, 102]);
  });
});

describe("transformer: pooling and normalisation", () => {
  it("meanPoolAndNormalize averages masked tokens and L2-normalises", () => {
    // 2 tokens, 4 dims: token0 = (1,0,0,0), token1 = (0,2,0,0), mask [1,1].
    const hidden = [1, 0, 0, 0, 0, 2, 0, 0];
    const vec = meanPoolAndNormalize(hidden, 2, 4, [1, 1]);
    // Mean = (0.5, 1, 0, 0); norm = sqrt(1.25).
    assert.ok(Math.abs(vec[0] as number - 0.5 / Math.sqrt(1.25)) < 1e-9);
    assert.ok(Math.abs(vec[1] as number - 1 / Math.sqrt(1.25)) < 1e-9);
    const norm = Math.sqrt(vec.reduce((s, v) => s + v * v, 0));
    assert.ok(Math.abs(norm - 1) < 1e-9);
    // Masked-out tokens are ignored entirely.
    const masked = meanPoolAndNormalize(hidden, 2, 4, [1, 0]);
    assert.deepEqual(masked, [1, 0, 0, 0]);
    // No attended tokens -> zero vector.
    assert.deepEqual(meanPoolAndNormalize(hidden, 2, 4, [0, 0]), [0, 0, 0, 0]);
  });
});

describe("transformer: stub-session scorer contract", () => {
  it("a stub-loaded model is 384-dim, deterministic, normalised — and NOT real", async () => {
    const model = await TransformerEmbeddingModel.load({
      modelDir: MODEL_DIR,
      session: stubSession(),
    }).catch(async () => {
      // No vocab on disk (model not downloaded): build the model from the
      // tiny vocab by loading through the same path with a temp dir.
      const { mkdtempSync, writeFileSync } = await import("node:fs");
      const { tmpdir } = await import("node:os");
      const dir = mkdtempSync(join(tmpdir(), "minilm-vocab-"));
      writeFileSync(join(dir, "vocab.txt"), TINY_VOCAB);
      writeFileSync(join(dir, "model.onnx"), Buffer.from("stub"));
      return TransformerEmbeddingModel.load({ modelDir: dir, session: stubSession() });
    });
    assert.equal(model.dims, 384);
    assert.equal(model.dims, TRANSFORMER_EMBED_DIMS);
    assert.equal(model.isRealSession, false, "a stub session must never claim to be the pretrained model");
    assert.equal(model.modelId, TRANSFORMER_MODEL_ID);
    const a = await model.embed("hello world");
    const b = await model.embed("hello world");
    assert.deepEqual(a, b, "same text, same vector");
    assert.equal(a.length, 384);
    const norm = Math.sqrt(a.reduce((s, v) => s + v * v, 0));
    assert.ok(Math.abs(norm - 1) < 1e-9, `normalised, got ${norm}`);
    const worldVec = await model.embed("hello world");
    const catVec = await model.embed("hello cat");
    assert.ok(worldVec.some((v, i) => v !== catVec[i]), "different text, different vector");
  });

  it("the transformer scorer honours the 0–30 contract and the query.vector path", async () => {
    const { mkdtempSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const dir = mkdtempSync(join(tmpdir(), "minilm-vocab-"));
    writeFileSync(join(dir, "vocab.txt"), TINY_VOCAB);
    writeFileSync(join(dir, "model.onnx"), Buffer.from("stub"));
    const model = await TransformerEmbeddingModel.load({ modelDir: dir, session: stubSession() });
    const scorer = createTransformerEmbeddingScorer(model);
    assert.equal(scorer.id, TRANSFORMER_MODEL_ID);
    const memory = {
      id: "m1",
      identityId: "i1",
      type: "fact",
      key: "pet.cat",
      value: "hello world",
      confidence: 1,
      source: "user-stated",
      version: 1,
      supersededBy: null,
      isCurrent: true,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    } as never;
    const score = await scorer.scoreAsync(memory, { text: "hello world", useVector: true });
    assert.ok(score > 0 && score <= 30, `score must be in (0, 30], got ${score}`);
    assert.equal(await scorer.scoreAsync(memory, {}), 0, "no query, no signal");
    // query.vector path: the memory's own embedding scores the maximum.
    const ownVec = await model.embed("pet.cat \"hello world\"");
    const max = await scorer.scoreAsync(memory, { vector: ownVec, useVector: true });
    assert.equal(max, 30, "identical vectors score the 30-point maximum");
  });

  it("recallAsync with a stub scorer returns the same shape as recall()", async () => {
    const { mkdtempSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const dir = mkdtempSync(join(tmpdir(), "minilm-vocab-"));
    writeFileSync(join(dir, "vocab.txt"), TINY_VOCAB);
    writeFileSync(join(dir, "model.onnx"), Buffer.from("stub"));
    const model = await TransformerEmbeddingModel.load({ modelDir: dir, session: stubSession() });
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(token, { type: "fact", key: "pet.cat", value: "hello world", source: "user-stated" });
      pkg.setAsyncVectorScorer(createTransformerEmbeddingScorer(model));
      const results = await pkg.recallAsync(token, { text: "hello world", useVector: true });
      assert.ok(results.length > 0);
      assert.equal(results[0]?.memory.key, "pet.cat");
      assert.ok((results[0]?.vectorScore ?? 0) > 0);
      assert.ok(results[0]?.matchedOn.includes("vector"));
      // Without useVector, recallAsync is exactly deterministic recall.
      const plain = await pkg.recallAsync(token, { text: "hello world" });
      assert.deepEqual(
        plain.map((r) => r.memory.key),
        pkg.recall(token, { text: "hello world" }).map((r) => r.memory.key),
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});

describe("transformer: unavailability is honest", () => {
  it("load() fails clearly when the model directory is missing", async () => {
    await assert.rejects(
      () => TransformerEmbeddingModel.load({ modelDir: "/tmp/definitely-no-minilm-model-xyz" }),
      /transformer embeddings unavailable/,
    );
    const { model, status } = await TransformerEmbeddingModel.tryLoad({ modelDir: "/tmp/definitely-no-minilm-model-xyz" });
    assert.equal(model, null);
    assert.equal(status.available, false);
    assert.ok(status.reason && status.reason.length > 0);
  });

  it("tryUseTransformerEmbeddings() falls back to the local model explicitly, never silently", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(token, { type: "fact", key: "pet.cat", value: "my cat Whiskers", source: "user-stated" });
      const out = await pkg.tryUseTransformerEmbeddings({ modelDir: "/tmp/definitely-no-minilm-model-xyz" });
      assert.equal(out.transformer, false);
      assert.equal(out.fallback, "local");
      assert.ok(out.reason && out.reason.includes("transformer embeddings unavailable"));
      assert.equal(pkg.getVectorScorer()?.id, "memory-package-local-embed-v1", "local scorer is registered as the explicit fallback");
      const results = pkg.recall(token, { text: "feline companion", useVector: true });
      assert.ok(results.length > 0, "fallback local recall still works");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("transformerStatus() reports unavailable with a reason when files are missing", () => {
    const status = transformerStatus("/tmp/definitely-no-minilm-model-xyz");
    assert.equal(status.available, false);
    assert.ok(status.reason);
  });
});

describe("transformer: real pretrained MiniLM (gated)", () => {
  it("the real model shows genuine semantic signal", async () => {
    if (!realModelAvailable()) {
      console.log("  (skip: real MiniLM not available — install onnxruntime-node and run npm run download-minilm)");
      return;
    }
    const model = await TransformerEmbeddingModel.load({ modelDir: MODEL_DIR });
    assert.equal(model.isRealSession, true, "loaded from the real model file, the session must be real");
    assert.equal(model.dims, 384);
    const a = await model.embed("my cat");
    const b = await model.embed("feline companion");
    const c = await model.embed("quarterly tax filing deadline");
    const d = await model.embed("my cat");
    const cos = (x: number[], y: number[]) => x.reduce((s, v, i) => s + v * (y[i] as number), 0);
    assert.equal(a.length, 384);
    assert.ok(Math.abs(Math.sqrt(a.reduce((s, v) => s + v * v, 0)) - 1) < 1e-6, "L2-normalised");
    assert.ok(Math.abs(cos(a, d) - 1) < 1e-6, "deterministic: same text, cosine 1");
    const catFeline = cos(a, b);
    const catTax = cos(a, c);
    assert.ok(catFeline > 0.35, `pretrained model must rate paraphrases highly, got ${catFeline}`);
    assert.ok(catFeline > catTax, `paraphrase must beat unrelated text (${catFeline} vs ${catTax})`);
    assert.ok(catTax < 0.2, `unrelated text must stay low, got ${catTax}`);
  });

  it("recallAsync with the real model finds the cat memory from a paraphrase", async () => {
    if (!realModelAvailable()) {
      console.log("  (skip: real MiniLM not available — install onnxruntime-node and run npm run download-minilm)");
      return;
    }
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(token, { type: "fact", key: "pet.cat", value: "my cat Whiskers sleeps on the sofa", source: "user-stated" });
      pkg.remember(token, { type: "fact", key: "pet.dog", value: "my dog Rover loves long walks", source: "user-stated" });
      pkg.remember(token, { type: "fact", key: "work.role", value: "Executive Assistant to the President", source: "user-stated" });
      // Keyword-only recall misses a pure paraphrase.
      assert.equal(pkg.recall(token, { text: "feline companion" }).length, 0);
      const scorer = await pkg.useTransformerEmbeddings({ modelDir: MODEL_DIR });
      assert.equal(scorer.id, TRANSFORMER_MODEL_ID);
      const results = await pkg.recallAsync(token, { text: "feline companion", useVector: true });
      assert.ok(results.length > 0, "transformer recall must find the cat memory");
      assert.equal(results[0]?.memory.key, "pet.cat");
      assert.ok((results[0]?.vectorScore ?? 0) > 0);
      assert.ok(results[0]?.matchedOn.includes("vector"));
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
