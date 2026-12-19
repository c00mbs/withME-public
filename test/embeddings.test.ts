// v3 embedding tests: the local embedding model is a real, locally-runnable
// embedding path (384-dim, lexicon-augmented) behind the VectorScorer
// interface — semantic queries must beat keyword-only recall, and
// deterministic v1 recall must be unchanged when the scorer is off.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  createLocalEmbeddingScorer,
  LOCAL_EMBED_DIMS,
  LOCAL_EMBED_MODEL_ID,
  localEmbed,
  LocalEmbeddingModel,
} from "../src/embeddings";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

function seedPetMemories(pkg: ReturnType<typeof makePkg>["pkg"], token: string): void {
  pkg.remember(token, { type: "fact", key: "pet.cat", value: "my cat Whiskers sleeps on the sofa", source: "user-stated" });
  pkg.remember(token, { type: "fact", key: "pet.dog", value: "my dog Rover loves long walks", source: "user-stated" });
  pkg.remember(token, { type: "fact", key: "work.role", value: "Executive Assistant to the President", source: "user-stated" });
}

describe("embeddings: local model", () => {
  it("localEmbed is deterministic, 384-dim, and L2-normalised", () => {
    const model = new LocalEmbeddingModel();
    assert.equal(model.dims, 384);
    assert.equal(model.dims, LOCAL_EMBED_DIMS);
    const a = model.embed("my cat Whiskers");
    const b = model.embed("my cat Whiskers");
    assert.deepEqual(a, b, "same text, same vector, every run");
    assert.equal(a.length, 384);
    const norm = Math.sqrt(a.reduce((s, v) => s + v * v, 0));
    assert.ok(Math.abs(norm - 1) < 1e-9, `normalised, got norm ${norm}`);
    const empty = model.embed("");
    assert.ok(empty.every((v) => v === 0), "empty text embeds to the zero vector");
    assert.deepEqual(localEmbed("hello world"), model.embed("hello world"));
  });

  it("synonyms are near each other; unrelated words are far apart", () => {
    const model = new LocalEmbeddingModel();
    const catFeline = model.similarity("cat", "feline");
    const catDog = model.similarity("cat", "dog");
    const catQuantum = model.similarity("cat", "quantum entanglement");
    assert.ok(catFeline > 0.9, `cat ~ feline should be near-identical, got ${catFeline}`);
    assert.ok(catFeline > catDog, `synonyms beat merely-related words (${catFeline} vs ${catDog})`);
    assert.ok(catDog > catQuantum, `related words beat unrelated ones (${catDog} vs ${catQuantum})`);
    assert.ok(catQuantum < 0.5, `unrelated words stay low, got ${catQuantum}`);
  });

  it("the local scorer fires on semantic matches keyword recall misses", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      seedPetMemories(pkg, token);
      // Keyword-only recall: "feline companion" matches NOTHING (no substring).
      const keywordOnly = pkg.recall(token, { text: "feline companion" });
      assert.equal(keywordOnly.length, 0, "keyword recall must miss a purely semantic query");
      // With the local embedding scorer: the cat memory comes back first.
      const scorer = createLocalEmbeddingScorer();
      assert.equal(scorer.id, LOCAL_EMBED_MODEL_ID);
      pkg.setVectorScorer(scorer);
      const semantic = pkg.recall(token, { text: "feline companion", useVector: true });
      assert.ok(semantic.length > 0, "semantic recall must find the cat memory");
      assert.equal(semantic[0]?.memory.key, "pet.cat");
      assert.ok((semantic[0]?.vectorScore ?? 0) > 0, "vectorScore is reported and positive");
      assert.ok(semantic[0]?.matchedOn.includes("vector"), "matchedOn explains the vector signal");
      // The dog memory scores lower than the cat memory for a feline query.
      const dog = semantic.find((r) => r.memory.key === "pet.dog");
      if (dog) assert.ok((semantic[0]?.vectorScore ?? 0) > (dog.vectorScore ?? 0));
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("useLocalEmbeddings() wires the scorer into the API; turning it off restores v1 recall", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      seedPetMemories(pkg, token);
      const scorer = pkg.useLocalEmbeddings();
      assert.equal(scorer.id, LOCAL_EMBED_MODEL_ID);
      assert.equal(pkg.getVectorScorer()?.id, LOCAL_EMBED_MODEL_ID);
      const withVector = pkg.recall(token, { text: "feline companion", useVector: true });
      assert.ok(withVector.length > 0);
      // Off: exact v1 deterministic behaviour — the semantic query finds nothing.
      pkg.setVectorScorer(null);
      const withoutVector = pkg.recall(token, { text: "feline companion" });
      assert.equal(withoutVector.length, 0);
      // And a keyword query is byte-identical with the scorer on or off.
      const on = pkg.recall(token, { text: "cat" });
      pkg.setVectorScorer(scorer);
      const onWithScorer = pkg.recall(token, { text: "cat" });
      assert.deepEqual(
        onWithScorer.map((r) => r.memory.key),
        on.map((r) => r.memory.key),
        "keyword ranking is unchanged by the scorer",
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
