// v2 vector recall tests: opt-in pluggable scorer, default recall unchanged.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { cosineSimilarity, createKeywordVectorScorer, toyEmbed } from "../src/vector";
import { scoreMemory } from "../src/recall";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";
import type { MemoryRecord } from "../src/types";

function rec(over: Partial<MemoryRecord> = {}): MemoryRecord {
  return {
    id: "m1",
    identityId: "i1",
    type: "fact",
    key: "education.school",
    value: "Cascade State University",
    confidence: 1,
    source: "user-stated",
    version: 1,
    supersededBy: null,
    isCurrent: true,
    createdAt: "2026-11-16T00:00:00.000Z",
    updatedAt: "2026-11-16T00:00:00.000Z",
    ...over,
  };
}

describe("vector recall: cosine + toy embedder", () => {
  it("cosineSimilarity is 1 for identical vectors, 0 for orthogonal/empty", () => {
    assert.equal(cosineSimilarity([1, 0], [1, 0]), 1);
    assert.equal(cosineSimilarity([1, 0], [0, 1]), 0);
    assert.equal(cosineSimilarity([], []), 0);
    assert.equal(cosineSimilarity([0, 0], [1, 1]), 0);
  });

  it("toyEmbed is deterministic and normalised", () => {
    assert.deepEqual(toyEmbed("Cascade State University"), toyEmbed("Cascade State University"));
    const v = toyEmbed("hello world");
    const norm = Math.sqrt(v.reduce((s, x) => s + x * x, 0));
    assert.ok(Math.abs(norm - 1) < 1e-9);
  });

  it("keyword vector scorer only fires on a positive similarity", () => {
    const scorer = createKeywordVectorScorer("toy", toyEmbed);
    const hit = scorer.score(rec({}), { text: "university", vector: toyEmbed("university") });
    assert.ok(hit > 0 && hit <= 30);
    const miss = scorer.score(rec({}), { text: "zzz", vector: toyEmbed("zzz-no-match-at-all") });
    assert.ok(miss >= 0);
    assert.equal(scorer.score(rec({}), { text: "university" }), 0, "no embedding, no vector signal");
  });
});

describe("vector recall: opt-in behaviour through the API", () => {
  it("default recall is exactly v1 recall (no scorer registered)", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      pkg.remember(token, { type: "fact", key: "work.company", value: "Northstar Labs", source: "user-stated" });
      const results = pkg.recall(token, { text: "university" });
      assert.equal(results.length, 1);
      assert.equal(results[0]?.vectorScore, undefined, "no vectorScore without a scorer");
      assert.deepEqual(results[0]?.matchedOn, ["text"]);
      assert.equal(pkg.getVectorScorer(), null);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("registering a scorer but not asking for vector recall changes nothing", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      const before = pkg.recall(token, { text: "university" });
      pkg.setVectorScorer(createKeywordVectorScorer("toy", toyEmbed));
      const after = pkg.recall(token, { text: "university" });
      assert.deepEqual(after, before, "scorer registered but useVector not set must not change results");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("opt-in vector recall adds an explainable vectorScore on top of the deterministic score", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      pkg.setVectorScorer(createKeywordVectorScorer("toy", toyEmbed));
      const base = pkg.recall(token, { text: "university" });
      const withVector = pkg.recall(token, {
        text: "university",
        useVector: true,
        vector: toyEmbed("university"),
      });
      assert.equal(withVector.length, 1);
      assert.ok((withVector[0]?.vectorScore ?? 0) > 0);
      assert.ok(withVector[0]?.matchedOn.includes("vector"));
      assert.ok((withVector[0]?.score ?? 0) >= (base[0]?.score ?? 0));
      // Turning the scorer off again restores v1 results exactly.
      pkg.setVectorScorer(null);
      assert.deepEqual(pkg.recall(token, { text: "university" }), base);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("scoreMemory itself is unchanged by the vector module", () => {
    const now = new Date("2026-11-16T00:00:00.000Z");
    const r = scoreMemory(rec({}), { key: "education.school" }, { now });
    assert.equal(r.score, 110);
    assert.deepEqual(r.matchedOn, ["key"]);
  });
});
