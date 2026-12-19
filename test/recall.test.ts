// Recall scoring tests: deterministic, explainable, identity-scoped.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { scoreMemory } from "../src/recall";
import type { MemoryRecord } from "../src/types";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

function rec(over: Partial<MemoryRecord>): MemoryRecord {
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

describe("recall scoring", () => {
  it("exact key beats prefix beats type, and scores are deterministic", () => {
    const now = new Date("2026-11-16T00:00:00.000Z");
    const exact = scoreMemory(rec({}), { key: "education.school" }, { now });
    const prefix = scoreMemory(rec({ key: "education.school.name" }), { key: "education.school" }, { now });
    const typeOnly = scoreMemory(rec({ key: "other.thing" }), { key: "education.school", type: "fact" }, { now });
    assert.ok(exact.score > prefix.score, "exact key should outrank prefix");
    assert.ok(prefix.score > typeOnly.score, "prefix should outrank type-only");
    assert.deepEqual(scoreMemory(rec({}), { key: "education.school" }, { now }), exact);
    assert.deepEqual(exact.matchedOn, ["key"]);
  });

  it("confidence weights the score and text matches the value", () => {
    const now = new Date("2026-11-16T00:00:00.000Z");
    const full = scoreMemory(rec({}), { text: "cascade state university" }, { now });
    const half = scoreMemory(rec({ confidence: 0.5 }), { text: "cascade state university" }, { now });
    assert.equal(half.score, full.score / 2);
    assert.deepEqual(full.matchedOn, ["text"]);
    // No match at all scores 0 — recency is a boost, never a match signal.
    assert.equal(scoreMemory(rec({}), { text: "zzz-no-match" }, { now }).score, 0);
    assert.deepEqual(scoreMemory(rec({}), { text: "zzz-no-match" }, { now }).matchedOn, []);
  });

  it("recall through the API is identity-scoped and sorted by score", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const b = makeUnlocked(pkg, "bob", "Bob", "another-passphrase-1");
      pkg.remember(a.token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      pkg.remember(a.token, { type: "fact", key: "work.company", value: "Northstar Labs", source: "user-stated" });
      pkg.remember(b.token, { type: "fact", key: "education.school", value: "Other University", source: "user-stated" });
      const results = pkg.recall(a.token, { text: "university" });
      assert.equal(results.length, 1);
      assert.equal(results[0]?.memory.value, "Cascade State University");
      assert.ok((results[0]?.score ?? 0) > 0);
      assert.deepEqual(results[0]?.matchedOn, ["text"]);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("recall rejects out-of-range limits", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      assert.throws(() => pkg.recall(token, { limit: 0 }), /limit must be/);
      assert.throws(() => pkg.recall(token, { limit: 101 }), /limit must be/);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
