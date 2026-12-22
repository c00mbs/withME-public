// Recall evaluation cases: deterministic ranking behavior, stated as evals.
// These assert only behavior scoreMemory actually has (SPEC \u00a76.1) —
// exact key > prefix > type > text, confidence weighting, recency as a
// boost that never creates a match, and zero for no match.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { scoreMemory } from "../src/recall";
import type { MemoryRecord } from "../src/types";

function rec(over: Partial<MemoryRecord>): MemoryRecord {
  return {
    id: "m1", identityId: "i1", type: "fact",
    key: "education.school", value: "Cascade State University",
    confidence: 1, source: "user-stated", version: 1,
    supersededBy: null, isCurrent: true,
    createdAt: "2026-11-16T00:00:00.000Z",
    updatedAt: "2026-11-16T00:00:00.000Z",
    ...over,
  };
}
const now = new Date("2026-11-16T00:00:00.000Z");

describe("recall eval: ranking order", () => {
  it("exact key > prefix key > type-only > text-only > no match", () => {
    const exact = scoreMemory(rec({}), { key: "education.school" }, { now }).score;
    const prefix = scoreMemory(rec({ key: "education.school.name" }), { key: "education.school" }, { now }).score;
    const type = scoreMemory(rec({ key: "other.thing" }), { key: "education.school", type: "fact" }, { now }).score;
    const text = scoreMemory(rec({ key: "other.thing", type: "preference" }), { text: "cascade" }, { now }).score;
    const none = scoreMemory(rec({}), { text: "zzz-no-match" }, { now }).score;
    assert.ok(exact > prefix && prefix > type && type > 0 && text > 0 && none === 0,
      `exact=${exact} prefix=${prefix} type=${type} text=${text} none=${none}`);
  });
  it("recency never creates a match on its own", () => {
    const fresh = scoreMemory(rec({ updatedAt: now.toISOString() }), { text: "absent" }, { now });
    assert.equal(fresh.score, 0);
    assert.deepEqual(fresh.matchedOn, []);
  });
  it("older memories score lower than identical fresh ones (boost decays)", () => {
    const fresh = scoreMemory(rec({}), { key: "education.school" }, { now }).score;
    const old = scoreMemory(rec({ updatedAt: "2024-11-16T00:00:00.000Z" }), { key: "education.school" }, { now }).score;
    assert.ok(fresh > old);
  });
  it("confidence scales the whole signal; zero confidence scores zero", () => {
    const full = scoreMemory(rec({}), { key: "education.school" }, { now }).score;
    assert.equal(scoreMemory(rec({ confidence: 0.5 }), { key: "education.school" }, { now }).score, full / 2);
    assert.equal(scoreMemory(rec({ confidence: 0 }), { key: "education.school" }, { now }).score, 0);
  });
  it("scoring is deterministic for identical inputs", () => {
    const q = { key: "education.school", text: "cascade" };
    assert.deepEqual(scoreMemory(rec({}), q, { now }), scoreMemory(rec({}), q, { now }));
  });
});
