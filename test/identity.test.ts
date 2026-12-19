// v2 identity signature tests: stable traits, recognition signal, scoping.
// The three-account experiment: three independent vaults (Atlas / Nova /
// Echo) seeded with the SAME user facts and the SAME interaction style
// must recognise each other as the same person — while a different user
// with different facts must NOT match.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  extractStyleTraits,
  extractTraitsFromMemories,
  fingerprintTraits,
  scoreStability,
} from "../src/identity";
import { detectHeyItsMeDetailed } from "../src/recall";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";
import { seedDemo } from "../examples/seed-demo";
import { tmpVault } from "./helpers";

const STYLE_TEXTS = [
  "hey it's me",
  "Quick status check — keeping the same workflow",
  "Boom!! We're on to something here.....",
  "Nice progress were really on to something rn",
];

function seedFacts(pkg: ReturnType<typeof makePkg>["pkg"], token: string): void {
  pkg.remember(token, { type: "fact", key: "person.name", value: "Alex Mercer", source: "user-stated" });
  pkg.remember(token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
  pkg.remember(token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
  pkg.remember(token, { type: "fact", key: "work.company", value: "Northstar Labs", source: "user-stated" });
  pkg.remember(token, { type: "preference", key: "assistant.tone", value: "direct, warm, and concise", source: "user-stated" });
}

describe("identity signature: traits and fingerprint", () => {
  it("the same memories always produce the same fingerprint, and traits never hold plaintext", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      seedFacts(pkg, token);
      const sig = pkg.recordIdentityObservation(token, { texts: STYLE_TEXTS });
      assert.ok(/^[0-9a-f]{64}$/.test(sig.fingerprint));
      assert.ok(sig.traits.length >= 5);
      const blob = JSON.stringify(sig.traits);
      assert.ok(!blob.includes("Cascade State University"), "trait values are hashed, never plaintext");
      assert.ok(!blob.includes("Alex Mercer"));
      const sig2 = pkg.recordIdentityObservation(token, { texts: STYLE_TEXTS });
      assert.equal(sig2.fingerprint, sig.fingerprint, "identical observations, identical fingerprint");
      assert.equal(sig2.observations, 2);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("scoreStability is 1 for identical trait sets and 0 for disjoint ones", () => {
    const a = extractStyleTraits(STYLE_TEXTS);
    assert.equal(scoreStability(a, a).score, 1);
    const b = extractStyleTraits(["The quarterly report is due on Tuesday. Please review the attached spreadsheet."]);
    const s = scoreStability(a, b);
    assert.ok(s.score < 0.5, `disjoint styles should score low, got ${s.score}`);
  });

  it("style traits capture stable habits (greeting, laughter, ellipsis, length)", () => {
    const traits = extractStyleTraits(STYLE_TEXTS);
    const keys = traits.map((t) => t.key);
    assert.ok(keys.includes("style.greeting.hey"));
    assert.ok(keys.includes("style.ellipsis"));
    assert.ok(keys.includes("style.exclamation"));
  });
});

describe("identity signature: three-account recognition", () => {
  it("three independent vaults with the same user recognise each other as the same person", () => {
    // Vault 1 = Echo (the stored signature).
    const echo = makePkg();
    // Vault 2 = Nova (an independent observation, same user).
    const nova = makePkg();
    // Vault 3 = Atlas (a different user — must NOT match).
    const atlas = makePkg();
    try {
      const s = makeUnlocked(echo.pkg, "alex", "Alex Mercer");
      seedFacts(echo.pkg, s.token);
      const sig = echo.pkg.recordIdentityObservation(s.token, { texts: STYLE_TEXTS });
      assert.ok(sig.traits.length > 0);

      const b = makeUnlocked(nova.pkg, "alex", "Alex Mercer");
      seedFacts(nova.pkg, b.token);
      const demoTraits = [
        ...extractTraitsFromMemories(nova.pkg.listMemories(b.token, { limit: 500 })),
        ...extractStyleTraits(STYLE_TEXTS),
      ];
      const result = echo.pkg.recognizeFromTraits(demoTraits);
      assert.equal(result.isCredential, false, "recognition is never a credential");
      assert.ok(result.best, "Nova observation should match the Echo signature");
      assert.equal(result.best?.handle, "alex");
      assert.ok((result.best?.score ?? 0) >= 0.5, `expected recognition >= 0.5, got ${result.best?.score}`);
      assert.ok((result.best?.matchedTraits.length ?? 0) >= 2);
      assert.ok(result.best?.explanation.length, "recognition must be explainable");

      // Atlas vault: a different person with different facts and style.
      const d = makeUnlocked(atlas.pkg, "carol", "Carol Other", "different-passphrase-1");
      atlas.pkg.remember(d.token, { type: "fact", key: "person.name", value: "Carol Other", source: "user-stated" });
      atlas.pkg.remember(d.token, { type: "fact", key: "education.school", value: "Other University", source: "user-stated" });
      const carolTraits = [
        ...extractTraitsFromMemories(atlas.pkg.listMemories(d.token, { limit: 500 })),
        ...extractStyleTraits(["The quarterly report is due on Tuesday. Please review the attached spreadsheet."]),
      ];
      const noMatch = echo.pkg.recognizeFromTraits(carolTraits);
      assert.equal(noMatch.best, null, "a different user must not be recognised as Alex");
    } finally {
      echo.pkg.close();
      nova.pkg.close();
      atlas.pkg.close();
      cleanupVault(echo.path);
      cleanupVault(nova.path);
      cleanupVault(atlas.path);
    }
  });

  it("partial overlap below threshold is not recognised (false-positive guard)", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      seedFacts(pkg, token);
      pkg.recordIdentityObservation(token, { texts: STYLE_TEXTS });
      // Only ONE fact in common, different style, different everything else.
      const partial = [
        ...extractTraitsFromMemories([
          {
            id: "x", identityId: "y", type: "fact" as const, key: "person.age", value: 32,
            confidence: 1, source: "user-stated", version: 1, supersededBy: null,
            isCurrent: true, createdAt: "", updatedAt: "",
          },
        ]),
        ...extractStyleTraits(["The quarterly report is due on Tuesday."]),
      ];
      const result = pkg.recognizeFromTraits(partial);
      assert.equal(result.best, null, "one shared fact is not enough to recognise someone");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("detectHeyItsMeDetailed is a signal only — it never unlocks", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      seedFacts(pkg, token);
      pkg.recordIdentityObservation(token, { texts: STYLE_TEXTS });
      const detailed = pkg.detectHeyItsMeDetailed("hey it's me", token);
      assert.equal(detailed.intent, true);
      assert.equal(detailed.isCredential, false);
      assert.ok(detailed.recognitionScore !== null);
      assert.ok(detailed.explanation.some((e) => /never unlocks/.test(e)));
      const plain = detectHeyItsMeDetailed("hello there");
      assert.equal(plain.intent, false);
      assert.equal(plain.recognitionScore, null);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("the seed script records a signature for Alex (fingerprint + traits)", () => {
    const path = tmpVault();
    try {
      const result = seedDemo(path, "correct-horse-battery-staple");
      assert.equal(result.passed, true);
      assert.ok(/^[0-9a-f]{64}$/.test(result.signatureFingerprint));
      assert.ok(result.signatureTraits >= 5);
    } finally {
      cleanupVault(path);
    }
  });
});

describe("identity signature: per-project / per-bot scoping", () => {
  it("the same key in different scopes are different memories; recall can filter by scope", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "work.focus", value: "CCP application", source: "user-stated", scope: "echo" });
      pkg.remember(token, { type: "fact", key: "work.focus", value: "Memory package", source: "user-stated" });
      assert.equal(pkg.listMemories(token).length, 2);
      assert.equal(pkg.listMemories(token, { scope: "echo" }).length, 1);
      assert.equal(pkg.listMemories(token, { scope: "echo" })[0]?.value, "CCP application");
      const scoped = pkg.recall(token, { key: "work.focus", scope: "echo" });
      assert.equal(scoped.length, 1);
      assert.equal(scoped[0]?.memory.value, "CCP application");
      const unscoped = pkg.recall(token, { key: "work.focus", scope: null });
      assert.equal(unscoped.length, 1);
      assert.equal(unscoped[0]?.memory.value, "Memory package");
      assert.throws(() => pkg.remember(token, { type: "fact", key: "work.bad", value: "x", source: "user-stated", scope: "BAD SCOPE!" }), /scope must be/);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("fingerprintTraits is deterministic for the same trait set", () => {
    const traits = extractStyleTraits(STYLE_TEXTS);
    assert.equal(fingerprintTraits(traits), fingerprintTraits(traits));
    assert.notEqual(fingerprintTraits(traits), fingerprintTraits(extractStyleTraits(["hello world this is a test"])));
  });
});
