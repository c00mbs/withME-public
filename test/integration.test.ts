// Integration tests: the demo seed user end-to-end, and multi-user scale.
// The vault is designed for ALL users from v1.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { seedDemo, SEED_FACTS } from "../examples/seed-demo";
import { cleanupVault, makePkg, makeUnlocked, tmpVault } from "./helpers";
import { MemoryPackage } from "../src/api";

describe("integration: demo seed user", () => {
  it("seeds the demo user's facts and recalls them back", () => {
    const path = tmpVault();
    try {
      const result = seedDemo(path, "correct-horse-battery-staple");
      assert.equal(result.passed, true);
      assert.equal(result.remembered, SEED_FACTS.length);
      assert.ok(result.recallChecks.every((c) => c.found));

      // Reopen the same vault file and prove durability across restarts.
      const pkg = new MemoryPackage({ path });
      try {
        const tok = pkg.unlock({ handle: "alex", passphrase: "correct-horse-battery-staple" });
        const school = pkg.recall(tok.token, { key: "education.school" });
        assert.equal(school[0]?.memory.value, "Cascade State University");
        const age = pkg.recall(tok.token, { key: "person.age" });
        assert.equal(age[0]?.memory.value, 32);
        assert.equal(pkg.listMemories(tok.token).length, SEED_FACTS.length);
      } finally {
        pkg.close();
      }
    } finally {
      cleanupVault(path);
    }
  });

  it("seed facts contain only stated facts — no invented personal data", () => {
    const keys = SEED_FACTS.map((f) => f.key).sort();
    assert.deepEqual(keys, [
      "accounts.assistants",
      "assistant.role",
      "assistant.tone",
      "education.degree",
      "education.school",
      "person.age",
      "person.location",
      "person.name",
      "records.standard",
      "work.brand",
      "work.brand-hierarchy",
      "work.build-freeze",
      "work.business-email",
      "work.company",
      "work.launch-price",
      "work.mode",
      "work.priority",
      "work.product-model",
      "work.projects-per-bot",
      "work.tagline",
      "work.website",
    ]);
  });
});

describe("integration: all users from v1", () => {
  it("50 identities in one vault stay isolated and recallable", () => {
    const { pkg, path } = makePkg();
    try {
      const tokens: string[] = [];
      for (let i = 0; i < 50; i++) {
        const handle = `user${i.toString().padStart(2, "0")}`;
        const { token } = makeUnlocked(pkg, handle, `User ${i}`, `passphrase-number-${i}-xyz`);
        tokens.push(token);
        pkg.remember(token, { type: "fact", key: "person.name", value: `User ${i}`, source: "user-stated" });
      }
      assert.equal(pkg.listIdentities().length, 50);
      // Each identity recalls only its own name.
      for (let i = 0; i < 50; i++) {
        const results = pkg.recall(tokens[i] as string, { key: "person.name" });
        assert.equal(results.length, 1);
        assert.equal(results[0]?.memory.value, `User ${i}`);
      }
      // A workflow for one identity never touches another's memories.
      const first = tokens[0] as string;
      assert.equal(pkg.listMemories(first).length, 1);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("export/import moves an identity between vaults without touching others", () => {
    const { pkg, path } = makePkg();
    const { pkg: pkg2, path: path2 } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const b = makeUnlocked(pkg, "bob", "Bob", "another-passphrase-1");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      pkg.remember(b.token, { type: "fact", key: "person.name", value: "Bob", source: "user-stated" });
      const exported = pkg.exportIdentity(a.token, { exportPassphrase: "export-passphrase-1", confirm: true });
      const { token: tok2 } = makeUnlocked(pkg2, "alice", "Alice");
      const result = pkg2.importIdentity(tok2, { exportData: exported, exportPassphrase: "export-passphrase-1" });
      assert.equal(result.imported, 1);
      assert.equal(pkg2.listMemories(tok2).length, 1);
      // Bob was never exported and is not in the second vault.
      assert.equal(pkg2.listIdentities().length, 1);
      assert.equal(pkg.listMemories(b.token).length, 1);
    } finally {
      pkg.close();
      pkg2.close();
      cleanupVault(path);
      cleanupVault(path2);
    }
  });
});
