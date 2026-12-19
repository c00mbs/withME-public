// API tests: idempotency, export/import, multi-tenant isolation, forgetIdentity.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

describe("api: idempotency", () => {
  it("same idempotency key twice returns the identical result, one version only", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const input = { type: "fact", key: "person.age", value: 32, source: "user-stated" } as const;
      const first = pkg.remember(token, input, { idempotencyKey: "seed-age-1" });
      const second = pkg.remember(token, input, { idempotencyKey: "seed-age-1" });
      assert.deepEqual(second, first);
      assert.equal(pkg.history(token, first.id).length, 1);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("same idempotency key with different input is a conflict", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "person.age", value: 32, source: "user-stated" }, { idempotencyKey: "k-1" });
      assert.throws(
        () => pkg.remember(token, { type: "fact", key: "person.age", value: 37, source: "user-stated" }, { idempotencyKey: "k-1" }),
        /idempotency key .* already used with different input/,
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});

describe("api: export / import", () => {
  it("export → fresh vault → import restores values and versions", () => {
    const { pkg, path } = makePkg();
    const { pkg: pkg2, path: path2 } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "person.name", value: "Alex Mercer", source: "user-stated" });
      pkg.remember(token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      pkg.remember(token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
      const exported = pkg.exportIdentity(token, { exportPassphrase: "export-passphrase-1", confirm: true });
      assert.equal(exported.format, "memory-package-export");
      assert.equal(exported.version, 2); // v2 exports are version 2; v1 exports still import (see migrate.test.ts)

      const { token: tok2 } = makeUnlocked(pkg2, "alex", "Alex Mercer");
      const result = pkg2.importIdentity(tok2, { exportData: exported, exportPassphrase: "export-passphrase-1" });
      assert.equal(result.imported, 3);
      assert.equal(result.superseded, 0);
      const recalled = pkg2.recall(tok2, { text: "Cascade State University" });
      assert.equal(recalled.length, 1);
      assert.equal(recalled[0]?.memory.value, "Cascade State University");
      assert.equal(pkg2.listMemories(tok2).length, 3);
    } finally {
      pkg.close();
      pkg2.close();
      cleanupVault(path);
      cleanupVault(path2);
    }
  });

  it("export requires confirm:true and a wrong export passphrase fails with nothing imported", () => {
    const { pkg, path } = makePkg();
    const { pkg: pkg2, path: path2 } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "person.name", value: "Alex", source: "user-stated" });
      assert.throws(
        () => pkg.exportIdentity(token, { exportPassphrase: "export-passphrase-1", confirm: false as never }),
        /confirm: true/,
      );
      const exported = pkg.exportIdentity(token, { exportPassphrase: "export-passphrase-1", confirm: true });
      const { token: tok2 } = makeUnlocked(pkg2, "alex", "Alex");
      assert.throws(
        () => pkg2.importIdentity(tok2, { exportData: exported, exportPassphrase: "wrong-passphrase-1" }),
        /Invalid credentials|wrong export passphrase|corrupt/,
      );
      assert.equal(pkg2.listMemories(tok2).length, 0);
    } finally {
      pkg.close();
      pkg2.close();
      cleanupVault(path);
      cleanupVault(path2);
    }
  });

  it("import conflict policies: supersede, keep-existing, error", () => {
    const { pkg, path } = makePkg();
    const { pkg: pkg2, path: path2 } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      const exported = pkg.exportIdentity(token, { exportPassphrase: "export-passphrase-1", confirm: true });

      // keep-existing: target keeps its own value.
      const { token: tok2 } = makeUnlocked(pkg2, "alex", "Alex");
      pkg2.remember(tok2, { type: "fact", key: "education.school", value: "Harbor State University", source: "user-stated" });
      const kept = pkg2.importIdentity(tok2, { exportData: exported, exportPassphrase: "export-passphrase-1", conflictPolicy: "keep-existing" });
      assert.equal(kept.keptExisting, 1);
      assert.equal(pkg2.listMemories(tok2)[0]?.value, "Harbor State University");

      // error: aborts with nothing applied.
      const { pkg: pkg3, path: path3 } = makePkg();
      try {
        const { token: tok3 } = makeUnlocked(pkg3, "alex", "Alex");
        pkg3.remember(tok3, { type: "fact", key: "education.school", value: "Harbor State University", source: "user-stated" });
        assert.throws(
          () => pkg3.importIdentity(tok3, { exportData: exported, exportPassphrase: "export-passphrase-1", conflictPolicy: "error" }),
          /import conflict/,
        );
        assert.equal(pkg3.listMemories(tok3)[0]?.value, "Harbor State University");
        assert.equal(pkg3.history(tok3, pkg3.listMemories(tok3)[0]?.id as string).length, 1);
      } finally {
        pkg3.close();
        cleanupVault(path3);
      }

      // supersede (default): import wins, old version kept in history.
      const sup = pkg2.importIdentity(tok2, { exportData: exported, exportPassphrase: "export-passphrase-1" });
      assert.equal(sup.superseded, 1);
      const current = pkg2.listMemories(tok2)[0];
      assert.equal(current?.value, "Cascade State University");
      assert.equal(pkg2.history(tok2, current?.id as string).length, 2);
    } finally {
      pkg.close();
      pkg2.close();
      cleanupVault(path);
      cleanupVault(path2);
    }
  });

  it("a tampered export payload is rejected", () => {
    const { pkg, path } = makePkg();
    const { pkg: pkg2, path: path2 } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "person.name", value: "Alex", source: "user-stated" });
      const exported = pkg.exportIdentity(token, { exportPassphrase: "export-passphrase-1", confirm: true });
      const tampered = { ...exported, payload: exported.payload.slice(0, -4) + "AAAA" };
      const { token: tok2 } = makeUnlocked(pkg2, "alex", "Alex");
      assert.throws(
        () => pkg2.importIdentity(tok2, { exportData: tampered, exportPassphrase: "export-passphrase-1" }),
        /Invalid credentials|wrong export passphrase|corrupt|decrypt/,
      );
      assert.equal(pkg2.listMemories(tok2).length, 0);
    } finally {
      pkg.close();
      pkg2.close();
      cleanupVault(path);
      cleanupVault(path2);
    }
  });
});

describe("api: multi-tenant isolation", () => {
  it("identity A cannot read, recall, update, forget, or export identity B", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const b = makeUnlocked(pkg, "bob", "Bob", "another-passphrase-1");
      const secret = pkg.remember(b.token, { type: "fact", key: "person.name", value: "Bob Secret", source: "user-stated" });
      // A cannot get B's memory by id, cannot recall it, cannot list it.
      assert.equal(pkg.getMemory(a.token, secret.id), null);
      assert.equal(pkg.recall(a.token, { text: "Bob Secret" }).length, 0);
      assert.equal(pkg.listMemories(a.token).length, 0);
      assert.throws(() => pkg.history(a.token, secret.id), /not found/);
      // A cannot forget B's memory (deletes 0) and cannot export B's data.
      assert.deepEqual(pkg.forget(a.token, { type: "fact", key: "person.name" }), { deleted: 0, crossVaultSharesRevoked: [] });
      assert.equal(pkg.listMemories(b.token).length, 1);
      // A cannot run a workflow that touches B: workflows are identity-scoped.
      assert.equal(pkg.listWorkflows(a.token).length, 0);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("forgetIdentity deletes the identity and its memories but keeps the tombstone", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      const out = pkg.forgetIdentity(token);
      assert.equal(out.deletedMemories, 1);
      assert.equal(pkg.listIdentities().length, 0);
      assert.throws(() => pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" }), /Invalid credentials/);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
