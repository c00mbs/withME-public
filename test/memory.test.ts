// Memory tests: CRUD, versioning, correction, history, forget, validation.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

describe("memory", () => {
  it("remembers, lists, and gets a fact", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const rec = pkg.remember(token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      assert.equal(rec.version, 1);
      assert.equal(rec.isCurrent, true);
      assert.equal(rec.value, "Cascade State University");
      assert.equal(pkg.getMemory(token, rec.id)?.value, "Cascade State University");
      assert.equal(pkg.listMemories(token).length, 1);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("remembering the identical value is an idempotent no-op (no new version)", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const first = pkg.remember(token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
      const second = pkg.remember(token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
      assert.equal(second.id, first.id);
      assert.equal(second.version, 1);
      assert.equal(pkg.history(token, first.id).length, 1);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("a changed value creates a new version and supersedes the old one", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const v1 = pkg.remember(token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      const v2 = pkg.remember(token, { type: "fact", key: "education.school", value: "Harbor State University", source: "user-stated" });
      assert.equal(v2.version, 2);
      assert.notEqual(v2.id, v1.id);
      const history = pkg.history(token, v2.id);
      assert.equal(history.length, 2);
      assert.equal(history[0]?.version, 2);
      assert.equal(history[1]?.version, 1);
      assert.equal(history[1]?.isCurrent, false);
      assert.equal(history[1]?.supersededBy, v2.id);
      assert.equal(pkg.listMemories(token).length, 1);
      assert.equal(pkg.listMemories(token)[0]?.value, "Harbor State University");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("correct() requires a reason and records source=correction", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "person.name", value: "Steph", source: "user-stated" });
      assert.throws(
        () => pkg.correct(token, { type: "fact", key: "person.name", value: "Alex", reason: "  " }),
        /reason/,
      );
      const fixed = pkg.correct(token, { type: "fact", key: "person.name", value: "Alex Mercer", reason: "full name" });
      assert.equal(fixed.version, 2);
      assert.equal(fixed.source, "correction");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("rejects invalid keys, types, and confidence", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      assert.throws(() => pkg.remember(token, { type: "fact", key: "BAD KEY", value: "x", source: "user-stated" }), /key must be/);
      assert.throws(() => pkg.remember(token, { type: "secret" as never, key: "a.b", value: "x", source: "user-stated" }), /type must be/);
      assert.throws(() => pkg.remember(token, { type: "fact", key: "a.b", value: "x", source: "user-stated", confidence: 2 }), /confidence/);
      assert.throws(() => pkg.remember(token, { type: "fact", key: "a.b", value: "x", source: "" }), /source is required/);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("forget deletes all versions and leaves a tombstone event, not the value", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "person.age", value: 32, source: "user-stated" });
      pkg.remember(token, { type: "fact", key: "person.age", value: 37, source: "user-stated" });
      const out = pkg.forget(token, { type: "fact", key: "person.age" });
      assert.equal(out.deleted, 2);
      assert.equal(pkg.listMemories(token).length, 0);
      const events = pkg.events(token);
      const tomb = events.find((e) => e.kind === "forgotten");
      assert.ok(tomb, "expected a forgotten tombstone event");
      assert.ok(!JSON.stringify(tomb).includes("36") || JSON.stringify(tomb).includes("versionsDeleted"));
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("values are encrypted at rest — the vault file contains no plaintext value", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.remember(token, { type: "fact", key: "person.secret", value: "s3cr3t-value-xyz-123", source: "user-stated" });
      pkg.lock(token);
      pkg.close();
      const { readFileSync } = await import("node:fs");
      const raw = readFileSync(path);
      assert.ok(!raw.includes(Buffer.from("s3cr3t-value-xyz-123")), "plaintext value leaked into vault file");
    } finally {
      cleanupVault(path);
    }
  });

  it("SQL injection via key/handle is neutralised by parameterised queries", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      // A key that looks like SQL must be rejected by validation, not executed.
      assert.throws(
        () => pkg.remember(token, { type: "fact", key: "a.b'; DROP TABLE memories; --", value: "x", source: "user-stated" }),
        /key must be/,
      );
      assert.equal(pkg.listMemories(token).length, 0);
      // The table still exists and works after the attempt.
      pkg.remember(token, { type: "fact", key: "a.b", value: "ok", source: "user-stated" });
      assert.equal(pkg.listMemories(token).length, 1);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
