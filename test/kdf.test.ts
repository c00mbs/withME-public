// v3 KDF tests: Argon2id is the DEFAULT (hard native dependency), PBKDF2
// is the explicit fallback, and a fallback is recorded — never silent.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  argon2Available,
  availableKdfs,
  parseKekParams,
  resolveKdf,
} from "../src/crypto";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

describe("kdf: argon2id is the v3 default, pbkdf2 the recorded fallback", () => {
  it("default creation uses argon2id (sync create + sync unlock both work)", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const params = pkg.kekParamsFor(token);
      if (argon2Available()) {
        assert.equal(params.kdf, "argon2id");
        assert.equal(params.memoryCost, 19_456);
        assert.equal(params.timeCost, 2);
        assert.equal(params.parallelism, 1);
      } else {
        // Native module absent: the default falls back to PBKDF2 — recorded.
        assert.equal(params.kdf, "pbkdf2-sha256");
        assert.equal(params.iterations, 210_000);
      }
      // The identity unlocks and works either way.
      pkg.remember(token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      assert.equal(pkg.listMemories(token).length, 1);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("availableKdfs() includes argon2id exactly when the native package is present", () => {
    const kdfs = availableKdfs();
    assert.ok(kdfs.includes("pbkdf2-sha256"));
    assert.equal(argon2Available(), kdfs.includes("argon2id"));
    if (!argon2Available()) assert.deepEqual(kdfs, ["pbkdf2-sha256"]);
    if (argon2Available()) assert.deepEqual([...kdfs].sort(), ["argon2id", "pbkdf2-sha256"]);
  });

  it("requesting argon2id uses argon2id when available, pbkdf2 fallback otherwise", async () => {
    const { pkg, path } = makePkg();
    try {
      const identity = await pkg.createIdentityAsync({
        displayName: "Alice",
        handle: "alice",
        passphrase: "correct-horse-battery-staple",
        kdf: "argon2id",
      });
      assert.ok(identity.id);
      const tok = await pkg.unlockAsync({ handle: "alice", passphrase: "correct-horse-battery-staple" });
      const params = pkg.kekParamsFor(tok.token);
      if (!argon2Available()) {
        assert.equal(params.kdf, "pbkdf2-sha256", "fallback must be recorded as pbkdf2, never argon2id");
      } else {
        assert.equal(params.kdf, "argon2id");
      }
      pkg.remember(tok.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      assert.equal(pkg.listMemories(tok.token).length, 1);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("sync createIdentity with kdf argon2id uses argon2id and still unlocks", () => {
    const { pkg, path } = makePkg();
    try {
      pkg.createIdentity({
        displayName: "Alice",
        handle: "alice",
        passphrase: "correct-horse-battery-staple",
        kdf: "argon2id",
      });
      const tok = pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
      assert.equal(
        pkg.kekParamsFor(tok.token).kdf,
        argon2Available() ? "argon2id" : "pbkdf2-sha256",
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("explicit pbkdf2-sha256 request is always honoured, never upgraded silently", () => {
    const { pkg, path } = makePkg();
    try {
      pkg.createIdentity({
        displayName: "Alice",
        handle: "alice",
        passphrase: "correct-horse-battery-staple",
        kdf: "pbkdf2-sha256",
      });
      const tok = pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
      assert.equal(pkg.kekParamsFor(tok.token).kdf, "pbkdf2-sha256");
      assert.equal(pkg.kekParamsFor(tok.token).iterations, 210_000);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("resolveKdf: undefined means the default (argon2id when available)", () => {
    const r = resolveKdf(undefined);
    if (argon2Available()) {
      assert.equal(r.fellBack, false);
      assert.equal(r.params.kdf, "argon2id");
    } else {
      assert.equal(r.fellBack, true, "fallback must be flagged, never silent");
      assert.equal(r.params.kdf, "pbkdf2-sha256");
    }
    assert.equal(resolveKdf("pbkdf2-sha256").fellBack, false);
    assert.equal(resolveKdf("pbkdf2-sha256").params.kdf, "pbkdf2-sha256");
    const a = resolveKdf("argon2id");
    assert.equal(a.params.kdf, argon2Available() ? "argon2id" : "pbkdf2-sha256");
    assert.equal(a.fellBack, !argon2Available());
  });

  it("a fallback is recorded as a kdf-fallback audit event (never silent)", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const events = pkg.events(token, 100);
      const kinds = events.map((e) => e.kind);
      if (argon2Available()) {
        assert.ok(!kinds.includes("kdf-fallback"), "no fallback happened, so no fallback event");
      } else {
        assert.ok(kinds.includes("kdf-fallback"), "fallback must leave a kdf-fallback audit event");
        const ev = events.find((e) => e.kind === "kdf-fallback");
        assert.ok(ev, "kdf-fallback event present");
      }
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("parseKekParams defaults safely on corrupt input", () => {
    assert.equal(parseKekParams("not json").kdf, "pbkdf2-sha256");
    assert.equal(parseKekParams(JSON.stringify({ kdf: "argon2id" })).kdf, "argon2id");
    assert.equal(parseKekParams(JSON.stringify({ kdf: "argon2id" })).memoryCost, 19_456);
  });

  it("migrateKdf with a wrong passphrase fails and leaves the KDF unchanged", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const before = pkg.kekParamsFor(token).kdf;
      await assert.rejects(
        () => pkg.migrateKdf(token, "wrong-passphrase-123", "argon2id"),
        (e: Error) => e.name === "AuthError",
      );
      assert.equal(pkg.kekParamsFor(token).kdf, before);
      // Correct passphrase still unlocks after the failed migration.
      pkg.lock(token);
      const tok2 = pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
      assert.ok(tok2.token);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("migrateKdf upgrades a legacy PBKDF2 identity to Argon2id and it still unlocks", async () => {
    const { pkg, path } = makePkg();
    try {
      pkg.createIdentity({
        displayName: "Alice",
        handle: "alice",
        passphrase: "correct-horse-battery-staple",
        kdf: "pbkdf2-sha256",
      });
      const tok = pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
      assert.equal(pkg.kekParamsFor(tok.token).kdf, "pbkdf2-sha256");
      const result = await pkg.migrateKdf(tok.token, "correct-horse-battery-staple", "argon2id");
      if (!argon2Available()) {
        assert.equal(result.migrated, false);
        assert.equal(result.fellBack, true);
        assert.equal(pkg.kekParamsFor(tok.token).kdf, "pbkdf2-sha256");
      } else {
        assert.equal(result.migrated, true);
        assert.equal(result.kdf, "argon2id");
        assert.equal(pkg.kekParamsFor(tok.token).kdf, "argon2id");
        pkg.lock(tok.token);
        const tok2 = await pkg.unlockAsync({ handle: "alice", passphrase: "correct-horse-battery-staple" });
        assert.ok(tok2.token);
        // And the sync unlock works for the Argon2id identity too (v3 bridge).
        pkg.lock(tok2.token);
        const tok3 = pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
        assert.ok(tok3.token);
      }
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("migrateKdf to the same KDF is a no-op that does not re-wrap the DEK", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const current = pkg.kekParamsFor(token).kdf;
      const result = await pkg.migrateKdf(token, "correct-horse-battery-staple", current);
      assert.equal(result.migrated, false);
      assert.equal(result.kdf, current);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
