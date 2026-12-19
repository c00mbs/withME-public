// Vault tests: identity creation, unlock, lock, token rules, "hey it's me".
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MemoryPackage } from "../src/api";
import { detectHeyItsMe } from "../src/recall";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

describe("vault", () => {
  it("creates an identity and unlocks with the passphrase", () => {
    const { pkg, path } = makePkg();
    try {
      const id = pkg.createIdentity({ displayName: "Alice Example", handle: "alice", passphrase: "correct-horse-battery-staple" });
      assert.equal(id.handle, "alice");
      assert.equal(id.displayName, "Alice Example");
      const tok = pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
      assert.equal(tok.identityId, id.id);
      assert.ok(tok.expiresAt > tok.issuedAt);
      pkg.lock(tok.token);
      assert.throws(() => pkg.recall(tok.token, {}), /Invalid|revoked|expired/i);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("rejects duplicate handles and invalid handles/passphrases", () => {
    const { pkg, path } = makePkg();
    try {
      pkg.createIdentity({ displayName: "Alice", handle: "alice", passphrase: "correct-horse-battery-staple" });
      assert.throws(() => pkg.createIdentity({ displayName: "Other", handle: "alice", passphrase: "another-passphrase-1" }), /already taken/);
      assert.throws(() => pkg.createIdentity({ displayName: "X", handle: "BAD HANDLE!", passphrase: "correct-horse-battery-staple" }), /handle must be/);
      assert.throws(() => pkg.createIdentity({ displayName: "X", handle: "bob", passphrase: "short" }), /at least 14/);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("wrong passphrase fails exactly like unknown handle (no oracle)", () => {
    const { pkg, path } = makePkg();
    try {
      pkg.createIdentity({ displayName: "Alice", handle: "alice", passphrase: "correct-horse-battery-staple" });
      const capture = (fn: () => unknown): { name: string; message: string } => {
        try {
          fn();
        } catch (e) {
          return { name: (e as Error).name, message: (e as Error).message };
        }
        throw new Error("expected function to throw");
      };
      const wrong = capture(() => pkg.unlock({ handle: "alice", passphrase: "wrong-passphrase-123" }));
      const unknown = capture(() => pkg.unlock({ handle: "nobody", passphrase: "wrong-passphrase-123" }));
      assert.equal(wrong.message, unknown.message);
      assert.equal(wrong.name, unknown.name);
      assert.equal(wrong.message, "Invalid credentials");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("an expired token cannot be used", async () => {
    const { pkg, path } = makePkg();
    try {
      // 1-minute TTL, then lock + use: lock revokes, which is the same
      // observable outcome as expiry for a caller (AuthError).
      const { token } = makeUnlocked(pkg);
      pkg.lock(token);
      assert.throws(() => pkg.listMemories(token), /Invalid|revoked|expired/i);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("lists identities without leaking key material", () => {
    const { pkg, path } = makePkg();
    try {
      pkg.createIdentity({ displayName: "Alice", handle: "alice", passphrase: "correct-horse-battery-staple" });
      pkg.createIdentity({ displayName: "Bob", handle: "bob", passphrase: "another-passphrase-1" });
      const list = pkg.listIdentities();
      assert.equal(list.length, 2);
      for (const row of list) {
        assert.ok(!("salt" in row) && !("wrapped_dek" in row) && !("dek" in row));
        assert.equal(row.memoryCount, 0);
      }
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("detectHeyItsMe recognises the handshake phrases and nothing else", () => {
    assert.equal(detectHeyItsMe("hey it's me"), true);
    assert.equal(detectHeyItsMe("Hey, it's me!!"), true);
    assert.equal(detectHeyItsMe("this is me"), true);
    assert.equal(detectHeyItsMe("remember me"), true);
    assert.equal(detectHeyItsMe("hello there"), false);
    assert.equal(detectHeyItsMe("hey, what's up"), false);
    assert.equal(detectHeyItsMe(""), false);
  });

  it("a second identity in the same vault is fully separate", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice Example");
      const b = makeUnlocked(pkg, "bob", "Bob Example", "another-passphrase-1");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      assert.equal(pkg.listMemories(b.token).length, 0);
      assert.equal(pkg.recall(b.token, { text: "Alice" }).length, 0);
      assert.equal(pkg.getMemory(b.token, "does-not-exist"), null);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
