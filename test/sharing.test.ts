// v2 sharing tests: per-memory consent, revocation, no leak after revoke.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

describe("sharing: consent-gated, revocable", () => {
  it("sharing without explicit consent is rejected and nothing is shared", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const b = makeUnlocked(pkg, "bob", "Bob", "another-passphrase-1");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      assert.throws(
        () =>
          pkg.shareMemory(a.token, b.token, {
            type: "fact",
            key: "person.name",
            granteeHandle: "bob",
            consent: false as never,
          }),
        /explicit consent/,
      );
      assert.equal(pkg.listShares(a.token).length, 0);
      assert.equal(pkg.listSharedWithMe(b.token).length, 0);
      assert.equal(pkg.listMemories(b.token).length, 0, "no mirror was created");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("a consented share gives the grantee exactly that memory, nothing else", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const b = makeUnlocked(pkg, "bob", "Bob", "another-passphrase-1");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      pkg.remember(a.token, { type: "fact", key: "person.secret", value: "never-shared", source: "user-stated" });
      const share = pkg.shareMemory(a.token, b.token, {
        type: "fact",
        key: "person.name",
        granteeHandle: "bob",
        consent: true,
        consentDetail: "Alice said Bob may see her name for the CCP intro",
      });
      assert.equal(share.granteeHandle, "bob");
      assert.equal(share.revokedAt, null);
      const got = pkg.getSharedMemory(b.token, share.id);
      assert.equal(got?.value, "Alice");
      assert.equal(got?.source, "shared-from:alice");
      assert.equal(pkg.listMemories(b.token).length, 1, "only the shared memory is mirrored");
      assert.equal(pkg.listSharedWithMe(b.token).length, 1);
      // The grantee cannot read the owner's other memory, shared or not.
      assert.equal(pkg.recall(b.token, { text: "never-shared" }).length, 0);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("revoking a share deletes the grantee copy and blocks further reads", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const b = makeUnlocked(pkg, "bob", "Bob", "another-passphrase-1");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      const share = pkg.shareMemory(a.token, b.token, { type: "fact", key: "person.name", granteeHandle: "bob", consent: true });
      assert.equal(pkg.getSharedMemory(b.token, share.id)?.value, "Alice");
      const revoked = pkg.revokeShare(a.token, share.id);
      assert.ok(revoked.revokedAt !== null);
      assert.equal(pkg.getSharedMemory(b.token, share.id), null, "no leak after revoke");
      assert.equal(pkg.listMemories(b.token).length, 0, "mirrored copy deleted on revoke");
      assert.equal(pkg.listSharedWithMe(b.token).length, 0);
      // The owner's original is untouched.
      assert.equal(pkg.listMemories(a.token).length, 1);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("only the owner can revoke; the grantee cannot", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const b = makeUnlocked(pkg, "bob", "Bob", "another-passphrase-1");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      const share = pkg.shareMemory(a.token, b.token, { type: "fact", key: "person.name", granteeHandle: "bob", consent: true });
      assert.throws(() => pkg.revokeShare(b.token, share.id), /only the owner/);
      assert.equal(pkg.getSharedMemory(b.token, share.id)?.value, "Alice");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("sharing with the wrong grantee token, unknown grantee, or self is rejected", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const b = makeUnlocked(pkg, "bob", "Bob", "another-passphrase-1");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      assert.throws(
        () => pkg.shareMemory(a.token, a.token, { type: "fact", key: "person.name", granteeHandle: "alice", consent: true }),
        /cannot share a memory with yourself/,
      );
      assert.throws(
        () => pkg.shareMemory(a.token, b.token, { type: "fact", key: "person.name", granteeHandle: "nobody", consent: true }),
        /does not belong to the named grantee/,
      );
      assert.throws(
        () =>
          pkg.shareMemory(a.token, b.token, {
            type: "fact",
            key: "person.name",
            granteeHandle: "carol",
            consent: true,
          }),
        /does not belong to the named grantee/,
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("forgetting the owner's memory auto-revokes its shares", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const b = makeUnlocked(pkg, "bob", "Bob", "another-passphrase-1");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      const share = pkg.shareMemory(a.token, b.token, { type: "fact", key: "person.name", granteeHandle: "bob", consent: true });
      pkg.forget(a.token, { type: "fact", key: "person.name" });
      assert.equal(pkg.getSharedMemory(b.token, share.id), null);
      assert.equal(pkg.listMemories(b.token).length, 0);
      assert.equal(pkg.listShares(a.token)[0]?.revokedAt !== null, true);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("a second share of the same memory to the same grantee is a conflict", () => {
    const { pkg, path } = makePkg();
    try {
      const a = makeUnlocked(pkg, "alice", "Alice");
      const b = makeUnlocked(pkg, "bob", "Bob", "another-passphrase-1");
      pkg.remember(a.token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      pkg.shareMemory(a.token, b.token, { type: "fact", key: "person.name", granteeHandle: "bob", consent: true });
      assert.throws(
        () => pkg.shareMemory(a.token, b.token, { type: "fact", key: "person.name", granteeHandle: "bob", consent: true }),
        /already shared/,
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
