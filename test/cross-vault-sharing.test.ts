// v3 cross-vault sharing tests: shares across DIFFERENT vault files with
// encrypted envelopes, explicit consent, and revocation that propagates by
// signed notice.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

const SECRET_VALUE = "zebra-unicorn-cross-vault-123";

function setupOwner() {
  const { pkg, path } = makePkg();
  const { token } = makeUnlocked(pkg, "alice", "Alice Example");
  pkg.remember(token, { type: "fact", key: "person.secret-phrase", value: SECRET_VALUE, source: "user-stated" });
  return { pkg, path, token };
}

function setupGrantee() {
  const { pkg, path } = makePkg();
  const { token } = makeUnlocked(pkg, "bob", "Bob Example");
  return { pkg, path, token };
}

describe("cross-vault sharing: envelopes, consent, revocation", () => {
  it("owner shares a memory to a different vault; grantee accepts and reads it", () => {
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = owner.pkg.createCrossVaultShare(owner.token, {
        type: "fact",
        key: "person.secret-phrase",
        granteeHandle: "bob",
        granteeVaultHint: "bob's vault",
        consent: true,
        consentDetail: "shared for the demo",
      });
      assert.ok(created.share.id);
      assert.ok(created.envelope.length > 0);
      assert.ok(created.shareSecret.length > 0);
      // The envelope is ciphertext: it must not contain the plaintext value.
      assert.ok(!created.envelope.includes("zebra-unicorn"), "envelope must be opaque ciphertext");
      assert.ok(!created.envelope.includes("person.secret-phrase"), "envelope must not leak the key either");

      const received = grantee.pkg.acceptCrossVaultShare(grantee.token, {
        envelope: created.envelope,
        shareSecret: created.shareSecret,
        consent: true,
      });
      assert.equal(received.shareId, created.share.id);
      assert.equal(received.ownerHandle, "alice");
      const shared = grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id);
      assert.ok(shared, "grantee can read the shared memory while the share is active");
      assert.equal(shared?.value, SECRET_VALUE);
      assert.equal(shared?.source, "shared-cross-vault-from:alice");
      // The grantee's own vault has no idea about the owner's other memories.
      assert.equal(grantee.pkg.listMemories(grantee.token).length, 1);
      // Owner's original is untouched.
      assert.equal(owner.pkg.recall(owner.token, { key: "person.secret-phrase" })[0]?.memory.value, SECRET_VALUE);
    } finally {
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("sharing without explicit consent is rejected on both sides", () => {
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      assert.throws(
        () =>
          owner.pkg.createCrossVaultShare(owner.token, {
            type: "fact",
            key: "person.secret-phrase",
            granteeHandle: "bob",
            consent: undefined as never,
          }),
        (e: Error) => e.name === "ValidationError",
      );
      const created = owner.pkg.createCrossVaultShare(owner.token, {
        type: "fact",
        key: "person.secret-phrase",
        granteeHandle: "bob",
        consent: true,
      });
      assert.throws(
        () =>
          grantee.pkg.acceptCrossVaultShare(grantee.token, {
            envelope: created.envelope,
            shareSecret: created.shareSecret,
            consent: undefined as never,
          }),
        (e: Error) => e.name === "ValidationError",
      );
    } finally {
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("accepting with the wrong share secret fails and imports nothing", () => {
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = owner.pkg.createCrossVaultShare(owner.token, {
        type: "fact",
        key: "person.secret-phrase",
        granteeHandle: "bob",
        consent: true,
      });
      assert.throws(
        () =>
          grantee.pkg.acceptCrossVaultShare(grantee.token, {
            envelope: created.envelope,
            shareSecret: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            consent: true,
          }),
        (e: Error) => e.name === "AuthError" || e.name === "ValidationError",
      );
      assert.equal(grantee.pkg.listMemories(grantee.token).length, 0, "nothing imported on a failed accept");
      assert.equal(grantee.pkg.listReceivedShares(grantee.token).length, 0);
    } finally {
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("revocation propagates by signed notice: grantee loses the mirror, owner keeps the original", () => {
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = owner.pkg.createCrossVaultShare(owner.token, {
        type: "fact",
        key: "person.secret-phrase",
        granteeHandle: "bob",
        consent: true,
      });
      grantee.pkg.acceptCrossVaultShare(grantee.token, {
        envelope: created.envelope,
        shareSecret: created.shareSecret,
        consent: true,
      });
      assert.ok(grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id));

      const { share, revocationNotice } = owner.pkg.revokeCrossVaultShare(
        owner.token,
        created.share.id,
        created.shareSecret,
      );
      assert.ok(share.revokedAt, "owner record is stamped revoked");
      assert.equal(revocationNotice.shareId, created.share.id);
      assert.equal(revocationNotice.ownerHandle, "alice");
      assert.ok(revocationNotice.hmac.length === 64, "notice carries an HMAC");

      // Before the notice is applied, the grantee copy is still readable —
      // the honest limit of an offline envelope system (documented).
      assert.ok(grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id));

      const applied = grantee.pkg.applyCrossVaultRevocation(grantee.token, revocationNotice);
      assert.equal(applied.applied, true);
      assert.equal(grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id), null, "mirror is gone after revocation");
      assert.equal(grantee.pkg.listMemories(grantee.token).length, 0, "no mirrored copy remains");
      // Owner's original is untouched by the revoke.
      assert.equal(owner.pkg.recall(owner.token, { key: "person.secret-phrase" })[0]?.memory.value, SECRET_VALUE);
      // Re-applying the same notice is a no-op, not an error.
      const again = grantee.pkg.applyCrossVaultRevocation(grantee.token, revocationNotice);
      assert.equal(again.applied, false);
    } finally {
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("a tampered revocation notice fails verification and changes nothing", () => {
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = owner.pkg.createCrossVaultShare(owner.token, {
        type: "fact",
        key: "person.secret-phrase",
        granteeHandle: "bob",
        consent: true,
      });
      grantee.pkg.acceptCrossVaultShare(grantee.token, {
        envelope: created.envelope,
        shareSecret: created.shareSecret,
        consent: true,
      });
      const { revocationNotice } = owner.pkg.revokeCrossVaultShare(owner.token, created.share.id, created.shareSecret);
      const tampered = { ...revocationNotice, hmac: "0".repeat(64) };
      assert.throws(
        () => grantee.pkg.applyCrossVaultRevocation(grantee.token, tampered),
        (e: Error) => e.name === "AuthError",
      );
      assert.ok(grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id), "mirror survives a forged notice");
    } finally {
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("a revocation notice for an unknown share applies to nothing", () => {
    const grantee = setupGrantee();
    try {
      const { token } = { token: grantee.token };
      void token;
      const result = grantee.pkg.applyCrossVaultRevocation(grantee.token, {
        format: "memory-package-cross-vault-revocation",
        version: 3,
        shareId: "00000000-0000-0000-0000-000000000000",
        ownerHandle: "alice",
        revokedAt: new Date().toISOString(),
        hmac: "0".repeat(64),
      });
      assert.equal(result.applied, false);
    } finally {
      grantee.pkg.close();
      cleanupVault(grantee.path);
    }
  });

  it("double revoke is a conflict; double accept is a conflict", () => {
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = owner.pkg.createCrossVaultShare(owner.token, {
        type: "fact",
        key: "person.secret-phrase",
        granteeHandle: "bob",
        consent: true,
      });
      grantee.pkg.acceptCrossVaultShare(grantee.token, {
        envelope: created.envelope,
        shareSecret: created.shareSecret,
        consent: true,
      });
      assert.throws(
        () =>
          grantee.pkg.acceptCrossVaultShare(grantee.token, {
            envelope: created.envelope,
            shareSecret: created.shareSecret,
            consent: true,
          }),
        (e: Error) => e.name === "ConflictError",
      );
      owner.pkg.revokeCrossVaultShare(owner.token, created.share.id, created.shareSecret);
      assert.throws(
        () => owner.pkg.revokeCrossVaultShare(owner.token, created.share.id, created.shareSecret),
        (e: Error) => e.name === "ConflictError",
      );
    } finally {
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("forgetting the owner's memory stamps cross-vault shares revoked and returns their ids", () => {
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = owner.pkg.createCrossVaultShare(owner.token, {
        type: "fact",
        key: "person.secret-phrase",
        granteeHandle: "bob",
        consent: true,
      });
      const result = owner.pkg.forget(owner.token, { type: "fact", key: "person.secret-phrase" });
      assert.equal(result.deleted, 1);
      assert.deepEqual(result.crossVaultSharesRevoked, [created.share.id]);
      const shares = owner.pkg.listCrossVaultShares(owner.token);
      assert.equal(shares[0]?.revokedAt !== null, true);
      void grantee;
    } finally {
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });
});
