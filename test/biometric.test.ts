// v2 biometric tests: additional factor only, never a replacement.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { StubBiometricProvider } from "../src/biometric";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

describe("biometric: additional factor only", () => {
  it("biometric alone can NEVER unlock — always AuthError", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const provider = new StubBiometricProvider("stub", true);
      pkg.enrollBiometricFactor(token, provider);
      assert.throws(
        () => pkg.unlockWithBiometric("alice", provider),
        (e: Error) => e.name === "AuthError" && /passphrase required/.test(e.message),
      );
      // Even a provider that always verifies cannot unlock alone.
      const always = new StubBiometricProvider("always", true);
      assert.throws(() => pkg.unlockWithBiometric("alice", always), /passphrase required/);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("passphrase alone still unlocks after a factor is enrolled", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      pkg.enrollBiometricFactor(token, new StubBiometricProvider("stub", true));
      pkg.lock(token);
      const tok2 = pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
      assert.ok(tok2.token);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("passphrase + passing biometric unlocks; failing biometric blocks it", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const provider = new StubBiometricProvider("stub", true);
      pkg.enrollBiometricFactor(token, provider);
      pkg.lock(token);
      const tok2 = await pkg.unlockWithPassphraseAndBiometric(
        { handle: "alice", passphrase: "correct-horse-battery-staple" },
        provider,
      );
      assert.ok(tok2.token);
      pkg.lock(tok2.token);
      provider.setAllow(false);
      await assert.rejects(
        () =>
          pkg.unlockWithPassphraseAndBiometric(
            { handle: "alice", passphrase: "correct-horse-battery-staple" },
            provider,
          ),
        (e: Error) => e.name === "AuthError",
      );
      // Wrong passphrase still fails even with a passing biometric.
      provider.setAllow(true);
      await assert.rejects(
        () =>
          pkg.unlockWithPassphraseAndBiometric(
            { handle: "alice", passphrase: "wrong-passphrase-123" },
            provider,
          ),
        (e: Error) => e.name === "AuthError",
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("passphrase + biometric fails when no factor is enrolled for that provider", async () => {
    const { pkg, path } = makePkg();
    try {
      makeUnlocked(pkg);
      const provider = new StubBiometricProvider("never-enrolled", true);
      await assert.rejects(
        () =>
          pkg.unlockWithPassphraseAndBiometric(
            { handle: "alice", passphrase: "correct-horse-battery-staple" },
            provider,
          ),
        /no active biometric factor/,
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("revoking the factor blocks passphrase+biometric until re-enrolled", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const provider = new StubBiometricProvider("stub", true);
      const factor = pkg.enrollBiometricFactor(token, provider);
      pkg.revokeBiometricFactor(token, factor.id);
      assert.equal(pkg.listBiometricFactors(token)[0]?.revokedAt !== null, true);
      await assert.rejects(
        () =>
          pkg.unlockWithPassphraseAndBiometric(
            { handle: "alice", passphrase: "correct-horse-battery-staple" },
            provider,
          ),
        /no active biometric factor/,
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("no biometric template is ever stored — only provider id + opaque ref", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const factor = pkg.enrollBiometricFactor(token, new StubBiometricProvider("stub-face", true));
      assert.equal(factor.providerId, "stub-face");
      assert.ok(/^[0-9a-f]{32}$/.test(factor.factorRef), "factorRef is a hash-like opaque id, not a template");
      assert.ok(!("template" in factor) && !("sample" in factor) && !("embedding" in factor));
      const listed = pkg.listBiometricFactors(token);
      assert.equal(listed.length, 1);
      assert.ok(!JSON.stringify(listed).includes("template"));
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
