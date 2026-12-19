// Tests for the 2026-12-05 integrity/hardening fixes (branch
// fix/all-recommended-fixes): passphrase floor + metadata warning, recovery
// kit, recognition threshold/scoring kinds, sync conflicts, sync handle
// scoping, revocation staleness, and the release-check script.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { MemoryPackage } from "../src/api";
import { MemorySyncServer } from "../src/sync";
import {
  RECOGNITION_THRESHOLD,
  extractStyleTraits,
  makeTrait,
  recognize,
  scoreStability,
} from "../src/identity";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("fixes: passphrase floor and metadata warning", () => {
  it("createIdentity rejects passphrases under 14 characters", () => {
    const { pkg, path } = makePkg();
    try {
      assert.throws(
        () => pkg.createIdentity({ displayName: "X", handle: "bob", passphrase: "thirteenchars" }),
        /at least 14/,
      );
      const id = pkg.createIdentity({ displayName: "Alice", handle: "alice", passphrase: "correct-horse-battery-staple" });
      assert.ok(id.warnings?.some((w) => /Metadata warning/.test(w)), "creation surfaces the plaintext-metadata warning");
      assert.ok(id.passphraseStrength, "creation surfaces a passphrase strength label");
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("exportIdentity rejects export passphrases under 14 characters", () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      assert.throws(
        () => pkg.exportIdentity(token, { exportPassphrase: "short-export", confirm: true }),
        /at least 14/,
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("unlock of a pre-existing identity is not length-checked (no lockout)", () => {
    // The floor applies at creation only; this is proven by every other
    // suite that unlocks with the shared test passphrases. Here: a failed
    // unlock still returns the no-oracle error, not a validation error.
    const { pkg, path } = makePkg();
    try {
      makeUnlocked(pkg);
      assert.throws(() => pkg.unlock({ handle: "alice", passphrase: "tiny" }), /Invalid credentials/);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});

describe("fixes: recovery kit", () => {
  it("createRecoveryKit + recoverFromKit restores memories into a fresh vault; a wrong key fails", () => {
    const a = makePkg();
    const b = makePkg();
    try {
      const { token } = makeUnlocked(a.pkg);
      a.pkg.remember(token, { type: "fact", key: "person.name", value: "Alice Example", source: "user-stated" });
      a.pkg.remember(token, { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" });
      const { recoveryKey, kit, instructions } = a.pkg.createRecoveryKit(token);
      assert.ok(recoveryKey.length >= 14);
      assert.ok(/SEPARATE/.test(instructions));

      const fresh = makeUnlocked(b.pkg, "alice", "Alice Example", "a-brand-new-passphrase-1");
      const result = b.pkg.recoverFromKit(fresh.token, { kit, recoveryKey });
      assert.equal(result.imported, 2);
      assert.equal(b.pkg.recall(fresh.token, { key: "education.school" })[0]?.memory.value, "Cascade State University");

      const c = makePkg();
      try {
        const other = makeUnlocked(c.pkg, "alice", "Alice Example", "a-brand-new-passphrase-1");
        assert.throws(() => c.pkg.recoverFromKit(other.token, { kit, recoveryKey: "wrong-recovery-key-123" }));
        assert.equal(c.pkg.listMemories(other.token).length, 0);
      } finally {
        c.pkg.close();
        cleanupVault(c.path);
      }
    } finally {
      a.pkg.close();
      b.pkg.close();
      cleanupVault(a.path);
      cleanupVault(b.path);
    }
  });
});

describe("fixes: recognition threshold and scoring kinds", () => {
  it("the shipped default threshold is the calibrated 0.601", () => {
    assert.equal(RECOGNITION_THRESHOLD, 0.601);
  });

  it("preference/goal/style traits contribute 0 to the recognition score", () => {
    const a = [makeTrait("preference", "assistant.tone", "direct", 2), makeTrait("style", "style.greeting.hey", "hey", 1)];
    const rec = scoreStability(a, a, { recognition: true });
    assert.equal(rec.score, 0, "non-scoring kinds alone cannot produce a recognition score");
    const plain = scoreStability(a, a);
    assert.equal(plain.score, 1, "the plain stability score is unchanged");
  });

  it("style-only overlap never recognises, even with identical style", () => {
    const obs = extractStyleTraits(["hey it's me", "haha lol", "wait... really??", "Boom!!"]);
    const out = recognize(obs, [{ identityId: "x", handle: "alice", traits: obs }]);
    assert.equal(out.length, 0);
  });

  it("fact overlap still recognises at 0.601", () => {
    const traits = [
      makeTrait("fact", "person.name", "Alice Example", 2),
      makeTrait("fact", "education.school", "Cascade State University", 2),
      makeTrait("preference", "assistant.tone", "direct", 2),
    ];
    const out = recognize(traits, [{ identityId: "x", handle: "alice", traits }]);
    assert.equal(out.length, 1);
    assert.ok((out[0]?.score ?? 0) >= 0.601);
  });
});

describe("fixes: sync conflicts and handle scoping", () => {
  async function startServer(): Promise<{ server: MemorySyncServer; url: string }> {
    const server = new MemorySyncServer();
    const { host, port } = await server.listen(0);
    return { server, url: `http://${host}:${port}` };
  }

  it("diverged local and incoming values conflict: both survive, conflict is reported", async () => {
    const { server, url } = await startServer();
    const a = makePkg();
    const b = makePkg();
    try {
      const ta = makeUnlocked(a.pkg, "alice", "Alice");
      a.pkg.remember(ta.token, { type: "fact", key: "person.name", value: "Alice One", source: "user-stated" });
      const devA = a.pkg.registerDevice(ta.token, "laptop");
      await a.pkg.syncPush(url, ta.token, devA.id, { syncSecret: "sync-secret-shared-1" });

      const tb = makeUnlocked(b.pkg, "alice", "Alice");
      const devB = b.pkg.registerDevice(tb.token, "phone");
      const first = await b.pkg.syncPull(url, tb.token, devB.id, { syncSecret: "sync-secret-shared-1" });
      assert.equal(first.applied, 1);
      assert.equal(first.conflicts.length, 0);

      await sleep(10);
      b.pkg.remember(tb.token, { type: "fact", key: "person.name", value: "Alice Local", source: "user-stated" });
      await sleep(10);
      a.pkg.remember(ta.token, { type: "fact", key: "person.name", value: "Alice Remote", source: "user-stated" });
      await a.pkg.syncPush(url, ta.token, devA.id, { syncSecret: "sync-secret-shared-1" });

      const pulled = await b.pkg.syncPull(url, tb.token, devB.id, { syncSecret: "sync-secret-shared-1" });
      assert.equal(pulled.conflicts.length, 1, "the divergence must be reported as a conflict");
      assert.equal(pulled.conflicts[0]?.key, "person.name");
      // Local value stays current; the incoming value is preserved, not lost.
      assert.equal(b.pkg.recall(tb.token, { key: "person.name" })[0]?.memory.value, "Alice Local");
      const preserved = b.pkg.listSyncConflicts(tb.token);
      assert.equal(preserved.length, 1);
      assert.equal(preserved[0]?.incomingValue, "Alice Remote");
    } finally {
      await server.close();
      a.pkg.close();
      b.pkg.close();
      cleanupVault(a.path);
      cleanupVault(b.path);
    }
  });

  it("a device bound to handle alice cannot push an envelope for handle bob", async () => {
    const { server, url } = await startServer();
    try {
      const reg = await fetch(`${url}/sync/devices/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ deviceId: "dev-1", identityHandle: "alice" }),
      });
      assert.equal(reg.status, 200);
      const push = await fetch(`${url}/sync/push`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-device-id": "dev-1" },
        body: JSON.stringify({
          envelope: {
            format: "memory-package-sync", version: 2, identityId: "id-bob", identityHandle: "bob",
            deviceId: "dev-1", seq: 1, payload: "opaque", createdAt: new Date().toISOString(),
          },
        }),
      });
      assert.equal(push.status, 401, "cross-handle push must be rejected");
      const pull = await fetch(`${url}/sync/pull?identityHandle=bob`, { headers: { "x-device-id": "dev-1" } });
      assert.equal(pull.status, 401, "cross-handle pull must be rejected");
    } finally {
      await server.close();
    }
  });

  it("checkRevocations reports channel sequence and warns when the last check is stale", async () => {
    const { server, url } = await startServer();
    const a = makePkg();
    try {
      const ta = makeUnlocked(a.pkg, "alice", "Alice");
      const dev = a.pkg.registerDevice(ta.token, "laptop");
      const first = await a.pkg.checkRevocations(url, dev.id, ta.token);
      assert.equal(first.staleWarning, false, "no previous check — nothing can be stale yet");
      assert.equal(typeof first.channelSeq, "number");
      await sleep(10);
      const second = await a.pkg.checkRevocations(url, dev.id, ta.token, { staleAfterMs: 0 });
      assert.equal(second.staleWarning, true, "a last check older than the threshold must warn");
      assert.ok(second.lastCheckedAt);
    } finally {
      await server.close();
      a.pkg.close();
      cleanupVault(a.path);
    }
  });
});

describe("fixes: release check script", () => {
  it("scripts/check-release.mjs passes on this tree", () => {
    const out = execFileSync("node", [join(__dirname, "..", "..", "scripts", "check-release.mjs")], { encoding: "utf8" });
    assert.ok(/release check OK/.test(out), out);
  });
});
