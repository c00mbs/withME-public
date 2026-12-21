// v4 instant revocation tests: cross-vault revocation via the sync server's
// revocation channel. v3 revocation propagated by a notice the owner had to
// deliver out-of-band; until delivery the grantee's copy stayed readable.
// v4 publishes the signed notice to the server, durably; any grantee that
// polls the channel (or pulls) loses the mirror immediately — no owner
// delivery needed. The notice itself is unchanged (same HMAC scheme), so
// all v3 verification guarantees still hold.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemorySyncServer } from "../src/sync";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";

const SECRET_VALUE = "zebra-unicorn-channel-456";

function tmpDir(): string {
  return mkdtempSync(join(tmpdir(), "memory-package-revocation-test-"));
}

async function startServer(dbPath?: string): Promise<{ server: MemorySyncServer; url: string }> {
  const server = new MemorySyncServer(dbPath ? { dbPath } : undefined);
  const { host, port } = await server.listen(0);
  return { server, url: `http://${host}:${port}` };
}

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

async function share(owner: ReturnType<typeof setupOwner>, grantee: ReturnType<typeof setupGrantee>) {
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
  return created;
}

describe("revocation channel: instant cross-vault revocation", () => {
  it("publish -> poll: the grantee loses the mirror without any owner delivery", async () => {
    const { server, url } = await startServer();
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = await share(owner, grantee);
      const ownerDevice = owner.pkg.registerDevice(owner.token, "alice-laptop");
      const granteeDevice = grantee.pkg.registerDevice(grantee.token, "bob-phone");

      const published = await owner.pkg.publishCrossVaultRevocation(
        url,
        ownerDevice.id,
        owner.token,
        created.share.id,
        created.shareSecret,
      );
      assert.ok(published.serverSeq >= 1, "server assigns a channel sequence");
      assert.equal(published.revocationNotice.shareId, created.share.id);
      assert.equal(server.revocationCount(), 1);
      assert.ok(server.isShareRevoked(created.share.id));

      // The owner never delivers a notice. The grantee polls the channel.
      const checked = await grantee.pkg.checkRevocations(url, granteeDevice.id, grantee.token);
      assert.equal(checked.checked, 1);
      assert.equal(checked.applied, 1);
      assert.deepEqual(checked.revokedShareIds, [created.share.id]);
      assert.equal(grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id), null, "mirror is gone after one poll");
      assert.equal(grantee.pkg.listMemories(grantee.token).length, 0, "no mirrored copy remains");
      assert.equal(grantee.pkg.listReceivedShares(grantee.token)[0]?.revokedAt !== null, true);
      // Owner's original is untouched.
      assert.equal(owner.pkg.recall(owner.token, { key: "person.secret-phrase" })[0]?.memory.value, SECRET_VALUE);

      // Re-polling is a no-op: the cursor advanced, nothing re-applies.
      const again = await grantee.pkg.checkRevocations(url, granteeDevice.id, grantee.token);
      assert.equal(again.checked, 0);
      assert.equal(again.applied, 0);
    } finally {
      await server.close();
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("revocations survive a server restart (durable channel)", async () => {
    const dir = tmpDir();
    const dbPath = join(dir, "sync-server.db");
    const { server, url } = await startServer(dbPath);
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = await share(owner, grantee);
      const ownerDevice = owner.pkg.registerDevice(owner.token, "alice-laptop");
      await owner.pkg.publishCrossVaultRevocation(url, ownerDevice.id, owner.token, created.share.id, created.shareSecret);
      assert.equal(server.revocationCount(), 1);

      await server.close();
      const restarted = await startServer(dbPath);
      try {
        assert.equal(restarted.server.revocationCount(), 1, "channel survives a restart");
        assert.ok(restarted.server.isShareRevoked(created.share.id));
        const granteeDevice = grantee.pkg.registerDevice(grantee.token, "bob-phone");
        const checked = await grantee.pkg.checkRevocations(restarted.url, granteeDevice.id, grantee.token);
        assert.equal(checked.applied, 1);
        assert.equal(grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id), null);
      } finally {
        await restarted.server.close();
      }
    } finally {
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("re-publishing the same revocation is idempotent (same seq, no duplicate)", async () => {
    const { server, url } = await startServer();
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = await share(owner, grantee);
      const ownerDevice = owner.pkg.registerDevice(owner.token, "alice-laptop");
      const first = await owner.pkg.publishCrossVaultRevocation(url, ownerDevice.id, owner.token, created.share.id, created.shareSecret);
      // The v3 offline revoke already stamped the record; v4 stored the
      // notice, so re-publishing it must return the same channel sequence.
      const second = await owner.pkg.republishCrossVaultRevocation(url, ownerDevice.id, owner.token, created.share.id);
      assert.equal(second.serverSeq, first.serverSeq);
      assert.equal(server.revocationCount(), 1, "no duplicate channel row");
      assert.equal(second.revocationNotice.hmac, first.revocationNotice.hmac);
    } finally {
      await server.close();
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("offline revoke + republish: a v3-style revoke can reach the channel later", async () => {
    const { server, url } = await startServer();
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = await share(owner, grantee);
      // Revoke the v3 way (no server involved): notice is stored in the vault.
      const { revocationNotice } = owner.pkg.revokeCrossVaultShare(owner.token, created.share.id, created.shareSecret);
      assert.ok(revocationNotice.hmac);
      // Later, publish that stored notice to the channel.
      const ownerDevice = owner.pkg.registerDevice(owner.token, "alice-laptop");
      const republished = await owner.pkg.republishCrossVaultRevocation(url, ownerDevice.id, owner.token, created.share.id);
      assert.equal(republished.revocationNotice.hmac, revocationNotice.hmac);
      const granteeDevice = grantee.pkg.registerDevice(grantee.token, "bob-phone");
      const checked = await grantee.pkg.checkRevocations(url, granteeDevice.id, grantee.token);
      assert.equal(checked.applied, 1);
      assert.equal(grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id), null);
    } finally {
      await server.close();
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("accept-via-sync refuses a share revoked on the channel, before any mirror is written", async () => {
    const { server, url } = await startServer();
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = owner.pkg.createCrossVaultShare(owner.token, {
        type: "fact",
        key: "person.secret-phrase",
        granteeHandle: "bob",
        consent: true,
      });
      const ownerDevice = owner.pkg.registerDevice(owner.token, "alice-laptop");
      await owner.pkg.publishCrossVaultRevocation(url, ownerDevice.id, owner.token, created.share.id, created.shareSecret);
      const granteeDevice = grantee.pkg.registerDevice(grantee.token, "bob-phone");
      await assert.rejects(
        () =>
          grantee.pkg.acceptCrossVaultShareViaSync(url, granteeDevice.id, grantee.token, {
            envelope: created.envelope,
            shareSecret: created.shareSecret,
            consent: true,
          }),
        (e: Error) => e.name === "AuthError",
      );
      assert.equal(grantee.pkg.listMemories(grantee.token).length, 0, "nothing imported from a revoked share");
      assert.equal(grantee.pkg.listReceivedShares(grantee.token).length, 0);
      // Note: the plain v3 accept path cannot know the owner revoked the
      // share — it has no server to ask. That offline-envelope limit is
      // exactly what accept-via-sync (above) closes.
    } finally {
      await server.close();
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("a forged notice cannot overwrite a published revocation on the channel", async () => {
    const { server, url } = await startServer();
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = await share(owner, grantee);
      const ownerDevice = owner.pkg.registerDevice(owner.token, "alice-laptop");
      await owner.pkg.publishCrossVaultRevocation(url, ownerDevice.id, owner.token, created.share.id, created.shareSecret);
      const forged = {
        format: "memory-package-cross-vault-revocation" as const,
        version: 3 as const,
        shareId: created.share.id,
        ownerHandle: "alice",
        revokedAt: new Date().toISOString(),
        hmac: "0".repeat(64),
      };
      const res = await fetch(`${url}/sync/revocations`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-device-id": ownerDevice.id },
        body: JSON.stringify({ notice: forged }),
      });
      assert.equal(res.status, 400, "channel refuses a conflicting notice for the same share");
      assert.equal(server.revocationCount(), 1);
      // The genuine notice still applies for the grantee.
      const granteeDevice = grantee.pkg.registerDevice(grantee.token, "bob-phone");
      const checked = await grantee.pkg.checkRevocations(url, granteeDevice.id, grantee.token);
      assert.equal(checked.applied, 1);
    } finally {
      await server.close();
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("a revoked device cannot publish to the channel", async () => {
    const { server, url } = await startServer();
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = await share(owner, grantee);
      const ownerDevice = owner.pkg.registerDevice(owner.token, "alice-laptop");
      // Register the device ON THE SERVER first (a local registration alone
      // does not exist server-side), then revoke it there.
      await fetch(`${url}/sync/devices/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ deviceId: ownerDevice.id }),
      });
      assert.equal(server.isDeviceAllowed(ownerDevice.id), true);
      await fetch(`${url}/sync/devices/revoke`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ deviceId: ownerDevice.id }),
      });
      assert.equal(server.isDeviceAllowed(ownerDevice.id), false);
      await assert.rejects(
        () => owner.pkg.publishCrossVaultRevocation(url, ownerDevice.id, owner.token, created.share.id, created.shareSecret),
        (e: Error) => e.name === "AuthError",
      );
      assert.equal(server.revocationCount(), 0);
    } finally {
      await server.close();
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("syncPull applies channel revocations and cannot resurrect a revoked mirror", async () => {
    const { server, url } = await startServer();
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = await share(owner, grantee);
      const ownerDevice = owner.pkg.registerDevice(owner.token, "alice-laptop");
      const granteeDevice = grantee.pkg.registerDevice(grantee.token, "bob-phone");
      await owner.pkg.publishCrossVaultRevocation(url, ownerDevice.id, owner.token, created.share.id, created.shareSecret);

      // Simulate a stale re-delivery: the mirror is written back by hand
      // (as a stale sync envelope would), then the grantee pulls.
      grantee.pkg.remember(grantee.token, {
        type: "fact",
        key: "person.secret-phrase",
        value: SECRET_VALUE,
        source: "shared-cross-vault-from:alice",
      });
      assert.ok(grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id), "stale mirror is back before the pull");
      const pulled = await grantee.pkg.syncPull(url, grantee.token, granteeDevice.id, { syncSecret: "sync-secret-shared-1" });
      assert.ok(pulled.revocationsApplied >= 1, "the pull applied the channel revocation");
      assert.equal(grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id), null, "pull purged the resurrected mirror");
      assert.equal(grantee.pkg.listMemories(grantee.token).length, 0);
    } finally {
      await server.close();
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("the channel stores notices only — no shared values, no share secrets", async () => {
    const { server, url } = await startServer();
    const owner = setupOwner();
    const grantee = setupGrantee();
    try {
      const created = await share(owner, grantee);
      const ownerDevice = owner.pkg.registerDevice(owner.token, "alice-laptop");
      await owner.pkg.publishCrossVaultRevocation(url, ownerDevice.id, owner.token, created.share.id, created.shareSecret);
      const stored = server.storedRevocations(0);
      assert.equal(stored.length, 1);
      assert.ok(!JSON.stringify(stored).includes("zebra-unicorn"), "channel records must not contain the shared value");
      assert.ok(!JSON.stringify(stored).includes(created.shareSecret), "channel records must not contain the share secret");
      assert.equal(stored[0]?.notice.shareId, created.share.id);
    } finally {
      await server.close();
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });

  it("the /v4 HTTP routes publish and check revocations", async () => {
    const { createHttpAdapter } = await import("../src/http");
    const { server, url } = await startServer();
    const owner = setupOwner();
    const grantee = setupGrantee();
    const adapter = createHttpAdapter({ pkg: owner.pkg });
    const { host, port } = await adapter.listen();
    const httpUrl = `http://${host}:${port}`;
    try {
      const created = await share(owner, grantee);
      const ownerDevice = owner.pkg.registerDevice(owner.token, "alice-laptop");
      const granteeDevice = grantee.pkg.registerDevice(grantee.token, "bob-phone");
      const health = await fetch(`${httpUrl}/health`).then((r) => r.json() as Promise<{ version?: string }>);
      assert.equal(health.version, "4.5.0");
      const pub = await fetch(`${httpUrl}/v4/cross-vault/publish-revocation`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${owner.token}` },
        body: JSON.stringify({ serverUrl: url, deviceId: ownerDevice.id, shareId: created.share.id, shareSecret: created.shareSecret }),
      });
      assert.equal(pub.status, 200, "HTTP publish must succeed");
      const pubBody = (await pub.json()) as { serverSeq?: number };
      assert.ok((pubBody.serverSeq ?? 0) >= 1);
      // The /v4/revocations/check route, served from the GRANTEE's vault:
      const granteeAdapter = createHttpAdapter({ pkg: grantee.pkg });
      const g = await granteeAdapter.listen();
      try {
        const checked = await fetch(`http://${g.host}:${g.port}/v4/revocations/check`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${grantee.token}` },
          body: JSON.stringify({ serverUrl: url, deviceId: granteeDevice.id }),
        });
        assert.equal(checked.status, 200, "HTTP revocation check must succeed");
        const checkedBody = (await checked.json()) as { applied?: number };
        assert.equal(checkedBody.applied, 1);
      } finally {
        await granteeAdapter.close();
      }
      assert.equal(grantee.pkg.getReceivedSharedMemory(grantee.token, created.share.id), null);
    } finally {
      await adapter.close();
      await server.close();
      owner.pkg.close();
      grantee.pkg.close();
      cleanupVault(owner.path);
      cleanupVault(grantee.path);
    }
  });
});
