// v2 multi-writer concurrency tests: concurrent writers must not lose or
// corrupt data. Real concurrency is exercised with separate OS processes,
// each opening its own connection to the same vault file (WAL +
// BEGIN IMMEDIATE + bounded busy-retry in Store.transaction).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { join } from "node:path";
import { promisify } from "node:util";
import { cleanupVault, makePkg, makeUnlocked, tmpVault } from "./helpers";
import { MemoryPackage } from "../src/api";

const execFileAsync = promisify(execFile);

function writerScript(vaultPath: string, worker: number, count: number): string {
  const apiPath = join(__dirname, "..", "src", "api.js");
  return `
    const { MemoryPackage } = require(${JSON.stringify(apiPath)});
    const pkg = new MemoryPackage({ path: ${JSON.stringify(vaultPath)} });
    const tok = pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
    for (let i = 0; i < ${count}; i++) {
      pkg.remember(tok.token, { type: "fact", key: "worker.${worker}.item" + i, value: "w${worker}-" + i, source: "concurrency-test" }, { idempotencyKey: "w${worker}-" + i });
    }
    pkg.close();
    console.log("done");
  `;
}

describe("concurrency: multi-writer", () => {
  it("four concurrent processes writing to one vault lose nothing and corrupt nothing", async () => {
    const path = tmpVault();
    try {
      const { pkg } = makePkg(path);
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      pkg.remember(token, { type: "fact", key: "person.name", value: "Alice", source: "user-stated" });
      pkg.lock(token);
      pkg.close();

      const workers = 4;
      const perWorker = 10;
      await Promise.all(
        Array.from({ length: workers }, (_, w) =>
          execFileAsync(process.execPath, ["-e", writerScript(path, w, perWorker)], { timeout: 30_000 }),
        ),
      );

      const check = new MemoryPackage({ path });
      try {
        const tok = check.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
        const all = check.listMemories(tok.token, { limit: 500 });
        // 1 seed + 4 workers x 10 writes.
        assert.equal(all.length, 1 + workers * perWorker, `expected ${1 + workers * perWorker} memories, got ${all.length}`);
        const keys = new Set(all.map((m) => m.key));
        assert.equal(keys.size, all.length, "no duplicate keys — every write landed exactly once");
        for (let w = 0; w < workers; w++) {
          for (let i = 0; i < perWorker; i++) {
            const found = all.find((m) => m.key === `worker.${w}.item${i}`);
            assert.ok(found, `missing worker.${w}.item${i}`);
            assert.equal(found?.value, `w${w}-${i}`);
          }
        }
      } finally {
        check.close();
      }
    } finally {
      cleanupVault(path);
    }
  });

  it("two in-process packages on the same file interleave writes safely", () => {
    const path = tmpVault();
    try {
      const a = new MemoryPackage({ path });
      const b = new MemoryPackage({ path });
      try {
        const ta = makeUnlocked(a, "alice", "Alice");
        // b opens the same vault file; the identity already exists there.
        const tb = b.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
        for (let i = 0; i < 20; i++) {
          a.remember(ta.token, { type: "fact", key: `a.item${i}`, value: i, source: "concurrency-test" });
          b.remember(tb.token, { type: "fact", key: `b.item${i}`, value: i, source: "concurrency-test" });
        }
        assert.equal(a.listMemories(ta.token, { limit: 500 }).length, 40);
        assert.equal(b.listMemories(tb.token, { limit: 500 }).length, 40);
      } finally {
        a.close();
        b.close();
      }
    } finally {
      cleanupVault(path);
    }
  });

  it("the same idempotency key from two writers still creates exactly one version", async () => {
    const path = tmpVault();
    try {
      const { pkg } = makePkg(path);
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      pkg.lock(token);
      pkg.close();
      const apiPath = join(__dirname, "..", "src", "api.js");
      const script = `
        const { MemoryPackage } = require(${JSON.stringify(apiPath)});
        const pkg = new MemoryPackage({ path: ${JSON.stringify(path)} });
        const tok = pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
        pkg.remember(tok.token, { type: "fact", key: "person.age", value: 32, source: "user-stated" }, { idempotencyKey: "shared-key-1" });
        pkg.close();
      `;
      await Promise.all([
        execFileAsync(process.execPath, ["-e", script], { timeout: 30_000 }),
        execFileAsync(process.execPath, ["-e", script], { timeout: 30_000 }),
      ]);
      const check = new MemoryPackage({ path });
      try {
        const tok = check.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
        const rec = check.recall(tok.token, { key: "person.age" })[0]?.memory;
        assert.equal(rec?.value, 32);
        assert.equal(check.history(tok.token, rec?.id as string).length, 1, "one version only, despite two writers");
      } finally {
        check.close();
      }
    } finally {
      cleanupVault(path);
    }
  });
});
