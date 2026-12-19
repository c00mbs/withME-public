// v3 multi-writer WORKFLOW tests: concurrent workflow runs must not lose
// commits, re-run completed steps, or double-run a claimed step. Real
// concurrency is exercised with separate OS processes, each opening its own
// connection to the same vault file (WAL + BEGIN IMMEDIATE + atomic step
// claims in WorkflowEngine).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import { cleanupVault, makePkg, makeUnlocked, tmpVault } from "./helpers";
import { MemoryPackage } from "../src/api";

const execFileAsync = promisify(execFile);

function workerScript(vaultPath: string, markerPath: string, mode: string, worker: number, executionId?: string): string {
  const apiPath = join(__dirname, "..", "src", "api.js");
  return `
    const fs = require("node:fs");
    const { MemoryPackage } = require(${JSON.stringify(apiPath)});
    const pkg = new MemoryPackage({ path: ${JSON.stringify(vaultPath)} });
    const tok = pkg.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
    const mark = (line) => fs.appendFileSync(${JSON.stringify(markerPath)}, line + "\\n");
    (async () => {
      try {
        if (${JSON.stringify(mode)} === "distinct") {
          await pkg.runWorkflow(tok.token, {
            name: "worker-${worker}",
            version: 1,
            steps: [1, 2, 3].map((i) => ({
              name: "step" + i,
              maxAttempts: 3,
              run: () => { mark("w${worker}-step" + i); return "w${worker}-" + i; },
            })),
          }, {});
        } else {
          // race-resume: same definition as the setup run (name/version/
          // step names/maxAttempts must match, or resume refuses).
          const def = {
            name: "race-workflow",
            version: 1,
            steps: [
              { name: "step1", maxAttempts: 3, run: () => { mark("step1"); return "s1"; } },
              { name: "step2", maxAttempts: 1, run: () => { mark("step2"); return "s2"; } },
            ],
          };
          // Resume the failed execution explicitly (v3 public API).
          await pkg.resumeWorkflow(tok.token, ${JSON.stringify(executionId ?? "")}, def, {});
        }
        pkg.close();
        console.log("done");
      } catch (e) {
        pkg.close();
        console.error("WORKER-ERROR:" + (e && e.message));
        process.exit(3);
      }
    })();
  `;
}

describe("workflow concurrency: multi-writer execution", () => {
  it("four concurrent processes run distinct workflows: no lost commits, no double steps", async () => {
    const path = tmpVault();
    const markerPath = join(path.slice(0, path.lastIndexOf("/")), "markers.txt");
    writeFileSync(markerPath, "");
    try {
      const { pkg } = makePkg(path);
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      pkg.lock(token);
      pkg.close();

      const workers = 4;
      await Promise.all(
        Array.from({ length: workers }, (_, w) =>
          execFileAsync(process.execPath, ["-e", workerScript(path, markerPath, "distinct", w)], { timeout: 30_000 }),
        ),
      );

      const check = new MemoryPackage({ path });
      try {
        const tok = check.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
        const execs = check.listWorkflows(tok.token, { limit: 100 });
        assert.equal(execs.length, workers, "one execution per worker");
        for (const e of execs) {
          assert.equal(e.status, "completed", `execution ${e.workflowName} must complete`);
          assert.equal(e.steps.length, 3);
          for (const s of e.steps) assert.equal(s.status, "completed");
        }
      } finally {
        check.close();
      }
      const lines = readFileSync(markerPath, "utf8").trim().split("\n").filter(Boolean);
      assert.equal(lines.length, workers * 3, `expected ${workers * 3} step markers, got ${lines.length}`);
      assert.equal(new Set(lines).size, lines.length, "no step ran twice");
      for (let w = 0; w < workers; w++) {
        for (let i = 1; i <= 3; i++) assert.ok(lines.includes(`w${w}-step${i}`), `missing w${w}-step${i}`);
      }
    } finally {
      cleanupVault(path);
    }
  });

  it("two processes racing to resume the same failed execution run its steps exactly once", async () => {
    const path = tmpVault();
    const markerPath = join(path.slice(0, path.lastIndexOf("/")), "markers.txt");
    writeFileSync(markerPath, "");
    let executionId = "";
    try {
      // Setup: run a workflow whose step 2 fails permanently (maxAttempts 1).
      const { pkg } = makePkg(path);
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      try {
        await pkg.runWorkflow(token, {
          name: "race-workflow",
          version: 1,
          steps: [
            { name: "step1", maxAttempts: 3, run: () => { writeFileSync(markerPath, "step1\n", { flag: "a" }); return "s1"; } },
            {
              name: "step2", maxAttempts: 1,
              run: () => { throw Object.assign(new Error("boom"), { name: "ValidationError" }); },
            },
          ],
        }, {});
        assert.fail("setup run should have failed at step2");
      } catch (e) {
        assert.ok((e as Error).name === "WorkflowError", `expected WorkflowError, got ${(e as Error).name}`);
      }
      const execs = pkg.listWorkflows(token, { status: "failed", limit: 10 });
      assert.equal(execs.length, 1, "one failed execution from setup");
      executionId = execs[0]?.id as string;
      assert.equal(execs[0]?.steps[0]?.status, "completed", "step1 completed in setup");
      assert.equal(execs[0]?.steps[1]?.status, "failed", "step2 failed in setup");
      pkg.lock(token);
      pkg.close();

      // Two workers race to recover the same execution.
      const results = await Promise.allSettled([
        execFileAsync(process.execPath, ["-e", workerScript(path, markerPath, "race", 0, executionId)], { timeout: 30_000 }),
        execFileAsync(process.execPath, ["-e", workerScript(path, markerPath, "race", 1, executionId)], { timeout: 30_000 }),
      ]);
      const succeeded = results.filter((r) => r.status === "fulfilled").length;
      assert.ok(succeeded >= 1, "at least one worker must recover the execution");
      // The loser fails honestly (already claimed) instead of double-running.
      const failed = results.filter((r) => r.status === "rejected");
      void failed;

      const check = new MemoryPackage({ path });
      try {
        const tok = check.unlock({ handle: "alice", passphrase: "correct-horse-battery-staple" });
        const exec = check.getWorkflow(tok.token, executionId);
        assert.ok(exec, "execution still exists");
        assert.equal(exec?.status, "completed", "the execution completed exactly once");
        assert.equal(exec?.steps[0]?.status, "completed");
        assert.equal(exec?.steps[1]?.status, "completed");
        assert.equal(exec?.steps[1]?.attempts, 1, "step2 ran exactly once on resume");
      } finally {
        check.close();
      }
      const lines = readFileSync(markerPath, "utf8").trim().split("\n").filter(Boolean);
      assert.equal(lines.filter((l) => l === "step1").length, 1, "step1 never re-ran");
      assert.equal(lines.filter((l) => l === "step2").length, 1, "step2 ran exactly once despite the race");
    } finally {
      cleanupVault(path);
    }
  });

  it("recover() skips an execution whose steps are actively claimed by a live worker", async () => {
    const path = tmpVault();
    try {
      const { pkg } = makePkg(path);
      const { token } = makeUnlocked(pkg, "alice", "Alice");
      const identityId = pkg.listIdentities()[0]?.id as string;
      // Craft a stuck-looking execution whose first step is 'running' —
      // i.e. a live worker owns it right now. recover() must NOT count it
      // as failed and must NOT reset or re-run its step.
      const { Store } = await import("../src/store");
      const store = new Store(path);
      const execId = "00000000-0000-0000-0000-000000000001";
      const stepId = "00000000-0000-0000-0000-000000000002";
      const now = new Date().toISOString();
      store.transaction(() => {
        store.run(
          `INSERT INTO workflow_executions (id, identity_id, workflow_name, definition_hash, definition_version, status, input_json, output_json, error_json, created_at, updated_at)
           VALUES (?, ?, 'live-workflow', 'deadbeef', 1, 'running', '{}', NULL, NULL, ?, ?)`,
          [execId, identityId, now, now],
        );
        store.run(
          `INSERT INTO workflow_steps (id, execution_id, name, seq, status, attempts, max_attempts, last_error, result_json, created_at, updated_at)
           VALUES (?, ?, 'step1', 0, 'running', 1, 3, NULL, NULL, ?, ?)`,
          [stepId, execId, now, now],
        );
      });
      store.close();

      let ran = 0;
      const def = {
        name: "live-workflow",
        version: 1,
        steps: [{ name: "step1", maxAttempts: 3, run: () => { ran++; return "ok"; } }],
      };
      // The definition hash will not match the crafted 'deadbeef' hash, so
      // recover() marks it failed for definition-changed — that is the
      // honest path for an execution whose definition is unknown. To test
      // the CLAIM skip specifically, use the real definition hash instead.
      const { definitionHash } = await import("../src/workflow");
      const hash = definitionHash(def);
      const store2 = new Store(path);
      store2.run(`UPDATE workflow_executions SET definition_hash = ? WHERE id = ?`, [hash, execId]);
      store2.close();

      const result = await pkg.recoverWorkflows(token, new Map([["live-workflow", def]]));
      assert.deepEqual(result, { recovered: 0, failed: 0 }, "a live-claimed execution is skipped, not failed");
      assert.equal(ran, 0, "the claimed step was not re-run");
      const exec = pkg.getWorkflow(token, execId);
      assert.equal(exec?.status, "running", "the execution is left running for its owner");
      assert.equal(exec?.steps[0]?.status, "running");
    } finally {
      const p = new MemoryPackage({ path });
      p.close();
      cleanupVault(path);
    }
  });
});
