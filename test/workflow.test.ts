// Workflow tests: durable execution, bounded retries, resume, definition
// integrity, and crash recovery (simulated by a step that throws a fatal
// marker, then resuming the same execution under the same definition).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { cleanupVault, makePkg, makeUnlocked } from "./helpers";
import type { WorkflowDefinition } from "../src/types";

describe("workflow", () => {
  it("runs steps in order and returns their outputs", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token, identityId } = makeUnlocked(pkg);
      const seen: string[] = [];
      const def: WorkflowDefinition = {
        name: "order-check",
        version: 1,
        steps: [
          { name: "one", run: () => { seen.push("one"); return 1; } },
          { name: "two", run: (ctx) => { seen.push("two"); return (ctx.stepResults.get("one") as number) + 1; } },
        ],
      };
      const result = await pkg.runWorkflow(token, def, { seed: true });
      assert.equal(result.status, "completed");
      assert.deepEqual(seen, ["one", "two"]);
      assert.deepEqual(result.output, { one: 1, two: 2 });
      const exec = pkg.getWorkflow(token, result.executionId);
      assert.equal(exec?.status, "completed");
      assert.equal(exec?.steps.length, 2);
      assert.ok(exec?.steps.every((s) => s.status === "completed"));
      void identityId;
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("retries transient failures with bounded attempts, then fails honestly", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      let attempts = 0;
      const def: WorkflowDefinition = {
        name: "flaky",
        version: 1,
        steps: [
          {
            name: "flaky-step",
            maxAttempts: 3,
            run: () => {
              attempts++;
              throw new Error("transient network blip");
            },
          },
        ],
      };
      await assert.rejects(() => pkg.runWorkflow(token, def, null), /flaky-step/);
      assert.equal(attempts, 3);
      const execs = pkg.listWorkflows(token, { status: "failed" });
      assert.equal(execs.length, 1);
      assert.equal(execs[0]?.steps[0]?.attempts, 3);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("permanent errors do not retry", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      let attempts = 0;
      const def: WorkflowDefinition = {
        name: "bad-input",
        version: 1,
        steps: [
          {
            name: "validate",
            maxAttempts: 5,
            run: () => {
              attempts++;
              const e = new Error("bad key format");
              e.name = "ValidationError";
              throw e;
            },
          },
        ],
      };
      await assert.rejects(() => pkg.runWorkflow(token, def, null), /bad key format/);
      assert.equal(attempts, 1);
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("resume does not re-run completed steps (crash recovery)", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      let oneRuns = 0;
      let twoRuns = 0;
      const def: WorkflowDefinition = {
        name: "crashy",
        version: 1,
        steps: [
          { name: "one", run: () => { oneRuns++; return "done-one"; } },
          {
            name: "two",
            maxAttempts: 1,
            run: () => {
              twoRuns++;
              if (twoRuns === 1) throw new Error("transient crash-marker");
              return "done-two";
            },
          },
        ],
      };
      // First run fails at step two (maxAttempts 1).
      await assert.rejects(() => pkg.runWorkflow(token, def, null), /crash-marker/);
      assert.equal(oneRuns, 1);
      const failed = pkg.listWorkflows(token, { status: "failed" });
      assert.equal(failed.length, 1);
      const executionId = failed[0]?.id as string;
      // Resume under the same definition: step one must NOT re-run.
      const { WorkflowEngine } = await import("../src/workflow");
      const { Store } = await import("../src/store");
      const store = new Store(path);
      try {
        const engine = new WorkflowEngine(store);
        const identityId = pkg.listIdentities()[0]?.id as string;
        const resumed = await engine.resume(identityId, executionId, def, null);
        assert.equal(resumed.status, "completed");
        assert.equal(oneRuns, 1);
        assert.equal(twoRuns, 2);
      } finally {
        store.close();
      }
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("a changed definition cannot resume an old execution", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      const defV1: WorkflowDefinition = {
        name: "versioned",
        version: 1,
        steps: [{ name: "a", maxAttempts: 1, run: () => { throw new Error("transient boom"); } }],
      };
      await assert.rejects(() => pkg.runWorkflow(token, defV1, null), /boom/);
      const failed = pkg.listWorkflows(token, { status: "failed" });
      const executionId = failed[0]?.id as string;
      const defV2: WorkflowDefinition = {
        name: "versioned",
        version: 2,
        steps: [
          { name: "a", run: () => "ok" },
          { name: "b", run: () => "new" },
        ],
      };
      const { WorkflowEngine } = await import("../src/workflow");
      const { Store } = await import("../src/store");
      const store = new Store(path);
      try {
        const engine = new WorkflowEngine(store);
        const identityId = pkg.listIdentities()[0]?.id as string;
        await assert.rejects(() => engine.resume(identityId, executionId, defV2, null), /definition changed/);
      } finally {
        store.close();
      }
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });

  it("rejects empty and duplicate step definitions", async () => {
    const { pkg, path } = makePkg();
    try {
      const { token } = makeUnlocked(pkg);
      await assert.rejects(
        () => pkg.runWorkflow(token, { name: "empty", version: 1, steps: [] }, null),
        /at least one step/,
      );
      await assert.rejects(
        () =>
          pkg.runWorkflow(
            token,
            {
              name: "dup",
              version: 1,
              steps: [
                { name: "x", run: () => 1 },
                { name: "x", run: () => 2 },
              ],
            },
            null,
          ),
        /duplicate/,
      );
    } finally {
      pkg.close();
      cleanupVault(path);
    }
  });
});
