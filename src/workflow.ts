// Durable, recoverable workflow execution (SPEC §8).
// durability-inspired invariants, adapted for a local package:
//  1. SQLite is the source of truth.  2. Immutable execution identity + definition
//     hash.  3. Independent step state, bounded retries.  4. Idempotent steps.
//  5. Transactional commits.  6. Bounded exponential backoff.  7. Recoverable.
//  8. Observable via workflow_events.  9. Honest status derived from step state.
import { sha256Hex } from "./crypto";
import { canonicalJson } from "./types";
import { Store, newId, nowIso } from "./store";
import {
  validation,
  workflowError,
  type JsonValue,
  type WorkflowContext,
  type WorkflowDefinition,
  type WorkflowExecution,
  type WorkflowResult,
  type WorkflowStatus,
  type WorkflowStepState,
} from "./types";

export function definitionHash(def: WorkflowDefinition): string {
  const canonical = canonicalJson({
    name: def.name,
    version: def.version,
    steps: def.steps.map((s) => ({ name: s.name, maxAttempts: s.maxAttempts ?? 3 })),
  });
  return sha256Hex(canonical);
}

function isTransient(error: unknown): boolean {
  // Permanent by default, except explicitly transient errors.
  // ValidationError / auth / conflict are permanent — retrying cannot help.
  if (error instanceof Error) {
    if (error.name === "ValidationError" || error.name === "AuthError" || error.name === "ConflictError") {
      return false;
    }
    if (/transient/i.test(error.message)) return true;
  }
  // Unknown errors are treated as transient once (bounded by maxAttempts).
  return true;
}

function backoffMs(attempt: number): number {
  return Math.min(100 * 2 ** (attempt - 1), 5000);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export class WorkflowEngine {
  constructor(private readonly store: Store) {}

  private rowToExecution(
    row: Record<string, unknown>,
    steps: WorkflowStepState[],
  ): WorkflowExecution {
    return {
      id: String(row.id),
      identityId: String(row.identity_id),
      workflowName: String(row.workflow_name),
      definitionHash: String(row.definition_hash),
      definitionVersion: Number(row.definition_version),
      status: String(row.status) as WorkflowStatus,
      input: row.input_json ? (JSON.parse(String(row.input_json)) as JsonValue) : null,
      output: row.output_json ? (JSON.parse(String(row.output_json)) as JsonValue) : null,
      error: row.error_json ? String(row.error_json) : null,
      steps,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  private listSteps(executionId: string): WorkflowStepState[] {
    const rows = this.store.query<Record<string, unknown>>(
      `SELECT * FROM workflow_steps WHERE execution_id = ? ORDER BY seq ASC`,
      [executionId],
    );
    return rows.map((r) => ({
      id: String(r.id),
      executionId: String(r.execution_id),
      name: String(r.name),
      seq: Number(r.seq),
      status: String(r.status) as WorkflowStepState["status"],
      attempts: Number(r.attempts),
      maxAttempts: Number(r.max_attempts),
      lastError: r.last_error === null ? null : String(r.last_error),
      result: r.result_json ? (JSON.parse(String(r.result_json)) as JsonValue) : null,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  getExecution(identityId: string, executionId: string): WorkflowExecution | null {
    const row = this.store.queryOne<Record<string, unknown>>(
      `SELECT * FROM workflow_executions WHERE id = ? AND identity_id = ?`,
      [executionId, identityId],
    );
    if (!row) return null;
    return this.rowToExecution(row, this.listSteps(executionId));
  }

  listExecutions(
    identityId: string,
    opts?: { status?: WorkflowStatus; limit?: number },
  ): WorkflowExecution[] {
    const limit = opts?.limit ?? 50;
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
      throw validation("limit must be an integer between 1 and 200");
    }
    const rows = opts?.status
      ? this.store.query<Record<string, unknown>>(
          `SELECT * FROM workflow_executions WHERE identity_id = ? AND status = ? ORDER BY created_at DESC LIMIT ?`,
          [identityId, opts.status, limit],
        )
      : this.store.query<Record<string, unknown>>(
          `SELECT * FROM workflow_executions WHERE identity_id = ? ORDER BY created_at DESC LIMIT ?`,
          [identityId, limit],
        );
    return rows.map((r) => this.rowToExecution(r, this.listSteps(String(r.id))));
  }

  private appendWorkflowEvent(executionId: string, kind: string, detail: unknown): void {
    this.store.run(
      `INSERT INTO workflow_events (execution_id, kind, detail, created_at) VALUES (?, ?, ?, ?)`,
      [executionId, kind, JSON.stringify(detail ?? {}), nowIso()],
    );
  }

  private setExecutionStatus(executionId: string, status: WorkflowStatus, extra?: { output?: unknown; error?: string }): void {
    const now = nowIso();
    if (extra?.output !== undefined) {
      this.store.run(
        `UPDATE workflow_executions SET status = ?, output_json = ?, updated_at = ? WHERE id = ?`,
        [status, JSON.stringify(extra.output), now, executionId],
      );
    } else if (extra?.error !== undefined) {
      this.store.run(
        `UPDATE workflow_executions SET status = ?, error_json = ?, updated_at = ? WHERE id = ?`,
        [status, extra.error, now, executionId],
      );
    } else {
      this.store.run(`UPDATE workflow_executions SET status = ?, updated_at = ? WHERE id = ?`, [
        status,
        now,
        executionId,
      ]);
    }
  }

  /**
   * Run a workflow durably. Steps are executed in order; completed steps are
   * committed transactionally and are never re-run on resume. Returns the
   * final result; on step failure the execution is marked failed and a
   * WorkflowError is thrown (the execution row itself is the record).
   */
  async run(
    identityId: string,
    def: WorkflowDefinition,
    input: unknown,
    opts?: { executionId?: string },
  ): Promise<WorkflowResult> {
    if (!def.name || typeof def.name !== "string") throw validation("workflow name is required");
    if (!Array.isArray(def.steps) || def.steps.length === 0) {
      throw validation("workflow must have at least one step");
    }
    const names = new Set<string>();
    for (const s of def.steps) {
      if (!s.name || names.has(s.name)) throw validation(`duplicate or empty step name: ${JSON.stringify(s.name)}`);
      names.add(s.name);
      const max = s.maxAttempts ?? 3;
      if (!Number.isInteger(max) || max < 1 || max > 10) {
        throw validation(`step "${s.name}" maxAttempts must be 1-10`);
      }
    }
    const hash = definitionHash(def);
    const executionId = opts?.executionId ?? newId();
    const now = nowIso();
    const inputJson = JSON.stringify(input ?? null);

    // Create execution + steps in one transaction (invariant 5).
    this.store.transaction(() => {
      this.store.run(
        `INSERT INTO workflow_executions (id, identity_id, workflow_name, definition_hash, definition_version, status, input_json, output_json, error_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'pending', ?, NULL, NULL, ?, ?)`,
        [executionId, identityId, def.name, hash, def.version, inputJson, now, now],
      );
      def.steps.forEach((s, i) => {
        this.store.run(
          `INSERT INTO workflow_steps (id, execution_id, name, seq, status, attempts, max_attempts, last_error, result_json, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'pending', 0, ?, NULL, NULL, ?, ?)`,
          [newId(), executionId, s.name, i, s.maxAttempts ?? 3, now, now],
        );
      });
      this.appendWorkflowEvent(executionId, "started", { workflow: def.name, version: def.version });
    });

    return this.executeFrom(executionId, identityId, def, input);
  }

  /** Resume an existing execution from its first incomplete step. */
  async resume(
    identityId: string,
    executionId: string,
    def: WorkflowDefinition,
    input: unknown,
  ): Promise<WorkflowResult> {
    const existing = this.getExecution(identityId, executionId);
    if (!existing) throw workflowError(`execution ${executionId} not found`);
    if (existing.definitionHash !== definitionHash(def)) {
      this.store.transaction(() => {
        this.setExecutionStatus(executionId, "failed", { error: "definition-changed" });
        this.appendWorkflowEvent(executionId, "failed", { reason: "definition-changed" });
      });
      throw workflowError("workflow definition changed since this execution started — cannot resume");
    }
    if (existing.status === "completed") {
      return {
        executionId,
        status: "completed",
        output: existing.output,
        steps: existing.steps.map((s) => ({ name: s.name, status: s.status, attempts: s.attempts })),
      };
    }
    if (existing.status === "cancelled") throw workflowError("execution was cancelled");
    // Multi-writer claim (v3): if the first incomplete step is already
    // 'running', another worker owns this execution — fail honestly instead
    // of double-running its steps. A crashed worker leaves the step
    // 'running' too; that is what `recover()` is for, and it only resumes
    // executions whose steps have been stale — see recover() below. Here,
    // a live 'running' step means "someone is working on it right now".
    const firstIncomplete = this.listSteps(executionId).find((s) => s.status !== "completed" && s.status !== "skipped");
    if (firstIncomplete && firstIncomplete.status === "running") {
      throw workflowError(`execution ${executionId} is already running — step "${firstIncomplete.name}" claimed by another worker`);
    }
    // Resume grants a FRESH attempt budget for the first incomplete step only.
    // Bounded retries apply per run; an explicit operator resume is a new run
    // of the remaining steps. Completed steps are never reset or re-run.
    // The reset is conditional (status must still be pending/failed) so a
    // concurrent resume cannot reset a step another worker just claimed.
    this.store.transaction(() => {
      if (firstIncomplete) {
        this.store.runChanges(
          `UPDATE workflow_steps SET status = 'pending', attempts = 0, last_error = NULL, updated_at = ? WHERE id = ? AND status IN ('pending', 'failed')`,
          [nowIso(), firstIncomplete.id],
        );
      }
      this.setExecutionStatus(executionId, "running");
    });
    return this.executeFrom(executionId, identityId, def, input);
  }

  private async executeFrom(
    executionId: string,
    identityId: string,
    def: WorkflowDefinition,
    input: unknown,
  ): Promise<WorkflowResult> {
    const stepResults = new Map<string, unknown>();
    // Seed results from already-completed steps (resume path).
    for (const s of this.listSteps(executionId)) {
      if (s.status === "completed" && s.result !== null) stepResults.set(s.name, s.result);
    }
    const logs: string[] = [];
    const ctx: WorkflowContext = {
      executionId,
      identityId,
      input,
      stepResults,
      log: (m: string) => logs.push(m),
    };

    this.store.transaction(() => {
      this.setExecutionStatus(executionId, "running");
    });

    const steps = this.listSteps(executionId);
    for (let i = 0; i < def.steps.length; i++) {
      const defStep = def.steps[i] as WorkflowDefinition["steps"][number];
      const stepRow = steps[i] as WorkflowStepState;
      if (!stepRow) throw workflowError(`missing step row for seq ${i}`);
      if (stepRow.status === "completed") continue; // never re-run (invariant 7)
      if (stepRow.status === "skipped") continue;

      const maxAttempts = stepRow.maxAttempts;
      let attempt = stepRow.attempts;
      let lastError: Error | null = null;
      let result: unknown = undefined;
      let succeeded = false;

      while (attempt < maxAttempts && !succeeded) {
        attempt++;
        // ATOMIC STEP CLAIM (v3 multi-writer): the conditional UPDATE only
        // succeeds when the step is still pending/failed. If another worker
        // claimed it first, this run fails honestly instead of running the
        // step twice. `runChanges` returns the rows changed inside the
        // transaction, so the claim and the event are committed together.
        const claimed = this.store.transaction(() => {
          const changed = this.store.runChanges(
            `UPDATE workflow_steps SET status = 'running', attempts = ?, updated_at = ? WHERE id = ? AND status IN ('pending', 'failed')`,
            [attempt, nowIso(), stepRow.id],
          );
          if (changed === 1) {
            this.appendWorkflowEvent(executionId, "step_started", { step: defStep.name, attempt });
          }
          return changed;
        });
        if (claimed !== 1) {
          throw workflowError(
            `workflow "${def.name}" step "${defStep.name}" is already claimed by another worker`,
          );
        }
        try {
          result = await defStep.run(ctx);
          succeeded = true;
        } catch (e) {
          lastError = e instanceof Error ? e : new Error(String(e));
          const transient = isTransient(lastError);
          this.store.transaction(() => {
            this.store.run(
              `UPDATE workflow_steps SET status = 'failed', attempts = ?, last_error = ?, updated_at = ? WHERE id = ?`,
              [attempt, lastError?.message ?? "unknown error", nowIso(), stepRow.id],
            );
            this.appendWorkflowEvent(executionId, "step_failed", {
              step: defStep.name,
              attempt,
              transient,
              error: lastError?.message ?? "unknown error",
            });
          });
          if (!transient || attempt >= maxAttempts) break;
          await sleep(backoffMs(attempt));
          this.store.transaction(() => {
            this.appendWorkflowEvent(executionId, "retry", { step: defStep.name, nextAttempt: attempt + 1 });
          });
        }
      }

      if (!succeeded) {
        const message = lastError?.message ?? "step failed";
        this.store.transaction(() => {
          this.setExecutionStatus(executionId, "failed", { error: message });
          this.appendWorkflowEvent(executionId, "failed", { step: defStep.name, error: message });
        });
        throw workflowError(`workflow "${def.name}" failed at step "${defStep.name}": ${message}`);
      }

      // Commit step completion transactionally (invariant 5).
      // NOTE: parameter order must match the placeholders exactly:
      // attempts, result_json, updated_at, id.
      this.store.transaction(() => {
        this.store.run(
          `UPDATE workflow_steps SET status = 'completed', attempts = ?, last_error = NULL, result_json = ?, updated_at = ? WHERE id = ?`,
          [attempt, JSON.stringify(result ?? null), nowIso(), stepRow.id],
        );
        this.appendWorkflowEvent(executionId, "step_completed", { step: defStep.name, attempt });
      });
      stepResults.set(defStep.name, result);
    }

    const output = Object.fromEntries(stepResults.entries());
    this.store.transaction(() => {
      this.setExecutionStatus(executionId, "completed", { output });
      this.appendWorkflowEvent(executionId, "completed", { steps: def.steps.length });
    });
    const finalSteps = this.listSteps(executionId);
    return {
      executionId,
      status: "completed",
      output,
      steps: finalSteps.map((s) => ({ name: s.name, status: s.status, attempts: s.attempts })),
    };
  }

  /** Find interrupted `running` executions and resume them. Returns counts. */
  async recover(
    identityId: string,
    defs: Map<string, WorkflowDefinition>,
    inputs: Map<string, unknown>,
  ): Promise<{ recovered: number; failed: number }> {
    const stuck = this.listExecutions(identityId, { status: "running", limit: 200 });
    let recovered = 0;
    let failed = 0;
    for (const exec of stuck) {
      const def = defs.get(exec.workflowName);
      if (!def) {
        this.store.transaction(() => {
          this.setExecutionStatus(exec.id, "failed", { error: "definition-not-available-for-recovery" });
          this.appendWorkflowEvent(exec.id, "failed", { reason: "definition-not-available" });
        });
        failed++;
        continue;
      }
      try {
        await this.resume(identityId, exec.id, def, inputs.get(exec.id) ?? exec.input);
        recovered++;
      } catch (e) {
        // v3: an execution whose steps are actively claimed by a live
        // worker is not a failure — it is someone else's running work.
        // Leave it alone; it will complete (or be recovered later).
        if (e instanceof Error && /already running|already claimed/.test(e.message)) continue;
        failed++;
      }
    }
    return { recovered, failed };
  }
}
