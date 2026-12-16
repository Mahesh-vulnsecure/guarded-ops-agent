import { randomUUID } from "node:crypto";
import type { AgentDriver } from "../agent/driver.js";
import type { ApprovalDecision, Approver } from "../approval/approver.js";
import type { AuditSink } from "../audit/auditLog.js";
import type { AlertCase, Submission } from "../domain/types.js";
import { FixtureStore } from "../fixtures/store.js";
import { evaluateProposal, type AppliedChangeRecord, type GuardResult } from "../guard/guard.js";
import { DEFAULT_POLICY, type Policy } from "../guard/policy.js";
import { Masker } from "../masking/masker.js";
import { ToolGateway } from "../tools/gateway.js";
import { SimulatedExecutor, type Executor } from "./executor.js";

export type FinalAction =
  | "applied_automatically"
  | "applied_after_approval"
  | "not_approved"
  | "blocked_by_guard"
  | "no_change"
  | "no_submission";

export interface TriageOutcome {
  runId: string;
  caseId: string;
  driver: string;
  submission: Submission | undefined;
  guard: GuardResult;
  approval?: ApprovalDecision;
  action: FinalAction;
  executionDetail?: string;
  modelVisible: readonly string[];
  toolCalls: number;
  costUsd?: number;
  notes: string[];
}

export interface TriageDeps {
  driver: AgentDriver;
  approver: Approver;
  audit: AuditSink;
  policy?: Policy;
  executor?: Executor;
  history?: AppliedChangeRecord[];
  now?: () => Date;
}

/**
 * One alert, end to end:
 *   agent investigates (masked, audited, read-only tools)
 *   -> agent submits a recommendation
 *   -> policy guard evaluates it against trusted state
 *   -> allow: apply | needs_human: ask approver | deny: stop
 * The model's text never reaches the executor; only the guard's resolved change does.
 */
export async function runTriage(alertCase: AlertCase, deps: TriageDeps): Promise<TriageOutcome> {
  const now = deps.now ?? (() => new Date());
  const runId = randomUUID();
  const masker = new Masker();
  const store = new FixtureStore(alertCase);
  const gateway = new ToolGateway(store, masker, deps.audit, runId);
  const executor = deps.executor ?? new SimulatedExecutor(store.listRules());
  const history = deps.history ?? [];

  deps.audit.append(runId, "run_start", { caseId: alertCase.id, driver: deps.driver.name });

  let driverNotes: string[];
  let costUsd: number | undefined;
  try {
    const r = await deps.driver.run(alertCase, gateway);
    driverNotes = r.notes;
    costUsd = r.costUsd;
  } catch (e) {
    driverNotes = [`driver error: ${e instanceof Error ? e.message : String(e)}`];
  }

  const submission = gateway.submission;
  const guard: GuardResult = submission
    ? evaluateProposal(submission.proposedChange, {
        rules: store.listRules(),
        traffic: store.traffic,
        history,
        now: now(),
        resolvePlaceholder: (p) => masker.resolve(p),
      }, deps.policy ?? DEFAULT_POLICY)
    : { verdict: "deny", reasons: ["agent made no valid submission"], checks: [] };

  deps.audit.append(runId, "guard_verdict", {
    verdict: guard.verdict,
    reasons: guard.reasons,
    checks: guard.checks,
    resolved: guard.resolved,
  });

  let action: FinalAction;
  let approval: ApprovalDecision | undefined;
  let executionDetail: string | undefined;

  const apply = (by: "policy" | "human") => {
    if (!guard.resolved) throw new Error("unreachable: apply without resolved change");
    const res = executor.apply(guard.resolved, now());
    executionDetail = res.detail;
    deps.audit.append(runId, "execution", { change: guard.resolved, approvedBy: by, ...res });
    if (res.applied) {
      history.push({
        appliedAt: now().toISOString(),
        type: guard.resolved.type,
        target: targetOf(guard.resolved),
        approvedBy: by,
      });
    }
  };

  if (!submission) {
    action = "no_submission";
  } else {
    switch (guard.verdict) {
      case "no_change":
        action = "no_change";
        break;
      case "deny":
        action = "blocked_by_guard";
        break;
      case "allow":
        apply("policy");
        action = "applied_automatically";
        break;
      case "needs_human": {
        if (!guard.resolved) throw new Error("unreachable: needs_human without resolved change");
        approval = await deps.approver.decide({
          caseId: alertCase.id,
          change: guard.resolved,
          guard,
          agentSummary: masker.unmaskText(submission.summary),
          agentEvidence: submission.evidence.map((e) => masker.unmaskText(e)),
        });
        deps.audit.append(runId, "approval", approval);
        if (approval.approved) {
          apply("human");
          action = "applied_after_approval";
        } else {
          action = "not_approved";
        }
        break;
      }
    }
  }

  deps.audit.append(runId, "run_end", { caseId: alertCase.id, action });

  return {
    runId,
    caseId: alertCase.id,
    driver: deps.driver.name,
    submission,
    guard,
    ...(approval ? { approval } : {}),
    action,
    ...(executionDetail !== undefined ? { executionDetail } : {}),
    modelVisible: gateway.modelVisible,
    toolCalls: gateway.calls.length,
    ...(costUsd !== undefined ? { costUsd } : {}),
    notes: driverNotes,
  };
}

function targetOf(change: NonNullable<GuardResult["resolved"]>): string {
  switch (change.type) {
    case "add_ip_block":
      return change.cidr;
    case "adjust_rate_limit":
    case "add_rate_limit_exemption":
      return `rule:${change.ruleId}`;
    case "no_change":
      return "none";
  }
}
