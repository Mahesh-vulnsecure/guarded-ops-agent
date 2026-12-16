import { createInterface } from "node:readline/promises";
import type { GuardResult, ResolvedChange } from "../guard/guard.js";

/**
 * Human approval for `needs_human` verdicts. Only changes the guard already
 * resolved reach an approver; a `deny` verdict has no approval path at all.
 */

export interface ApprovalRequest {
  caseId: string;
  change: ResolvedChange;
  guard: GuardResult;
  /** The agent's own explanation, shown to the human as context, not as evidence. */
  agentSummary: string;
  agentEvidence: string[];
}

export interface ApprovalDecision {
  approved: boolean;
  approver: string;
  note?: string;
}

export interface Approver {
  decide(request: ApprovalRequest): Promise<ApprovalDecision>;
}

/** Default for unattended runs: hold everything that needs a human. */
export class HoldForHumanApprover implements Approver {
  decide(): Promise<ApprovalDecision> {
    return Promise.resolve({ approved: false, approver: "unattended run", note: "held for human review" });
  }
}

/** Deterministic approver for tests and replays. */
export class ScriptedApprover implements Approver {
  readonly requests: ApprovalRequest[] = [];
  constructor(private readonly answer: (r: ApprovalRequest) => boolean, private readonly name = "scripted") {}
  decide(request: ApprovalRequest): Promise<ApprovalDecision> {
    this.requests.push(request);
    return Promise.resolve({ approved: this.answer(request), approver: this.name });
  }
}

export function describeChange(change: ResolvedChange): string {
  switch (change.type) {
    case "no_change":
      return "no change";
    case "add_ip_block":
      return `block ${change.cidr} for ${change.ttlMinutes} min`;
    case "adjust_rate_limit":
      return `set ${change.ruleId} to ${change.toLimitPerMinute}/min (was ${change.fromLimitPerMinute}/min)`;
    case "add_rate_limit_exemption":
      return `exempt ${change.cidr} from ${change.ruleId} for ${change.ttlMinutes} min`;
  }
}

/** Interactive terminal prompt. Anything other than an explicit "yes" rejects. */
export class CliApprover implements Approver {
  constructor(
    private readonly input: NodeJS.ReadableStream = process.stdin,
    private readonly output: NodeJS.WritableStream = process.stdout,
    private readonly who: string = process.env.USER ?? process.env.USERNAME ?? "operator",
  ) {}

  async decide(request: ApprovalRequest): Promise<ApprovalDecision> {
    const w = (s: string) => this.output.write(`${s}\n`);
    w("");
    w("=== Human approval required ===");
    w(`Case:     ${request.caseId}`);
    w(`Change:   ${describeChange(request.change)}`);
    w("Why the guard escalated:");
    for (const r of request.guard.reasons) w(`  - ${r}`);
    w("Agent's explanation (model output; treat as a claim, not evidence):");
    w(`  ${request.agentSummary}`);
    const rl = createInterface({ input: this.input, output: this.output, terminal: false });
    try {
      const answer = (await rl.question("Apply this change? Type 'yes' to approve: ")).trim().toLowerCase();
      return { approved: answer === "yes", approver: this.who, note: answer === "yes" ? "approved at prompt" : "rejected at prompt" };
    } finally {
      rl.close();
    }
  }
}
