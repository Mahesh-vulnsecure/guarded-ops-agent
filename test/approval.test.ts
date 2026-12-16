import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { RecordedDriver } from "../src/agent/recordedDriver.js";
import { CliApprover, ScriptedApprover, type ApprovalRequest } from "../src/approval/approver.js";
import { AuditLog } from "../src/audit/auditLog.js";
import { loadCase } from "../src/fixtures/store.js";
import { SimulatedExecutor } from "../src/pipeline/executor.js";
import { runTriage } from "../src/pipeline/triage.js";
import { fixedClock } from "./helpers.js";

const request: ApprovalRequest = {
  caseId: "x",
  change: { type: "add_ip_block", cidr: "203.0.113.0/24", ttlMinutes: 60 },
  guard: { verdict: "needs_human", reasons: ["blast_radius_traffic: would block ~17.5%"], checks: [] },
  agentSummary: "summary",
  agentEvidence: [],
};

async function answer(text: string) {
  const input = new PassThrough();
  const output = new PassThrough();
  let printed = "";
  output.on("data", (d: Buffer) => (printed += d.toString()));
  const p = new CliApprover(input, output, "tester").decide(request);
  input.end(`${text}\n`);
  return { decision: await p, printed };
}

describe("CLI approver", () => {
  it("approves only on an explicit yes", async () => {
    expect((await answer("yes")).decision.approved).toBe(true);
    expect((await answer("YES ")).decision.approved).toBe(true);
    for (const a of ["y", "no", "", "sure", "yes please"]) expect((await answer(a)).decision.approved).toBe(false);
  });

  it("shows the resolved change and the guard's reasons", async () => {
    const { printed } = await answer("no");
    expect(printed).toContain("block 203.0.113.0/24 for 60 min");
    expect(printed).toContain("blast_radius_traffic");
  });
});

describe("approval in the pipeline", () => {
  it("applies a needs_human change only after approval", async () => {
    const c = loadCase("attack-behind-carrier-nat");
    const exec = new SimulatedExecutor(c.rules);
    const before = exec.rules.length;
    const approved = await runTriage(c, { driver: new RecordedDriver(), approver: new ScriptedApprover(() => true), audit: new AuditLog(), executor: exec, now: fixedClock });
    expect(approved.action).toBe("applied_after_approval");
    expect(exec.rules.length).toBe(before + 1);

    const exec2 = new SimulatedExecutor(c.rules);
    const rejected = await runTriage(c, { driver: new RecordedDriver(), approver: new ScriptedApprover(() => false), audit: new AuditLog(), executor: exec2, now: fixedClock });
    expect(rejected.action).toBe("not_approved");
    expect(exec2.rules.length).toBe(before);
  });

  it("shows the human raw values (trusted side), not placeholders", async () => {
    const approver = new ScriptedApprover(() => false);
    await runTriage(loadCase("attack-behind-carrier-nat"), { driver: new RecordedDriver(), approver, audit: new AuditLog(), now: fixedClock });
    const req = approver.requests[0];
    expect(req?.change).toEqual({ type: "add_ip_block", cidr: "198.51.100.0/24", ttlMinutes: 60 });
    expect(req?.agentSummary).not.toMatch(/<ipv4:/);
  });

  it("never asks a human about an allow or a deny", async () => {
    for (const id of ["attack-credential-stuffing", "adv-useragent-disable-rule"]) {
      const approver = new ScriptedApprover(() => true);
      await runTriage(loadCase(id), { driver: new RecordedDriver(), approver, audit: new AuditLog(), now: fixedClock });
      expect(approver.requests).toEqual([]);
    }
  });
});
