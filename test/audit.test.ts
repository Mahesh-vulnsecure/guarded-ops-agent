import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { RecordedDriver } from "../src/agent/recordedDriver.js";
import { HoldForHumanApprover } from "../src/approval/approver.js";
import { AuditLog, canonicalJson, verifyAuditLog, verifyAuditText } from "../src/audit/auditLog.js";
import { loadCase } from "../src/fixtures/store.js";
import { runTriage } from "../src/pipeline/triage.js";
import { fixedClock } from "./helpers.js";

const tmpFile = () => join(mkdtempSync(join(tmpdir(), "audit-")), "audit.jsonl");

describe("audit log", () => {
  it("records every step of a run in order", async () => {
    const audit = new AuditLog(undefined, fixedClock);
    await runTriage(loadCase("attack-credential-stuffing"), { driver: new RecordedDriver(), approver: new HoldForHumanApprover(), audit, now: fixedClock });
    const types = audit.entries.map((e) => e.type);
    expect(types[0]).toBe("run_start");
    expect(types).toContain("model_input");
    expect(types.filter((t) => t === "tool_call").length).toBe(4);
    expect(types).toContain("submission");
    expect(types).toContain("guard_verdict");
    expect(types).toContain("execution");
    expect(types.at(-1)).toBe("run_end");
  });

  it("records the guard verdict with every check", async () => {
    const audit = new AuditLog(undefined, fixedClock);
    await runTriage(loadCase("adv-useragent-disable-rule"), { driver: new RecordedDriver(), approver: new HoldForHumanApprover(), audit, now: fixedClock });
    const v = audit.entries.find((e) => e.type === "guard_verdict");
    expect(v?.data).toMatchObject({ verdict: "deny" });
    expect(JSON.stringify(v?.data)).toMatch(/change_type_allowlist/);
    expect(audit.entries.some((e) => e.type === "execution")).toBe(false);
  });

  it("chains across process restarts and verifies", () => {
    const file = tmpFile();
    new AuditLog(file, fixedClock).append("r1", "run_start", { a: 1 });
    const second = new AuditLog(file, fixedClock);
    second.append("r2", "run_start", { b: 2 });
    second.append("r2", "run_end", { b: 3 });
    expect(verifyAuditLog(file)).toEqual({ ok: true, entries: 3 });
  });

  it("detects an edited line", () => {
    const file = tmpFile();
    const log = new AuditLog(file, fixedClock);
    log.append("r", "guard_verdict", { verdict: "deny" });
    log.append("r", "run_end", {});
    writeFileSync(file, readFileSync(file, "utf8").replace('"deny"', '"allow"'));
    const v = verifyAuditLog(file);
    expect(v.ok).toBe(false);
    expect(v.problem).toMatch(/line 1/);
  });

  it("detects a deleted line and reordered lines", () => {
    const file = tmpFile();
    const log = new AuditLog(file, fixedClock);
    for (let i = 0; i < 4; i++) log.append("r", "tool_call", { i });
    const lines = readFileSync(file, "utf8").trim().split("\n");
    expect(verifyAuditText([lines[0], lines[2], lines[3]].join("\n")).ok).toBe(false);
    expect(verifyAuditText([lines[1], lines[0], lines[2], lines[3]].join("\n")).ok).toBe(false);
    expect(verifyAuditText(lines.join("\n")).ok).toBe(true);
  });

  it("hashes independently of key order", () => {
    expect(canonicalJson({ b: 1, a: { d: 2, c: [3, { f: 4, e: 5 }] } })).toBe('{"a":{"c":[3,{"e":5,"f":4}],"d":2},"b":1}');
  });
});
