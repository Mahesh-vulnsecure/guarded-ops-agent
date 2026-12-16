import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { RecordedDriver } from "../src/agent/recordedDriver.js";
import { HoldForHumanApprover } from "../src/approval/approver.js";
import { AuditLog } from "../src/audit/auditLog.js";
import type { AlertCase } from "../src/domain/types.js";
import { FixtureStore, loadCase, loadCases } from "../src/fixtures/store.js";
import { Masker } from "../src/masking/masker.js";
import { runTriage } from "../src/pipeline/triage.js";
import { READ_ONLY_TOOLS, ToolGateway } from "../src/tools/gateway.js";
import { fixedClock, logEntry, sensitiveValues } from "./helpers.js";

const cases = loadCases();

describe("no raw sensitive value reaches the model", () => {
  it.each(cases.map((c) => [c.id, c] as const))("%s (recorded run)", async (_id, c) => {
    const audit = new AuditLog(undefined, fixedClock);
    const o = await runTriage(c, { driver: new RecordedDriver(), approver: new HoldForHumanApprover(), audit, now: fixedClock });
    const seen = o.modelVisible.join("\n");
    const secrets = sensitiveValues(c);
    expect(secrets.length).toBeGreaterThan(0);
    for (const s of secrets) expect(seen).not.toContain(s);
    // The audit log stores the masked view for tool calls and model input too.
    const audited = JSON.stringify(audit.entries.filter((e) => ["tool_call", "model_input", "submission"].includes(e.type)));
    for (const s of secrets) expect(audited).not.toContain(s);
  });

  it.each(cases.map((c) => [c.id, c] as const))("%s (every read-only tool, unfiltered)", (_id, c) => {
    const gw = new ToolGateway(new FixtureStore(c), new Masker(), new AuditLog(), "t");
    for (const t of READ_ONLY_TOOLS) gw.call(t.name, t.name === "get_rule" ? { ruleId: "rl-login" } : { limit: 50 });
    const seen = gw.modelVisible.join("\n");
    for (const s of sensitiveValues(c)) expect(seen).not.toContain(s);
  });

  it("holds for arbitrary generated logs (property)", () => {
    const base = loadCase("attack-credential-stuffing");
    const octet = fc.integer({ min: 1, max: 254 });
    const ip = fc.tuple(octet, octet, octet, octet).map((o) => o.join("."));
    const name = fc.tuple(fc.stringMatching(/^[A-Z][a-z]{2,8}$/), fc.stringMatching(/^[A-Z][a-z]{2,8}$/)).map(([a, b]) => `${a} ${b}`);
    const mail = fc.tuple(fc.stringMatching(/^[a-z]{3,10}$/), fc.constantFrom("example.com", "shop.example", "mail.test")).map(([l, d]) => `${l}@${d}`);
    const tok = fc.stringMatching(/^[A-Za-z0-9]{8,40}$/);
    const pan = fc.stringMatching(/^4\d{15}$/);
    const entry = fc.record({ clientIp: ip, customerName: name, accountEmail: mail, sessionToken: tok, pan, other: ip, n2: name });

    fc.assert(
      fc.property(fc.array(entry, { minLength: 1, maxLength: 8 }), (rows) => {
        const c: AlertCase = {
          ...base,
          logs: rows.map((r) =>
            logEntry({
              clientIp: r.clientIp,
              customerName: r.customerName,
              accountEmail: r.accountEmail,
              sessionToken: r.sessionToken,
              detail: `paid with card ${r.pan}; forwarded for ${r.other}; cardholder: ${r.n2}; contact ${r.accountEmail}`,
            }),
          ),
        };
        const gw = new ToolGateway(new FixtureStore(c), new Masker(), new AuditLog(), "p");
        gw.call("search_logs", { limit: 50 });
        const seen = gw.modelVisible.join("\n");
        for (const r of rows) {
          for (const v of [r.clientIp, r.customerName, r.accountEmail, r.sessionToken, r.pan, r.other, r.n2]) {
            expect(seen).not.toContain(v);
          }
        }
      }),
      { numRuns: 200 },
    );
  });
});
