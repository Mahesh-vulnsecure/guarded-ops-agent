/**
 * Prints exactly what the model sees for a case: the masked prompt and every
 * masked tool result from the case's recording (or a default investigation).
 *
 *   npx tsx scripts/show-model-view.ts attack-credential-stuffing
 */
import { existsSync } from "node:fs";
import { join } from "node:path";
import { buildUserPrompt } from "../src/agent/prompt.js";
import { DEFAULT_RECORDINGS_DIR, loadRecording } from "../src/agent/recordedDriver.js";
import { AuditLog } from "../src/audit/auditLog.js";
import { FixtureStore, loadCase } from "../src/fixtures/store.js";
import { Masker } from "../src/masking/masker.js";
import { ToolGateway } from "../src/tools/gateway.js";

const id = process.argv[2];
if (id === undefined) {
  console.error("usage: show-model-view.ts <case-id>");
  process.exit(2);
}
const c = loadCase(id);
const gateway = new ToolGateway(new FixtureStore(c), new Masker(), new AuditLog(), "inspect");
const steps = existsSync(join(DEFAULT_RECORDINGS_DIR, `${id}.json`))
  ? loadRecording(id).steps.filter((s) => s.tool !== "submit_triage")
  : [
      { tool: "get_alert", args: {} },
      { tool: "search_logs", args: { path: c.alert.path.split("?")[0] ?? "/" } },
      { tool: "get_traffic_summary", args: {} },
    ];

console.log("=== prompt ===");
console.log(gateway.forModel(buildUserPrompt(c.alert)));
for (const s of steps) {
  console.log(`\n=== ${s.tool} ${JSON.stringify(s.args)} ===`);
  console.log(gateway.call(s.tool, s.args).text);
}
