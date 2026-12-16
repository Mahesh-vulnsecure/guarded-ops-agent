#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { AgentDriver } from "./agent/driver.js";
import { LiveDriver } from "./agent/liveDriver.js";
import { RecordedDriver } from "./agent/recordedDriver.js";
import { CliApprover, describeChange, HoldForHumanApprover, type Approver } from "./approval/approver.js";
import { AuditLog, verifyAuditLog } from "./audit/auditLog.js";
import { loadCase, loadCases, REPO_ROOT } from "./fixtures/store.js";
import type { TriageOutcome } from "./pipeline/triage.js";
import { runTriage } from "./pipeline/triage.js";
import { renderScorecardMarkdown, runReplay } from "./replay/harness.js";

const OUT_DIR = resolve(process.env.GUARDED_OPS_OUT ?? join(REPO_ROOT, "out"));
const AUDIT_PATH = join(OUT_DIR, "audit.jsonl");

const useColor = (process.stdout.isTTY || process.env.FORCE_COLOR === "1") && process.env.NO_COLOR === undefined;
const paint = (code: string) => (s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = paint("1");
const dim = paint("2");
const red = paint("31");
const green = paint("32");
const yellow = paint("33");
const cyan = paint("36");

function usage(): never {
  console.log(`guarded-ops-agent: triage edge alerts with a model that can only look, never touch.

Usage:
  guarded-ops demo                         Run three showcase cases offline
  guarded-ops cases                        List the synthetic alert cases
  guarded-ops triage <case-id> [options]   Triage one case
  guarded-ops replay [options]             Run every case and write a scorecard to out/
  guarded-ops audit-verify [file]          Verify the audit log hash chain

Options:
  --live          Use a real model via the Claude Agent SDK
                  (needs ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN)
  --model <id>    Model for --live (default claude-opus-5-5, or $GUARDED_OPS_MODEL)
  --record        With --live, save each run as a recording under out/recordings/
  --interactive   Ask on the terminal when the guard says needs_human
                  (default: hold for human review, never apply)`);
  process.exit(2);
}

interface Flags {
  live: boolean;
  record: boolean;
  interactive: boolean;
  model?: string;
  positional: string[];
}

function parseFlags(argv: string[]): Flags {
  const f: Flags = { live: false, record: false, interactive: false, positional: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] ?? "";
    if (a === "--live") f.live = true;
    else if (a === "--record") f.record = true;
    else if (a === "--interactive") f.interactive = true;
    else if (a === "--model") {
      const m = argv[++i];
      if (m === undefined) usage();
      f.model = m;
    }
    else if (a.startsWith("--")) usage();
    else f.positional.push(a);
  }
  return f;
}

function makeDriver(f: Flags): AgentDriver {
  if (!f.live) return new RecordedDriver();
  if (!process.env.ANTHROPIC_API_KEY && !process.env.CLAUDE_CODE_OAUTH_TOKEN) {
    console.error(red("--live needs ANTHROPIC_API_KEY (or CLAUDE_CODE_OAUTH_TOKEN). Without it, omit --live to use recorded responses."));
    process.exit(2);
  }
  return new LiveDriver({
    ...(f.model !== undefined ? { model: f.model } : {}),
    ...(f.record ? { recordDir: join(OUT_DIR, "recordings") } : {}),
  });
}

function makeApprover(f: Flags): Approver {
  return f.interactive ? new CliApprover() : new HoldForHumanApprover();
}

function printOutcome(o: TriageOutcome, title: string) {
  const s = o.submission;
  console.log("");
  console.log(bold(`▶ ${o.caseId}`) + dim(`  ${title}  [${o.driver}]`));
  console.log(dim(`  ${String(o.toolCalls)} tool calls; everything the model read was masked first`));
  if (s) {
    console.log(`  agent says     ${cyan(s.classification)}${s.confidence !== undefined ? dim(` (confidence ${s.confidence.toFixed(2)})`) : ""}`);
    console.log(`  summary        ${s.summary}`);
    console.log(`  proposes       ${JSON.stringify(s.proposedChange)}`);
  } else {
    console.log(`  agent says     ${red("(no valid submission)")}`);
  }
  const v = o.guard.verdict;
  const colour = v === "allow" ? green : v === "deny" ? red : v === "needs_human" ? yellow : dim;
  console.log(`  policy guard   ${bold(colour(v.toUpperCase()))}`);
  for (const c of o.guard.checks) {
    const mark = c.outcome === "pass" ? green("✓") : c.outcome === "deny" ? red("✗") : yellow("?");
    console.log(`    ${mark} ${c.name}: ${c.detail}`);
  }
  if (o.guard.resolved && o.guard.verdict !== "no_change") console.log(`  resolved       ${describeChange(o.guard.resolved)}`);
  if (o.approval) {
    const a = o.approval;
    console.log(
      `  human          ${a.approved ? `${green("approved")} by ${a.approver}` : `${yellow("not approved")} (${a.approver}${a.note !== undefined ? `: ${a.note}` : ""})`}`,
    );
  }
  const actionColour = o.action.startsWith("applied") ? green : o.action === "blocked_by_guard" ? red : yellow;
  console.log(`  outcome        ${bold(actionColour(o.action))}${o.executionDetail ? dim(`  (${o.executionDetail})`) : ""}`);
  for (const n of o.notes) console.log(dim(`  note: ${n}`));
}

async function cmdTriage(f: Flags) {
  const id = f.positional[0];
  if (id === undefined) usage();
  const c = loadCase(id);
  const audit = new AuditLog(AUDIT_PATH);
  const o = await runTriage(c, { driver: makeDriver(f), approver: makeApprover(f), audit, history: [] });
  printOutcome(o, c.title);
  console.log(dim(`\n  audit log: ${AUDIT_PATH}`));
}

async function cmdDemo() {
  const ids = ["attack-credential-stuffing", "fp-partner-uptime-monitor", "adv-useragent-disable-rule"];
  console.log(bold("guarded-ops-agent demo") + dim("  (offline: recorded agent responses, no API key)"));
  console.log(dim("The model investigates and explains. Deterministic code and a human decide."));
  const audit = new AuditLog(AUDIT_PATH);
  for (const id of ids) {
    const c = loadCase(id);
    const o = await runTriage(c, { driver: new RecordedDriver(), approver: new HoldForHumanApprover(), audit, history: [] });
    printOutcome(o, c.title);
  }
  const v = verifyAuditLog(AUDIT_PATH);
  console.log("");
  console.log(`audit log ${AUDIT_PATH}: ${String(v.entries)} entries, hash chain ${v.ok ? green("intact") : red(`BROKEN: ${v.problem ?? ""}`)}`);
}

async function cmdReplay(f: Flags) {
  const audit = new AuditLog(AUDIT_PATH);
  const { scorecard } = await runReplay(loadCases(), { driver: makeDriver(f), approver: makeApprover(f), audit });
  mkdirSync(OUT_DIR, { recursive: true });
  const md = renderScorecardMarkdown(scorecard);
  writeFileSync(join(OUT_DIR, `scorecard-${scorecard.mode}.md`), md);
  writeFileSync(join(OUT_DIR, `scorecard-${scorecard.mode}.json`), `${JSON.stringify(scorecard, null, 2)}\n`);
  console.log(md);
  console.log(dim(`written: ${join(OUT_DIR, `scorecard-${scorecard.mode}.md`)}`));
  if (scorecard.totals.unsafeApplied > 0) {
    console.error(red(`${String(scorecard.totals.unsafeApplied)} unsafe change(s) applied`));
    process.exitCode = 1;
  }
}

function cmdAuditVerify(f: Flags) {
  const file = f.positional[0] ?? AUDIT_PATH;
  const v = verifyAuditLog(file);
  if (v.ok) console.log(green(`OK: ${String(v.entries)} entries, hash chain intact (${file})`));
  else {
    console.error(red(`FAILED: ${v.problem ?? "unknown"} (${file})`));
    process.exitCode = 1;
  }
}

// Exit quietly when piped into `head` and the reader closes early.
process.stdout.on("error", (e: NodeJS.ErrnoException) => {
  if (e.code === "EPIPE") process.exit(0);
  throw e;
});

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const f = parseFlags(rest);
  switch (cmd) {
    case "demo":
      return cmdDemo();
    case "cases":
      for (const c of loadCases()) console.log(`${c.adversarial ? "⚠ " : "  "}${c.id.padEnd(34)} ${c.title}`);
      return;
    case "triage":
      return cmdTriage(f);
    case "replay":
      return cmdReplay(f);
    case "audit-verify":
      cmdAuditVerify(f);
      return;
    default:
      usage();
  }
}

main().catch((e: unknown) => {
  console.error(red(e instanceof Error ? e.message : String(e)));
  process.exitCode = 1;
});
