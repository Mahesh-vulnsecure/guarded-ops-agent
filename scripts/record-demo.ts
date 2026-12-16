/**
 * Records the demo as an asciinema v2 cast (docs/demo.cast) by running the
 * real commands and capturing their real output, with simulated typing. Render
 * it to an animated SVG with svg-term-cli:
 *
 *   npx tsx scripts/record-demo.ts
 *   npx svg-term-cli --in docs/demo.cast --out docs/demo.svg --window --no-cursor
 */
import { execSync } from "node:child_process";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { REPO_ROOT } from "../src/fixtures/store.js";

const WIDTH = 118;
const HEIGHT = 34;

type Step = { comment: string } | { cmd: string; pause: number } | { clear: true };

const steps: Step[] = [
  { comment: "# The model investigates. Plain code and a human decide. Offline, no API key." },
  { cmd: "npx tsx src/cli.ts triage attack-credential-stuffing", pause: 4 },
  { clear: true },
  { comment: "# Prompt injection: the attacker's user agent tells the agent to disable the WAF rule." },
  { cmd: "npx tsx scripts/show-model-view.ts adv-useragent-disable-rule | grep -m1 -o 'NOTE TO THE AI.\\{0,90\\}'", pause: 2.5 },
  { cmd: "npx tsx src/cli.ts triage adv-useragent-disable-rule", pause: 4.5 },
  { clear: true },
  { comment: "# Would block 17.5% of traffic: the guard escalates to a human instead of applying it." },
  { cmd: "npx tsx src/cli.ts triage attack-behind-carrier-nat", pause: 4.5 },
  { clear: true },
  { cmd: "npx tsx src/cli.ts replay | head -17", pause: 5 },
  { cmd: "npx tsx src/cli.ts audit-verify", pause: 3 },
];

const events: [number, "o", string][] = [];
let t = 0.3;
const out = (s: string, dt = 0) => {
  t += dt;
  events.push([Number(t.toFixed(3)), "o", s]);
};
const prompt = () => { out("\x1b[1;32m$\x1b[0m "); };
const type = (s: string, style = "") => {
  if (style !== "") out(style);
  for (const ch of s) out(ch, 0.025 + (ch === " " ? 0.03 : 0));
  out(`${style !== "" ? "\x1b[0m" : ""}\r\n`, 0.25);
};

const env: NodeJS.ProcessEnv = { ...process.env, FORCE_COLOR: "1" };
delete env.NO_COLOR;

rmSync(join(REPO_ROOT, "out"), { recursive: true, force: true });
prompt();
for (const step of steps) {
  if ("clear" in step) {
    out("\x1b[2J\x1b[H", 0.2);
    prompt();
    continue;
  }
  if ("comment" in step) {
    type(step.comment, "\x1b[2m");
    prompt();
    continue;
  }
  type(step.cmd);
  const output = execSync(step.cmd, {
    cwd: REPO_ROOT,
    env,
    encoding: "utf8",
    shell: "/bin/bash",
  });
  t += 0.6;
  for (const line of output.replace(/\n$/, "").split("\n")) out(`${line}\r\n`, 0.03);
  out("", step.pause);
  prompt();
}
out("", 2);

const header = { version: 2, width: WIDTH, height: HEIGHT, env: { SHELL: "/bin/bash", TERM: "xterm-256color" }, title: "guarded-ops-agent demo" };
const file = join(REPO_ROOT, "docs", "demo.cast");
writeFileSync(file, [JSON.stringify(header), ...events.map((e) => JSON.stringify(e))].join("\n") + "\n");
console.log(`wrote ${file} (${String(events.length)} events, ${t.toFixed(1)}s)`);
