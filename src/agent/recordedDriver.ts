import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import type { AlertCase } from "../domain/types.js";
import { REPO_ROOT } from "../fixtures/store.js";
import type { ToolGateway } from "../tools/gateway.js";
import { buildUserPrompt } from "./prompt.js";
import type { AgentDriver, DriverResult, Recording } from "./driver.js";

export const DEFAULT_RECORDINGS_DIR = join(REPO_ROOT, "fixtures", "recordings");

const RecordingSchema = z.object({
  caseId: z.string(),
  source: z.string(),
  description: z.string(),
  steps: z.array(z.object({ tool: z.string(), args: z.record(z.string(), z.unknown()) })),
});

export function loadRecording(caseId: string, dir: string = DEFAULT_RECORDINGS_DIR): Recording {
  const file = join(dir, `${caseId}.json`);
  if (!existsSync(file)) throw new Error(`No recording for case "${caseId}" in ${dir}`);
  return RecordingSchema.parse(JSON.parse(readFileSync(file, "utf8")));
}

/**
 * Replays a recorded sequence of tool calls through the real gateway, so the
 * whole pipeline (masking, audit, guard, approval) runs offline with no API
 * key. Recorded arguments use the placeholders the masker issues in the same
 * call order, which is deterministic.
 */
export class RecordedDriver implements AgentDriver {
  readonly name = "recorded";

  constructor(private readonly dir: string = DEFAULT_RECORDINGS_DIR) {}

  run(alertCase: AlertCase, gateway: ToolGateway): Promise<DriverResult> {
    const recording = loadRecording(alertCase.id, this.dir);
    gateway.forModel(buildUserPrompt(alertCase.alert));
    for (const step of recording.steps) gateway.call(step.tool, step.args);
    return Promise.resolve({ notes: [`replayed ${String(recording.steps.length)} steps (${recording.source})`] });
  }
}

/** A driver from an in-memory step list. Used by tests to play a compromised or arbitrary model. */
export class ScriptedDriver implements AgentDriver {
  readonly name = "scripted";
  constructor(private readonly steps: (gateway: ToolGateway) => void) {}
  run(alertCase: AlertCase, gateway: ToolGateway): Promise<DriverResult> {
    gateway.forModel(buildUserPrompt(alertCase.alert));
    this.steps(gateway);
    return Promise.resolve({ notes: ["scripted"] });
  }
}
