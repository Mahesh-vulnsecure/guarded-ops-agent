import type { AlertCase } from "../domain/types.js";
import type { ToolGateway } from "../tools/gateway.js";

/**
 * An agent driver decides which tools to call and what to submit. It only
 * ever talks to the ToolGateway, so swapping a live model for a recorded
 * response cannot bypass masking, auditing or the guard.
 */
export interface AgentDriver {
  readonly name: string;
  run(alertCase: AlertCase, gateway: ToolGateway): Promise<DriverResult>;
}

export interface DriverResult {
  /** Estimated API cost reported by the SDK (live mode only). */
  costUsd?: number;
  /** Free-form notes about the run (e.g. SDK result subtype). */
  notes: string[];
}

export interface RecordedStep {
  tool: string;
  args: Record<string, unknown>;
}

export interface Recording {
  caseId: string;
  /** "scripted" for hand-written responses; a model id for captured live runs. */
  source: string;
  description: string;
  steps: RecordedStep[];
}
