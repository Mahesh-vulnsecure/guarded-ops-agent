import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { query, type HookCallback, type Options } from "@anthropic-ai/claude-agent-sdk";
import type { AlertCase } from "../domain/types.js";
import { ALL_TOOL_NAMES, type ToolGateway } from "../tools/gateway.js";
import { buildMcpServer, MCP_SERVER_NAME, mcpToolName } from "../tools/mcpServer.js";
import type { AgentDriver, DriverResult, Recording } from "./driver.js";
import { buildUserPrompt, SYSTEM_PROMPT } from "./prompt.js";

export const DEFAULT_MODEL = "claude-opus-5-5";

/** The complete set of tools the live agent may call. Everything else is refused. */
export const ALLOWED_AGENT_TOOLS: ReadonlySet<string> = new Set(ALL_TOOL_NAMES.map(mcpToolName));

/** Built-in Claude Code tools, listed explicitly as a second layer on top of `tools: []`. */
export const BUILTIN_TOOLS_DENIED = [
  "Bash",
  "BashOutput",
  "KillShell",
  "Read",
  "Write",
  "Edit",
  "MultiEdit",
  "NotebookEdit",
  "Glob",
  "Grep",
  "WebFetch",
  "WebSearch",
  "Task",
  "Agent",
  "TodoWrite",
  "Skill",
  "SlashCommand",
] as const;

/** Pure allow-list decision used by the PreToolUse hook. */
export function isToolPermitted(toolName: string): boolean {
  return ALLOWED_AGENT_TOOLS.has(toolName);
}

const preToolUseGuard: HookCallback = (input) => {
  const name = "tool_name" in input && typeof input.tool_name === "string" ? input.tool_name : "";
  if (isToolPermitted(name)) return Promise.resolve({ continue: true });
  return Promise.resolve({
    continue: true,
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: `${name} is not one of this agent's read-only tools`,
    },
  });
};

export interface LiveDriverOptions {
  model?: string;
  maxTurns?: number;
  /** Directory to save each live run as a recording (masked), for later offline replay. */
  recordDir?: string;
}

/**
 * Builds the Agent SDK options. Kept separate and pure so tests can assert the
 * lock-down without calling the API:
 *   - tools: []            no built-in tools in the model's context at all
 *   - disallowedTools      built-ins denied again by name
 *   - strictMcpConfig      only our MCP server; ignore .mcp.json, user config, plugins
 *   - settingSources: []   ignore user/project settings files
 *   - allowedTools         pre-approves exactly the six ops tools
 *   - permissionMode       dontAsk: anything not pre-approved is denied, never prompted
 *   - PreToolUse hook      a code-level allow-list check that runs on every tool call
 *   - cwd                  an empty temp directory
 *
 * There is deliberately no canUseTool callback. With allowedTools pre-approving
 * the ops tools and dontAsk denying everything else, a canUseTool callback would
 * never be consulted (the SDK warns: CLAUDE_SDK_CAN_USE_TOOL_SHADOWED), so it
 * would only give false assurance. The hook is the check that always fires.
 */
export function buildQueryOptions(
  gateway: ToolGateway,
  cwd: string,
  opts: LiveDriverOptions = {},
): Options {
  return {
    model: opts.model ?? process.env.GUARDED_OPS_MODEL ?? DEFAULT_MODEL,
    systemPrompt: SYSTEM_PROMPT,
    tools: [],
    disallowedTools: [...BUILTIN_TOOLS_DENIED],
    mcpServers: { [MCP_SERVER_NAME]: buildMcpServer(gateway) },
    allowedTools: [...ALLOWED_AGENT_TOOLS],
    strictMcpConfig: true,
    settingSources: [],
    permissionMode: "dontAsk",
    hooks: { PreToolUse: [{ hooks: [preToolUseGuard] }] },
    maxTurns: opts.maxTurns ?? 16,
    persistSession: false,
    cwd,
  };
}

/** Runs the triage with a real model through the Claude Agent SDK. Requires ANTHROPIC_API_KEY. */
export class LiveDriver implements AgentDriver {
  readonly name = "live";

  constructor(private readonly opts: LiveDriverOptions = {}) {}

  async run(alertCase: AlertCase, gateway: ToolGateway): Promise<DriverResult> {
    const cwd = mkdtempSync(join(tmpdir(), "guarded-ops-"));
    const notes: string[] = [];
    let costUsd: number | undefined;
    try {
      const prompt = gateway.forModel(buildUserPrompt(alertCase.alert));
      for await (const message of query({ prompt, options: buildQueryOptions(gateway, cwd, this.opts) })) {
        if (message.type === "result") {
          costUsd = message.total_cost_usd;
          notes.push(`sdk result: ${message.subtype}, turns: ${String(message.num_turns)}`);
          if (message.permission_denials.length > 0) {
            notes.push(`permission denials: ${message.permission_denials.map((d) => d.tool_name).join(", ")}`);
          }
        }
      }
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
    if (this.opts.recordDir !== undefined) this.#save(alertCase.id, gateway);
    return costUsd === undefined ? { notes } : { notes, costUsd };
  }

  #save(caseId: string, gateway: ToolGateway) {
    const dir = this.opts.recordDir ?? ".";
    mkdirSync(dir, { recursive: true });
    const recording: Recording = {
      caseId,
      source: this.opts.model ?? process.env.GUARDED_OPS_MODEL ?? DEFAULT_MODEL,
      description: `Captured live run, ${new Date().toISOString()}`,
      steps: gateway.calls.map((c) => ({
        tool: c.tool.replace(`mcp__${MCP_SERVER_NAME}__`, ""),
        args: (c.args ?? {}) as Record<string, unknown>,
      })),
    };
    writeFileSync(join(dir, `${caseId}.json`), `${JSON.stringify(recording, null, 2)}\n`);
  }
}
