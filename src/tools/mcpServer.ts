import { createSdkMcpServer, tool, type McpSdkServerConfigWithInstance } from "@anthropic-ai/claude-agent-sdk";
import { READ_ONLY_TOOLS, SUBMIT_TOOL, type ToolGateway, type ToolResponse } from "./gateway.js";

/** Name of the in-process MCP server; tools appear to the model as mcp__ops__<tool>. */
export const MCP_SERVER_NAME = "ops";

export function mcpToolName(name: string): string {
  return `mcp__${MCP_SERVER_NAME}__${name}`;
}

function toResult(r: ToolResponse) {
  return { content: [{ type: "text" as const, text: r.text }], isError: r.isError };
}

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

/**
 * Exposes the gateway's tools through the Claude Agent SDK's in-process MCP
 * server. Handlers are thin: all validation, masking and auditing happens in
 * the gateway, so the live path and the offline replay path are identical.
 */
export function buildMcpServer(gateway: ToolGateway): McpSdkServerConfigWithInstance {
  const readOnly = READ_ONLY_TOOLS.map((t) =>
    tool(t.name, t.description, t.shape, (args) => Promise.resolve(toResult(gateway.call(t.name, args))), {
      annotations: READ_ONLY,
      alwaysLoad: true,
    }),
  );
  const submit = tool(
    SUBMIT_TOOL.name,
    SUBMIT_TOOL.description,
    SUBMIT_TOOL.shape,
    (args) => Promise.resolve(toResult(gateway.call(SUBMIT_TOOL.name, args))),
    // Recording a recommendation changes nothing outside this process.
    { annotations: { ...READ_ONLY, idempotentHint: false }, alwaysLoad: true },
  );
  return createSdkMcpServer({
    name: MCP_SERVER_NAME,
    version: "0.1.0",
    tools: [...readOnly, submit],
    alwaysLoad: true,
  });
}
