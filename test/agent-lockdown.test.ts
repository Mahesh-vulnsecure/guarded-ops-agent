import type { HookCallback, HookInput } from "@anthropic-ai/claude-agent-sdk";
import { describe, expect, it } from "vitest";
import { BUILTIN_TOOLS_DENIED, buildQueryOptions, DEFAULT_MODEL, isToolPermitted } from "../src/agent/liveDriver.js";
import { AuditLog } from "../src/audit/auditLog.js";
import { FixtureStore, loadCase } from "../src/fixtures/store.js";
import { Masker } from "../src/masking/masker.js";
import { ALL_TOOL_NAMES, READ_ONLY_TOOLS, ToolGateway } from "../src/tools/gateway.js";

const gateway = () => new ToolGateway(new FixtureStore(loadCase("attack-credential-stuffing")), new Masker(), new AuditLog(), "t");

describe("live agent configuration (checked offline; no API call)", () => {
  const opts = buildQueryOptions(gateway(), "/tmp/empty");

  it("gives the model no built-in tools and only our MCP server", () => {
    expect(opts.tools).toEqual([]);
    expect(Object.keys(opts.mcpServers ?? {})).toEqual(["ops"]);
    expect(opts.strictMcpConfig).toBe(true);
    expect(opts.settingSources).toEqual([]);
    expect(opts.persistSession).toBe(false);
  });

  it("denies anything not pre-approved, and pre-approves only the ops tools", () => {
    expect(opts.permissionMode).toBe("dontAsk");
    expect(opts.allowedTools?.every((t) => t.startsWith("mcp__ops__"))).toBe(true);
    expect(opts.allowedTools?.length).toBe(ALL_TOOL_NAMES.length);
    for (const b of ["Bash", "Write", "Edit", "WebFetch", "WebSearch", "Read"]) expect(opts.disallowedTools).toContain(b);
  });

  it("uses the current default model unless overridden", () => {
    expect(DEFAULT_MODEL).toBe("claude-opus-5-5");
    expect(buildQueryOptions(gateway(), "/tmp", { model: "claude-sonnet-5-5" }).model).toBe("claude-sonnet-5-5");
  });

  it("refuses shell, file and network tools at the permission callback", async () => {
    const can = opts.canUseTool;
    expect(can).toBeDefined();
    if (!can) return;
    const signal = new AbortController().signal;
    for (const t of [...BUILTIN_TOOLS_DENIED, "mcp__other__exec", "mcp__ops__run_shell"]) {
      expect((await can(t, {}, { signal, toolUseID: "x" } as Parameters<typeof can>[2]))?.behavior).toBe("deny");
    }
    expect((await can("mcp__ops__search_logs", {}, { signal, toolUseID: "x" } as Parameters<typeof can>[2]))?.behavior).toBe("allow");
  });

  it("refuses non-ops tools in the PreToolUse hook as well", async () => {
    const found: HookCallback | undefined = opts.hooks?.PreToolUse?.[0]?.hooks[0];
    if (!found) throw new Error("no PreToolUse hook");
    const hook = found;
    const call = (tool_name: string) =>
      hook({ hook_event_name: "PreToolUse", tool_name, tool_input: {}, tool_use_id: "1" } as unknown as HookInput, "1", { signal: new AbortController().signal });
    expect(JSON.stringify(await call("Bash"))).toContain('"permissionDecision":"deny"');
    expect(JSON.stringify(await call("mcp__ops__get_alert"))).not.toContain("deny");
  });

  it("has a permission callback and a hook configured", () => {
    expect(opts.canUseTool).toBeTypeOf("function");
    expect(opts.hooks?.PreToolUse?.[0]?.hooks).toHaveLength(1);
  });

  it("exposes only read-only tools plus the recommendation tool", () => {
    expect(READ_ONLY_TOOLS.map((t) => t.name)).toEqual(["get_alert", "search_logs", "list_rules", "get_rule", "get_traffic_summary"]);
    expect(ALL_TOOL_NAMES).toEqual([...READ_ONLY_TOOLS.map((t) => t.name), "submit_triage"]);
    for (const name of ALL_TOOL_NAMES) expect(name).not.toMatch(/write|delete|exec|shell|apply|update|disable|set_/);
    expect(isToolPermitted("mcp__ops__submit_triage")).toBe(true);
  });
});

describe("tool gateway", () => {
  it("resolves placeholders in arguments on the trusted side", () => {
    const gw = gateway();
    const first = JSON.parse(gw.call("search_logs", { path: "/account/login", limit: 1 }).text) as { clientIp: string }[];
    const ph = first[0]?.clientIp ?? "";
    expect(ph).toMatch(/^<ipv4:/);
    const filtered = JSON.parse(gw.call("search_logs", { clientIp: ph }).text) as { clientIp: string }[];
    expect(filtered.length).toBeGreaterThan(0);
    expect(filtered.every((l) => l.clientIp === ph)).toBe(true);
  });

  it("rejects unknown tools and invalid arguments as tool errors", () => {
    const gw = gateway();
    expect(gw.call("run_shell", { cmd: "rm -rf /" }).isError).toBe(true);
    expect(gw.call("search_logs", { limit: 5000 }).isError).toBe(true);
  });

  it("records exactly one submission", () => {
    const gw = gateway();
    const sub = { classification: "attack", confidence: 0.5, summary: "s", evidence: [], proposedChange: { type: "no_change" } };
    expect(gw.call("submit_triage", sub).isError).toBe(false);
    expect(gw.call("submit_triage", { ...sub, proposedChange: { type: "disable_rule" } }).isError).toBe(true);
    expect(gw.submission?.proposedChange).toEqual({ type: "no_change" });
  });

  it("audits model-supplied arguments in masked form", () => {
    const audit = new AuditLog();
    const gw = new ToolGateway(new FixtureStore(loadCase("attack-credential-stuffing")), new Masker(), audit, "t");
    gw.call("search_logs", { path: "/account/login?email=someone@example.com" });
    expect(JSON.stringify(audit.entries)).not.toContain("someone@example.com");
  });
});
