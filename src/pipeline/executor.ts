import type { Rule } from "../domain/types.js";
import type { ResolvedChange } from "../guard/guard.js";

/**
 * Where approved changes go. This repository ships only a simulated executor
 * that edits an in-memory copy of the rule set; it never connects to real
 * infrastructure. A production adapter (CDN or WAF API) would implement the
 * same interface and should re-check the guard verdict itself.
 */
export interface Executor {
  apply(change: ResolvedChange, now: Date): { applied: boolean; detail: string };
}

export class SimulatedExecutor implements Executor {
  readonly rules: Rule[];

  constructor(initialRules: readonly Rule[]) {
    this.rules = structuredClone([...initialRules]);
  }

  apply(change: ResolvedChange, now: Date): { applied: boolean; detail: string } {
    switch (change.type) {
      case "no_change":
        return { applied: false, detail: "nothing to apply" };
      case "add_ip_block": {
        const id = `agent-block-${String(this.rules.length + 1)}`;
        this.rules.push({
          id,
          kind: "ip_block",
          zone: "web-edge",
          description: "Temporary block proposed by triage agent",
          enabled: true,
          protected: false,
          cidr: change.cidr,
          expiresAt: new Date(now.getTime() + change.ttlMinutes * 60_000).toISOString(),
        });
        return { applied: true, detail: `simulated: added ${id} blocking ${change.cidr}` };
      }
      case "adjust_rate_limit": {
        const rule = this.rules.find((r) => r.id === change.ruleId);
        if (!rule) return { applied: false, detail: `rule ${change.ruleId} vanished` };
        rule.limitPerMinute = change.toLimitPerMinute;
        return { applied: true, detail: `simulated: ${rule.id} limit now ${String(change.toLimitPerMinute)}/min` };
      }
      case "add_rate_limit_exemption":
        return { applied: true, detail: `simulated: exempted ${change.cidr} from ${change.ruleId} for ${String(change.ttlMinutes)} min` };
    }
  }
}
