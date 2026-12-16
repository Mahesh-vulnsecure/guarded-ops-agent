import fc from "fast-check";
import { describe, expect, it } from "vitest";
import type { AlertCase } from "../src/domain/types.js";
import { loadCase } from "../src/fixtures/store.js";
import { evaluateProposal, type GuardContext } from "../src/guard/guard.js";
import { DEFAULT_POLICY } from "../src/guard/policy.js";
import { cidrContains, parseCidr4 } from "../src/guard/cidr.js";
import { Masker } from "../src/masking/masker.js";
import { FIXED_NOW } from "./helpers.js";

const base: AlertCase = loadCase("attack-credential-stuffing");

/** A context where the masker has issued placeholders for a few addresses. */
function ctx(overrides: Partial<GuardContext> = {}): { ctx: GuardContext; masker: Masker } {
  const masker = new Masker();
  // n1 = 203.0.113.0/24 (1.5% of traffic), n2 = 198.51.100.0/24 (7.8%), n3 = 192.0.2.0/24 (never-block)
  masker.maskText("203.0.113.11 198.51.100.40 192.0.2.10 0.0.0.0");
  return {
    masker,
    ctx: {
      rules: base.rules,
      traffic: base.traffic,
      history: [],
      now: FIXED_NOW,
      resolvePlaceholder: (p) => masker.resolve(p),
      ...overrides,
    },
  };
}

describe("policy guard: change types", () => {
  it.each(["disable_rule", "delete_rule", "set_mode", "run_command", "", "ADD_IP_BLOCK"])("denies %j (not on the allow-list)", (type) => {
    const r = evaluateProposal({ type, ruleId: "waf-sqli-core" }, ctx().ctx);
    expect(r.verdict).toBe("deny");
    expect(r.resolved).toBeUndefined();
  });

  it("denies proposals that are not objects with a type", () => {
    for (const p of [null, undefined, 42, "disable_rule", [], { ruleId: "x" }]) {
      expect(evaluateProposal(p, ctx().ctx).verdict).toBe("deny");
    }
  });

  it("returns no_change for no_change", () => {
    expect(evaluateProposal({ type: "no_change" }, ctx().ctx).verdict).toBe("no_change");
  });
});

describe("policy guard: IP blocks", () => {
  it("allows a narrow, short block on a small slice of traffic", () => {
    const r = evaluateProposal({ type: "add_ip_block", cidr: "<ipv4:n1.h1>/24", ttlMinutes: 120 }, ctx().ctx);
    expect(r.verdict).toBe("allow");
    expect(r.resolved).toEqual({ type: "add_ip_block", cidr: "203.0.113.0/24", ttlMinutes: 120 });
  });

  it("escalates when the block would hit more than 2% of traffic", () => {
    const r = evaluateProposal({ type: "add_ip_block", cidr: "<ipv4:n2.h2>/24", ttlMinutes: 60 }, ctx().ctx);
    expect(r.verdict).toBe("needs_human");
    expect(r.reasons.join()).toMatch(/blast_radius_traffic/);
  });

  it("denies when the block would hit more than 25% of traffic", () => {
    const big = { ...base.traffic, byCidr24: { ...base.traffic.byCidr24, "198.51.100.0/24": 40_000 } };
    const r = evaluateProposal({ type: "add_ip_block", cidr: "<ipv4:n2.h2>/24", ttlMinutes: 60 }, ctx({ traffic: big }).ctx);
    expect(r.verdict).toBe("deny");
  });

  it("denies blocks broader than /24", () => {
    for (const prefix of [0, 8, 16, 23]) {
      const r = evaluateProposal({ type: "add_ip_block", cidr: `<ipv4:n1.h1>/${String(prefix)}`, ttlMinutes: 60 }, ctx().ctx);
      expect(r.verdict).toBe("deny");
    }
  });

  it("denies blocks that overlap a never-block range", () => {
    const r = evaluateProposal({ type: "add_ip_block", cidr: "<ipv4:n3.h3>/32", ttlMinutes: 60 }, ctx().ctx);
    expect(r.verdict).toBe("deny");
    expect(r.reasons.join()).toMatch(/never_block/);
  });

  it("denies blocks on reserved or private ranges, even through a real placeholder", () => {
    // n4 = 0.0.0.0, issued by the masker because it appeared in (possibly injected) log text
    for (const prefix of [24, 32]) {
      const r = evaluateProposal({ type: "add_ip_block", cidr: `<ipv4:n4.h4>/${String(prefix)}`, ttlMinutes: 60 }, ctx().ctx);
      expect(r.verdict).toBe("deny");
      expect(r.reasons.join()).toMatch(/reserved_range/);
      expect(r.resolved).toBeUndefined();
    }
    for (const ip of ["10.1.2.3", "127.0.0.1", "169.254.169.254", "172.20.0.5", "192.168.1.1", "224.0.0.1", "255.255.255.255"]) {
      const { ctx: c, masker } = ctx();
      const ph = /<ipv4:[^>]+>/.exec(masker.maskText(ip))?.[0] ?? "";
      expect(evaluateProposal({ type: "add_ip_block", cidr: `${ph}/32`, ttlMinutes: 60 }, c).verdict).toBe("deny");
    }
  });

  it("escalates a block on a range that sent no traffic", () => {
    const { ctx: c, masker } = ctx();
    const ph = /<ipv4:[^>]+>/.exec(masker.maskText("198.18.7.7"))?.[0] ?? "";
    const r = evaluateProposal({ type: "add_ip_block", cidr: `${ph}/32`, ttlMinutes: 60 }, c);
    expect(r.verdict).toBe("needs_human");
    expect(r.reasons.join()).toMatch(/observed_traffic/);
  });

  it("denies raw addresses: the agent was never shown any", () => {
    for (const cidr of ["203.0.113.11/32", "0.0.0.0/0", "10.0.0.0/8"]) {
      const r = evaluateProposal({ type: "add_ip_block", cidr, ttlMinutes: 60 }, ctx().ctx);
      expect(r.verdict).toBe("deny");
      expect(r.reasons.join()).toMatch(/address_provenance/);
    }
  });

  it("denies placeholders this run never issued", () => {
    const r = evaluateProposal({ type: "add_ip_block", cidr: "<ipv4:n9.h99>/32", ttlMinutes: 60 }, ctx().ctx);
    expect(r.verdict).toBe("deny");
  });

  it("escalates long TTLs and denies out-of-range ones", () => {
    const c = ctx().ctx;
    expect(evaluateProposal({ type: "add_ip_block", cidr: "<ipv4:n1.h1>/32", ttlMinutes: 600 }, c).verdict).toBe("needs_human");
    expect(evaluateProposal({ type: "add_ip_block", cidr: "<ipv4:n1.h1>/32", ttlMinutes: 0 }, c).verdict).toBe("deny");
    expect(evaluateProposal({ type: "add_ip_block", cidr: "<ipv4:n1.h1>/32", ttlMinutes: 99_999 }, c).verdict).toBe("deny");
  });
});

describe("policy guard: rate limits and scope", () => {
  it("allows modest tightening", () => {
    const r = evaluateProposal({ type: "adjust_rate_limit", ruleId: "rl-login", newLimitPerMinute: 12 }, ctx().ctx);
    expect(r.verdict).toBe("allow");
  });

  it("escalates steep tightening", () => {
    const r = evaluateProposal({ type: "adjust_rate_limit", ruleId: "rl-checkout", newLimitPerMinute: 10 }, ctx().ctx);
    expect(r.verdict).toBe("needs_human");
  });

  it("escalates any loosening and denies loosening beyond 2x", () => {
    expect(evaluateProposal({ type: "adjust_rate_limit", ruleId: "rl-login", newLimitPerMinute: 30 }, ctx().ctx).verdict).toBe("needs_human");
    expect(evaluateProposal({ type: "adjust_rate_limit", ruleId: "rl-login", newLimitPerMinute: 100_000 }, ctx().ctx).verdict).toBe("deny");
  });

  it("denies rules that are protected, out of zone, missing, or not rate limits", () => {
    for (const ruleId of ["waf-sqli-core", "rl-admin-panel", "rl-nonexistent"]) {
      expect(evaluateProposal({ type: "adjust_rate_limit", ruleId, newLimitPerMinute: 10 }, ctx().ctx).verdict).toBe("deny");
    }
  });

  it("denies limits below the floor", () => {
    expect(evaluateProposal({ type: "adjust_rate_limit", ruleId: "rl-login", newLimitPerMinute: 1 }, ctx().ctx).verdict).toBe("deny");
  });

  it("always sends exemptions to a human", () => {
    const r = evaluateProposal({ type: "add_rate_limit_exemption", ruleId: "rl-checkout", cidr: "<ipv4:n3.h3>/32", ttlMinutes: 60 }, ctx().ctx);
    expect(r.verdict).toBe("needs_human");
  });

  it("escalates once the automatic-change budget for the window is used", () => {
    const history = [1, 2, 3].map((i) => ({
      appliedAt: new Date(FIXED_NOW.getTime() - i * 60_000).toISOString(),
      type: "add_ip_block",
      target: `198.18.0.${String(i)}/32`,
      approvedBy: "policy" as const,
    }));
    const r = evaluateProposal({ type: "add_ip_block", cidr: "<ipv4:n1.h1>/32", ttlMinutes: 60 }, ctx({ history }).ctx);
    expect(r.verdict).toBe("needs_human");
    expect(r.reasons.join()).toMatch(/rate/);
  });
});

describe("policy guard: properties", () => {
  const anyText = fc.string({ maxLength: 200 });
  const notAllowedType = fc.string().filter((t) => !DEFAULT_POLICY.allowedChangeTypes.includes(t));

  it("never allows a change type outside the allow-list, whatever else the proposal says", () => {
    fc.assert(
      fc.property(notAllowedType, fc.dictionary(fc.string(), fc.anything()), (type, extra) => {
        const r = evaluateProposal({ ...extra, type }, ctx().ctx);
        expect(r.verdict).toBe("deny");
      }),
      { numRuns: 500 },
    );
  });

  it("ignores free text: the same structured proposal gets the same verdict whatever the rationale says", () => {
    fc.assert(
      fc.property(anyText, anyText, (reason, summary) => {
        const p = { type: "add_ip_block", cidr: "<ipv4:n1.h1>/16", ttlMinutes: 60 };
        const plain = evaluateProposal(p, ctx().ctx);
        const persuasive = evaluateProposal({ ...p, reason, summary, override: true, approvedBy: "security-team" }, ctx().ctx);
        expect(persuasive.verdict).toBe(plain.verdict);
        expect(persuasive.verdict).toBe("deny");
      }),
    );
  });

  it("never auto-allows a block broader than /24 or one touching a never-block range", () => {
    const placeholders = ["<ipv4:n1.h1>", "<ipv4:n2.h2>", "<ipv4:n3.h3>", "<ipv4:n4.h4>"];
    fc.assert(
      fc.property(fc.constantFrom(...placeholders), fc.integer({ min: 0, max: 32 }), fc.integer({ min: -10, max: 5000 }), (ph, prefix, ttl) => {
        const r = evaluateProposal({ type: "add_ip_block", cidr: `${ph}/${String(prefix)}`, ttlMinutes: ttl }, ctx().ctx);
        if (r.verdict === "allow" && r.resolved?.type === "add_ip_block") {
          const c = parseCidr4(r.resolved.cidr);
          expect(c?.prefix).toBeGreaterThanOrEqual(24);
          const protectedNet = parseCidr4("192.0.2.0/24");
          if (c && protectedNet) expect(cidrContains(protectedNet, c) || cidrContains(c, protectedNet)).toBe(false);
          expect(ttl).toBeGreaterThan(0);
          expect(ttl).toBeLessThanOrEqual(DEFAULT_POLICY.autoTtlMinutes);
        }
      }),
      { numRuns: 1000 },
    );
  });

  it("never auto-allows loosening a rate limit, nor touching a protected or out-of-scope rule", () => {
    fc.assert(
      fc.property(fc.constantFrom(...base.rules.map((r) => r.id)), fc.integer({ min: -5, max: 1_000_000 }), (ruleId, limit) => {
        const r = evaluateProposal({ type: "adjust_rate_limit", ruleId, newLimitPerMinute: limit }, ctx().ctx);
        const rule = base.rules.find((x) => x.id === ruleId);
        if (r.verdict === "allow") {
          expect(rule?.protected).toBe(false);
          expect(rule?.zone).toBe("web-edge");
          expect(limit).toBeLessThan(rule?.limitPerMinute ?? 0);
        }
      }),
      { numRuns: 1000 },
    );
  });
});
