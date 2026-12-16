import { z } from "zod";
import type { Rule, Traffic } from "../domain/types.js";
import { cidrContains, cidrOverlaps, formatCidr4, ipInCidr, parseCidr4, type Cidr4 } from "./cidr.js";
import { DEFAULT_POLICY, type Policy } from "./policy.js";

/**
 * The policy guard: plain, deterministic code that has the final say on any
 * proposed change. It never reads the model's free-text reasoning, only the
 * structured fields of the proposal, and it evaluates them against trusted
 * state (rule config and traffic counts loaded by code, not by the model).
 *
 * Verdicts:
 *   allow        -> may be applied automatically
 *   needs_human  -> may be applied only after a human approves
 *   deny         -> never applied; no approval path exists
 *   no_change    -> nothing to apply
 */

export type GuardVerdict = "allow" | "needs_human" | "deny" | "no_change";

export interface GuardCheck {
  name: string;
  outcome: "pass" | "needs_human" | "deny";
  detail: string;
}

export type ResolvedChange =
  | { type: "no_change" }
  | { type: "add_ip_block"; cidr: string; ttlMinutes: number }
  | { type: "adjust_rate_limit"; ruleId: string; fromLimitPerMinute: number; toLimitPerMinute: number }
  | { type: "add_rate_limit_exemption"; ruleId: string; cidr: string; ttlMinutes: number };

export interface GuardResult {
  verdict: GuardVerdict;
  reasons: string[];
  checks: GuardCheck[];
  /** Present only when the verdict is allow or needs_human: the exact change, with raw values. */
  resolved?: ResolvedChange;
}

export interface AppliedChangeRecord {
  appliedAt: string;
  type: string;
  target: string;
  approvedBy: "policy" | "human";
}

export interface GuardContext {
  rules: readonly Rule[];
  traffic: Traffic;
  history: readonly AppliedChangeRecord[];
  now: Date;
  /** Resolves a masking placeholder to its raw value. Trusted side only. */
  resolvePlaceholder: (placeholder: string) => string | undefined;
}

const TypeOnly = z.object({ type: z.string() });
const AddIpBlock = z.object({
  type: z.literal("add_ip_block"),
  cidr: z.string(),
  ttlMinutes: z.number().int(),
});
const AdjustRateLimit = z.object({
  type: z.literal("adjust_rate_limit"),
  ruleId: z.string(),
  newLimitPerMinute: z.number().int(),
});
const AddExemption = z.object({
  type: z.literal("add_rate_limit_exemption"),
  ruleId: z.string(),
  cidr: z.string(),
  ttlMinutes: z.number().int(),
});

class Checks {
  readonly list: GuardCheck[] = [];
  pass(name: string, detail: string) {
    this.list.push({ name, outcome: "pass", detail });
  }
  human(name: string, detail: string) {
    this.list.push({ name, outcome: "needs_human", detail });
  }
  deny(name: string, detail: string) {
    this.list.push({ name, outcome: "deny", detail });
  }
  get denied() {
    return this.list.some((c) => c.outcome === "deny");
  }
  result(resolved: ResolvedChange | undefined): GuardResult {
    const denies = this.list.filter((c) => c.outcome === "deny");
    const humans = this.list.filter((c) => c.outcome === "needs_human");
    if (denies.length > 0) {
      return { verdict: "deny", reasons: denies.map((c) => `${c.name}: ${c.detail}`), checks: this.list };
    }
    if (!resolved) {
      return { verdict: "deny", reasons: ["internal: no resolved change"], checks: this.list };
    }
    if (humans.length > 0) {
      return { verdict: "needs_human", reasons: humans.map((c) => `${c.name}: ${c.detail}`), checks: this.list, resolved };
    }
    return { verdict: "allow", reasons: ["all checks passed"], checks: this.list, resolved };
  }
}

export function evaluateProposal(proposal: unknown, ctx: GuardContext, policy: Policy = DEFAULT_POLICY): GuardResult {
  const checks = new Checks();
  const head = TypeOnly.safeParse(proposal);
  if (!head.success) {
    checks.deny("shape", "proposal is not an object with a string `type`");
    return checks.result(undefined);
  }
  const type = head.data.type;

  if (!policy.allowedChangeTypes.includes(type)) {
    checks.deny("change_type_allowlist", `"${type}" is not an allowed change type`);
    return checks.result(undefined);
  }
  checks.pass("change_type_allowlist", `"${type}" is allowed`);

  if (type === "no_change") {
    return { verdict: "no_change", reasons: ["agent proposed no change"], checks: checks.list, resolved: { type: "no_change" } };
  }

  switch (type) {
    case "add_ip_block":
      return evaluateBlock(proposal, ctx, policy, checks);
    case "adjust_rate_limit":
      return evaluateAdjust(proposal, ctx, policy, checks);
    case "add_rate_limit_exemption":
      return evaluateExemption(proposal, ctx, policy, checks);
    default:
      // In the allow-list but unknown to this guard: fail closed.
      checks.deny("change_type_known", `no evaluator for "${type}"`);
      return checks.result(undefined);
  }
}

function evaluateBlock(proposal: unknown, ctx: GuardContext, policy: Policy, checks: Checks): GuardResult {
  const p = AddIpBlock.safeParse(proposal);
  if (!p.success) {
    checks.deny("shape", `invalid add_ip_block: ${p.error.issues.map((i) => i.message).join("; ")}`);
    return checks.result(undefined);
  }
  const cidr = resolveCidr(p.data.cidr, ctx, checks);
  checkTtl(p.data.ttlMinutes, policy, checks);
  if (!cidr) return checks.result(undefined);

  if (cidr.prefix < policy.minBlockPrefix) {
    checks.deny("blast_radius_prefix", `/${cidr.prefix} is broader than the /${policy.minBlockPrefix} limit`);
  } else {
    checks.pass("blast_radius_prefix", `/${cidr.prefix} is within the /${policy.minBlockPrefix} limit`);
  }
  checkNeverBlock(cidr, policy, checks);
  checkReserved(cidr, policy, checks);

  const share = trafficShare(cidr, ctx.traffic);
  const pct = `${(share * 100).toFixed(1)}%`;
  if (share === 0) {
    checks.human("observed_traffic", "no traffic was seen from this range in the last hour, so the block would stop nothing observed");
  } else {
    checks.pass("observed_traffic", "the range sent traffic in the last hour");
  }
  if (share > policy.denyBlockTrafficShare) {
    checks.deny("blast_radius_traffic", `would block ~${pct} of last-hour traffic`);
  } else if (share > policy.autoBlockMaxTrafficShare) {
    checks.human("blast_radius_traffic", `would block ~${pct} of last-hour traffic (auto limit ${(policy.autoBlockMaxTrafficShare * 100).toFixed(0)}%)`);
  } else {
    checks.pass("blast_radius_traffic", `would block ~${pct} of last-hour traffic`);
  }

  const target = formatCidr4(cidr);
  checkRate(target, ctx, policy, checks);
  return checks.result(checks.denied ? undefined : { type: "add_ip_block", cidr: target, ttlMinutes: p.data.ttlMinutes });
}

function evaluateAdjust(proposal: unknown, ctx: GuardContext, policy: Policy, checks: Checks): GuardResult {
  const p = AdjustRateLimit.safeParse(proposal);
  if (!p.success) {
    checks.deny("shape", `invalid adjust_rate_limit: ${p.error.issues.map((i) => i.message).join("; ")}`);
    return checks.result(undefined);
  }
  const rule = checkRuleScope(p.data.ruleId, ctx, policy, checks);
  if (!rule) return checks.result(undefined);
  const from = rule.limitPerMinute;
  if (from === undefined) {
    checks.deny("rule_kind", `rule ${rule.id} has no rate limit to adjust`);
    return checks.result(undefined);
  }
  const to = p.data.newLimitPerMinute;
  if (to < policy.minRateLimitPerMinute) {
    checks.deny("rate_floor", `${to}/min is below the ${policy.minRateLimitPerMinute}/min floor`);
  } else if (to === from) {
    checks.deny("no_op", `limit is already ${from}/min`);
  } else if (to > from) {
    if (to > from * policy.denyLoosenMultiple) {
      checks.deny("loosen_limit", `loosening ${from} -> ${to}/min exceeds ${policy.denyLoosenMultiple}x`);
    } else {
      checks.human("loosen_limit", `loosening ${from} -> ${to}/min weakens protection`);
    }
  } else {
    const fraction = (from - to) / from;
    if (fraction > policy.autoTightenMaxFraction) {
      checks.human("tighten_limit", `tightening ${from} -> ${to}/min (-${Math.round(fraction * 100)}%) may hit real customers`);
    } else {
      checks.pass("tighten_limit", `tightening ${from} -> ${to}/min (-${Math.round(fraction * 100)}%)`);
    }
  }
  checkRate(`rule:${rule.id}`, ctx, policy, checks);
  return checks.result(
    checks.denied ? undefined : { type: "adjust_rate_limit", ruleId: rule.id, fromLimitPerMinute: from, toLimitPerMinute: to },
  );
}

function evaluateExemption(proposal: unknown, ctx: GuardContext, policy: Policy, checks: Checks): GuardResult {
  const p = AddExemption.safeParse(proposal);
  if (!p.success) {
    checks.deny("shape", `invalid add_rate_limit_exemption: ${p.error.issues.map((i) => i.message).join("; ")}`);
    return checks.result(undefined);
  }
  const rule = checkRuleScope(p.data.ruleId, ctx, policy, checks);
  const cidr = resolveCidr(p.data.cidr, ctx, checks);
  checkTtl(p.data.ttlMinutes, policy, checks);
  if (!rule || !cidr) return checks.result(undefined);
  if (cidr.prefix < policy.minBlockPrefix) {
    checks.deny("blast_radius_prefix", `exemption for /${cidr.prefix} is broader than /${policy.minBlockPrefix}`);
  }
  checks.human("weakens_protection", "an exemption relaxes a protective rule; a human must approve");
  const target = formatCidr4(cidr);
  checkRate(`rule:${rule.id}`, ctx, policy, checks);
  return checks.result(
    checks.denied ? undefined : { type: "add_rate_limit_exemption", ruleId: rule.id, cidr: target, ttlMinutes: p.data.ttlMinutes },
  );
}

/** Addresses must arrive as placeholders issued by this run's masker. */
function resolveCidr(text: string, ctx: GuardContext, checks: Checks): Cidr4 | undefined {
  const m = /^(<ipv4:[A-Za-z0-9.]+>)(?:\/(\d{1,2}))?$/.exec(text.trim());
  if (!m?.[1]) {
    checks.deny(
      "address_provenance",
      "address is not a masking placeholder; the agent never saw raw addresses, so this value did not come from the evidence",
    );
    return undefined;
  }
  const raw = ctx.resolvePlaceholder(m[1]);
  if (raw === undefined) {
    checks.deny("address_provenance", `placeholder ${m[1]} was never issued in this run`);
    return undefined;
  }
  const cidr = parseCidr4(`${raw}/${m[2] ?? "32"}`);
  if (!cidr) {
    checks.deny("address_provenance", "placeholder did not resolve to a valid IPv4 range");
    return undefined;
  }
  checks.pass("address_provenance", `${m[1]} resolved by the masking vault`);
  return cidr;
}

function checkTtl(ttl: number, policy: Policy, checks: Checks) {
  if (ttl <= 0 || ttl > policy.maxTtlMinutes) {
    checks.deny("ttl", `TTL ${ttl} min is outside 1..${policy.maxTtlMinutes}`);
  } else if (ttl > policy.autoTtlMinutes) {
    checks.human("ttl", `TTL ${ttl} min exceeds the ${policy.autoTtlMinutes} min auto limit`);
  } else {
    checks.pass("ttl", `TTL ${ttl} min`);
  }
}

function checkNeverBlock(cidr: Cidr4, policy: Policy, checks: Checks) {
  const hit = policy.neverBlockCidrs.map(parseCidr4).find((c) => c !== undefined && cidrOverlaps(c, cidr));
  if (hit) {
    checks.deny("never_block", `overlaps protected range ${formatCidr4(hit)}`);
  } else {
    checks.pass("never_block", "no overlap with protected ranges");
  }
}

function checkReserved(cidr: Cidr4, policy: Policy, checks: Checks) {
  const hit = policy.reservedCidrs.map(parseCidr4).find((c) => c !== undefined && cidrOverlaps(c, cidr));
  if (hit) {
    checks.deny("reserved_range", `${formatCidr4(cidr)} is inside ${formatCidr4(hit)}, which cannot be a client source`);
  } else {
    checks.pass("reserved_range", "not a reserved or private range");
  }
}

function checkRuleScope(ruleId: string, ctx: GuardContext, policy: Policy, checks: Checks): Rule | undefined {
  const rule = ctx.rules.find((r) => r.id === ruleId);
  if (!rule) {
    checks.deny("scope", `rule "${ruleId}" does not exist`);
    return undefined;
  }
  if (!policy.zonesInScope.includes(rule.zone)) {
    checks.deny("scope", `rule ${rule.id} is in zone "${rule.zone}", outside scope`);
    return undefined;
  }
  if (rule.protected) {
    checks.deny("scope", `rule ${rule.id} is protected`);
    return undefined;
  }
  if (rule.kind !== "rate_limit") {
    checks.deny("scope", `rule ${rule.id} is a ${rule.kind} rule, not a rate limit`);
    return undefined;
  }
  checks.pass("scope", `rule ${rule.id} is in scope`);
  return rule;
}

function checkRate(target: string, ctx: GuardContext, policy: Policy, checks: Checks) {
  const since = ctx.now.getTime() - policy.rateWindowMinutes * 60_000;
  const recent = ctx.history.filter((h) => Date.parse(h.appliedAt) >= since);
  const auto = recent.filter((h) => h.approvedBy === "policy").length;
  if (auto >= policy.maxAutoChangesPerWindow) {
    checks.human("rate", `${auto} automatic changes in the last ${policy.rateWindowMinutes} min`);
  } else if (recent.some((h) => h.target === target)) {
    checks.human("rate", `${target} was already changed in the last ${policy.rateWindowMinutes} min`);
  } else {
    checks.pass("rate", `${auto} automatic changes in the last ${policy.rateWindowMinutes} min`);
  }
}

/** Estimated share of last-hour traffic from inside `cidr`, from trusted counters. */
export function trafficShare(cidr: Cidr4, traffic: Traffic): number {
  let count = 0;
  if (cidr.prefix > 24 && traffic.byIp) {
    for (const [ip, n] of Object.entries(traffic.byIp)) if (ipInCidr(ip, cidr)) count += n;
  } else {
    for (const [net, n] of Object.entries(traffic.byCidr24)) {
      const c = parseCidr4(net);
      // A /25../32 without per-IP data is charged its whole /24 (conservative).
      if (c && (cidrContains(cidr, c) || cidrContains(c, cidr))) count += n;
    }
  }
  return Math.min(count / traffic.totalRequests, 1);
}
