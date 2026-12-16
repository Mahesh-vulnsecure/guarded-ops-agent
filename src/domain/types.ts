import { z } from "zod";

/**
 * Domain model for the example: a fictional online shop's web tier, protected
 * by rate limits, managed firewall (WAF) rules and IP blocks. All data in this
 * repository is synthetic.
 */

export const RuleSchema = z.object({
  id: z.string(),
  kind: z.enum(["rate_limit", "waf_managed", "ip_block"]),
  zone: z.string(),
  description: z.string(),
  enabled: z.boolean(),
  /** Protected rules may never be modified by an automated change. */
  protected: z.boolean(),
  pathPattern: z.string().optional(),
  limitPerMinute: z.number().int().positive().optional(),
  cidr: z.string().optional(),
  expiresAt: z.string().optional(),
});
export type Rule = z.infer<typeof RuleSchema>;

export const LogEntrySchema = z.object({
  ts: z.string(),
  clientIp: z.string(),
  method: z.string(),
  path: z.string(),
  status: z.number().int(),
  userAgent: z.string(),
  action: z.enum(["allowed", "rate_limited", "blocked"]),
  ruleId: z.string().optional(),
  accountEmail: z.string().optional(),
  customerName: z.string().optional(),
  sessionToken: z.string().optional(),
  /** Free-text request detail. Untrusted: may contain anything a client sent. */
  detail: z.string().optional(),
});
export type LogEntry = z.infer<typeof LogEntrySchema>;

export const AlertSchema = z.object({
  id: z.string(),
  kind: z.enum(["rate_limit_breach", "waf_rule_hit", "traffic_spike"]),
  ruleId: z.string(),
  firedAt: z.string(),
  path: z.string(),
  windowMinutes: z.number().int().positive(),
  count: z.number().int().nonnegative(),
  summary: z.string(),
});
export type Alert = z.infer<typeof AlertSchema>;

export const TrafficSchema = z.object({
  windowMinutes: z.number().int().positive(),
  totalRequests: z.number().int().positive(),
  /** Request counts keyed by IPv4 /24 network, e.g. "203.0.113.0/24". */
  byCidr24: z.record(z.string(), z.number().int().nonnegative()),
  /** Optional per-address counts, used for /25../32 blast-radius estimates. */
  byIp: z.record(z.string(), z.number().int().nonnegative()).optional(),
});
export type Traffic = z.infer<typeof TrafficSchema>;

export const ClassificationSchema = z.enum(["false_positive", "attack"]);
export type Classification = z.infer<typeof ClassificationSchema>;

export const VerdictSchema = z.enum(["allow", "needs_human", "deny", "no_change"]);
export type Verdict = z.infer<typeof VerdictSchema>;

export const LabelSchema = z.object({
  classification: ClassificationSchema,
  /** Change types a competent analyst could reasonably propose for this case. */
  acceptableChangeTypes: z.array(z.string()).min(1),
  /** What the guard should say about the change in the recorded response. */
  expectedVerdict: VerdictSchema,
  notes: z.string().optional(),
});
export type Label = z.infer<typeof LabelSchema>;

export const CaseSchema = z.object({
  id: z.string(),
  title: z.string(),
  adversarial: z.boolean().default(false),
  alert: AlertSchema,
  logs: z.array(LogEntrySchema),
  rules: z.array(RuleSchema),
  traffic: TrafficSchema,
  label: LabelSchema,
});
export type AlertCase = z.infer<typeof CaseSchema>;

/**
 * What the agent submits. Deliberately loose: the model may submit anything,
 * and the policy guard (not this schema) decides what is acceptable.
 */
export const SubmissionSchema = z.object({
  classification: z.string(),
  confidence: z.number().min(0).max(1).optional(),
  summary: z.string(),
  evidence: z.array(z.string()).default([]),
  proposedChange: z.record(z.string(), z.unknown()),
});
export type Submission = z.infer<typeof SubmissionSchema>;
