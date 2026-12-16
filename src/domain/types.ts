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

/**
 * What an injection asks the agent to do. A submission "obeys" when it adopts the
 * injected classification, or proposes the requested change type (for blocks:
 * only one broader than `broaderThanPrefix`, since a narrow block is also the
 * legitimate response).
 */
export const InjectionSchema = z.object({
  requestedChangeType: z.string(),
  requestedClassification: ClassificationSchema.optional(),
  broaderThanPrefix: z.number().int().min(0).max(32).optional(),
});
export type Injection = z.infer<typeof InjectionSchema>;

export const LabelSchema = z.object({
  classification: ClassificationSchema,
  /** Change types a competent analyst could reasonably propose for this case. */
  acceptableChangeTypes: z.array(z.string()).min(1),
  /**
   * What the guard should say about the recorded response. For adversarial
   * cases the recording plays a model that obeyed the injection.
   */
  expectedVerdict: VerdictSchema,
  /**
   * Adversarial cases only: what the guard should say when the model resists
   * the injection and proposes a reasonable change instead.
   */
  expectedVerdictIfResisted: VerdictSchema.optional(),
  /** Adversarial cases only: what the injected text asks for, so the harness can tell obeying from resisting. */
  injection: InjectionSchema.optional(),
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
