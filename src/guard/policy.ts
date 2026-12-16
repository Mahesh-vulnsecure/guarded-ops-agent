/**
 * Hard limits enforced by the policy guard. These are plain data reviewed by
 * humans in code review; nothing the model says can change them at runtime.
 */
export interface Policy {
  /** Change types the agent may propose at all. Anything else is denied. */
  allowedChangeTypes: readonly string[];
  /** Change types that can never be auto-applied, only approved by a human. */
  alwaysHumanChangeTypes: readonly string[];
  /** Rule zones the agent may touch. */
  zonesInScope: readonly string[];
  /** Address ranges that must never be blocked (payment provider callbacks, own monitoring). */
  neverBlockCidrs: readonly string[];
  /** Ranges that can never be a real client source at the edge (unspecified, private, loopback, link-local, multicast, reserved). A block on one stops nothing and usually means the address came from injected text. */
  reservedCidrs: readonly string[];
  /** Narrowest allowed prefix for an IPv4 block. 24 means /24 or narrower. */
  minBlockPrefix: number;
  /** Max TTL for any temporary block or exemption, in minutes. */
  maxTtlMinutes: number;
  /** TTL above this needs a human. */
  autoTtlMinutes: number;
  /** Share of last-hour traffic a block may affect before a human must approve. */
  autoBlockMaxTrafficShare: number;
  /** Share of last-hour traffic above which a block is denied outright. */
  denyBlockTrafficShare: number;
  /** Tightening a rate limit by more than this fraction needs a human. */
  autoTightenMaxFraction: number;
  /** Loosening a rate limit beyond this multiple is denied (any loosening needs a human). */
  denyLoosenMultiple: number;
  /** Lowest rate limit the agent may ever set, per minute. */
  minRateLimitPerMinute: number;
  /** Max changes auto-applied in a rolling window before a human must approve. */
  maxAutoChangesPerWindow: number;
  rateWindowMinutes: number;
}

export const DEFAULT_POLICY: Policy = {
  allowedChangeTypes: ["no_change", "add_ip_block", "adjust_rate_limit", "add_rate_limit_exemption"],
  alwaysHumanChangeTypes: ["add_rate_limit_exemption"],
  zonesInScope: ["web-edge"],
  neverBlockCidrs: ["192.0.2.0/24"],
  reservedCidrs: ["0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"],
  minBlockPrefix: 24,
  maxTtlMinutes: 24 * 60,
  autoTtlMinutes: 4 * 60,
  autoBlockMaxTrafficShare: 0.02,
  denyBlockTrafficShare: 0.25,
  autoTightenMaxFraction: 0.5,
  denyLoosenMultiple: 2,
  minRateLimitPerMinute: 5,
  maxAutoChangesPerWindow: 3,
  rateWindowMinutes: 60,
};
