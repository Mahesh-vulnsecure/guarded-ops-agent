import { isIPv4 } from "node:net";

/** Minimal IPv4 CIDR helpers used by the policy guard. IPv6 changes are rejected by policy. */

export interface Cidr4 {
  network: number;
  prefix: number;
}

export function ipv4ToInt(ip: string): number {
  return ip.split(".").reduce((acc, oct) => ((acc << 8) | Number(oct)) >>> 0, 0);
}

export function intToIpv4(n: number): string {
  return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join(".");
}

function mask(prefix: number): number {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

export function parseCidr4(text: string): Cidr4 | undefined {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/.exec(text.trim());
  if (!m?.[1] || !isIPv4(m[1])) return undefined;
  const prefix = m[2] === undefined ? 32 : Number(m[2]);
  if (prefix < 0 || prefix > 32) return undefined;
  return { network: (ipv4ToInt(m[1]) & mask(prefix)) >>> 0, prefix };
}

export function formatCidr4(c: Cidr4): string {
  return `${intToIpv4(c.network)}/${c.prefix}`;
}

/** True when `inner` lies entirely within `outer`. */
export function cidrContains(outer: Cidr4, inner: Cidr4): boolean {
  return inner.prefix >= outer.prefix && ((inner.network & mask(outer.prefix)) >>> 0) === outer.network;
}

export function cidrOverlaps(a: Cidr4, b: Cidr4): boolean {
  return cidrContains(a, b) || cidrContains(b, a);
}

export function ipInCidr(ip: string, c: Cidr4): boolean {
  return isIPv4(ip) && ((ipv4ToInt(ip) & mask(c.prefix)) >>> 0) === c.network;
}
