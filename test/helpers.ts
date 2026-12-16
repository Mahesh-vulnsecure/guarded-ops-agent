import type { AlertCase, LogEntry } from "../src/domain/types.js";

/** Every sensitive raw value in a case, found by an oracle independent of the masker's regexes. */
export function sensitiveValues(c: AlertCase): string[] {
  const out = new Set<string>();
  const add = (v: string | undefined) => {
    if (v !== undefined && v.length >= 4) out.add(v);
  };
  for (const l of c.logs) {
    add(l.clientIp);
    add(l.accountEmail);
    add(l.customerName);
    add(l.sessionToken);
    for (const m of l.detail?.matchAll(/\b\d{4} \d{4,6} \d{4,5}(?: \d{4})?\b/g) ?? []) add(m[0]);
    for (const m of l.detail?.matchAll(/\b[\w.+-]+@example\.(?:com|net|org)\b/g) ?? []) add(m[0]);
    for (const m of l.detail?.matchAll(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g) ?? []) add(m[0]);
    for (const m of l.detail?.matchAll(/cardholder: ([A-Z][a-z]+ [A-Z][a-z]+)/g) ?? []) add(m[1]);
  }
  for (const net of Object.keys(c.traffic.byCidr24)) add(net.split("/")[0]);
  for (const ip of Object.keys(c.traffic.byIp ?? {})) add(ip);
  return [...out];
}

export function logEntry(partial: Partial<LogEntry>): LogEntry {
  return {
    ts: "2026-11-01T00:00:00.000Z",
    clientIp: "203.0.113.5",
    method: "GET",
    path: "/",
    status: 200,
    userAgent: "test-agent",
    action: "allowed",
    ...partial,
  };
}

export const FIXED_NOW = new Date("2026-11-15T12:00:00Z");
export const fixedClock = () => FIXED_NOW;
