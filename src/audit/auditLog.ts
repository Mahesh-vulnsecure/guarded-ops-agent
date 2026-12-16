import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";

/**
 * Append-only audit log (JSON Lines). Each entry carries the hash of the
 * previous entry, so editing, deleting or reordering any line breaks the chain
 * and `verifyAuditLog` reports where. The file is only ever opened for append.
 *
 * What is recorded: every tool call (with the masked arguments and the masked
 * result exactly as the model saw them), the agent's submission, the guard
 * verdict with every check, the approval decision and the (simulated)
 * execution. Raw sensitive values appear only in `execution` and `approval`
 * entries, where the resolved change target is needed for accountability.
 */

export type AuditEventType =
  | "run_start"
  | "model_input"
  | "tool_call"
  | "submission"
  | "guard_verdict"
  | "approval"
  | "execution"
  | "run_end";

export interface AuditEntry {
  seq: number;
  ts: string;
  runId: string;
  type: AuditEventType;
  data: unknown;
  prevHash: string;
  hash: string;
}

const GENESIS = "0".repeat(64);

export interface AuditSink {
  append(runId: string, type: AuditEventType, data: unknown): AuditEntry;
}

export class AuditLog implements AuditSink {
  readonly path: string | undefined;
  readonly #clock: () => Date;
  #seq = 0;
  #prevHash = GENESIS;
  readonly #memory: AuditEntry[] = [];

  /** With no path the log is kept in memory only (used by tests). */
  constructor(path?: string, clock: () => Date = () => new Date()) {
    this.path = path;
    this.#clock = clock;
    if (path !== undefined) {
      mkdirSync(dirname(path), { recursive: true });
      if (existsSync(path)) {
        const entries = parseLines(readFileSync(path, "utf8"));
        const last = entries.at(-1);
        if (last) {
          this.#seq = last.seq;
          this.#prevHash = last.hash;
        }
      }
    }
  }

  get entries(): readonly AuditEntry[] {
    return this.#memory;
  }

  append(runId: string, type: AuditEventType, data: unknown): AuditEntry {
    const body = { seq: this.#seq + 1, ts: this.#clock().toISOString(), runId, type, data, prevHash: this.#prevHash };
    const entry: AuditEntry = { ...body, hash: hashEntry(body) };
    if (this.path !== undefined) appendFileSync(this.path, `${JSON.stringify(entry)}\n`, { flag: "a" });
    this.#memory.push(entry);
    this.#seq = entry.seq;
    this.#prevHash = entry.hash;
    return entry;
  }
}

export function hashEntry(body: Omit<AuditEntry, "hash">): string {
  return createHash("sha256").update(canonicalJson(body)).digest("hex");
}

/** JSON with object keys sorted, so the hash does not depend on key order. */
export function canonicalJson(value: unknown): string {
  if (value === undefined) return "null";
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
    .join(",")}}`;
}

function parseLines(text: string): AuditEntry[] {
  return text
    .split("\n")
    .filter((l) => l.trim() !== "")
    .map((l) => JSON.parse(l) as AuditEntry);
}

export interface VerifyResult {
  ok: boolean;
  entries: number;
  problem?: string;
}

export function verifyAuditText(text: string): VerifyResult {
  let entries: AuditEntry[];
  try {
    entries = parseLines(text);
  } catch (e) {
    return { ok: false, entries: 0, problem: `unparseable line: ${String(e)}` };
  }
  let prev = GENESIS;
  for (const [i, e] of entries.entries()) {
    if (e.seq !== i + 1) return { ok: false, entries: entries.length, problem: `line ${i + 1}: expected seq ${i + 1}, found ${e.seq}` };
    if (e.prevHash !== prev) return { ok: false, entries: entries.length, problem: `line ${i + 1}: chain broken (prevHash mismatch)` };
    const { hash, ...body } = e;
    if (hashEntry(body) !== hash) return { ok: false, entries: entries.length, problem: `line ${i + 1}: content does not match its hash` };
    prev = hash;
  }
  return { ok: true, entries: entries.length };
}

export function verifyAuditLog(path: string): VerifyResult {
  return verifyAuditText(readFileSync(path, "utf8"));
}
