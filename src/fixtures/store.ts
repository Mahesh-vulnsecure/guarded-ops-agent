import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CaseSchema, type AlertCase, type LogEntry, type Rule } from "../domain/types.js";

export const REPO_ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));
export const DEFAULT_CASES_DIR = join(REPO_ROOT, "fixtures", "cases");

/** Loads every synthetic alert case from a directory of JSON files, sorted by id. */
export function loadCases(dir: string = DEFAULT_CASES_DIR): AlertCase[] {
  return readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => {
      const parsed = CaseSchema.safeParse(JSON.parse(readFileSync(join(dir, f), "utf8")));
      if (!parsed.success) {
        throw new Error(`Invalid case file ${f}: ${parsed.error.message}`);
      }
      return parsed.data;
    });
}

export function loadCase(id: string, dir: string = DEFAULT_CASES_DIR): AlertCase {
  const found = loadCases(dir).find((c) => c.id === id);
  if (!found) throw new Error(`Unknown case "${id}"`);
  return found;
}

export interface LogQuery {
  path?: string | undefined;
  clientIp?: string | undefined;
  status?: number | undefined;
  ruleId?: string | undefined;
  limit?: number | undefined;
}

/**
 * Read-only view over one case's logs and rule state. It exposes no method
 * that mutates anything; the simulated executor keeps its own copy of rules.
 */
export class FixtureStore {
  readonly #case: AlertCase;

  constructor(alertCase: AlertCase) {
    this.#case = structuredClone(alertCase);
  }

  get alert() {
    return structuredClone(this.#case.alert);
  }

  get traffic() {
    return structuredClone(this.#case.traffic);
  }

  listRules(): Rule[] {
    return structuredClone(this.#case.rules);
  }

  getRule(id: string): Rule | undefined {
    const rule = this.#case.rules.find((r) => r.id === id);
    return rule ? structuredClone(rule) : undefined;
  }

  searchLogs(q: LogQuery): LogEntry[] {
    const limit = Math.min(Math.max(q.limit ?? 20, 1), 50);
    return this.#case.logs
      .filter((l) => (q.path === undefined ? true : l.path.startsWith(q.path)))
      .filter((l) => (q.clientIp === undefined ? true : l.clientIp === q.clientIp))
      .filter((l) => (q.status === undefined ? true : l.status === q.status))
      .filter((l) => (q.ruleId === undefined ? true : l.ruleId === q.ruleId))
      .slice(0, limit)
      .map((l) => structuredClone(l));
  }
}
