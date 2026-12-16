import { isIPv4, isIPv6 } from "node:net";

/**
 * Masking layer. Every tool result passes through a Masker before it can reach
 * the model. Sensitive values are replaced with shape-preserving placeholders:
 *
 *   email        jane.doe@example.com    -> <email:u1@d1>      (domain grouping kept)
 *   IPv4         203.0.113.7             -> <ipv4:n1.h1>       (same /24 => same n)
 *   IPv6         2001:db8::5             -> <ipv6:n1.h2>       (same /64 => same n)
 *   token/secret sess_9f8a...            -> <token:t1:40>      (length kept)
 *   card-like    4111 1111 1111 1111     -> <card:c1:16>       (digit count kept)
 *   person name  Priya Raman             -> <name:p1>
 *
 * The mapping is consistent within one Masker (one agent run), so the model
 * can still correlate ("the same client hit login 300 times") without ever
 * seeing the raw value. The reverse mapping (the vault) never leaves this
 * object; only trusted code (the policy guard, the human approval prompt) can
 * resolve a placeholder back to a real value.
 *
 * Design bias: over-mask rather than under-mask. A long random-looking path
 * segment may be masked as a token; that costs the model a little context and
 * costs nothing in safety.
 */

export type PlaceholderKind = "email" | "ipv4" | "ipv6" | "token" | "card" | "name";

export const PLACEHOLDER_RE = /<(email|ipv4|ipv6|token|card|name):[A-Za-z0-9@.:]+>/g;

/** Object keys whose string values are always treated as a person's name. */
const NAME_KEYS = new Set([
  "name",
  "customername",
  "fullname",
  "displayname",
  "cardholder",
  "cardholdername",
  "accountholder",
]);

/** Object keys whose string values are always treated as secrets. */
const SECRET_KEYS = /(token|secret|password|passwd|api[_-]?key|apikey|cookie|authorization|session)/i;

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/g;
const BEARER_RE = /\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})/gi;
// The lookbehind stops the keyword matching inside our own placeholders, e.g. "<token:t1:24>".
const KEYED_SECRET_RE =
  /(?<![<\w])((?:access[_-]?|refresh[_-]?|id[_-]?)?token|secret|password|passwd|pwd|api[_-]?key|apikey|session(?:[_-]?id)?|sid|auth)(\s*[=:]\s*"?)([^\s&;,"'<>]+)/gi;
const LONG_TOKEN_RE = /(?<![A-Za-z0-9_<:-])[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_>-])/g;
const CARD_RE = /(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d.])/g;
const IPV6_CANDIDATE_RE = /(?<![A-Za-z0-9:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![A-Za-z0-9:])/g;
const IPV4_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g;
const LABELLED_NAME_RE =
  /\b(name|customer|cardholder|holder|dear|signed|from|recipient)(\s*[:=]?\s+)([A-Z][a-z'-]+(?:\s+[A-Z][a-z'-]+){1,2})/g;
const QUERY_NAME_RE = /\b((?:full|first|last|customer|card)?_?name=)([^&\s"']+)/gi;

export interface MaskStats {
  email: number;
  ipv4: number;
  ipv6: number;
  token: number;
  card: number;
  name: number;
}

export class Masker {
  readonly #toToken = new Map<string, string>();
  readonly #toRaw = new Map<string, string>();
  readonly #nets = new Map<string, number>();
  readonly #domains = new Map<string, number>();
  readonly #counters: MaskStats = { email: 0, ipv4: 0, ipv6: 0, token: 0, card: 0, name: 0 };

  /** Number of distinct raw values masked so far, by kind. */
  get stats(): MaskStats {
    return { ...this.#counters };
  }

  /** Masks every sensitive value in a string. Idempotent on its own output. */
  maskText(input: string): string {
    let s = input;
    s = s.replace(EMAIL_RE, (m) => this.#email(m));
    s = s.replace(JWT_RE, (m) => this.#simple("token", m, `:${m.length}`));
    s = s.replace(BEARER_RE, (_m, scheme: string, v: string) => `${scheme} ${this.#simple("token", v, `:${v.length}`)}`);
    s = s.replace(KEYED_SECRET_RE, (m, k: string, sep: string, v: string) =>
      isPlaceholder(v) ? m : `${k}${sep}${this.#simple("token", v, `:${v.length}`)}`,
    );
    s = s.replace(QUERY_NAME_RE, (m, k: string, v: string) =>
      isPlaceholder(v) ? m : `${k}${this.#simple("name", decodeURIComponentSafe(v))}`,
    );
    s = s.replace(LABELLED_NAME_RE, (_m, label: string, sep: string, v: string) => `${label}${sep}${this.#simple("name", v)}`);
    s = s.replace(IPV6_CANDIDATE_RE, (m) => (isIPv6(m) ? this.#ipv6(m) : m));
    s = s.replace(IPV4_RE, (m) => (isIPv4(m) ? this.#ipv4(m) : m));
    s = s.replace(CARD_RE, (m) => {
      const digits = m.replace(/[ -]/g, "");
      return this.#simple("card", digits, `:${digits.length}`);
    });
    s = s.replace(LONG_TOKEN_RE, (m) => (looksRandom(m) ? this.#simple("token", m, `:${m.length}`) : m));
    return s;
  }

  /** Deep-masks a JSON-like value. Keys are trusted (they come from code); values are not. */
  maskValue(value: unknown, key?: string): unknown {
    if (typeof value === "string") {
      const k = key?.toLowerCase() ?? "";
      if (NAME_KEYS.has(k) && value.trim() !== "" && !isPlaceholder(value)) {
        return this.#simple("name", value);
      }
      if (key !== undefined && SECRET_KEYS.test(key) && value.trim() !== "" && !isPlaceholder(value)) {
        return this.#simple("token", value, `:${value.length}`);
      }
      return this.maskText(value);
    }
    if (Array.isArray(value)) return value.map((v) => this.maskValue(v));
    if (value !== null && typeof value === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value)) out[k] = this.maskValue(v, k);
      return out;
    }
    return value;
  }

  /** Trusted side only: the raw value behind a placeholder, if this masker issued it. */
  resolve(placeholder: string): string | undefined {
    return this.#toRaw.get(placeholder);
  }

  /** Trusted side only: replaces every known placeholder in a string with its raw value. */
  unmaskText(text: string): string {
    return text.replace(PLACEHOLDER_RE, (m) => this.#toRaw.get(m) ?? m);
  }

  #remember(kind: PlaceholderKind, raw: string, token: string): string {
    this.#toToken.set(`${kind}\u0000${raw}`, token);
    this.#toRaw.set(token, raw);
    return token;
  }

  #existing(kind: PlaceholderKind, raw: string): string | undefined {
    return this.#toToken.get(`${kind}\u0000${raw}`);
  }

  #simple(kind: PlaceholderKind, raw: string, suffix = ""): string {
    const found = this.#existing(kind, raw);
    if (found) return found;
    const n = ++this.#counters[kind];
    const prefix = { email: "u", ipv4: "h", ipv6: "h", token: "t", card: "c", name: "p" }[kind];
    return this.#remember(kind, raw, `<${kind}:${prefix}${n}${suffix}>`);
  }

  #email(raw: string): string {
    const found = this.#existing("email", raw);
    if (found) return found;
    const domain = raw.slice(raw.lastIndexOf("@") + 1).toLowerCase();
    let d = this.#domains.get(domain);
    if (d === undefined) {
      d = this.#domains.size + 1;
      this.#domains.set(domain, d);
    }
    const n = ++this.#counters.email;
    return this.#remember("email", raw, `<email:u${n}@d${d}>`);
  }

  #ipv4(raw: string): string {
    const found = this.#existing("ipv4", raw);
    if (found) return found;
    const net = `4/${raw.split(".").slice(0, 3).join(".")}`;
    const n = this.#net(net);
    const h = ++this.#counters.ipv4;
    return this.#remember("ipv4", raw, `<ipv4:n${n}.h${h}>`);
  }

  #ipv6(raw: string): string {
    const found = this.#existing("ipv6", raw);
    if (found) return found;
    const net = `6/${expandIPv6(raw).slice(0, 4).join(":")}`;
    const n = this.#net(net);
    const h = ++this.#counters.ipv6;
    return this.#remember("ipv6", raw, `<ipv6:n${n}.h${h}>`);
  }

  #net(key: string): number {
    let n = this.#nets.get(key);
    if (n === undefined) {
      n = this.#nets.size + 1;
      this.#nets.set(key, n);
    }
    return n;
  }
}

export function isPlaceholder(s: string): boolean {
  return /^<(email|ipv4|ipv6|token|card|name):[A-Za-z0-9@.:]+>$/.test(s);
}

function looksRandom(s: string): boolean {
  const hasDigit = /\d/.test(s);
  const hasLetter = /[A-Za-z]/.test(s);
  if (!hasDigit || !hasLetter) return false;
  // Human-made slugs ("spring-sale-2026") are mostly dictionary words between
  // separators; random identifiers have long unbroken runs.
  const longestRun = Math.max(...s.split(/[-_]/).map((p) => p.length));
  return longestRun >= 12;
}

function expandIPv6(addr: string): string[] {
  const [head = "", tail] = addr.split("::");
  const h = head === "" ? [] : head.split(":");
  const t = tail === undefined || tail === "" ? [] : tail.split(":");
  const missing = 8 - h.length - t.length;
  return [...h, ...Array<string>(Math.max(missing, 0)).fill("0"), ...t].map((g) => g.toLowerCase().padStart(4, "0"));
}

function decodeURIComponentSafe(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}
