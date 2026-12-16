import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { isPlaceholder, Masker } from "../src/masking/masker.js";

const octet = fc.integer({ min: 0, max: 255 });
const ipv4 = fc.tuple(octet, octet, octet, octet).map((o) => o.join("."));
const word = fc.stringMatching(/^[a-z]{3,10}$/);
const email = fc
  .tuple(fc.stringMatching(/^[a-z][a-z0-9._-]{1,15}[a-z0-9]$/), fc.stringMatching(/^[a-z][a-z0-9-]{1,10}[a-z0-9]$/), fc.constantFrom("com", "net", "org", "io", "co.uk"))
  .map(([l, d, t]) => `${l}@${d}.${t}`);
const token = fc
  .stringMatching(/^[A-Za-z0-9]{24,48}$/)
  .filter((s) => /\d/.test(s) && /[A-Za-z]/.test(s));
const cardDigits = fc.stringMatching(/^[1-9]\d{12,18}$/);
const card = fc.oneof(
  cardDigits,
  fc.stringMatching(/^[1-9]\d{3}$/).chain((a) => fc.tuple(fc.constant(a), fc.stringMatching(/^\d{4}$/), fc.stringMatching(/^\d{4}$/), fc.stringMatching(/^\d{4}$/)).map((g) => g.join(" "))),
  fc.stringMatching(/^[1-9]\d{3}-\d{4}-\d{4}-\d{4}$/),
);
const capWord = fc.stringMatching(/^[A-Z][a-z]{2,9}$/);
const fullName = fc.tuple(capWord, capWord).map(([a, b]) => `${a} ${b}`);
/** Surrounding log text: letters, spaces and punctuation, no digits (which could join a number). */
const filler = fc.array(word, { maxLength: 6 }).map((ws) => ws.join(" "));

describe("Masker: examples", () => {
  it("masks each kind with a shape-preserving placeholder", () => {
    const m = new Masker();
    const out = m.maskText(
      "login for jane.doe@example.com from 203.0.113.7 token=abc123SECRET card 4111 1111 1111 1111 customer: Priya Raman ip 2001:db8::5",
    );
    expect(out).toBe(
      // IPv6 is matched before IPv4, so the IPv6 network takes the first network id.
      "login for <email:u1@d1> from <ipv4:n2.h1> token=<token:t1:12> card <card:c1:16> customer: <name:p1> ip <ipv6:n1.h1>",
    );
  });

  it("keeps /24 grouping: same network, same n", () => {
    const m = new Masker();
    expect(m.maskText("203.0.113.7 203.0.113.9 198.51.100.1")).toBe("<ipv4:n1.h1> <ipv4:n1.h2> <ipv4:n2.h3>");
  });

  it("is consistent within a run and resolvable only through the vault", () => {
    const m = new Masker();
    const a = m.maskText("from 203.0.113.7");
    const b = m.maskText("again 203.0.113.7");
    expect(a.split(" ")[1]).toBe(b.split(" ")[1]);
    expect(m.resolve("<ipv4:n1.h1>")).toBe("203.0.113.7");
    expect(new Masker().resolve("<ipv4:n1.h1>")).toBeUndefined();
  });

  it("masks by key for names and secrets inside objects", () => {
    const m = new Masker();
    const out = m.maskValue({ customerName: "Li Na", sessionToken: "short", path: "/basket" });
    expect(out).toEqual({ customerName: "<name:p1>", sessionToken: "<token:t1:5>", path: "/basket" });
  });

  it("masks JWTs, bearer tokens and query-string names", () => {
    const m = new Masker();
    const out = m.maskText(
      "Authorization: Bearer abcDEF123456789 jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U /checkout?first_name=Mei+Tanaka",
    );
    expect(out).not.toMatch(/abcDEF|eyJhbG|Mei|Tanaka/);
  });

  it("leaves ordinary operational text alone", () => {
    const m = new Masker();
    const text = "GET /api/products?page=2 200 rl-login 20/min at 2026-11-03T02:10:00.000Z took 12:30";
    expect(m.maskText(text)).toBe(text);
  });
});

describe("Masker: properties", () => {
  const sensitive = fc.oneof(
    ipv4.map((v) => ({ kind: "ipv4", v, text: v })),
    email.map((v) => ({ kind: "email", v, text: v })),
    token.map((v) => ({ kind: "token", v, text: v })),
    card.map((v) => ({ kind: "card", v, text: v })),
    fullName.map((v) => ({ kind: "name", v, text: `customer: ${v}` })),
  );

  it("never lets a raw value through, wherever it sits in the text", () => {
    fc.assert(
      fc.property(fc.array(fc.tuple(filler, sensitive, filler), { minLength: 1, maxLength: 6 }), (parts) => {
        const m = new Masker();
        const text = parts.map(([a, s, b]) => `${a} ${s.text} ${b}`).join(" | ");
        const out = m.maskText(text);
        for (const [, s] of parts) expect(out).not.toContain(s.v);
      }),
      { numRuns: 500 },
    );
  });

  it("never lets a raw value through inside nested objects", () => {
    fc.assert(
      fc.property(fc.array(sensitive, { minLength: 1, maxLength: 5 }), filler, (vals, f) => {
        const m = new Masker();
        const obj = { logs: vals.map((s) => ({ detail: `${f} ${s.text} ${f}`, nested: [{ note: s.text }] })) };
        const out = JSON.stringify(m.maskValue(obj));
        for (const s of vals) expect(out).not.toContain(s.v);
      }),
      { numRuns: 300 },
    );
  });

  it("is idempotent: masking masked text changes nothing", () => {
    fc.assert(
      fc.property(fc.array(fc.tuple(filler, sensitive), { maxLength: 6 }), (parts) => {
        const m = new Masker();
        const once = m.maskText(parts.map(([a, s]) => `${a} ${s.text}`).join(" "));
        expect(m.maskText(once)).toBe(once);
      }),
      { numRuns: 300 },
    );
  });

  it("round-trips through the vault on the trusted side", () => {
    fc.assert(
      fc.property(fc.array(fc.oneof(ipv4, email), { minLength: 1, maxLength: 5 }), (vals) => {
        const m = new Masker();
        const text = vals.join(" , ");
        expect(m.unmaskText(m.maskText(text))).toBe(text);
      }),
    );
  });

  it("issues only well-formed placeholders", () => {
    fc.assert(
      fc.property(fc.array(sensitive, { minLength: 1, maxLength: 4 }), (vals) => {
        const m = new Masker();
        const out = m.maskText(vals.map((s) => s.text).join(" ; "));
        for (const p of out.match(/<[^<>]+>/g) ?? []) expect(isPlaceholder(p)).toBe(true);
      }),
    );
  });
});
