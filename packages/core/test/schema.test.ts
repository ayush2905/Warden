import { describe, expect, it } from "vitest";
import { canonicalize, fingerprintOf, MAX_UINT256, parseDecisionInput, parsePolicy } from "../src/index.js";
import { SUPPLIER_A, SUPPLIER_B, rawInput, rawPolicy } from "./fixtures.js";

const amountOk = (amount: string) => parseDecisionInput(rawInput({ proposal: { amount } })).ok;

describe("amount format", () => {
  it.each(["0", "1", "1000000", MAX_UINT256.toString()])("accepts %s", (amount) => {
    expect(amountOk(amount)).toBe(true);
  });

  it.each([
    ["negative", "-1"],
    ["decimal", "1.5"],
    ["exponent", "1e6"],
    ["leading zero", "01"],
    ["whitespace", " 1"],
    ["empty", ""],
    ["hex", "0x10"],
    ["plus sign", "+1"],
    ["above uint256", (MAX_UINT256 + 1n).toString()],
    ["too many digits", "1".repeat(79)],
  ])("rejects %s", (_label, amount) => {
    expect(amountOk(amount)).toBe(false);
  });

  it("rejects a JSON number instead of a string", () => {
    const input = rawInput() as unknown as { proposal: Record<string, unknown> };
    input.proposal["amount"] = 1000;
    expect(parseDecisionInput(input).ok).toBe(false);
  });
});

describe("address format", () => {
  const toOk = (to: string) => parseDecisionInput(rawInput({ proposal: { to } })).ok;

  it("normalizes to lowercase", () => {
    const parsed = parseDecisionInput(rawInput({ proposal: { to: SUPPLIER_A.replace(/a$/, "A") } }));
    expect(parsed.ok && parsed.value.proposal.to).toBe(SUPPLIER_A);
  });

  it.each([
    ["too short", "0x1234"],
    ["too long", `${SUPPLIER_A}0`],
    ["missing 0x", SUPPLIER_A.slice(2)],
    ["non-hex", `0x${"g".repeat(40)}`],
    ["ENS name", "acme.eth"],
  ])("rejects %s", (_label, to) => {
    expect(toOk(to)).toBe(false);
  });
});

describe("strict shapes", () => {
  it("rejects unknown top-level fields", () => {
    expect(parseDecisionInput({ ...rawInput(), skipChecks: true }).ok).toBe(false);
  });

  it("rejects unknown nested fields", () => {
    const input = rawInput();
    expect(parseDecisionInput({ ...input, proposal: { ...input.proposal, data: "0x" } }).ok).toBe(false);
  });

  it("rejects any action other than erc20_transfer", () => {
    expect(parseDecisionInput(rawInput({ proposal: { kind: "erc20_approve" } })).ok).toBe(false);
  });

  it("requires approval to be explicitly null, not missing", () => {
    const { approval: _omit, ...rest } = rawInput();
    expect(parseDecisionInput(rest).ok).toBe(false);
  });

  it.each([
    ["negative", -1],
    ["fractional", 1.5],
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["unsafe integer", Number.MAX_SAFE_INTEGER + 2],
  ])("rejects a %s timestamp", (_label, now) => {
    expect(parseDecisionInput(rawInput({ now })).ok).toBe(false);
  });

  it.each(["", "has space", "semi;colon", "x".repeat(129), "emoji-🙂"])("rejects the id %j", (tenantId) => {
    expect(parseDecisionInput(rawInput({ tenantId })).ok).toBe(false);
  });
});

describe("policy normalization", () => {
  it("sorts and deduplicates the whitelist", () => {
    const parsed = parsePolicy(rawPolicy({ whitelist: [SUPPLIER_B, SUPPLIER_A, SUPPLIER_B] }));
    expect(parsed.ok && parsed.value.whitelist).toEqual([SUPPLIER_A, SUPPLIER_B]);
  });

  it("rejects a hold lifetime above 7 days", () => {
    expect(parsePolicy(rawPolicy({ holdTtlMs: 7 * 24 * 60 * 60 * 1000 + 1 })).ok).toBe(false);
  });

  it("rejects a whitelist above 10,000 entries", () => {
    const whitelist = Array.from({ length: 10_001 }, () => SUPPLIER_A);
    expect(parsePolicy(rawPolicy({ whitelist })).ok).toBe(false);
  });
});

describe("canonical form", () => {
  it("is independent of key order", () => {
    expect(canonicalize({ b: 1, a: { d: 2, c: 3 } })).toBe(canonicalize({ a: { c: 3, d: 2 }, b: 1 }));
  });

  it("writes bigints as decimal strings and keeps array order", () => {
    expect(canonicalize({ n: 10n, list: [2, 1] })).toBe('{"list":[2,1],"n":"10"}');
  });

  it("keeps a __proto__ key as data instead of changing the prototype", () => {
    const hostile: unknown = JSON.parse('{"__proto__": {"polluted": true}, "a": 1}');
    expect(canonicalize(hostile)).toBe('{"__proto__":{"polluted":true},"a":1}');
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  it("fingerprints are stable SHA-256 hex", () => {
    expect(fingerprintOf({ a: 1 })).toBe(fingerprintOf({ a: 1 }));
    expect(fingerprintOf({ a: 1 })).toMatch(/^[0-9a-f]{64}$/);
  });
});
