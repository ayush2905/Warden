import { describe, expect, it } from "vitest";
import { combine, createEngine, defaultRules, EngineConfigError } from "../src/index.js";
import type { Rule, RuleResult } from "../src/index.js";
import {
  SUPPLIER_A,
  SUPPLIER_B,
  T0,
  UNKNOWN,
  approvalBy,
  codes,
  engine,
  rawInput,
  rawPolicy,
  testConfig,
  usdc,
} from "./fixtures.js";

const pass: RuleResult = { ruleId: "x", verdict: "pass", code: "OK", message: "" };
const hold: RuleResult = { ...pass, verdict: "hold" };
const reject: RuleResult = { ...pass, verdict: "reject" };

describe("combine", () => {
  it("rejects when there are no results", () => {
    expect(combine([])).toBe("reject");
  });
  it("approves only when every rule passes", () => {
    expect(combine([pass, pass])).toBe("approve");
  });
  it("holds when any rule holds and none rejects", () => {
    expect(combine([pass, hold, pass])).toBe("hold");
  });
  it("rejects when any rule rejects, even alongside holds", () => {
    expect(combine([hold, reject, pass])).toBe("reject");
  });
});

describe("createEngine", () => {
  it("throws on an invalid config", () => {
    expect(() => createEngine({ config: { ...testConfig, assets: [] } })).toThrow(EngineConfigError);
  });

  it("throws on a duplicate asset", () => {
    const asset = testConfig.assets[0];
    expect(() => createEngine({ config: { ...testConfig, assets: [asset, asset] } })).toThrow(/duplicate asset/);
  });

  it("throws on unknown config fields", () => {
    expect(() => createEngine({ config: { ...testConfig, debug: true } })).toThrow(EngineConfigError);
  });

  it("throws when given no rules", () => {
    expect(() => createEngine({ config: testConfig, rules: [] })).toThrow(/at least one rule/);
  });

  it("throws on duplicate rule ids", () => {
    const rule = defaultRules[0];
    if (rule === undefined) throw new Error("no default rules");
    expect(() => createEngine({ config: testConfig, rules: [rule, rule] })).toThrow(/unique/);
  });

  it("exposes a frozen, normalized config", () => {
    expect(Object.isFrozen(engine.config)).toBe(true);
    expect(Object.isFrozen(engine.config.assets[0])).toBe(true);
  });
});

describe("decide", () => {
  it("approves a small payment to a whitelisted, clear supplier", () => {
    const d = engine.decide(rawInput(), rawPolicy());
    expect(d.outcome).toBe("approve");
    expect(d.results).toHaveLength(defaultRules.length);
    expect(d.results.every((r) => r.verdict === "pass")).toBe(true);
    expect(d.reasons).toEqual([]);
    expect(d.policyRef).toEqual({ policyId: "policy-acme-treasury", version: 1 });
    expect(d.engineConfigVersion).toBe("test-config-1");
    expect(d.evaluatedAt).toBe(T0);
    expect(d.fingerprint).toMatch(/^[0-9a-f]{64}$/);
  });

  it("holds a large payment, then approves it after a valid human approval", () => {
    const input = rawInput({ proposal: { amount: usdc(20_000) } });
    expect(engine.decide(input, rawPolicy()).outcome).toBe("hold");

    // Two hours later a human approves. D25: the decision re-runs with fresh data,
    // so the old screening result is stale and the transaction stays held...
    const later = T0 + 2 * 60 * 60 * 1000;
    const withApproval = { ...input, now: later, approval: approvalBy("user-alice", later) };
    const stale = engine.decide(withApproval, rawPolicy());
    expect(stale.outcome).toBe("hold");
    expect(codes(stale)).toEqual(["SCREENING_STALE"]);

    // ...until the destination is re-screened at approval time.
    const fresh = { ...withApproval, screening: { ...input.screening, checkedAt: later - 1000 } };
    expect(engine.decide(fresh, rawPolicy()).outcome).toBe("approve");
  });

  it("reports every failed check, not just the first", () => {
    const d = engine.decide(rawInput({ proposal: { to: UNKNOWN, amount: usdc(60_000) } }), rawPolicy());
    expect(d.outcome).toBe("reject");
    expect(codes(d)).toEqual(
      expect.arrayContaining(["PER_TX_CAP_EXCEEDED", "DESTINATION_NOT_WHITELISTED", "APPROVAL_REQUIRED"]),
    );
  });

  it("returns a deeply frozen decision", () => {
    const d = engine.decide(rawInput(), rawPolicy());
    expect(Object.isFrozen(d)).toBe(true);
    expect(Object.isFrozen(d.results)).toBe(true);
    expect(Object.isFrozen(d.results[0])).toBe(true);
  });

  it("rejects invalid input without throwing", () => {
    const d = engine.decide({ nonsense: true }, rawPolicy());
    expect(d.outcome).toBe("reject");
    expect(codes(d)).toEqual(["INVALID_INPUT"]);
    expect(d.fingerprint).toBeNull();
    expect(d.policyRef).toBeNull();
    expect(d.evaluatedAt).toBeNull();
  });

  it("rejects an invalid policy without throwing", () => {
    const d = engine.decide(rawInput(), { ...rawPolicy(), perTxCap: "-5" });
    expect(codes(d)).toEqual(["INVALID_POLICY"]);
  });

  it("rejects non-object input and names the problem", () => {
    const d = engine.decide("approve please", rawPolicy());
    expect(d.reasons[0]?.message).toMatch(/expected object/i);
  });

  it("summarizes many validation issues compactly", () => {
    const d = engine.decide({}, rawPolicy());
    expect(d.reasons[0]?.message).toMatch(/\(\+\d+ more\)$/);
  });

  it("fails closed when the input itself throws during parsing", () => {
    const hostile = new Proxy(
      {},
      {
        get() {
          throw new Error("boom");
        },
        ownKeys() {
          throw new Error("boom");
        },
        getOwnPropertyDescriptor() {
          throw new Error("boom");
        },
      },
    );
    const d = engine.decide(hostile, rawPolicy());
    expect(d.outcome).toBe("reject");
    expect(["INVALID_INPUT", "ENGINE_ERROR"]).toContain(d.reasons[0]?.code);
  });
});

describe("custom rules fail closed", () => {
  const passing: Rule = { id: "always-pass", evaluate: () => ({ ruleId: "always-pass", verdict: "pass", code: "OK", message: "ok" }) };

  const make = (rule: Rule) => createEngine({ config: testConfig, rules: [passing, rule] });

  it("turns a throwing rule into a reject", () => {
    const thrower: Rule = {
      id: "thrower",
      evaluate: () => {
        throw new Error("bug");
      },
    };
    const d = make(thrower).decide(rawInput(), rawPolicy());
    expect(d.outcome).toBe("reject");
    expect(d.reasons).toEqual([expect.objectContaining({ ruleId: "thrower", code: "RULE_ERROR" })]);
    expect(d.results).toHaveLength(2);
  });

  const malformed: [string, unknown][] = [
    ["null", null],
    ["a string", "pass"],
    ["an unknown verdict", { ruleId: "bad", verdict: "approve", code: "X", message: "x" }],
    ["a non-string verdict", { ruleId: "bad", verdict: 1, code: "X", message: "x" }],
    ["another rule's id", { ruleId: "someone-else", verdict: "pass", code: "X", message: "x" }],
    ["a missing code", { ruleId: "bad", verdict: "pass", message: "x" }],
    ["a missing message", { ruleId: "bad", verdict: "pass", code: "X" }],
  ];

  it.each(malformed)("turns a result that is %s into a reject", (_label, returned) => {
    const bad = { id: "bad", evaluate: () => returned } as unknown as Rule;
    const d = make(bad).decide(rawInput(), rawPolicy());
    expect(d.outcome).toBe("reject");
    expect(d.reasons).toEqual([expect.objectContaining({ ruleId: "bad", code: "RULE_MALFORMED_RESULT" })]);
  });

  it("drops extra fields from rule results", () => {
    const chatty: Rule = {
      id: "chatty",
      evaluate: () => ({ ruleId: "chatty", verdict: "pass", code: "OK", message: "ok", secret: "x" }) as RuleResult,
    };
    const d = make(chatty).decide(rawInput(), rawPolicy());
    expect(d.results[1]).toEqual({ ruleId: "chatty", verdict: "pass", code: "OK", message: "ok" });
  });
});

describe("determinism (D7)", () => {
  it("gives the same decision for the same input and policy", () => {
    expect(engine.decide(rawInput(), rawPolicy())).toEqual(engine.decide(rawInput(), rawPolicy()));
  });

  it("ignores key order, address case and whitelist order in the fingerprint", () => {
    const input = rawInput();
    const reordered = Object.fromEntries(Object.entries(input).reverse());
    const shuffledPolicy = rawPolicy({ whitelist: [SUPPLIER_B.toUpperCase().replace("0X", "0x"), SUPPLIER_A, SUPPLIER_A] });
    expect(engine.decide(reordered, shuffledPolicy).fingerprint).toBe(engine.decide(input, rawPolicy()).fingerprint);
  });

  it("changes the fingerprint when anything material changes", () => {
    const base = engine.decide(rawInput(), rawPolicy()).fingerprint;
    expect(engine.decide(rawInput({ proposal: { amount: usdc(1_001) } }), rawPolicy()).fingerprint).not.toBe(base);
    expect(engine.decide(rawInput(), rawPolicy({ version: 2 })).fingerprint).not.toBe(base);
    const otherConfig = createEngine({ config: { ...testConfig, version: "test-config-2" } });
    expect(otherConfig.decide(rawInput(), rawPolicy()).fingerprint).not.toBe(base);
  });
});
