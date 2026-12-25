import { describe, expect, it } from "vitest";
import {
  AGENT,
  CHAIN_ID,
  DAY,
  MINUTE,
  OTHER_TOKEN,
  SUPPLIER_B,
  T0,
  UNKNOWN,
  approvalBy,
  engine,
  rawInput,
  rawPolicy,
  resultOf,
  usdc,
} from "./fixtures.js";

describe("policy-scope", () => {
  it("passes when tenant and agent match", () => {
    expect(resultOf(engine.decide(rawInput(), rawPolicy()), "policy-scope").code).toBe("POLICY_SCOPE_OK");
  });

  it("rejects a policy from another tenant", () => {
    const d = engine.decide(rawInput(), rawPolicy({ tenantId: "tenant-other" }));
    expect(resultOf(d, "policy-scope")).toMatchObject({ verdict: "reject", code: "POLICY_TENANT_MISMATCH" });
  });

  it("rejects a policy for another agent", () => {
    const d = engine.decide(rawInput(), rawPolicy({ agentId: "agent-other" }));
    expect(resultOf(d, "policy-scope")).toMatchObject({ verdict: "reject", code: "POLICY_AGENT_MISMATCH" });
  });
});

describe("intent-validity", () => {
  const check = (input: Parameters<typeof rawInput>[0], policy = rawPolicy()) =>
    resultOf(engine.decide(rawInput(input), policy), "intent-validity");

  it("passes a fresh intent", () => {
    expect(check({}).code).toBe("INTENT_VALID");
  });

  it("rejects a submission time after decision time", () => {
    expect(check({ submittedAt: T0 + 1 })).toMatchObject({ verdict: "reject", code: "SUBMITTED_IN_FUTURE" });
  });

  it("rejects an intent already expired at submission", () => {
    expect(check({ intentExpiresAt: T0 })).toMatchObject({ verdict: "reject", code: "INTENT_EXPIRED" });
  });

  it("rejects an intent with a too-long validity window", () => {
    expect(check({ intentExpiresAt: T0 + 15 * MINUTE + 1 })).toMatchObject({
      verdict: "reject",
      code: "INTENT_TTL_TOO_LONG",
    });
  });

  it("allows the maximum validity window exactly", () => {
    expect(check({ intentExpiresAt: T0 + 15 * MINUTE }).code).toBe("INTENT_VALID");
  });

  it("keeps a held intent decidable after its own expiry, within the hold lifetime", () => {
    // Re-evaluation at approval time, 23h later (D25 + D22).
    expect(check({ now: T0 + 23 * 60 * MINUTE }).code).toBe("INTENT_VALID");
  });

  it("rejects once the hold lifetime is over", () => {
    expect(check({ now: T0 + DAY + 1 })).toMatchObject({ verdict: "reject", code: "HOLD_EXPIRED" });
  });

  it("respects a shorter per-policy hold lifetime", () => {
    expect(check({ now: T0 + 2 * 60 * MINUTE }, rawPolicy({ holdTtlMs: 60 * MINUTE }))).toMatchObject({
      verdict: "reject",
      code: "HOLD_EXPIRED",
    });
  });
});

describe("supported-asset", () => {
  it("passes the allowlisted asset", () => {
    expect(resultOf(engine.decide(rawInput(), rawPolicy()), "supported-asset").code).toBe("ASSET_SUPPORTED");
  });

  it("rejects an unknown token", () => {
    const d = engine.decide(rawInput({ proposal: { token: OTHER_TOKEN } }), rawPolicy());
    expect(resultOf(d, "supported-asset")).toMatchObject({ verdict: "reject", code: "UNSUPPORTED_ASSET" });
  });

  it("rejects the right token on the wrong chain", () => {
    const d = engine.decide(rawInput({ proposal: { chainId: 1 } }), rawPolicy());
    expect(resultOf(d, "supported-asset")).toMatchObject({ verdict: "reject", code: "UNSUPPORTED_ASSET" });
  });

  it("matches the token address case-insensitively", () => {
    const upper = `0x${"A11CE".padStart(40, "0")}`;
    const d = engine.decide(rawInput({ proposal: { token: upper, chainId: CHAIN_ID } }), rawPolicy());
    expect(resultOf(d, "supported-asset").verdict).toBe("pass");
  });
});

describe("positive-amount", () => {
  it("rejects zero", () => {
    const d = engine.decide(rawInput({ proposal: { amount: "0" } }), rawPolicy());
    expect(resultOf(d, "positive-amount")).toMatchObject({ verdict: "reject", code: "ZERO_AMOUNT" });
  });

  it("passes one base unit", () => {
    const d = engine.decide(rawInput({ proposal: { amount: "1" } }), rawPolicy());
    expect(resultOf(d, "positive-amount").verdict).toBe("pass");
  });
});

describe("per-tx-cap", () => {
  it("passes at exactly the cap", () => {
    const d = engine.decide(rawInput({ proposal: { amount: usdc(50_000) } }), rawPolicy());
    expect(resultOf(d, "per-tx-cap").verdict).toBe("pass");
  });

  it("rejects one base unit above the cap", () => {
    const amount = (BigInt(usdc(50_000)) + 1n).toString();
    const d = engine.decide(rawInput({ proposal: { amount } }), rawPolicy());
    expect(resultOf(d, "per-tx-cap")).toMatchObject({ verdict: "reject", code: "PER_TX_CAP_EXCEEDED" });
  });
});

describe("rolling-24h-cap", () => {
  it("passes when committed + amount equals the cap", () => {
    const d = engine.decide(
      rawInput({ rolling24hCommitted: usdc(99_000), proposal: { amount: usdc(1_000) } }),
      rawPolicy(),
    );
    expect(resultOf(d, "rolling-24h-cap").verdict).toBe("pass");
  });

  it("rejects when committed + amount exceeds the cap", () => {
    const d = engine.decide(
      rawInput({ rolling24hCommitted: usdc(99_000), proposal: { amount: (BigInt(usdc(1_000)) + 1n).toString() } }),
      rawPolicy(),
    );
    expect(resultOf(d, "rolling-24h-cap")).toMatchObject({ verdict: "reject", code: "ROLLING_24H_CAP_EXCEEDED" });
  });
});

describe("destination-whitelist", () => {
  it("passes a whitelisted destination", () => {
    const d = engine.decide(rawInput({ proposal: { to: SUPPLIER_B } }), rawPolicy());
    expect(resultOf(d, "destination-whitelist").verdict).toBe("pass");
  });

  it("rejects an unlisted destination", () => {
    const d = engine.decide(rawInput({ proposal: { to: UNKNOWN } }), rawPolicy());
    expect(resultOf(d, "destination-whitelist")).toMatchObject({
      verdict: "reject",
      code: "DESTINATION_NOT_WHITELISTED",
    });
  });

  it("rejects everything when the whitelist is empty", () => {
    const d = engine.decide(rawInput(), rawPolicy({ whitelist: [] }));
    expect(resultOf(d, "destination-whitelist").verdict).toBe("reject");
  });
});

describe("sanctions-screening", () => {
  const check = (screening: Parameters<typeof rawInput>[0]) =>
    resultOf(engine.decide(rawInput(screening), rawPolicy()), "sanctions-screening");

  it("passes a fresh clear result", () => {
    expect(check({}).code).toBe("SCREENING_CLEAR");
  });

  it("rejects a sanctioned destination", () => {
    expect(check({ screening: { status: "sanctioned" } })).toMatchObject({ verdict: "reject", code: "SANCTIONED" });
  });

  it("holds when the provider was unavailable", () => {
    expect(check({ screening: { status: "unavailable" } })).toMatchObject({
      verdict: "hold",
      code: "SCREENING_UNAVAILABLE",
    });
  });

  it("holds a stale clear result", () => {
    expect(check({ screening: { checkedAt: T0 - 5 * MINUTE - 1 } })).toMatchObject({
      verdict: "hold",
      code: "SCREENING_STALE",
    });
  });

  it("accepts a result exactly at the maximum age", () => {
    expect(check({ screening: { checkedAt: T0 - 5 * MINUTE } }).verdict).toBe("pass");
  });

  it("still rejects a stale sanctioned result", () => {
    expect(check({ screening: { status: "sanctioned", checkedAt: T0 - DAY } }).code).toBe("SANCTIONED");
  });

  it("rejects a result for a different address", () => {
    expect(check({ screening: { address: SUPPLIER_B } })).toMatchObject({
      verdict: "reject",
      code: "SCREENING_ADDRESS_MISMATCH",
    });
  });

  it("rejects a result dated in the future", () => {
    expect(check({ screening: { checkedAt: T0 + 1 } })).toMatchObject({
      verdict: "reject",
      code: "SCREENING_FROM_FUTURE",
    });
  });
});

describe("approval-threshold", () => {
  const big = usdc(20_000);
  const check = (input: Parameters<typeof rawInput>[0]) =>
    resultOf(engine.decide(rawInput(input), rawPolicy()), "approval-threshold");

  it("passes at exactly the threshold without approval", () => {
    expect(check({ proposal: { amount: usdc(10_000) } }).code).toBe("BELOW_APPROVAL_THRESHOLD");
  });

  it("holds above the threshold without approval", () => {
    expect(check({ proposal: { amount: big } })).toMatchObject({ verdict: "hold", code: "APPROVAL_REQUIRED" });
  });

  it("passes above the threshold with a valid approval", () => {
    expect(check({ proposal: { amount: big }, approval: approvalBy() }).code).toBe("APPROVED_BY_HUMAN");
  });

  it("holds when the approval is for another intent", () => {
    expect(
      check({ proposal: { amount: big }, approval: { ...approvalBy(), intentId: "intent-other" } }),
    ).toMatchObject({ verdict: "hold", code: "APPROVAL_INTENT_MISMATCH" });
  });

  it("holds when the initiator approves their own transaction", () => {
    expect(
      check({ proposal: { amount: big }, initiatorId: "user-bob", approval: approvalBy("user-bob") }),
    ).toMatchObject({ verdict: "hold", code: "APPROVAL_SELF_APPROVAL" });
  });

  it("holds when the agent itself is the approver", () => {
    expect(check({ proposal: { amount: big }, approval: approvalBy(AGENT) }).code).toBe("APPROVAL_SELF_APPROVAL");
  });

  it("holds an approval dated after decision time", () => {
    expect(check({ proposal: { amount: big }, approval: approvalBy("user-alice", T0 + 1) }).code).toBe(
      "APPROVAL_TIME_INVALID",
    );
  });

  it("holds an approval dated before submission", () => {
    expect(check({ proposal: { amount: big }, approval: approvalBy("user-alice", T0 - 1) }).code).toBe(
      "APPROVAL_TIME_INVALID",
    );
  });

  it("ignores approval when the amount is below the threshold", () => {
    expect(check({ approval: approvalBy() }).code).toBe("BELOW_APPROVAL_THRESHOLD");
  });
});
