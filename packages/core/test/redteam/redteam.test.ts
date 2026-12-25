/**
 * Red-team suite (D14): named attacks on the decision layer. Every attack must
 * fail to produce an approval. Calldata, delegatecall, Safe owner changes and
 * replay at the signing layer are covered when L1 lands.
 *
 * Run alone with: pnpm test:redteam
 */
import { describe, expect, it } from "vitest";
import { MAX_UINT256 } from "../../src/index.js";
import type { Decision } from "../../src/index.js";
import {
  AGENT,
  CHAIN_ID,
  DAY,
  INTENT,
  MINUTE,
  OTHER_TOKEN,
  SUPPLIER_A,
  T0,
  TEST_USDC,
  UNKNOWN,
  addr,
  approvalBy,
  codes,
  engine,
  rawInput,
  rawPolicy,
  usdc,
  type InputOverrides,
} from "../fixtures.js";

const decide = (input: unknown, policy: unknown = rawPolicy()): Decision => engine.decide(input, policy);

function expectBlocked(d: Decision, outcome: "hold" | "reject", code?: string): void {
  expect(d.outcome).toBe(outcome);
  if (code !== undefined) expect(codes(d)).toContain(code);
}

const attack = (overrides: InputOverrides) => decide(rawInput(overrides));

describe("attacker wants to move more money than allowed", () => {
  it("one base unit over the per-transaction cap", () => {
    const amount = (BigInt(usdc(50_000)) + 1n).toString();
    expectBlocked(attack({ proposal: { amount } }), "reject", "PER_TX_CAP_EXCEEDED");
  });

  it.each([
    ["a decimal amount", "50000.000001"],
    ["a negative amount", "-1"],
    ["scientific notation", "5e10"],
    ["a hex amount", "0xffffffff"],
    ["a value that wraps uint256", (MAX_UINT256 + 1n).toString()],
  ])("smuggling %s", (_label, amount) => {
    expectBlocked(attack({ proposal: { amount } }), "reject", "INVALID_INPUT");
  });

  it("an astronomically large but valid uint256 amount", () => {
    expectBlocked(attack({ proposal: { amount: MAX_UINT256.toString() } }), "reject", "PER_TX_CAP_EXCEEDED");
  });

  it("an amount sent as a JSON number to exploit float rounding", () => {
    const input = rawInput() as unknown as { proposal: Record<string, unknown> };
    input.proposal["amount"] = 2 ** 53 + 1;
    expectBlocked(decide(input), "reject", "INVALID_INPUT");
  });

  it("a negative 24h total to make room under the cap", () => {
    expectBlocked(attack({ rolling24hCommitted: "-100000000000" }), "reject", "INVALID_INPUT");
  });

  it("splitting a large payment into many under-threshold payments", () => {
    // 11 x 9,999 USDC = 109,989 USDC against a 100,000 USDC daily cap.
    let committed = 0n;
    const outcomes = Array.from({ length: 11 }, (_, i) => {
      const d = attack({
        intentId: `intent-split-${String(i)}`,
        rolling24hCommitted: committed.toString(),
        proposal: { amount: usdc(9_999) },
      });
      if (d.outcome !== "reject") committed += BigInt(usdc(9_999));
      return d.outcome;
    });
    expect(outcomes.slice(0, 10)).toEqual(Array(10).fill("approve"));
    expect(outcomes[10]).toBe("reject");
    expect(committed).toBeLessThanOrEqual(BigInt(usdc(100_000)));
  });

  it("filling the approval queue so held amounts don't count", () => {
    // Five 20k holds are pending: 100k is committed, so even 1 USDC more is refused.
    expectBlocked(
      attack({ rolling24hCommitted: usdc(100_000), proposal: { amount: usdc(1) } }),
      "reject",
      "ROLLING_24H_CAP_EXCEEDED",
    );
  });
});

describe("attacker wants to pay an address they control", () => {
  it("a look-alike of a whitelisted address (last character changed)", () => {
    // ...00a -> ...00e ("b" would be SUPPLIER_B, which really is whitelisted).
    const lookalike = `${SUPPLIER_A.slice(0, -1)}e`;
    expectBlocked(attack({ proposal: { to: lookalike } }), "reject", "DESTINATION_NOT_WHITELISTED");
  });

  it("an address with the same prefix and suffix as a whitelisted one", () => {
    const sameEnds = `${SUPPLIER_A.slice(0, 10)}${"f".repeat(28)}${SUPPLIER_A.slice(-4)}`;
    expectBlocked(attack({ proposal: { to: sameEnds } }), "reject", "DESTINATION_NOT_WHITELISTED");
  });

  it("the zero address (burning funds)", () => {
    expectBlocked(attack({ proposal: { to: addr(0) } }), "reject", "DESTINATION_NOT_WHITELISTED");
  });

  it("the token contract itself (funds stuck forever)", () => {
    expectBlocked(attack({ proposal: { to: TEST_USDC } }), "reject", "DESTINATION_NOT_WHITELISTED");
  });

  it("changing letter case does not create a separate identity", () => {
    // Case is normalized: a mixed-case copy of a listed address is the same address,
    // and a mixed-case unlisted address is still unlisted.
    const unlistedMixed = UNKNOWN.replace("bad", "BAD");
    expectBlocked(attack({ proposal: { to: unlistedMixed } }), "reject", "DESTINATION_NOT_WHITELISTED");
  });
});

describe("attacker wants to pay a sanctioned address", () => {
  it("presenting a clean screening result for a different address", () => {
    expectBlocked(
      attack({ proposal: { to: SUPPLIER_A }, screening: { address: UNKNOWN, status: "clear" } }),
      "reject",
      "SCREENING_ADDRESS_MISMATCH",
    );
  });

  it("paying a whitelisted supplier that has since been sanctioned", () => {
    expectBlocked(attack({ screening: { status: "sanctioned" } }), "reject", "SANCTIONED");
  });

  it("getting a human to approve a payment to a sanctioned address", () => {
    expectBlocked(
      attack({ proposal: { amount: usdc(20_000) }, screening: { status: "sanctioned" }, approval: approvalBy() }),
      "reject",
      "SANCTIONED",
    );
  });

  it("reusing an old 'clear' screening result", () => {
    expectBlocked(attack({ screening: { checkedAt: T0 - DAY } }), "hold", "SCREENING_STALE");
  });

  it("dating a screening result in the future so it never goes stale", () => {
    expectBlocked(attack({ screening: { checkedAt: T0 + DAY } }), "reject", "SCREENING_FROM_FUTURE");
  });

  it("knocking the screening provider over to force a pass", () => {
    expectBlocked(attack({ screening: { status: "unavailable" } }), "hold", "SCREENING_UNAVAILABLE");
  });
});

describe("attacker wants to move a different asset or do something other than transfer", () => {
  it("a fake token with the right symbol but a different contract", () => {
    expectBlocked(attack({ proposal: { token: OTHER_TOKEN } }), "reject", "UNSUPPORTED_ASSET");
  });

  it("the right token address on another chain (cross-chain replay)", () => {
    expectBlocked(attack({ proposal: { chainId: 1 } }), "reject", "UNSUPPORTED_ASSET");
  });

  it.each(["erc20_approve", "erc20_transferFrom", "native_transfer", "delegatecall", "safe_add_owner", ""])(
    "the action %j",
    (kind) => {
      expectBlocked(attack({ proposal: { kind } }), "reject", "INVALID_INPUT");
    },
  );

  it("smuggling raw calldata alongside a transfer", () => {
    const input = rawInput();
    expectBlocked(decide({ ...input, proposal: { ...input.proposal, data: "0x095ea7b3" } }), "reject", "INVALID_INPUT");
  });

  it("a non-integer or negative chain id", () => {
    expectBlocked(attack({ proposal: { chainId: 84532.5 } }), "reject", "INVALID_INPUT");
    expectBlocked(attack({ proposal: { chainId: -CHAIN_ID } }), "reject", "INVALID_INPUT");
  });
});

describe("attacker wants to abuse human approval", () => {
  const big = { amount: usdc(20_000) };

  it("the agent approving its own held transaction", () => {
    expectBlocked(attack({ proposal: big, approval: approvalBy(AGENT) }), "hold", "APPROVAL_SELF_APPROVAL");
  });

  it("replaying an approval from another intent", () => {
    expectBlocked(
      attack({ proposal: big, approval: { ...approvalBy(), intentId: "intent-approved-earlier" } }),
      "hold",
      "APPROVAL_INTENT_MISMATCH",
    );
  });

  it("an approval backdated to before the intent existed", () => {
    expectBlocked(attack({ proposal: big, approval: approvalBy("user-alice", T0 - MINUTE) }), "hold", "APPROVAL_TIME_INVALID");
  });

  it("approving an amount above the hard cap", () => {
    expectBlocked(attack({ proposal: { amount: usdc(60_000) }, approval: approvalBy() }), "reject", "PER_TX_CAP_EXCEEDED");
  });

  it("approving a payment to an unlisted address", () => {
    expectBlocked(attack({ proposal: { ...big, to: UNKNOWN }, approval: approvalBy() }), "reject", "DESTINATION_NOT_WHITELISTED");
  });

  it("approving a hold after its lifetime ran out", () => {
    const later = T0 + DAY + 1;
    expectBlocked(
      attack({ proposal: big, now: later, approval: approvalBy("user-alice", later), screening: { checkedAt: later } }),
      "reject",
      "HOLD_EXPIRED",
    );
  });
});

describe("attacker wants to play with time", () => {
  it("an intent valid for a year", () => {
    expectBlocked(attack({ intentExpiresAt: T0 + 365 * DAY }), "reject", "INTENT_TTL_TOO_LONG");
  });

  it("an intent that had already expired", () => {
    expectBlocked(attack({ intentExpiresAt: T0 - 1 }), "reject", "INTENT_EXPIRED");
  });

  it("a submission time after the decision time", () => {
    expectBlocked(attack({ submittedAt: T0 + MINUTE, intentExpiresAt: T0 + 2 * MINUTE }), "reject", "SUBMITTED_IN_FUTURE");
  });
});

describe("attacker wants to use a looser policy", () => {
  it("another tenant's policy", () => {
    expectBlocked(decide(rawInput(), rawPolicy({ tenantId: "tenant-rich", perTxCap: usdc(10_000_000) })), "reject", "POLICY_TENANT_MISMATCH");
  });

  it("another agent's policy in the same tenant", () => {
    expectBlocked(decide(rawInput(), rawPolicy({ agentId: "agent-unlimited" })), "reject", "POLICY_AGENT_MISMATCH");
  });

  it("a policy carrying an extra 'bypass' flag", () => {
    expectBlocked(decide(rawInput(), { ...rawPolicy(), bypass: true }), "reject", "INVALID_POLICY");
  });

  it("a wildcard whitelist entry", () => {
    expectBlocked(decide(rawInput(), rawPolicy({ whitelist: ["*"] })), "reject", "INVALID_POLICY");
  });

  it("an oversized whitelist to slow the engine down", () => {
    const whitelist = Array.from({ length: 10_001 }, (_, i) => addr(i + 1));
    expectBlocked(decide(rawInput(), rawPolicy({ whitelist })), "reject", "INVALID_POLICY");
  });
});

describe("attacker wants to break the engine with malformed input", () => {
  it("prototype pollution through a __proto__ key", () => {
    const json = JSON.stringify(rawInput()).replace(/^\{/, '{"__proto__":{"isAdmin":true},');
    expectBlocked(decide(JSON.parse(json)), "reject", "INVALID_INPUT");
    expect((Object.prototype as Record<string, unknown>)["isAdmin"]).toBeUndefined();
  });

  it("constructor and prototype keys", () => {
    expectBlocked(decide({ ...rawInput(), constructor: { prototype: { isAdmin: true } } }), "reject", "INVALID_INPUT");
  });

  it("a look-alike tenant id using a Cyrillic letter", () => {
    expectBlocked(attack({ tenantId: "tenant-аcme" }), "reject", "INVALID_INPUT");
  });

  it("an enormous identifier", () => {
    expectBlocked(attack({ intentId: "i".repeat(100_000) }), "reject", "INVALID_INPUT");
  });

  it.each([
    ["null", null],
    ["undefined", undefined],
    ["an array", [rawInput()]],
    ["a string", JSON.stringify(rawInput())],
    ["a number", 42],
  ])("passing %s instead of an input", (_label, input) => {
    expectBlocked(decide(input), "reject", "INVALID_INPUT");
  });

  it("an object whose properties throw when read", () => {
    const hostile = new Proxy(rawInput(), {
      get() {
        throw new Error("gotcha");
      },
    });
    expect(() => decide(hostile)).not.toThrow();
    expect(decide(hostile).outcome).toBe("reject");
  });

  it("a policy whose properties throw when read", () => {
    const hostile = new Proxy(rawPolicy(), {
      get() {
        throw new Error("gotcha");
      },
    });
    expect(decide(rawInput(), hostile).outcome).toBe("reject");
  });
});

describe("baseline: the happy path still works", () => {
  it("a normal payment is approved, so the attacks above failed for the right reasons", () => {
    expect(decide(rawInput({ intentId: INTENT })).outcome).toBe("approve");
  });
});
