/**
 * Property-based tests: safety laws that must hold for every generated
 * scenario, not just hand-picked examples.
 */
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import type { Decision, Outcome } from "../src/index.js";
import {
  AGENT,
  CHAIN_ID,
  DAY,
  HOUR,
  INTENT,
  MINUTE,
  OTHER_TOKEN,
  SUPPLIER_A,
  SUPPLIER_B,
  T0,
  TENANT,
  TEST_USDC,
  UNKNOWN,
  addr,
  engine,
  testConfig,
  type RawInput,
  type RawPolicy,
} from "./fixtures.js";

const RUNS = { numRuns: 2000 };
const SEVERITY: Record<Outcome, number> = { approve: 0, hold: 1, reject: 2 };
const ADDRESS_POOL = [SUPPLIER_A, SUPPLIER_B, UNKNOWN, addr(0xc), addr(0xd)];

interface Scenario {
  readonly input: RawInput;
  readonly policy: RawPolicy;
}

/** Mostly the valid value, sometimes a broken one: each dimension fails ~10% of the time. */
function mostly<T>(good: fc.Arbitrary<T>, bad: fc.Arbitrary<T>): fc.Arbitrary<T> {
  return fc.oneof({ arbitrary: good, weight: 9 }, { arbitrary: bad, weight: 1 });
}

const pct = (max: number) => fc.integer({ min: 0, max });
const scale = (value: bigint, percent: number) => (value * BigInt(percent)) / 100n;

/**
 * Generates a policy and an input together, so amounts land near the policy's
 * limits (where bugs live) and every outcome shows up often.
 */
const scenarioArb: fc.Arbitrary<Scenario> = fc
  .record({
    perTxCap: fc.bigInt({ min: 0n, max: 10n ** 12n }),
    rollingFactor: fc.integer({ min: 1, max: 5 }),
    thresholdPct: pct(100),
    amountPct: mostly(pct(100), fc.integer({ min: 100, max: 150 })),
    committedPct: mostly(pct(80), fc.integer({ min: 80, max: 120 })),
    holdTtlMs: fc.integer({ min: HOUR, max: 7 * DAY }),
    to: fc.constantFrom(...ADDRESS_POOL),
    whitelistHasTo: mostly(fc.constant(true), fc.constant(false)),
    otherWhitelisted: fc.subarray(ADDRESS_POOL),
    policyTenant: mostly(fc.constant(TENANT), fc.constant("tenant-other")),
    policyAgent: mostly(fc.constant(AGENT), fc.constant("agent-other")),
    version: fc.integer({ min: 1, max: 50 }),
    token: mostly(fc.constant(TEST_USDC), fc.constant(OTHER_TOKEN)),
    chainId: mostly(fc.constant(CHAIN_ID), fc.constant(1)),
    status: mostly(fc.constant("clear"), fc.constantFrom("sanctioned", "unavailable")),
    screenWrongAddress: mostly(fc.constant(false), fc.constant(true)),
    screeningAge: mostly(fc.integer({ min: 0, max: 5 * MINUTE }), fc.integer({ min: -1000, max: 30 * MINUTE })),
    decideLater: mostly(fc.constant(0), fc.integer({ min: 0, max: 8 * DAY })),
    submitSkew: mostly(fc.constant(0), fc.integer({ min: 1, max: 1000 })),
    ttl: mostly(fc.integer({ min: 1, max: 15 * MINUTE }), fc.integer({ min: -1000, max: 30 * MINUTE })),
    approval: fc.option(
      fc.record({
        intentId: mostly(fc.constant(INTENT), fc.constant("intent-other")),
        approverId: mostly(fc.constant("user-alice"), fc.constant(AGENT)),
        approvedAtOffset: mostly(fc.constant(0), fc.integer({ min: -1000, max: 1000 })),
      }),
      { nil: null },
    ),
  })
  .map((g): Scenario => {
    const rolling24hCap = g.perTxCap * BigInt(g.rollingFactor);
    const amount = scale(g.perTxCap, g.amountPct);
    const committed = scale(rolling24hCap, g.committedPct);
    const whitelist = g.otherWhitelisted.filter((a) => a !== g.to);
    if (g.whitelistHasTo) whitelist.push(g.to);

    const now = T0 + g.decideLater;
    // A positive skew puts submission after decision time: an invalid case.
    const submittedAt = T0 + g.submitSkew;

    return {
      policy: {
        tenantId: g.policyTenant,
        agentId: g.policyAgent,
        policyId: "policy-prop",
        version: g.version,
        perTxCap: g.perTxCap.toString(),
        rolling24hCap: rolling24hCap.toString(),
        approvalThreshold: scale(g.perTxCap, g.thresholdPct).toString(),
        holdTtlMs: g.holdTtlMs,
        whitelist,
      },
      input: {
        tenantId: TENANT,
        agentId: AGENT,
        intentId: INTENT,
        initiatorId: AGENT,
        now,
        submittedAt,
        intentExpiresAt: Math.max(0, submittedAt + g.ttl),
        proposal: { kind: "erc20_transfer", chainId: g.chainId, token: g.token, to: g.to, amount: amount.toString() },
        rolling24hCommitted: committed.toString(),
        screening: {
          address: g.screenWrongAddress ? (g.to === UNKNOWN ? SUPPLIER_A : UNKNOWN) : g.to,
          status: g.status,
          provider: "trm-sanctions",
          checkedAt: Math.max(0, now - g.screeningAge),
        },
        approval:
          g.approval === null
            ? null
            : { intentId: g.approval.intentId, approverId: g.approval.approverId, approvedAt: now + g.approval.approvedAtOffset },
      },
    };
  });

/**
 * Independent oracle: everything that must be true for a transfer to be approved,
 * written directly from the plan, without reusing engine code.
 */
function safeToApprove({ input, policy }: Scenario): boolean {
  const p = input.proposal;
  const amt = BigInt(p.amount);
  const to = p.to.toLowerCase();
  const approved =
    input.approval !== null &&
    input.approval.intentId === input.intentId &&
    input.approval.approverId !== input.initiatorId &&
    input.approval.approverId !== input.agentId &&
    input.approval.approvedAt >= input.submittedAt &&
    input.approval.approvedAt <= input.now;
  return (
    policy.tenantId === input.tenantId &&
    policy.agentId === input.agentId &&
    input.submittedAt <= input.now &&
    input.submittedAt < input.intentExpiresAt &&
    input.intentExpiresAt - input.submittedAt <= testConfig.maxIntentTtlMs &&
    input.now - input.submittedAt <= policy.holdTtlMs &&
    p.chainId === CHAIN_ID &&
    p.token.toLowerCase() === TEST_USDC &&
    amt > 0n &&
    amt <= BigInt(policy.perTxCap) &&
    BigInt(input.rolling24hCommitted) + amt <= BigInt(policy.rolling24hCap) &&
    policy.whitelist.map((a) => a.toLowerCase()).includes(to) &&
    input.screening.address.toLowerCase() === to &&
    input.screening.status === "clear" &&
    input.screening.checkedAt <= input.now &&
    input.now - input.screening.checkedAt <= testConfig.screeningMaxAgeMs &&
    (amt <= BigInt(policy.approvalThreshold) || approved)
  );
}

const decide = (input: unknown, policy: unknown): Decision => engine.decide(input, policy);

describe("generators", () => {
  // Guards against vacuous properties: if the generator stopped producing
  // approvals, "approve only when safe" would pass trivially.
  it("produce a meaningful mix of approve, hold and reject", () => {
    const counts: Record<Outcome, number> = { approve: 0, hold: 0, reject: 0 };
    const samples = fc.sample(scenarioArb, { numRuns: 20_000, seed: 42 });
    for (const s of samples) counts[decide(s.input, s.policy).outcome] += 1;
    const share = (o: Outcome) => counts[o] / samples.length;
    for (const outcome of ["approve", "hold", "reject"] as const) {
      // 5% of 10,000 oracle runs is still hundreds of cases per outcome.
      expect(share(outcome), JSON.stringify(counts)).toBeGreaterThan(0.05);
    }
  });
});

describe("safety laws", () => {
  it("never throws and always rejects garbage", () => {
    fc.assert(
      fc.property(fc.anything(), fc.anything(), (input, policy) => {
        expect(decide(input, policy).outcome).toBe("reject");
      }),
      RUNS,
    );
  });

  it("approves exactly when the independent oracle says it is safe", () => {
    fc.assert(
      fc.property(scenarioArb, (s) => {
        expect(decide(s.input, s.policy).outcome === "approve").toBe(safeToApprove(s));
      }),
      { numRuns: 10_000 },
    );
  });

  it("approves only when every single rule passes", () => {
    fc.assert(
      fc.property(scenarioArb, (s) => {
        const d = decide(s.input, s.policy);
        expect(d.outcome === "approve").toBe(d.results.every((r) => r.verdict === "pass"));
        expect(d.reasons).toEqual(d.results.filter((r) => r.verdict !== "pass"));
      }),
      RUNS,
    );
  });

  it("is deterministic", () => {
    fc.assert(
      fc.property(scenarioArb, (s) => {
        expect(decide(s.input, s.policy)).toEqual(decide(structuredClone(s.input), structuredClone(s.policy)));
      }),
      RUNS,
    );
  });

  it("tightening a policy never loosens the outcome", () => {
    const tightenArb = fc.record({
      capPct: pct(100),
      rollingPct: pct(100),
      thresholdPct: pct(100),
      keep: fc.array(fc.boolean(), { minLength: ADDRESS_POOL.length, maxLength: ADDRESS_POOL.length }),
      holdTtlMs: fc.integer({ min: HOUR, max: 7 * DAY }),
    });
    fc.assert(
      fc.property(scenarioArb, tightenArb, ({ input, policy }, t) => {
        const tighter: RawPolicy = {
          ...policy,
          perTxCap: scale(BigInt(policy.perTxCap), t.capPct).toString(),
          rolling24hCap: scale(BigInt(policy.rolling24hCap), t.rollingPct).toString(),
          approvalThreshold: scale(BigInt(policy.approvalThreshold), t.thresholdPct).toString(),
          holdTtlMs: Math.min(policy.holdTtlMs, t.holdTtlMs),
          whitelist: policy.whitelist.filter((_, i) => t.keep[i] ?? false),
        };
        expect(SEVERITY[decide(input, tighter).outcome]).toBeGreaterThanOrEqual(
          SEVERITY[decide(input, policy).outcome],
        );
      }),
      RUNS,
    );
  });

  it("a human approval never rescues a reject, and never makes things worse", () => {
    fc.assert(
      fc.property(scenarioArb, ({ input, policy }) => {
        const without = decide({ ...input, approval: null }, policy);
        const withApproval = decide(input, policy);
        if (without.outcome === "reject") expect(withApproval.outcome).toBe("reject");
        expect(SEVERITY[withApproval.outcome]).toBeLessThanOrEqual(SEVERITY[without.outcome]);
      }),
      RUNS,
    );
  });

  it("splitting payments never gets past the rolling 24h cap", () => {
    fc.assert(
      fc.property(
        fc.bigInt({ min: 0n, max: 10n ** 9n }),
        fc.array(fc.bigInt({ min: 0n, max: 10n ** 8n }), { minLength: 1, maxLength: 60 }),
        (cap, payments) => {
          const policy: RawPolicy = {
            tenantId: TENANT,
            agentId: AGENT,
            policyId: "policy-split",
            version: 1,
            perTxCap: (10n ** 8n).toString(),
            rolling24hCap: cap.toString(),
            approvalThreshold: (10n ** 8n).toString(),
            holdTtlMs: DAY,
            whitelist: [SUPPLIER_A],
          };
          // The ledger counts approved and held amounts, as the API will (D18).
          let committed = 0n;
          payments.forEach((payment, i) => {
            const d = decide(
              {
                tenantId: TENANT,
                agentId: AGENT,
                intentId: `intent-${String(i)}`,
                initiatorId: AGENT,
                now: T0,
                submittedAt: T0,
                intentExpiresAt: T0 + MINUTE,
                proposal: { kind: "erc20_transfer", chainId: CHAIN_ID, token: TEST_USDC, to: SUPPLIER_A, amount: payment.toString() },
                rolling24hCommitted: committed.toString(),
                screening: { address: SUPPLIER_A, status: "clear", provider: "trm-sanctions", checkedAt: T0 },
                approval: null,
              },
              policy,
            );
            if (d.outcome !== "reject") committed += payment;
          });
          expect(committed).toBeLessThanOrEqual(cap);
        },
      ),
      RUNS,
    );
  });
});
