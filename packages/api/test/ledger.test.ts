import type { ApprovalRecord } from "@agent-compliance/signer";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { inTransaction } from "../src/db.js";
import { LedgerConflictError } from "../src/ledger.js";
import { actors, createStack, type Stack } from "./support/stack.js";

let stack: Stack;
let n = 0;
let approval: ApprovalRecord & { tenantId: string; intentId: string };

beforeAll(async () => {
  stack = await createStack();
});
beforeEach(() => {
  n += 1;
  approval = {
    tenantId: "tenant-acme",
    intentId: `inv-${String(n)}`,
    chainId: 84532,
    safe: "0x00000000000000000000000000000000000000aa",
    safeTxHash: `0x${n.toString(16).padStart(64, "0")}`,
    token: "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
    to: actors.northwind,
    amount: 5_000_000n,
    agentSigner: actors.agent.address,
    decisionFingerprint: "ab".repeat(32),
    signBy: stack.clock.now + 60_000,
  };
});
afterAll(async () => {
  await stack.close();
});

const record = (a: typeof approval, now = stack.clock.now) => inTransaction(stack.pool, (client) => stack.ledger.record(client, a, now));
const revoke = (now = stack.clock.now) => inTransaction(stack.pool, (client) => stack.ledger.revoke(client, approval, now));

describe("Postgres approval ledger (D12, D48)", () => {
  it("stores and returns an approval exactly", async () => {
    await record(approval);
    const { tenantId: _t, intentId: _i, ...expected } = approval;
    expect(await stack.ledger.get(approval)).toEqual({ ...expected, safe: expected.safe, agentSigner: expected.agentSigner.toLowerCase(), to: expected.to.toLowerCase() });
    expect(await stack.ledger.get({ ...approval, chainId: 1 })).toBeNull();
  });

  it("refuses a second approval while the first is active, and after it was used", async () => {
    await record(approval);
    await expect(record(approval)).rejects.toBeInstanceOf(LedgerConflictError);
    expect(await stack.ledger.consume(approval)).toBe(true);
    stack.clock.now += 120_000;
    await expect(record({ ...approval, signBy: stack.clock.now + 60_000 })).rejects.toBeInstanceOf(LedgerConflictError);
  });

  it("replaces an approval that lapsed unused", async () => {
    await record(approval);
    const later = stack.clock.now + 120_000;
    await record({ ...approval, signBy: later + 60_000, decisionFingerprint: "cd".repeat(32) }, later);
    expect((await stack.ledger.get(approval))?.decisionFingerprint).toBe("cd".repeat(32));
  });

  it("refuses an approval without a decision fingerprint", async () => {
    await expect(record({ ...approval, decisionFingerprint: "" })).rejects.toThrow(/decision fingerprint/);
  });

  it("consumes once, even under 25 concurrent attempts", async () => {
    await record(approval);
    const results = await Promise.all(Array.from({ length: 25 }, () => stack.ledger.consume(approval)));
    expect(results.filter(Boolean)).toHaveLength(1);
  });

  it("won't consume an expired approval: the expiry check and the consume are one statement", async () => {
    await record(approval);
    stack.clock.now = approval.signBy + 1;
    expect(await stack.ledger.consume(approval)).toBe(false);
  });

  it("revokes an unused approval so it can't be consumed, but not a used one", async () => {
    await record(approval);
    expect(await revoke()).toBe(true);
    expect(await stack.ledger.consume(approval)).toBe(false);

    n += 1;
    approval = { ...approval, safeTxHash: `0x${n.toString(16).padStart(64, "0")}`, signBy: stack.clock.now + 60_000 };
    await record(approval);
    expect(await stack.ledger.consume(approval)).toBe(true);
    expect(await revoke()).toBe(false);
  });
});
