/**
 * End to end on a Base Sepolia fork: a signed intent becomes a real USDC transfer
 * out of a 2-of-3 Safe, only when the engine and signer agree (D31).
 */
import { buildTransferTx, executeSafeTransaction, packSignatures, readSafeNonce, safeAbi, safeTxHash } from "@agent-compliance/evm";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { startAnvil, type Anvil } from "./support/anvil.js";
import {
  SIGN_WINDOW_MS,
  agentSignsIntent,
  agentSignsSafeTx,
  approveHeld,
  coSignAndBroadcast,
  prepare,
  submitIntent,
} from "./support/flow.js";
import { CHAIN_ID, USDC, actors, createWorld, usdc, type World } from "./support/world.js";

let anvil: Anvil;
let world: World;
let snapshot: `0x${string}`;

beforeAll(async () => {
  anvil = await startAnvil();
  world = await createWorld(anvil.url);
  snapshot = await world.testClient.snapshot();
});
beforeEach(async () => {
  // Every test starts from the same funded Safe.
  await world.testClient.revert({ id: snapshot });
  snapshot = await world.testClient.snapshot();
  world.clock.now = Date.now();
  world.resetOffChainState();
});
afterAll(async () => {
  await anvil.stop();
});

const decided = (s: Awaited<ReturnType<typeof submitIntent>>) => {
  if (s.stage !== "decided") throw new Error(`expected a decision, got ${s.stage}`);
  return s;
};

describe("the Safe we deploy", () => {
  it("is 2-of-3: agent, engine and the client's backup key (D2)", async () => {
    const [owners, threshold] = await Promise.all([
      world.publicClient.readContract({ address: world.safe, abi: safeAbi, functionName: "getOwners" }),
      world.publicClient.readContract({ address: world.safe, abi: safeAbi, functionName: "getThreshold" }),
    ]);
    expect(new Set(owners)).toEqual(new Set([actors.agent.address, actors.engine.address, actors.backup.address]));
    expect(threshold).toBe(2n);
    expect(await world.balanceOf(world.safe)).toBe(usdc(100_000));
  });
});

describe("approved payment (scenario 1)", () => {
  it("moves 4,200 USDC to Northwind on-chain", async () => {
    const intent = await agentSignsIntent(world, { intentId: "inv-1001", to: actors.northwind, amount: usdc(4_200) });
    const s = decided(await submitIntent(world, intent));
    expect(s.decision.outcome).toBe("approve");

    const { safeTx, safeTxHash } = await prepare(world, s.decision, s.input);
    const result = await coSignAndBroadcast(world, await agentSignsSafeTx(safeTx, safeTxHash, world.safe));

    expect(result.ok).toBe(true);
    expect(await world.balanceOf(actors.northwind)).toBe(usdc(4_200));
    expect(await world.balanceOf(world.safe)).toBe(usdc(95_800));
  });

  it("computes exactly the hash the Safe contract itself computes", async () => {
    const intent = await agentSignsIntent(world, { intentId: "inv-hash", to: actors.northwind, amount: usdc(1) });
    const s = decided(await submitIntent(world, intent));
    const { safeTx, safeTxHash } = await prepare(world, s.decision, s.input);
    const onChain = await world.publicClient.readContract({
      address: world.safe,
      abi: safeAbi,
      functionName: "getTransactionHash",
      args: [safeTx.to, safeTx.value, safeTx.data, safeTx.operation, safeTx.safeTxGas, safeTx.baseGas, safeTx.gasPrice, safeTx.gasToken, safeTx.refundReceiver, safeTx.nonce],
    });
    expect(safeTxHash).toBe(onChain);
  });

  it("increments the Safe nonce, so each payment gets the next one", async () => {
    for (const [i, amount] of [usdc(100), usdc(200)].entries()) {
      const intent = await agentSignsIntent(world, { intentId: `inv-seq-${String(i)}`, to: actors.contoso, amount });
      const s = decided(await submitIntent(world, intent));
      const { safeTx, safeTxHash } = await prepare(world, s.decision, s.input);
      expect(safeTx.nonce).toBe(BigInt(i));
      expect((await coSignAndBroadcast(world, await agentSignsSafeTx(safeTx, safeTxHash, world.safe))).ok).toBe(true);
    }
    expect(await world.balanceOf(actors.contoso)).toBe(usdc(300));
  });
});

describe("held payment (scenario 2)", () => {
  it("is not signable while held, and executes after a human approves 2 hours later", async () => {
    const intent = await agentSignsIntent(world, { intentId: "inv-1002", to: actors.contoso, amount: usdc(18_000) });
    const held = decided(await submitIntent(world, intent));
    expect(held.decision.outcome).toBe("hold");
    // No approve record exists, so nothing can be prepared or signed.
    await expect(prepare(world, held.decision, held.input)).rejects.toThrow(/Cannot prepare a hold/);

    world.clock.now += 2 * 60 * 60_000;
    const approved = approveHeld(world, held, "user-alice");
    expect(approved.outcome).toBe("approve");

    const { safeTx, safeTxHash } = await prepare(world, approved, held.input);
    expect((await coSignAndBroadcast(world, await agentSignsSafeTx(safeTx, safeTxHash, world.safe))).ok).toBe(true);
    expect(await world.balanceOf(actors.contoso)).toBe(usdc(18_000));
  });
});

describe("rejected payments (scenarios 3 and 4)", () => {
  it("an unknown address is rejected before anything is built", async () => {
    const intent = await agentSignsIntent(world, { intentId: "inv-1003", to: actors.unknown, amount: usdc(900) });
    expect(decided(await submitIntent(world, intent)).decision.outcome).toBe("reject");
  });

  it("a sanctioned supplier is rejected", async () => {
    const intent = await agentSignsIntent(world, { intentId: "inv-1004", to: actors.northwind, amount: usdc(500) });
    const s = decided(await submitIntent(world, intent, "sanctioned"));
    expect(s.decision.outcome).toBe("reject");
    expect(s.decision.reasons.map((r) => r.code)).toContain("SANCTIONED");
  });
});

describe("the agent declines or is too slow (D47)", () => {
  it("the approval lapses after the 5-minute window and no funds move", async () => {
    const intent = await agentSignsIntent(world, { intentId: "inv-slow", to: actors.northwind, amount: usdc(700) });
    const s = decided(await submitIntent(world, intent));
    const { safeTx, safeTxHash } = await prepare(world, s.decision, s.input);

    world.clock.now += SIGN_WINDOW_MS + 1;
    const result = await coSignAndBroadcast(world, await agentSignsSafeTx(safeTx, safeTxHash, world.safe));
    expect(result).toMatchObject({ ok: false, code: "APPROVAL_EXPIRED" });
    expect(await world.balanceOf(actors.northwind)).toBe(0n);
  });

  it("after a lapse, the agent can ask for the same payment again and it executes at the same nonce", async () => {
    const first = await agentSignsIntent(world, { intentId: "inv-retry-a", to: actors.northwind, amount: usdc(700) });
    const s1 = decided(await submitIntent(world, first));
    const lapsed = await prepare(world, s1.decision, s1.input);

    world.clock.now += SIGN_WINDOW_MS + 1;
    const second = await agentSignsIntent(world, { intentId: "inv-retry-b", to: actors.northwind, amount: usdc(700) });
    const s2 = decided(await submitIntent(world, second));
    const retry = await prepare(world, s2.decision, s2.input);
    expect(retry.safeTxHash).toBe(lapsed.safeTxHash); // same payment, same unused nonce

    expect((await coSignAndBroadcast(world, await agentSignsSafeTx(retry.safeTx, retry.safeTxHash, world.safe))).ok).toBe(true);
    expect(await world.balanceOf(actors.northwind)).toBe(usdc(700));
  });
});

describe("recovery without us (D2)", () => {
  it("the client's backup key plus the agent can move funds if our engine is down", async () => {
    const safeTx = buildTransferTx({ token: USDC, to: actors.backup.address, amount: usdc(1_000), nonce: await readSafeNonce(world.publicClient, world.safe) });
    const hash = safeTxHash(safeTx, { chainId: CHAIN_ID, safe: world.safe });
    const signatures = packSignatures([
      { signer: actors.agent.address, signature: await actors.agent.sign({ hash }) },
      { signer: actors.backup.address, signature: await actors.backup.sign({ hash }) },
    ]);
    await executeSafeTransaction({ publicClient: world.publicClient, walletClient: world.gasWallet, safe: world.safe, safeTx, signatures, expectedSafeTxHash: hash });
    expect(await world.balanceOf(actors.backup.address)).toBe(usdc(1_000));
  });
});
