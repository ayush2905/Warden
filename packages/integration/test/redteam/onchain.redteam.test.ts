/**
 * On-chain red-team (L1 gate): with real Safe contracts on a Base Sepolia fork,
 * prove that funds can't move without our signature, and that signatures can't be
 * replayed, reused across Safes, or faked.
 */
import {
  buildTransferTx,
  encodeExecTransaction,
  executeSafeTransaction,
  packSignatures,
  readSafeNonce,
  safeAbi,
  safeTxHash,
  type SafeTx,
} from "@agent-compliance/evm";
import { concat, encodeFunctionData, type Address, type Hex } from "viem";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { startAnvil, type Anvil } from "../support/anvil.js";
import { agentSignsIntent, agentSignsSafeTx, coSignAndBroadcast, prepare, submitIntent } from "../support/flow.js";
import { CHAIN_ID, USDC, actors, createWorld, usdc, type World } from "../support/world.js";

let anvil: Anvil;
let world: World;
let snapshot: Hex;

beforeAll(async () => {
  anvil = await startAnvil();
  world = await createWorld(anvil.url);
  snapshot = await world.testClient.snapshot();
});
beforeEach(async () => {
  await world.testClient.revert({ id: snapshot });
  snapshot = await world.testClient.snapshot();
  world.clock.now = Date.now();
  world.resetOffChainState();
});
afterAll(async () => {
  await anvil.stop();
});

async function nextTransfer(to: Address, amount: bigint, safe: Address = world.safe): Promise<{ tx: SafeTx; hash: Hex }> {
  const tx = buildTransferTx({ token: USDC, to, amount, nonce: await readSafeNonce(world.publicClient, safe) });
  return { tx, hash: safeTxHash(tx, { chainId: CHAIN_ID, safe }) };
}

/** Submits execTransaction directly, as an attacker would, from any funded account. */
async function attackerExecutes(safe: Address, tx: SafeTx, signatures: Hex, from = actors.agent) {
  return world.walletFor(from).sendTransaction({ to: safe, data: encodeExecTransaction(tx, signatures) });
}

describe("scenario 6: the hacked agent", () => {
  it("with only the agent's key, cannot move a single unit of USDC", async () => {
    const { tx, hash } = await nextTransfer(actors.stranger.address, usdc(50_000));
    const onlyAgent = packSignatures([{ signer: actors.agent.address, signature: await actors.agent.sign({ hash }) }]);
    await expect(attackerExecutes(world.safe, tx, onlyAgent)).rejects.toThrow();
    expect(await world.balanceOf(world.safe)).toBe(usdc(100_000));
  });

  it("can't fake the threshold by submitting its own signature twice", async () => {
    const { tx, hash } = await nextTransfer(actors.stranger.address, usdc(50_000));
    const sig = await actors.agent.sign({ hash });
    await expect(attackerExecutes(world.safe, tx, concat([sig, sig]))).rejects.toThrow();
  });

  it("can't add a second signature from a key that isn't an owner", async () => {
    const { tx, hash } = await nextTransfer(actors.stranger.address, usdc(50_000));
    const signatures = packSignatures([
      { signer: actors.agent.address, signature: await actors.agent.sign({ hash }) },
      { signer: actors.stranger.address, signature: await actors.stranger.sign({ hash }) },
    ]);
    await expect(attackerExecutes(world.safe, tx, signatures)).rejects.toThrow();
  });

  it("can't make itself sole owner: we refuse to sign, and alone it fails on-chain", async () => {
    const nonce = await readSafeNonce(world.publicClient, world.safe);
    const takeover: SafeTx = {
      ...buildTransferTx({ token: USDC, to: actors.stranger.address, amount: 1n, nonce }),
      to: world.safe,
      data: encodeFunctionData({ abi: safeAbi, functionName: "changeThreshold", args: [1n] }),
    };
    const hash = safeTxHash(takeover, { chainId: CHAIN_ID, safe: world.safe });
    expect(await world.signer.coSign(await agentSignsSafeTx(takeover, hash, world.safe))).toMatchObject({
      ok: false,
      code: "TARGET_NOT_ALLOWED",
    });
    const onlyAgent = packSignatures([{ signer: actors.agent.address, signature: await actors.agent.sign({ hash }) }]);
    await expect(attackerExecutes(world.safe, takeover, onlyAgent)).rejects.toThrow();
    expect(await world.publicClient.readContract({ address: world.safe, abi: safeAbi, functionName: "getThreshold" })).toBe(2n);
  });

  it("can't get us to sign a payment the engine never approved", async () => {
    const { tx, hash } = await nextTransfer(actors.stranger.address, usdc(50_000));
    expect(await coSignAndBroadcast(world, await agentSignsSafeTx(tx, hash, world.safe))).toMatchObject({
      ok: false,
      code: "NOT_APPROVED",
    });
    expect(await world.balanceOf(world.safe)).toBe(usdc(100_000));
  });
});

describe("replay", () => {
  async function approvedPayment(intentId: string) {
    const intent = await agentSignsIntent(world, { intentId, to: actors.northwind, amount: usdc(1_000) });
    const s = await submitIntent(world, intent);
    if (s.stage !== "decided") throw new Error("expected decision");
    const { safeTx, safeTxHash: hash } = await prepare(world, s.decision, s.input);
    const result = await coSignAndBroadcast(world, await agentSignsSafeTx(safeTx, hash, world.safe));
    if (!result.ok) throw new Error(result.code);
    return { intent, result };
  }

  it("a fully signed, executed transaction can't be executed again", async () => {
    const { result } = await approvedPayment("inv-replay-1");
    await expect(
      executeSafeTransaction({
        publicClient: world.publicClient,
        walletClient: world.gasWallet,
        safe: world.safe,
        safeTx: result.safeTx,
        signatures: result.signatures,
        expectedSafeTxHash: result.safeTxHash,
      }),
    ).rejects.toThrow();
    expect(await world.balanceOf(actors.northwind)).toBe(usdc(1_000));
  });

  it("the same signed intent can't be submitted twice (D46)", async () => {
    const { intent } = await approvedPayment("inv-replay-2");
    expect(await submitIntent(world, intent)).toEqual({ stage: "replay" });
  });

  it("signatures for one Safe don't work on another Safe with the same owners", async () => {
    const { result } = await approvedPayment("inv-replay-3");
    const twin = await world.newSafe();
    await world.mintUsdc(twin, usdc(10_000));
    await expect(attackerExecutes(twin, result.safeTx, result.signatures)).rejects.toThrow();
    expect(await world.balanceOf(twin)).toBe(usdc(10_000));
  });
});

describe("signed intents bound to one wallet", () => {
  it("an intent signed for another Safe is refused", async () => {
    const other = await world.newSafe();
    const intent = await agentSignsIntent(world, { intentId: "inv-other-safe", to: actors.northwind, amount: usdc(1) , safe: other });
    expect(await submitIntent(world, intent)).toEqual({ stage: "intent", code: "INTENT_WRONG_WALLET" });
  });

  it("an intent signed by a stranger is refused", async () => {
    const intent = await agentSignsIntent(world, { intentId: "inv-stranger", to: actors.northwind, amount: usdc(1), signer: actors.stranger });
    expect(await submitIntent(world, intent)).toEqual({ stage: "intent", code: "INTENT_SIGNATURE_INVALID" });
  });
});
