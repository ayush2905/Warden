/**
 * L2 end to end: the agent talks HTTP to the real API, backed by real Postgres, which
 * co-signs and broadcasts real Safe transactions on a Base Sepolia fork. Off-chain state
 * and chain state must stay in step, including when the network fails mid-broadcast (O24).
 */
import { verifyAuditChain, type ChainPort } from "@agent-compliance/api";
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
import { encodeFunctionData, parseEventLogs, zeroAddress, type Hex } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { agentChecksAndSigns, agentClient, onboardAcme, sanctionedSupplier, startApi, type Api } from "./support/api.js";
import { startAnvil, type Anvil } from "./support/anvil.js";
import { agentSignsIntent } from "./support/flow.js";
import { MAX_LOG_RANGE, startLimitedRpc } from "./support/limited-rpc.js";
import { CHAIN_ID, USDC, actors, createWorld, usdc, type World } from "./support/world.js";

let anvil: Anvil;
let rpc: Awaited<ReturnType<typeof startLimitedRpc>>;
let world: World;
let api: Api;
let agent: ReturnType<typeof agentClient>;
const faults = { dropNextSend: false, loseNextSendResponse: false, loseNextReceipt: false };

function faulty(real: ChainPort): ChainPort {
  const fail = (name: string) => Object.assign(new Error(name), { name });
  return {
    ...real,
    send: async (...args) => {
      if (faults.dropNextSend) {
        faults.dropNextSend = false;
        throw fail("HttpRequestError");
      }
      const hash = await real.send(...args);
      if (!faults.loseNextSendResponse) return hash;
      faults.loseNextSendResponse = false;
      await world.publicClient.waitForTransactionReceipt({ hash }); // it reached the chain...
      throw fail("TimeoutError"); // ...but we never learn its hash.
    },
    confirm: async (...args) => {
      if (!faults.loseNextReceipt) return real.confirm(...args);
      faults.loseNextReceipt = false;
      await real.confirm(...args); // it really executes on-chain...
      throw fail("WaitForTransactionReceiptTimeoutError"); // ...but we never hear back.
    },
  };
}

beforeAll(async () => {
  anvil = await startAnvil();
  world = await createWorld(anvil.url);
  // The API meets the same eth_getLogs limit as on Base's public RPC.
  rpc = await startLimitedRpc(anvil.url);
  api = await startApi(world, rpc.url, { decorateChain: faulty });
  agent = agentClient(api.baseUrl, await onboardAcme(api, world));
});
afterAll(async () => {
  await api.stop();
  await rpc.stop();
  await anvil.stop();
});

async function pay(intentId: string, to: `0x${string}`, amount: bigint) {
  return agent.submit(await agentSignsIntent(world, { intentId, to, amount }));
}

/** Signs and sends a Safe tx with the agent + client backup keys, bypassing us entirely (recovery path). */
async function agentAndBackupExecute(safe: `0x${string}`, tx: SafeTx) {
  const hash = safeTxHash(tx, { chainId: CHAIN_ID, safe });
  const signatures = packSignatures([
    { signer: actors.agent.address, signature: await actors.agent.sign({ hash }) },
    { signer: actors.backup.address, signature: await actors.backup.sign({ hash }) },
  ]);
  return executeSafeTransaction({ publicClient: world.publicClient, walletClient: world.walletFor(actors.agent), safe, safeTx: tx, signatures, expectedSafeTxHash: hash });
}

describe("the agent's payments over HTTP", () => {
  it("auto-approved: executes on-chain and moves exactly the approved USDC", async () => {
    const before = await world.balanceOf(actors.northwind);
    const submitted = await pay("inv-1001", actors.northwind, usdc(4_200));
    expect(submitted).toMatchObject({ status: 201, body: { status: "awaiting_signature" } });

    const signature = await agentChecksAndSigns(submitted.body, { to: actors.northwind, amount: usdc(4_200), safe: world.safe });
    const signed = await agent.sign("inv-1001", signature);
    expect(signed.body.status).toBe("executed");
    expect((await world.balanceOf(actors.northwind)) - before).toBe(usdc(4_200));

    // The recorded tx is real: the Safe emitted ExecutionSuccess for our Safe tx hash.
    const receipt = await world.publicClient.getTransactionReceipt({ hash: signed.body.execution?.transactionHash as Hex });
    const executed = parseEventLogs({ abi: safeAbi, eventName: "ExecutionSuccess", logs: receipt.logs });
    expect(executed.map((l) => l.args.txHash)).toEqual([submitted.body.signing?.safeTxHash]);
  });

  it("held: a human approves 2 hours later, then it executes", async () => {
    const held = await pay("inv-1002", actors.contoso, usdc(18_000));
    expect(held.body).toMatchObject({ status: "held", decision: { reasons: [{ code: "APPROVAL_REQUIRED" }] } });
    world.clock.now += 2 * 60 * 60_000;
    await api.service.approveHold("tenant-acme", "inv-1002", "user-alice");
    const ready = await agent.get("inv-1002");
    const signed = await agent.sign("inv-1002", await agentChecksAndSigns(ready.body, { to: actors.contoso, amount: usdc(18_000), safe: world.safe }));
    expect(signed.body.status).toBe("executed");
    expect(await world.balanceOf(actors.contoso)).toBe(usdc(18_000));
  });

  it("rejected: unknown destination and sanctioned supplier never reach the chain", async () => {
    const nonce = await readSafeNonce(world.publicClient, world.safe);
    expect((await pay("inv-1003", actors.unknown, usdc(900))).body.decision?.reasons.map((r) => r.code)).toContain("DESTINATION_NOT_WHITELISTED");
    expect((await pay("inv-1004", sanctionedSupplier, usdc(500))).body.decision?.reasons.map((r) => r.code)).toContain("SANCTIONED");
    expect(await readSafeNonce(world.publicClient, world.safe)).toBe(nonce);
  });

  it("hacked agent: a drain signature is refused by the API, and the Safe refuses it on-chain", async () => {
    const balance = await world.balanceOf(world.safe);
    const nonce = await readSafeNonce(world.publicClient, world.safe);
    const drain = buildTransferTx({ token: USDC, to: actors.stranger.address, amount: balance, nonce });
    const hash = safeTxHash(drain, { chainId: CHAIN_ID, safe: world.safe });

    // Through us: attach the drain signature to a legitimately approved intent.
    await pay("inv-bait", actors.northwind, usdc(1));
    const refused = await agent.sign("inv-bait", await actors.agent.sign({ hash }));
    expect(refused).toMatchObject({ status: 422, body: { error: { code: "AGENT_SIGNATURE_INVALID" } } });

    // Around us: submit directly with the agent's signature alone.
    const onlyAgent = packSignatures([{ signer: actors.agent.address, signature: await actors.agent.sign({ hash }) }]);
    await expect(world.walletFor(actors.agent).sendTransaction({ to: world.safe, data: encodeExecTransaction(drain, onlyAgent) })).rejects.toThrow(/GS020/);
    expect(await world.balanceOf(world.safe)).toBe(balance);
  });
});

describe("uncertain broadcasts on a real chain (O24)", () => {
  it("a send that never left is retried and executes once", async () => {
    const before = await world.balanceOf(actors.northwind);
    const submitted = await pay("inv-2001", actors.northwind, usdc(10));
    faults.dropNextSend = true;
    const signed = await agent.sign("inv-2001", await agentChecksAndSigns(submitted.body, { to: actors.northwind, amount: usdc(10), safe: world.safe }));
    expect(signed.body).toMatchObject({ status: "broadcasting", broadcast: { lastError: "HttpRequestError" } });
    expect((await agent.broadcast("inv-2001")).body.status).toBe("executed");
    expect((await agent.broadcast("inv-2001")).body.status).toBe("executed");
    expect((await world.balanceOf(actors.northwind)) - before).toBe(usdc(10));
  });

  it("a lost receipt is reconciled from our own transaction, past the RPC's log limit", async () => {
    const submitted = await pay("inv-2002", actors.northwind, usdc(11));
    faults.loseNextReceipt = true;
    const signed = await agent.sign("inv-2002", await agentChecksAndSigns(submitted.body, { to: actors.northwind, amount: usdc(11), safe: world.safe }));
    expect(signed.body.status).toBe("broadcasting");
    await world.testClient.mine({ blocks: 2 * MAX_LOG_RANGE });
    const read = await agent.get("inv-2002");
    expect(read.body.status).toBe("executed");
    expect(read.body.execution?.transactionHash).toBe(signed.body.broadcast?.ethTxHash);
  });

  it("a send whose response was lost is found in the logs, past the RPC's log limit, and not paid twice", async () => {
    const before = await world.balanceOf(actors.northwind);
    const submitted = await pay("inv-2004", actors.northwind, usdc(13));
    faults.loseNextSendResponse = true;
    const signed = await agent.sign("inv-2004", await agentChecksAndSigns(submitted.body, { to: actors.northwind, amount: usdc(13), safe: world.safe }));
    expect(signed.body).toMatchObject({ status: "broadcasting", broadcast: { ethTxHash: null, lastError: "TimeoutError" } });
    await world.testClient.mine({ blocks: 2 * MAX_LOG_RANGE });
    expect((await agent.broadcast("inv-2004")).body.status).toBe("executed");
    expect((await world.balanceOf(actors.northwind)) - before).toBe(usdc(13));
  });

  it("superseded by the client's own recovery tx, then re-prepared at the next nonce and paid exactly once", async () => {
    const before = await world.balanceOf(actors.northwind);
    const submitted = await pay("inv-2003", actors.northwind, usdc(12));
    faults.dropNextSend = true;
    await agent.sign("inv-2003", await agentChecksAndSigns(submitted.body, { to: actors.northwind, amount: usdc(12), safe: world.safe }));

    // The client uses agent + backup keys to move 1 USDC at the same nonce, without us.
    const nonce = await readSafeNonce(world.publicClient, world.safe);
    await agentAndBackupExecute(world.safe, buildTransferTx({ token: USDC, to: actors.contoso, amount: usdc(1), nonce }));
    await world.testClient.mine({ blocks: 2 * MAX_LOG_RANGE });

    expect((await agent.get("inv-2003")).body.status).toBe("superseded");
    const again = await agent.prepare("inv-2003");
    expect(again.body.signing?.safeTx.nonce).toBe(String(nonce + 1n));
    const signed = await agent.sign("inv-2003", await agentChecksAndSigns(again.body, { to: actors.northwind, amount: usdc(12), safe: world.safe }));
    expect(signed.body.status).toBe("executed");
    expect((await world.balanceOf(actors.northwind)) - before).toBe(usdc(12));
  });
});

describe("agent registration checks the real Safe", () => {
  it("refuses a Safe where our engine key isn't an owner", async () => {
    const safe = await world.newSafe([actors.agent.address, actors.stranger.address, actors.backup.address]);
    await expect(api.admin.registerAgent({ tenantId: "tenant-acme", agentId: "a-noengine", safe, agentAddress: actors.agent.address })).rejects.toMatchObject({
      code: "UNSAFE_SAFE",
      message: expect.stringContaining("engine key must be an owner") as unknown,
    });
  });

  it("refuses a Safe with a module enabled: a module moves funds without signatures", async () => {
    const safe = await world.newSafe();
    const enableModule: SafeTx = {
      to: safe,
      value: 0n,
      data: encodeFunctionData({ abi: safeAbi, functionName: "enableModule", args: [actors.stranger.address] }),
      operation: 0,
      safeTxGas: 0n,
      baseGas: 0n,
      gasPrice: 0n,
      gasToken: zeroAddress,
      refundReceiver: zeroAddress,
      nonce: 0n,
    };
    await agentAndBackupExecute(safe, enableModule);
    await expect(api.admin.registerAgent({ tenantId: "tenant-acme", agentId: "a-module", safe, agentAddress: actors.agent.address })).rejects.toMatchObject({
      code: "UNSAFE_SAFE",
      message: expect.stringContaining("no modules") as unknown,
    });
  });
});

describe("evidence", () => {
  it("the tenant's audit chain verifies and every decision replays", async () => {
    const result = await verifyAuditChain(api.pool, "tenant-acme", api.engine);
    expect(result).toMatchObject({ ok: true, decisionsSkipped: 0 });
    if (!result.ok) throw new Error("unreachable");
    // inv-1001, 1002 (hold + approval), 1003, 1004, bait, 2001, 2002, 2003 (+ re-prepare), 2004
    expect(result.decisionsReplayed).toBe(11);
  });
});
