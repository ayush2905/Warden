/** The fork is what we think it is: Base Sepolia, real USDC, real Safe contracts. */
import { erc20Abi, safeContracts } from "@agent-compliance/evm";
import { createPublicClient, http } from "viem";
import { baseSepolia } from "viem/chains";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { FORK_BLOCK, startAnvil, type Anvil } from "./support/anvil.js";
import { CHAIN_ID, USDC } from "./support/world.js";

let anvil: Anvil;
beforeAll(async () => {
  anvil = await startAnvil();
});
afterAll(async () => {
  await anvil.stop();
});

const client = () => createPublicClient({ chain: baseSepolia, transport: http(anvil.url) });

describe("Base Sepolia fork", () => {
  it("runs on chain 84532 at the pinned block", async () => {
    expect(await client().getChainId()).toBe(CHAIN_ID);
    expect(await client().getBlockNumber()).toBeGreaterThanOrEqual(BigInt(FORK_BLOCK));
  });

  it("has Circle's USDC at the address we pinned from Circle's docs", async () => {
    const c = client();
    expect(await c.readContract({ address: USDC, abi: erc20Abi, functionName: "symbol" })).toBe("USDC");
    expect(await c.readContract({ address: USDC, abi: erc20Abi, functionName: "decimals" })).toBe(6);
  });

  it("has Safe v1.4.1 contract code at the registry addresses", async () => {
    const { singleton, proxyFactory, fallbackHandler } = safeContracts(CHAIN_ID);
    for (const address of [singleton, proxyFactory, fallbackHandler]) {
      const code = await client().getCode({ address });
      expect(code?.length ?? 0).toBeGreaterThan(2);
    }
  });
});
