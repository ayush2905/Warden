import { createEngine } from "@agent-compliance/core";
import { CHAIN, InMemoryIntentRegistry, deploySafe, erc20Abi, usdcAddress, usdcAsset, type AgentRegistration } from "@agent-compliance/evm";
import { InMemoryApprovalLedger, createSigner, localKeyProvider } from "@agent-compliance/signer";
import {
  createPublicClient,
  createTestClient,
  createWalletClient,
  http,
  keccak256,
  parseAbi,
  parseEther,
  toHex,
  type Account,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";

/** Deterministic TEST-ONLY keys. They only ever hold forked testnet funds on a local Anvil. */
export const testKey = (label: string): Hex => keccak256(toHex(`agent-compliance-integration:${label}`));

export const CHAIN_ID = CHAIN.BASE_SEPOLIA;
export const USDC = usdcAddress(CHAIN_ID);
export const usdc = (whole: number): bigint => BigInt(whole) * 1_000_000n;

const fiatTokenAdminAbi = parseAbi([
  "function masterMinter() view returns (address)",
  "function configureMinter(address minter, uint256 minterAllowedAmount) returns (bool)",
  "function mint(address to, uint256 amount) returns (bool)",
]);

/** Everyone in the demo story, as test keys. */
export const actors = {
  agent: privateKeyToAccount(testKey("agent")),
  engine: privateKeyToAccount(testKey("engine")),
  backup: privateKeyToAccount(testKey("client-backup")),
  gas: privateKeyToAccount(testKey("gas-wallet")),
  funder: privateKeyToAccount(testKey("usdc-funder")),
  stranger: privateKeyToAccount(testKey("stranger")),
  northwind: privateKeyToAccount(testKey("supplier-northwind")).address,
  contoso: privateKeyToAccount(testKey("supplier-contoso")).address,
  unknown: privateKeyToAccount(testKey("unknown-address")).address,
};

export const engineConfig = {
  version: "integration-config-1",
  assets: [usdcAsset(CHAIN_ID)],
  screeningMaxAgeMs: 5 * 60_000,
  maxIntentTtlMs: 15 * 60_000,
};

export function acmePolicy() {
  return {
    tenantId: "tenant-acme",
    agentId: "agent-treasury-1",
    policyId: "policy-acme-treasury",
    version: 1,
    perTxCap: usdc(50_000).toString(),
    rolling24hCap: usdc(100_000).toString(),
    approvalThreshold: usdc(10_000).toString(),
    holdTtlMs: 24 * 60 * 60_000,
    whitelist: [actors.northwind, actors.contoso],
  };
}

export type World = Awaited<ReturnType<typeof createWorld>>;

// Unique per process, so repeated demo runs against one long-lived Anvil don't collide (CREATE2).
let saltCounter = BigInt(Date.now()) * 1000n;

/**
 * A fresh Acme setup on the fork: a 2-of-3 Safe (agent, engine, client backup)
 * holding 100,000 USDC, plus our engine, signer, ledgers and gas wallet.
 */
export async function createWorld(url: string) {
  const transport = http(url);
  const publicClient = createPublicClient({ chain: baseSepolia, transport, pollingInterval: 50 });
  const testClient = createTestClient({ chain: baseSepolia, mode: "anvil", transport });
  const walletFor = (account: Account) => createWalletClient({ account, chain: baseSepolia, transport, pollingInterval: 50 });

  for (const account of [actors.gas, actors.funder, actors.agent, actors.stranger]) {
    await testClient.setBalance({ address: account.address, value: parseEther("10") });
  }
  const gasWallet = walletFor(actors.gas);

  async function newSafe(owners: readonly Address[] = [actors.agent.address, actors.engine.address, actors.backup.address]) {
    saltCounter += 1n;
    return deploySafe({ publicClient, walletClient: gasWallet, owners, threshold: 2, saltNonce: saltCounter });
  }

  async function mintUsdc(to: Address, amount: bigint): Promise<void> {
    const masterMinter = await publicClient.readContract({ address: USDC, abi: fiatTokenAdminAbi, functionName: "masterMinter" });
    await testClient.setBalance({ address: masterMinter, value: parseEther("1") });
    await testClient.impersonateAccount({ address: masterMinter });
    const admin = createWalletClient({ account: masterMinter, chain: baseSepolia, transport, pollingInterval: 50 });
    await publicClient.waitForTransactionReceipt({
      hash: await admin.writeContract({ address: USDC, abi: fiatTokenAdminAbi, functionName: "configureMinter", args: [actors.funder.address, amount] }),
    });
    await testClient.stopImpersonatingAccount({ address: masterMinter });
    const receipt = await publicClient.waitForTransactionReceipt({
      hash: await walletFor(actors.funder).writeContract({ address: USDC, abi: fiatTokenAdminAbi, functionName: "mint", args: [to, amount] }),
    });
    if (receipt.status !== "success") throw new Error("USDC mint failed");
  }

  const balanceOf = (address: Address) =>
    publicClient.readContract({ address: USDC, abi: erc20Abi, functionName: "balanceOf", args: [address] });

  const safe = await newSafe();
  await mintUsdc(safe, usdc(100_000));

  const registration: AgentRegistration = {
    tenantId: "tenant-acme",
    agentId: "agent-treasury-1",
    chainId: CHAIN_ID,
    safe,
    agentAddress: actors.agent.address,
  };

  const clock = { now: Date.now() };
  const freshState = () => {
    const ledger = new InMemoryApprovalLedger();
    return {
      ledger,
      registry: new InMemoryIntentRegistry(),
      signer: createSigner({ keyProvider: localKeyProvider(testKey("engine")), ledger, assets: engineConfig.assets, now: () => clock.now }),
    };
  };
  const world = {
    publicClient,
    testClient,
    walletFor,
    gasWallet,
    safe,
    registration,
    newSafe,
    mintUsdc,
    balanceOf,
    clock,
    engine: createEngine({ config: engineConfig }),
    ...freshState(),
    /** Clears the off-chain state (approvals, used intent ids) to match a chain snapshot revert. */
    resetOffChainState() {
      Object.assign(world, freshState());
    },
  };
  return world;
}
