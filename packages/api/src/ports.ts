import {
  assertFeesBelow,
  confirmSafeExecution,
  confirmTransaction,
  findSafeExecution,
  hasContract,
  readPredictedSafe,
  readSafeExecution,
  readSafeNonce,
  readSafeSetup,
  sendSafeDeployment,
  sendSafeTransaction,
  type BlockSearch,
  type ReadClient,
  type SafeDeployment,
  type SafeExecution,
  type SafeSetup,
  type SafeTx,
  type SendingClient,
} from "@agent-compliance/evm";
import type { Address, Chain, Hex } from "viem";

/** Everything the API needs from the chain. The viem adapter is below; tests may substitute a fake. */
export interface ChainPort {
  readonly chainId: number;
  /** A contract at this address? Wallets with EIP-7702 delegated code don't count. */
  hasContract(address: Address): Promise<boolean>;
  /** Where a Safe with this setup will be deployed. */
  predictSafe(deployment: SafeDeployment): Promise<Address>;
  /** Sends the deployment from the gas wallet; returns the Ethereum tx hash without waiting. */
  deploySafe(deployment: SafeDeployment): Promise<Hex>;
  /** Waits for a deployment. Throws if it reverted, or on timeout. */
  confirmDeployment(ethTxHash: Hex): Promise<void>;
  readSafeSetup(safe: Address): Promise<SafeSetup>;
  /** The Safe's next nonce, now or as of a block. */
  readSafeNonce(safe: Address, blockNumber?: bigint): Promise<bigint>;
  blockNumber(): Promise<bigint>;
  /** A slightly older block that every node behind a load-balanced RPC should have. */
  settledBlock(): Promise<bigint>;
  /** Throws GasPriceTooHighError when fees are above our ceiling. */
  assertFeesAcceptable(): Promise<void>;
  /** Sends the signed Safe tx from the gas wallet; returns the Ethereum tx hash without waiting. */
  send(safe: Address, safeTx: SafeTx, signatures: Hex): Promise<Hex>;
  /** Waits for the Ethereum tx and checks ExecutionSuccess for this Safe tx hash. Throws otherwise. */
  confirm(ethTxHash: Hex, safe: Address, safeTxHash: Hex): Promise<SafeExecution>;
  /** Whether an Ethereum tx we sent executed this Safe tx, without waiting. */
  readExecution(ethTxHash: Hex, safe: Address, safeTxHash: Hex): Promise<SafeExecution | null>;
  /** Searches blocks from..to for an execution of this Safe tx by anyone. May stop before `to`: check `searchedTo`. */
  findExecution(safe: Address, safeTxHash: Hex, from: bigint, to: bigint): Promise<BlockSearch<SafeExecution>>;
}

/** About 2 s on Base: enough for lagging RPC nodes to catch up. */
const SETTLE_BLOCKS = 10n;

export function viemChainPort<chain extends Chain>(params: {
  chainId: number;
  publicClient: ReadClient<chain>;
  gasWallet: SendingClient<chain>;
  maxFeePerGas: bigint;
  receiptTimeoutMs?: number;
  settleBlocks?: bigint;
}): ChainPort {
  const { publicClient, gasWallet, maxFeePerGas } = params;
  // One send at a time from the gas wallet, so two broadcasts never take the same account nonce.
  // Enough for one API process; several processes would need a shared lock (later).
  let queue: Promise<unknown> = Promise.resolve();
  const serialized = <T>(fn: () => Promise<T>): Promise<T> => {
    const run = queue.then(fn, fn);
    queue = run.catch(() => undefined);
    return run;
  };
  return {
    chainId: params.chainId,
    hasContract: (address) => hasContract(publicClient, address),
    predictSafe: (deployment) => readPredictedSafe(publicClient, params.chainId, deployment),
    deploySafe: (deployment) =>
      serialized(() => sendSafeDeployment({ publicClient, walletClient: gasWallet, chainId: params.chainId, deployment, maxFeePerGas })),
    confirmDeployment: (hash) => confirmTransaction(publicClient, hash, params.receiptTimeoutMs ?? 60_000),
    readSafeSetup: (safe) => readSafeSetup(publicClient, safe),
    readSafeNonce: (safe, blockNumber) => readSafeNonce(publicClient, safe, blockNumber),
    blockNumber: () => publicClient.getBlockNumber(),
    settledBlock: async () => (await publicClient.getBlockNumber({ cacheTime: 0 })) - (params.settleBlocks ?? SETTLE_BLOCKS),
    assertFeesAcceptable: async () => {
      await assertFeesBelow(publicClient, maxFeePerGas);
    },
    send: (safe, safeTx, signatures) =>
      serialized(() => sendSafeTransaction({ publicClient, walletClient: gasWallet, safe, safeTx, signatures, maxFeePerGas })),
    confirm: (hash, safe, expectedSafeTxHash) =>
      confirmSafeExecution({ publicClient, hash, safe, expectedSafeTxHash, timeoutMs: params.receiptTimeoutMs ?? 60_000 }),
    readExecution: (hash, safe, safeTxHash) => readSafeExecution(publicClient, hash, safe, safeTxHash),
    findExecution: (safe, safeTxHash, from, to) => findSafeExecution(publicClient, safe, safeTxHash, from, to),
  };
}
