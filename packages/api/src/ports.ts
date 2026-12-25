import {
  assertFeesBelow,
  confirmSafeExecution,
  findSafeExecution,
  readSafeNonce,
  readSafeSetup,
  sendSafeTransaction,
  type ReadClient,
  type SafeExecution,
  type SafeSetup,
  type SafeTx,
  type SendingClient,
} from "@agent-compliance/evm";
import type { Address, Chain, Hex } from "viem";

/** Everything the API needs from the chain. The viem adapter is below; tests may substitute a fake. */
export interface ChainPort {
  readonly chainId: number;
  readSafeSetup(safe: Address): Promise<SafeSetup>;
  readSafeNonce(safe: Address): Promise<bigint>;
  blockNumber(): Promise<bigint>;
  /** Throws GasPriceTooHighError when fees are above our ceiling. */
  assertFeesAcceptable(): Promise<void>;
  /** Sends the signed Safe tx from the gas wallet; returns the Ethereum tx hash without waiting. */
  send(safe: Address, safeTx: SafeTx, signatures: Hex): Promise<Hex>;
  /** Waits for the Ethereum tx and checks ExecutionSuccess for this Safe tx hash. Throws otherwise. */
  confirm(ethTxHash: Hex, safe: Address, safeTxHash: Hex): Promise<SafeExecution>;
  /** Finds an execution of this Safe tx by anyone, from a block on. */
  findExecution(safe: Address, safeTxHash: Hex, fromBlock: bigint): Promise<SafeExecution | null>;
}

export function viemChainPort<chain extends Chain>(params: {
  chainId: number;
  publicClient: ReadClient<chain>;
  gasWallet: SendingClient<chain>;
  maxFeePerGas: bigint;
  receiptTimeoutMs?: number;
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
    readSafeSetup: (safe) => readSafeSetup(publicClient, safe),
    readSafeNonce: (safe) => readSafeNonce(publicClient, safe),
    blockNumber: () => publicClient.getBlockNumber(),
    assertFeesAcceptable: async () => {
      await assertFeesBelow(publicClient, maxFeePerGas);
    },
    send: (safe, safeTx, signatures) =>
      serialized(() => sendSafeTransaction({ publicClient, walletClient: gasWallet, safe, safeTx, signatures, maxFeePerGas })),
    confirm: (hash, safe, expectedSafeTxHash) =>
      confirmSafeExecution({ publicClient, hash, safe, expectedSafeTxHash, timeoutMs: params.receiptTimeoutMs ?? 60_000 }),
    findExecution: (safe, safeTxHash, fromBlock) => findSafeExecution(publicClient, safe, safeTxHash, fromBlock),
  };
}
