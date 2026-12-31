import {
  TransactionReceiptNotFoundError,
  getAddress,
  parseEventLogs,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type TransactionReceipt,
  type Transport,
  type WalletClient,
} from "viem";
import { safeAbi, safeProxyFactoryAbi } from "./abis.js";
import { searchBlocks, type BlockSearch } from "./block-search.js";
import { safeContracts } from "./deployments.js";
import { encodeSafeDeployment, predictSafeAddress, safeInitializer, type SafeDeployment } from "./safe-deployment.js";
import { encodeExecTransaction, type SafeTx } from "./safe-tx.js";

/** A wallet client with a fixed account and chain, e.g. our gas wallet. */
export type SendingClient<chain extends Chain = Chain> = WalletClient<Transport, chain, Account>;
/** A read client for a specific chain. Generic so chain-specific clients (e.g. OP-stack Base) fit. */
export type ReadClient<chain extends Chain = Chain> = PublicClient<Transport, chain>;

/**
 * Callers pass chain-specific clients (e.g. Base, whose OP-stack formatters change the
 * client type), so the public signatures are generic. Our calls here only send plain
 * calldata, which every EVM chain formats the same way, so we use the base type inside.
 */
function asBaseWallet<chain extends Chain>(client: SendingClient<chain>): SendingClient {
  return client as unknown as SendingClient;
}

function asBaseRead<chain extends Chain>(client: ReadClient<chain>): ReadClient {
  return client as unknown as ReadClient;
}

export class ChainError extends Error {
  override readonly name: string = "ChainError";
}

/**
 * Deploys a Safe with the given owners and threshold (D2, D17), then reads it back
 * to confirm owners and threshold are exactly as requested.
 */
export async function deploySafe<chain extends Chain>(params: {
  publicClient: ReadClient<chain>;
  walletClient: SendingClient<chain>;
  owners: readonly Address[];
  threshold: number;
  saltNonce: bigint;
}): Promise<Address> {
  const { publicClient, owners, threshold, saltNonce } = params;
  const walletClient = asBaseWallet(params.walletClient);
  const unique = new Set(owners.map((o) => o.toLowerCase()));
  if (unique.size !== owners.length) throw new ChainError("Safe owners must be unique.");
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > owners.length) {
    throw new ChainError("Threshold must be between 1 and the number of owners.");
  }

  const contracts = safeContracts(await publicClient.getChainId());
  const required: readonly [string, Address][] = [
    ["singleton", contracts.singleton],
    ["proxy factory", contracts.proxyFactory],
    ["fallback handler", contracts.fallbackHandler],
  ];
  for (const [name, address] of required) {
    const code = await publicClient.getCode({ address });
    if (code === undefined || code === "0x") throw new ChainError(`No contract code for Safe ${name} at ${address}.`);
  }

  const hash = await walletClient.writeContract({
    address: contracts.proxyFactory,
    abi: safeProxyFactoryAbi,
    functionName: "createProxyWithNonce",
    args: [contracts.singleton, safeInitializer(contracts, { owners, threshold, saltNonce }), saltNonce],
  });
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  const created = parseEventLogs({ abi: safeProxyFactoryAbi, eventName: "ProxyCreation", logs: receipt.logs }).find(
    (log) => log.address.toLowerCase() === contracts.proxyFactory.toLowerCase(),
  );
  if (receipt.status !== "success" || created === undefined) throw new ChainError("Safe deployment failed.");
  const safe = getAddress(created.args.proxy);

  const [onChainOwners, onChainThreshold] = await Promise.all([
    publicClient.readContract({ address: safe, abi: safeAbi, functionName: "getOwners" }),
    publicClient.readContract({ address: safe, abi: safeAbi, functionName: "getThreshold" }),
  ]);
  const sameOwners =
    onChainOwners.length === unique.size && onChainOwners.every((owner) => unique.has(owner.toLowerCase()));
  if (!sameOwners || onChainThreshold !== BigInt(threshold)) {
    throw new ChainError("Deployed Safe does not match the requested owners and threshold.");
  }
  return safe;
}

/** The Safe's next nonce, now or as of a block. */
export async function readSafeNonce<chain extends Chain>(publicClient: ReadClient<chain>, safe: Address, blockNumber?: bigint): Promise<bigint> {
  return publicClient.readContract({ address: safe, abi: safeAbi, functionName: "nonce", ...(blockNumber === undefined ? {} : { blockNumber }) });
}

/** First entry of Safe's module linked list. */
const MODULES_SENTINEL: Address = "0x0000000000000000000000000000000000000001";

export interface SafeSetup {
  readonly owners: readonly Address[];
  readonly threshold: bigint;
  /** Enabled modules. A module can move funds without any owner signature. */
  readonly modules: readonly Address[];
  readonly nonce: bigint;
}

/** Reads what decides who can move a Safe's funds: owners, threshold and modules. */
export async function readSafeSetup<chain extends Chain>(publicClient: ReadClient<chain>, safe: Address): Promise<SafeSetup> {
  const code = await publicClient.getCode({ address: safe });
  if (code === undefined || code === "0x") throw new ChainError(`No contract at ${safe}.`);
  const [owners, threshold, [modules], nonce] = await Promise.all([
    publicClient.readContract({ address: safe, abi: safeAbi, functionName: "getOwners" }),
    publicClient.readContract({ address: safe, abi: safeAbi, functionName: "getThreshold" }),
    // Any module at all is disqualifying, so the first page is enough to decide.
    publicClient.readContract({ address: safe, abi: safeAbi, functionName: "getModulesPaginated", args: [MODULES_SENTINEL, 10n] }),
    publicClient.readContract({ address: safe, abi: safeAbi, functionName: "nonce" }),
  ]);
  return { owners, threshold, modules, nonce };
}

export class GasPriceTooHighError extends ChainError {
  override readonly name = "GasPriceTooHighError";
}

/** Throws GasPriceTooHighError when the network's fee is above our ceiling. */
export async function assertFeesBelow<chain extends Chain>(publicClient: ReadClient<chain>, maxFeePerGas: bigint) {
  const fees = await asBaseRead(publicClient).estimateFeesPerGas();
  if (fees.maxFeePerGas > maxFeePerGas) {
    throw new GasPriceTooHighError(`Network fee ${fees.maxFeePerGas.toString()} wei/gas is above our ceiling of ${maxFeePerGas.toString()}.`);
  }
  return fees;
}

/**
 * Whether there is a contract at an address. An ordinary wallet that delegates its code
 * (EIP-7702, e.g. MetaMask smart accounts) doesn't count: its key still signs for it.
 */
export async function hasContract<chain extends Chain>(publicClient: ReadClient<chain>, address: Address): Promise<boolean> {
  const code = (await publicClient.getCode({ address })) ?? "0x";
  return code !== "0x" && !/^0xef0100[0-9a-f]{40}$/i.test(code);
}

/** Where a Safe with this setup will be deployed. */
export async function readPredictedSafe<chain extends Chain>(publicClient: ReadClient<chain>, chainId: number, deployment: SafeDeployment): Promise<Address> {
  const contracts = safeContracts(chainId);
  const creationCode = await publicClient.readContract({ address: contracts.proxyFactory, abi: safeProxyFactoryAbi, functionName: "proxyCreationCode" });
  return predictSafeAddress(contracts, deployment, creationCode);
}

/** Sends a Safe deployment from our gas wallet, under the same fee ceiling, without waiting. */
export async function sendSafeDeployment<chain extends Chain>(params: {
  publicClient: ReadClient<chain>;
  walletClient: SendingClient<chain>;
  chainId: number;
  deployment: SafeDeployment;
  maxFeePerGas: bigint;
}): Promise<Hex> {
  const contracts = safeContracts(params.chainId);
  return sendFromGasWallet({ ...params, to: contracts.proxyFactory, data: encodeSafeDeployment(contracts, params.deployment) });
}

/** Waits for a transaction. Throws if it reverted, or on timeout. */
export async function confirmTransaction<chain extends Chain>(publicClient: ReadClient<chain>, hash: Hex, timeoutMs: number): Promise<void> {
  const receipt = await publicClient.waitForTransactionReceipt({ hash, timeout: timeoutMs });
  if (receipt.status !== "success") throw new ChainError(`Transaction ${hash} reverted.`);
}

/** Gas: the node's estimate plus 20%, never above the fee ceiling. Throws if it would revert. */
async function sendFromGasWallet<chain extends Chain>(params: {
  publicClient: ReadClient<chain>;
  walletClient: SendingClient<chain>;
  to: Address;
  data: Hex;
  maxFeePerGas: bigint;
}): Promise<Hex> {
  const { publicClient, to, data, maxFeePerGas } = params;
  const walletClient = asBaseWallet(params.walletClient);
  const fees = await assertFeesBelow(publicClient, maxFeePerGas);
  const gas = await asBaseRead(publicClient).estimateGas({ account: walletClient.account, to, data });
  return walletClient.sendTransaction({
    to,
    data,
    gas: (gas * 6n) / 5n,
    maxFeePerGas: fees.maxFeePerGas,
    maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
  });
}

/**
 * Sends a fully signed Safe transaction from our gas wallet (D29) and returns the
 * Ethereum transaction hash without waiting. Gas: the node's estimate plus 20%, and
 * never above the fee ceiling, so a fee spike can't drain the gas wallet.
 * Throws if the transaction would revert (estimation fails).
 */
export async function sendSafeTransaction<chain extends Chain>(params: {
  publicClient: ReadClient<chain>;
  walletClient: SendingClient<chain>;
  safe: Address;
  safeTx: SafeTx;
  signatures: Hex;
  maxFeePerGas: bigint;
}): Promise<Hex> {
  const { safe, safeTx, signatures, ...rest } = params;
  return sendFromGasWallet({ ...rest, to: safe, data: encodeExecTransaction(safeTx, signatures) });
}

export interface SafeExecution {
  readonly transactionHash: Hex;
  readonly blockNumber: bigint;
}

/** Whether a transaction succeeded and the Safe emitted ExecutionSuccess for this Safe transaction. */
function executed(receipt: Pick<TransactionReceipt, "status" | "logs">, safe: Address, safeTxHash: Hex): boolean {
  return (
    receipt.status === "success" &&
    parseEventLogs({ abi: safeAbi, eventName: "ExecutionSuccess", logs: receipt.logs }).some(
      (log) => log.address.toLowerCase() === safe.toLowerCase() && log.args.txHash.toLowerCase() === safeTxHash.toLowerCase(),
    )
  );
}

/**
 * Whether an Ethereum transaction we sent executed this Safe transaction, without waiting.
 * Null if it isn't mined, or didn't execute it.
 */
export async function readSafeExecution<chain extends Chain>(
  publicClient: ReadClient<chain>,
  hash: Hex,
  safe: Address,
  safeTxHash: Hex,
): Promise<SafeExecution | null> {
  try {
    const receipt = await asBaseRead(publicClient).getTransactionReceipt({ hash });
    return executed(receipt, safe, safeTxHash) ? { transactionHash: hash, blockNumber: receipt.blockNumber } : null;
  } catch (error) {
    if (error instanceof TransactionReceiptNotFoundError) return null;
    throw error;
  }
}

/**
 * Waits for an Ethereum transaction and confirms the Safe emitted ExecutionSuccess
 * for exactly this Safe transaction hash. Throws otherwise, or on timeout.
 */
export async function confirmSafeExecution<chain extends Chain>(params: {
  publicClient: ReadClient<chain>;
  hash: Hex;
  safe: Address;
  expectedSafeTxHash: Hex;
  timeoutMs?: number;
}): Promise<SafeExecution> {
  const { publicClient, hash, safe, expectedSafeTxHash } = params;
  const receipt = await publicClient.waitForTransactionReceipt({ hash, timeout: params.timeoutMs ?? 60_000 });
  if (!executed(receipt, safe, expectedSafeTxHash)) {
    throw new ChainError(`Safe transaction ${expectedSafeTxHash} did not execute successfully.`);
  }
  return { transactionHash: hash, blockNumber: receipt.blockNumber };
}

/**
 * Searches blocks `from`..`to` for the execution of a Safe transaction, whoever broadcast
 * it. Used to reconcile after an uncertain broadcast (O24, docs/adr/0006). It may stop
 * early: "not found" is conclusive only when `searchedTo` reaches `to`.
 */
export async function findSafeExecution<chain extends Chain>(
  publicClient: ReadClient<chain>,
  safe: Address,
  safeTxHash: Hex,
  from: bigint,
  to: bigint,
): Promise<BlockSearch<SafeExecution>> {
  return searchBlocks({
    from,
    to,
    find: async (fromBlock, toBlock) => {
      const logs = await publicClient.getContractEvents({
        address: safe,
        abi: safeAbi,
        eventName: "ExecutionSuccess",
        args: { txHash: safeTxHash },
        fromBlock,
        toBlock,
      });
      const first = logs[0];
      return first === undefined ? null : { transactionHash: first.transactionHash, blockNumber: first.blockNumber };
    },
  });
}

/** Submits a fully signed Safe transaction and waits for it to execute (L1 tests and demo). */
export async function executeSafeTransaction<chain extends Chain>(params: {
  publicClient: ReadClient<chain>;
  walletClient: SendingClient<chain>;
  safe: Address;
  safeTx: SafeTx;
  signatures: Hex;
  expectedSafeTxHash: Hex;
}): Promise<SafeExecution> {
  const walletClient = asBaseWallet(params.walletClient);
  const hash = await walletClient.sendTransaction({ to: params.safe, data: encodeExecTransaction(params.safeTx, params.signatures) });
  return confirmSafeExecution({ publicClient: params.publicClient, hash, safe: params.safe, expectedSafeTxHash: params.expectedSafeTxHash });
}
