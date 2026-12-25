import {
  concat,
  decodeFunctionData,
  encodeFunctionData,
  hashTypedData,
  parseAbi,
  size,
  slice,
  toFunctionSelector,
  zeroAddress,
  type Address,
  type Hex,
} from "viem";
import { erc20Abi, safeAbi } from "./abis.js";

/** A Safe v1.4.1 transaction, as hashed and executed by the Safe contract. */
export interface SafeTx {
  readonly to: Address;
  readonly value: bigint;
  readonly data: Hex;
  /** 0 = CALL, 1 = DELEGATECALL. We only ever allow 0. */
  readonly operation: number;
  readonly safeTxGas: bigint;
  readonly baseGas: bigint;
  readonly gasPrice: bigint;
  readonly gasToken: Address;
  readonly refundReceiver: Address;
  readonly nonce: bigint;
}

export const SAFE_TX_TYPES = {
  SafeTx: [
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "data", type: "bytes" },
    { name: "operation", type: "uint8" },
    { name: "safeTxGas", type: "uint256" },
    { name: "baseGas", type: "uint256" },
    { name: "gasPrice", type: "uint256" },
    { name: "gasToken", type: "address" },
    { name: "refundReceiver", type: "address" },
    { name: "nonce", type: "uint256" },
  ],
} as const;

export const TRANSFER_SELECTOR = toFunctionSelector("transfer(address,uint256)");

/** Only `transfer`: decoding against this ABI can't yield any other function. */
const transferAbi = parseAbi(["function transfer(address to, uint256 amount) returns (bool)"]);

/**
 * Builds the only transaction shape we sign (D5, D16): a plain CALL to the token's
 * `transfer`, with no ETH value and no gas refund.
 */
export function buildTransferTx(params: { token: Address; to: Address; amount: bigint; nonce: bigint }): SafeTx {
  return {
    to: params.token,
    value: 0n,
    data: encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [params.to, params.amount] }),
    operation: 0,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce: params.nonce,
  };
}

/**
 * EIP-712 hash of a Safe transaction: what owners sign. Includes the chain id and
 * Safe address, so a signature can't be replayed on another chain or Safe.
 */
export function safeTxHash(tx: SafeTx, wallet: { chainId: number; safe: Address }): Hex {
  return hashTypedData({
    domain: { chainId: wallet.chainId, verifyingContract: wallet.safe },
    types: SAFE_TX_TYPES,
    primaryType: "SafeTx",
    message: tx,
  });
}

export interface DecodedTransfer {
  readonly token: Address;
  readonly to: Address;
  readonly amount: bigint;
}

export type InspectionCode =
  | "DELEGATECALL_FORBIDDEN"
  | "NATIVE_VALUE_FORBIDDEN"
  | "GAS_REFUND_FORBIDDEN"
  | "TARGET_NOT_ALLOWED"
  | "CALLDATA_NOT_TRANSFER"
  | "CALLDATA_NONCANONICAL";

export type Inspection =
  | { readonly ok: true; readonly transfer: DecodedTransfer }
  | { readonly ok: false; readonly code: InspectionCode; readonly message: string };

/**
 * Decides whether a Safe transaction is exactly an allowed token transfer (D3, D5).
 * Everything else is refused: delegatecall (runs arbitrary code as the Safe), calls
 * to the Safe itself (owner, threshold, module or guard changes), MultiSend bundles,
 * approve/transferFrom, ETH value, gas refunds (which can drain the Safe to a
 * refund receiver), and calldata with extra or non-canonical bytes.
 */
export function inspectSafeTx(tx: SafeTx, allowedTokens: readonly Address[]): Inspection {
  if (tx.operation !== 0) {
    return { ok: false, code: "DELEGATECALL_FORBIDDEN", message: "Only plain calls are allowed, never delegatecall." };
  }
  if (tx.value !== 0n) {
    return { ok: false, code: "NATIVE_VALUE_FORBIDDEN", message: "Transactions may not send native ETH." };
  }
  if (
    tx.safeTxGas !== 0n ||
    tx.baseGas !== 0n ||
    tx.gasPrice !== 0n ||
    tx.gasToken.toLowerCase() !== zeroAddress ||
    tx.refundReceiver.toLowerCase() !== zeroAddress
  ) {
    return { ok: false, code: "GAS_REFUND_FORBIDDEN", message: "Gas refund parameters must all be zero." };
  }
  const target = tx.to.toLowerCase();
  if (!allowedTokens.some((token) => token.toLowerCase() === target)) {
    return { ok: false, code: "TARGET_NOT_ALLOWED", message: `Target ${tx.to} is not an allowed token contract.` };
  }
  if (size(tx.data) < 4 || slice(tx.data, 0, 4).toLowerCase() !== TRANSFER_SELECTOR) {
    return { ok: false, code: "CALLDATA_NOT_TRANSFER", message: "Calldata is not an ERC-20 transfer." };
  }

  let recipient: Address;
  let amount: bigint;
  try {
    [recipient, amount] = decodeFunctionData({ abi: transferAbi, data: tx.data }).args;
  } catch {
    return { ok: false, code: "CALLDATA_NONCANONICAL", message: "Transfer calldata could not be decoded." };
  }
  // Re-encoding must reproduce the exact bytes: no trailing data, no dirty padding.
  const canonical = encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [recipient, amount] });
  if (canonical.toLowerCase() !== tx.data.toLowerCase()) {
    return { ok: false, code: "CALLDATA_NONCANONICAL", message: "Transfer calldata has extra or non-canonical bytes." };
  }

  return {
    ok: true,
    transfer: { token: target as Address, to: recipient.toLowerCase() as Address, amount },
  };
}

export interface OwnerSignature {
  readonly signer: Address;
  readonly signature: Hex;
}

/**
 * Packs ECDSA owner signatures the way Safe requires: sorted by owner address,
 * ascending, concatenated. Only plain ECDSA signatures (v = 27 or 28) are accepted,
 * never eth_sign, contract or pre-approved-hash signature types.
 */
export function packSignatures(signatures: readonly OwnerSignature[]): Hex {
  const owners = signatures.map((s) => s.signer.toLowerCase());
  if (new Set(owners).size !== owners.length) throw new Error("Duplicate signer");
  for (const { signature } of signatures) {
    if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) throw new Error("Signature must be 65 bytes");
    const v = Number.parseInt(signature.slice(-2), 16);
    if (v !== 27 && v !== 28) throw new Error("Signature must be plain ECDSA (v = 27 or 28)");
  }
  const sorted = [...signatures].sort((a, b) => (a.signer.toLowerCase() < b.signer.toLowerCase() ? -1 : 1));
  return concat(sorted.map((s) => s.signature));
}

/** Calldata for Safe.execTransaction. */
export function encodeExecTransaction(tx: SafeTx, signatures: Hex): Hex {
  return encodeFunctionData({
    abi: safeAbi,
    functionName: "execTransaction",
    args: [
      tx.to,
      tx.value,
      tx.data,
      tx.operation,
      tx.safeTxGas,
      tx.baseGas,
      tx.gasPrice,
      tx.gasToken,
      tx.refundReceiver,
      signatures,
    ],
  });
}
