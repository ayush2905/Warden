import type { SafeTx } from "@agent-compliance/evm";
import type { Address, Hex } from "viem";

/** A Safe transaction as JSON: integers as decimal strings. */
export interface SafeTxJson {
  readonly to: Address;
  readonly value: string;
  readonly data: Hex;
  readonly operation: number;
  readonly safeTxGas: string;
  readonly baseGas: string;
  readonly gasPrice: string;
  readonly gasToken: Address;
  readonly refundReceiver: Address;
  readonly nonce: string;
}

export function safeTxToJson(tx: SafeTx): SafeTxJson {
  return {
    to: tx.to,
    value: tx.value.toString(),
    data: tx.data,
    operation: tx.operation,
    safeTxGas: tx.safeTxGas.toString(),
    baseGas: tx.baseGas.toString(),
    gasPrice: tx.gasPrice.toString(),
    gasToken: tx.gasToken,
    refundReceiver: tx.refundReceiver,
    nonce: tx.nonce.toString(),
  };
}

/** Only for our own stored rows: the signer re-validates everything it receives. */
export function safeTxFromJson(json: SafeTxJson): SafeTx {
  return {
    to: json.to,
    value: BigInt(json.value),
    data: json.data,
    operation: json.operation,
    safeTxGas: BigInt(json.safeTxGas),
    baseGas: BigInt(json.baseGas),
    gasPrice: BigInt(json.gasPrice),
    gasToken: json.gasToken,
    refundReceiver: json.refundReceiver,
    nonce: BigInt(json.nonce),
  };
}
