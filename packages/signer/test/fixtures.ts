import { buildTransferTx, safeTxHash, usdcAsset, usdcAddress, type SafeTx } from "@agent-compliance/evm";
import { keccak256, toHex, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { InMemoryApprovalLedger, createSigner, localKeyProvider, type ApprovalRecord } from "../src/index.js";

/** Deterministic TEST-ONLY keys. Never use for real funds. */
export const testKey = (label: string): Hex => keccak256(toHex(`agent-compliance-test:${label}`));

export const CHAIN_ID = 84532;
export const USDC = usdcAddress(CHAIN_ID);
export const SAFE: Address = "0x5afe00000000000000000000000000000000a11c";
export const OTHER_SAFE: Address = "0x5afe00000000000000000000000000000000b0b0";
export const SUPPLIER: Address = "0x00000000000000000000000000000000000000aa";
export const T0 = 1_800_000_000_000;
export const SIGN_WINDOW_MS = 5 * 60_000;

export const agent = privateKeyToAccount(testKey("agent"));
export const stranger = privateKeyToAccount(testKey("stranger"));
export const engineKey = localKeyProvider(testKey("engine"));

export const transfer = (overrides: Partial<{ to: Address; amount: bigint; nonce: bigint }> = {}): SafeTx =>
  buildTransferTx({ token: USDC, to: SUPPLIER, amount: 4_200_000_000n, nonce: 7n, ...overrides });

/** A Safe transaction as JSON on the wire: bigints become decimal strings. */
export function wire(tx: SafeTx): Record<string, unknown> {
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

export function approvalFor(tx: SafeTx, overrides: Partial<ApprovalRecord> = {}): ApprovalRecord {
  return {
    chainId: CHAIN_ID,
    safe: SAFE,
    safeTxHash: safeTxHash(tx, { chainId: CHAIN_ID, safe: SAFE }),
    token: USDC,
    to: SUPPLIER,
    amount: 4_200_000_000n,
    agentSigner: agent.address,
    decisionFingerprint: "f".repeat(64),
    signBy: T0 + SIGN_WINDOW_MS,
    ...overrides,
  };
}

/** A ledger, a signer and a controllable clock: one fresh world per test. */
export function setup(options: { now?: number } = {}) {
  const clock = { now: options.now ?? T0 };
  const ledger = new InMemoryApprovalLedger();
  const signer = createSigner({ keyProvider: engineKey, ledger, assets: [usdcAsset(CHAIN_ID)], now: () => clock.now });
  return { clock, ledger, signer };
}

/** The agent's co-sign request for a transaction, signed by `by` (default: the agent). */
export async function requestFor(
  tx: SafeTx,
  options: { by?: typeof agent; chainId?: number; safe?: Address; signedHash?: Hex } = {},
) {
  const chainId = options.chainId ?? CHAIN_ID;
  const safe = options.safe ?? SAFE;
  const hash = options.signedHash ?? safeTxHash(tx, { chainId, safe });
  const agentSignature = await (options.by ?? agent).sign({ hash });
  return { chainId, safe, safeTx: wire(tx), agentSignature };
}
