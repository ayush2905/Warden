import type { Asset } from "@agent-compliance/core";
import { inspectSafeTx, packSignatures, safeTxHash, type SafeTx } from "@agent-compliance/evm";
import { isAddress, recoverAddress, type Address, type Hex } from "viem";
import { z } from "zod";
import type { KeyProvider } from "./key-provider.js";
import type { ApprovalLedger } from "./ledger.js";

export type RefusalCode =
  | "INVALID_REQUEST"
  | "DELEGATECALL_FORBIDDEN"
  | "NATIVE_VALUE_FORBIDDEN"
  | "GAS_REFUND_FORBIDDEN"
  | "TARGET_NOT_ALLOWED"
  | "CALLDATA_NOT_TRANSFER"
  | "CALLDATA_NONCANONICAL"
  | "NOT_APPROVED"
  | "APPROVAL_EXPIRED"
  | "APPROVAL_MISMATCH"
  | "APPROVAL_ALREADY_USED"
  | "AGENT_SIGNATURE_INVALID"
  | "SIGNER_ERROR";

export type CoSignResult =
  | {
      readonly ok: true;
      readonly safeTxHash: Hex;
      readonly safeTx: SafeTx;
      /** Agent + engine signatures, packed in Safe's required order. Broadcast immediately (D29). */
      readonly signatures: Hex;
    }
  | { readonly ok: false; readonly code: RefusalCode; readonly message: string };

export interface Signer {
  readonly address: Address;
  /** Never throws. Anything unexpected is a refusal (D4). */
  coSign(request: unknown): Promise<CoSignResult>;
}

export interface SignerOptions {
  readonly keyProvider: KeyProvider;
  readonly ledger: ApprovalLedger;
  /** Allowed assets, from the same engine config the core uses (D5). */
  readonly assets: readonly Asset[];
  /** Current time in Unix ms. Injected for tests. */
  readonly now: () => number;
}

const address = z
  .string()
  .refine((value) => /^0x[0-9a-fA-F]{40}$/.test(value) && isAddress(value, { strict: false }), "invalid address")
  .transform((value) => value.toLowerCase() as Address);

const uint256 = z
  .string()
  .max(78)
  .regex(/^(0|[1-9][0-9]*)$/)
  .transform((value) => BigInt(value))
  .refine((value) => value < 1n << 256n);

const requestSchema = z.strictObject({
  chainId: z.int().positive(),
  safe: address,
  safeTx: z.strictObject({
    to: address,
    value: uint256,
    data: z
      .string()
      .max(20_000)
      .regex(/^0x([0-9a-fA-F]{2})*$/)
      .transform((value) => value.toLowerCase() as Hex),
    operation: z.union([z.literal(0), z.literal(1)]),
    safeTxGas: uint256,
    baseGas: uint256,
    gasPrice: uint256,
    gasToken: address,
    refundReceiver: address,
    nonce: uint256,
  }),
  // Exactly one signature: the agent's. A fully signed transaction is never accepted (D33).
  agentSignature: z
    .string()
    .regex(/^0x[0-9a-fA-F]{130}$/)
    .transform((value) => value.toLowerCase() as Hex),
});

/**
 * The isolated co-signer (D12, D29, D31). It signs a Safe transaction only when:
 * 1. the transaction is exactly an allowed token transfer (no delegatecall, no calls
 *    to the Safe itself, no ETH, no gas refunds, canonical calldata);
 * 2. it recomputes the Safe transaction hash itself and finds an unexpired, unused
 *    approve record for exactly that hash, chain and Safe;
 * 3. the decoded transfer matches what was approved;
 * 4. the agent's signature over that hash is valid and from the registered agent key.
 * It signs last: its signature only ever completes an already agent-signed transaction.
 */
export function createSigner(options: SignerOptions): Signer {
  const { keyProvider, ledger, now } = options;

  async function coSign(rawRequest: unknown): Promise<CoSignResult> {
    try {
      const parsed = requestSchema.safeParse(rawRequest);
      if (!parsed.success) {
        return refuse("INVALID_REQUEST", "Co-sign request is malformed.");
      }
      const { chainId, safe, safeTx, agentSignature } = parsed.data;

      const allowedTokens = options.assets.filter((a) => a.chainId === chainId).map((a) => a.token);
      const inspection = inspectSafeTx(safeTx, allowedTokens);
      if (!inspection.ok) return refuse(inspection.code, inspection.message);

      // Never trust a hash from the request: recompute it from the transaction itself.
      const hash = safeTxHash(safeTx, { chainId, safe });
      const key = { chainId, safe, safeTxHash: hash };

      const approval = await ledger.get(key);
      if (approval === null) return refuse("NOT_APPROVED", "No approve record for this exact Safe transaction.");
      if (now() > approval.signBy) return refuse("APPROVAL_EXPIRED", "The signing window for this approval has passed.");

      const { transfer } = inspection;
      if (
        transfer.token !== approval.token.toLowerCase() ||
        transfer.to !== approval.to.toLowerCase() ||
        transfer.amount !== approval.amount
      ) {
        return refuse("APPROVAL_MISMATCH", "Transaction does not match what the engine approved.");
      }

      const v = Number.parseInt(agentSignature.slice(-2), 16);
      if (v !== 27 && v !== 28) {
        return refuse("AGENT_SIGNATURE_INVALID", "Agent signature must be plain ECDSA (v = 27 or 28).");
      }
      const recovered = await recoverAddress({ hash, signature: agentSignature }).catch(() => null);
      if (recovered?.toLowerCase() !== approval.agentSigner.toLowerCase()) {
        return refuse("AGENT_SIGNATURE_INVALID", "Agent signature is not from the registered agent key.");
      }

      // Last check before signing: each approval yields at most one signature.
      if (!(await ledger.consume(key))) {
        return refuse("APPROVAL_ALREADY_USED", "This approval has already been used.");
      }

      const engineSignature = await keyProvider.signDigest(hash);
      const signatures = packSignatures([
        { signer: approval.agentSigner, signature: agentSignature },
        { signer: keyProvider.address, signature: engineSignature },
      ]);
      return { ok: true, safeTxHash: hash, safeTx, signatures };
    } catch {
      return refuse("SIGNER_ERROR", "Unexpected error while co-signing; refusing.");
    }
  }

  return Object.freeze({ address: keyProvider.address, coSign });
}

function refuse(code: RefusalCode, message: string): CoSignResult {
  return { ok: false, code, message };
}
