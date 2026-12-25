import { hashTypedData, isAddress, recoverTypedDataAddress, type Address, type Hex } from "viem";
import { z } from "zod";

/**
 * A payment intent (D32): an off-chain EIP-712 message the agent signs to ask for
 * a payment. It moves no funds. The domain binds it to one Safe on one chain, so a
 * signed intent can't be replayed against another Safe or chain.
 */
export const PAYMENT_INTENT_TYPES = {
  PaymentIntent: [
    { name: "intentId", type: "string" },
    { name: "tenantId", type: "string" },
    { name: "agentId", type: "string" },
    { name: "token", type: "address" },
    { name: "to", type: "address" },
    { name: "amount", type: "uint256" },
    { name: "validUntilMs", type: "uint64" },
  ],
} as const;

export const PAYMENT_INTENT_DOMAIN_NAME = "Agent Compliance Payment Intent";
export const PAYMENT_INTENT_DOMAIN_VERSION = "1";

export function paymentIntentDomain(chainId: number, safe: Address) {
  return {
    name: PAYMENT_INTENT_DOMAIN_NAME,
    version: PAYMENT_INTENT_DOMAIN_VERSION,
    chainId,
    verifyingContract: safe,
  } as const;
}

export interface PaymentIntent {
  readonly intentId: string;
  readonly tenantId: string;
  readonly agentId: string;
  readonly token: Address;
  readonly to: Address;
  readonly amount: bigint;
  readonly validUntilMs: bigint;
}

export interface SignedIntent {
  readonly chainId: number;
  readonly safe: Address;
  readonly intent: PaymentIntent;
  readonly signature: Hex;
}

const MAX_UINT64 = (1n << 64n) - 1n;
const MAX_UINT256 = (1n << 256n) - 1n;

/** Accepts all-lowercase addresses, or mixed case only with a valid EIP-55 checksum. */
const address = z
  .string()
  .refine((value) => /^0x[0-9a-fA-F]{40}$/.test(value) && isAddress(value, { strict: true }), "invalid address or checksum")
  .transform((value) => value.toLowerCase() as Address);

const uint = (max: bigint) =>
  z
    .string()
    .max(78)
    .regex(/^(0|[1-9][0-9]*)$/, "must be a non-negative integer string")
    .transform((value) => BigInt(value))
    .refine((value) => value <= max, "out of range");

const id = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9._:-]+$/, "may only contain letters, digits, '.', '_', ':' and '-'");

const signedIntentSchema = z.strictObject({
  chainId: z.int().positive(),
  safe: address,
  intent: z.strictObject({
    intentId: id,
    tenantId: id,
    agentId: id,
    token: address,
    to: address,
    amount: uint(MAX_UINT256),
    validUntilMs: uint(MAX_UINT64),
  }),
  // Exactly one 65-byte ECDSA signature (r, s, v).
  signature: z
    .string()
    .regex(/^0x[0-9a-fA-F]{130}$/, "must be a single 65-byte signature")
    .transform((value) => value.toLowerCase() as Hex),
});

/** Where the agent and its wallet are registered. Comes from our database, never from the request. */
export interface AgentRegistration {
  readonly tenantId: string;
  readonly agentId: string;
  readonly chainId: number;
  readonly safe: Address;
  /** The agent's signing key: one of the Safe's owners. */
  readonly agentAddress: Address;
}

export interface VerifiedIntent extends SignedIntent {
  /** EIP-712 hash of the intent: stored as evidence (D32). */
  readonly intentHash: Hex;
}

export type IntentVerification =
  | { readonly ok: true; readonly value: VerifiedIntent }
  | { readonly ok: false; readonly code: IntentErrorCode; readonly message: string };

export type IntentErrorCode =
  | "INTENT_MALFORMED"
  | "INTENT_WRONG_AGENT"
  | "INTENT_WRONG_WALLET"
  | "INTENT_SIGNATURE_INVALID";

/**
 * Checks a signed intent from an untrusted request against the agent's registration:
 * well-formed, for this tenant/agent/Safe/chain, and signed by the agent's key.
 * Expiry and every business rule are left to the core engine.
 */
export async function verifyIntent(raw: unknown, agent: AgentRegistration): Promise<IntentVerification> {
  const parsed = signedIntentSchema.safeParse(raw);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .slice(0, 3)
      .map((issue) => `${issue.path.map(String).join(".")}: ${issue.message}`)
      .join("; ");
    return { ok: false, code: "INTENT_MALFORMED", message: `Intent is malformed: ${detail}` };
  }
  const signed: SignedIntent = parsed.data;

  if (signed.intent.tenantId !== agent.tenantId || signed.intent.agentId !== agent.agentId) {
    return { ok: false, code: "INTENT_WRONG_AGENT", message: "Intent names a different tenant or agent." };
  }
  if (signed.chainId !== agent.chainId || signed.safe !== agent.safe.toLowerCase()) {
    return { ok: false, code: "INTENT_WRONG_WALLET", message: "Intent is for a different Safe or chain." };
  }

  const typed = {
    domain: paymentIntentDomain(signed.chainId, signed.safe),
    types: PAYMENT_INTENT_TYPES,
    primaryType: "PaymentIntent",
    message: signed.intent,
  } as const;

  let signer: Address;
  try {
    signer = await recoverTypedDataAddress({ ...typed, signature: signed.signature });
  } catch {
    return { ok: false, code: "INTENT_SIGNATURE_INVALID", message: "Signature could not be recovered." };
  }
  if (signer.toLowerCase() !== agent.agentAddress.toLowerCase()) {
    return { ok: false, code: "INTENT_SIGNATURE_INVALID", message: "Intent was not signed by the agent's key." };
  }

  return { ok: true, value: { ...signed, intentHash: hashTypedData(typed) } };
}

/** The intent fields as raw core-engine input (strings for amounts, as the engine expects). */
export function intentDecisionFields(verified: VerifiedIntent) {
  const { intent, chainId } = verified;
  return {
    tenantId: intent.tenantId,
    agentId: intent.agentId,
    intentId: intent.intentId,
    initiatorId: intent.agentId,
    intentExpiresAt: Number(intent.validUntilMs > BigInt(Number.MAX_SAFE_INTEGER) ? BigInt(Number.MAX_SAFE_INTEGER) : intent.validUntilMs),
    proposal: {
      kind: "erc20_transfer" as const,
      chainId,
      token: intent.token,
      to: intent.to,
      amount: intent.amount.toString(),
    },
  };
}

/**
 * Single-use intent IDs (D46): a signed intent can only ever be submitted once,
 * even within its validity window. In-memory for L1; Postgres in L2.
 */
export interface IntentRegistry {
  /** True if this is the first time we see the id for this tenant; false otherwise. */
  claim(tenantId: string, intentId: string): Promise<boolean>;
}

export class InMemoryIntentRegistry implements IntentRegistry {
  private readonly seen = new Set<string>();

  claim(tenantId: string, intentId: string): Promise<boolean> {
    const key = JSON.stringify([tenantId, intentId]);
    if (this.seen.has(key)) return Promise.resolve(false);
    this.seen.add(key);
    return Promise.resolve(true);
  }
}
