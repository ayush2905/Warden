import { keccak256, toHex, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { CHAIN, PAYMENT_INTENT_TYPES, paymentIntentDomain, usdcAddress } from "../src/index.js";
import type { AgentRegistration } from "../src/index.js";

/** Deterministic TEST-ONLY keys derived from labels. Never use for real funds. */
export function testKey(label: string): Hex {
  return keccak256(toHex(`agent-compliance-test:${label}`));
}

export const agent = privateKeyToAccount(testKey("agent"));
export const stranger = privateKeyToAccount(testKey("stranger"));

export const CHAIN_ID = CHAIN.BASE_SEPOLIA;
export const USDC = usdcAddress(CHAIN_ID);
/** Placeholder Safe and supplier addresses for offline tests. */
export const SAFE: Address = "0x5afe00000000000000000000000000000000a11c";
export const OTHER_SAFE: Address = "0x5afe00000000000000000000000000000000b0b0";
export const SUPPLIER: Address = "0x00000000000000000000000000000000000000aa";
export const T0 = 1_800_000_000_000;

export const registration: AgentRegistration = {
  tenantId: "tenant-acme",
  agentId: "agent-treasury-1",
  chainId: CHAIN_ID,
  safe: SAFE,
  agentAddress: agent.address,
};

export interface RawIntent {
  intentId: string;
  tenantId: string;
  agentId: string;
  token: string;
  to: string;
  amount: string;
  validUntilMs: string;
}

export function rawIntent(overrides: Partial<RawIntent> = {}): RawIntent {
  return {
    intentId: "inv-1001",
    tenantId: "tenant-acme",
    agentId: "agent-treasury-1",
    token: USDC,
    to: SUPPLIER,
    amount: "4200000000",
    validUntilMs: String(T0 + 5 * 60_000),
    ...overrides,
  };
}

/** Signs an intent the way the agent's code will (EIP-712). */
export async function signIntent(
  intent: RawIntent,
  options: { signer?: typeof agent; chainId?: number; safe?: Address } = {},
) {
  const signer = options.signer ?? agent;
  const chainId = options.chainId ?? CHAIN_ID;
  const safe = options.safe ?? SAFE;
  const signature = await signer.signTypedData({
    domain: paymentIntentDomain(chainId, safe),
    types: PAYMENT_INTENT_TYPES,
    primaryType: "PaymentIntent",
    message: {
      ...intent,
      token: intent.token as Address,
      to: intent.to as Address,
      amount: BigInt(intent.amount),
      validUntilMs: BigInt(intent.validUntilMs),
    },
  });
  return { chainId, safe, intent, signature };
}
