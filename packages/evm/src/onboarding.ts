import { getTypesForEIP712Domain, recoverTypedDataAddress, serializeTypedData, type Address, type Hex, type TypedDataDefinition, type TypedDataParameter } from "viem";

/**
 * Proof of key control for onboarding (D43): each future Safe owner signs this EIP-712
 * message. It names the tenant, agent, every owner, the Safe's address and a random
 * onboarding id, so a proof can't be reused for another agent, wallet, chain or role.
 * It moves no funds and authorizes no payment.
 */
export const KEY_PROOF_TYPES = {
  KeyProof: [
    { name: "statement", type: "string" },
    { name: "role", type: "string" },
    { name: "onboardingId", type: "string" },
    { name: "tenantId", type: "string" },
    { name: "agentId", type: "string" },
    { name: "agentKey", type: "address" },
    { name: "backupKey", type: "address" },
    { name: "coSignerKey", type: "address" },
    { name: "expiresAtMs", type: "uint64" },
  ],
} as const;

export type KeyRole = "agent" | "backup";

export interface OnboardingTerms {
  readonly chainId: number;
  /** Where the Safe will be deployed. The address itself commits to its owners and threshold. */
  readonly safe: Address;
  readonly onboardingId: string;
  readonly tenantId: string;
  readonly agentId: string;
  readonly agentAddress: Address;
  readonly backupAddress: Address;
  readonly engineAddress: Address;
  readonly expiresAtMs: bigint;
}

const STATEMENTS: Readonly<Record<KeyRole, string>> = {
  agent: "I control this agent key. It becomes one of three owners of this Safe; any two owners can move its funds.",
  backup: "I control this backup key and will keep it safe. It becomes one of three owners of this Safe; any two owners can move its funds.",
};

export function keyProofTypedData(terms: OnboardingTerms, role: KeyRole) {
  return {
    domain: { name: "Agent Compliance Onboarding", version: "1", chainId: terms.chainId, verifyingContract: terms.safe },
    types: KEY_PROOF_TYPES,
    primaryType: "KeyProof",
    message: {
      statement: STATEMENTS[role],
      role,
      onboardingId: terms.onboardingId,
      tenantId: terms.tenantId,
      agentId: terms.agentId,
      agentKey: terms.agentAddress,
      backupKey: terms.backupAddress,
      coSignerKey: terms.engineAddress,
      expiresAtMs: terms.expiresAtMs,
    },
  } as const;
}

/** The same message as JSON, ready for a wallet's eth_signTypedData_v4 or `cast wallet sign --data`. */
export function keyProofJson(terms: OnboardingTerms, role: KeyRole): string {
  const typed = keyProofTypedData(terms, role);
  const types: Record<string, readonly TypedDataParameter[]> = { EIP712Domain: getTypesForEIP712Domain({ domain: typed.domain }), ...typed.types };
  const json = serializeTypedData({ domain: typed.domain, types, primaryType: "KeyProof", message: typed.message } as unknown as TypedDataDefinition);
  return JSON.stringify(JSON.parse(json), null, 2);
}

/** Whether `signature` is this role's key signing exactly these terms. Never throws. */
export async function verifyKeyProof(terms: OnboardingTerms, role: KeyRole, signature: string): Promise<boolean> {
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) return false;
  const expected = role === "agent" ? terms.agentAddress : terms.backupAddress;
  try {
    const signer = await recoverTypedDataAddress({ ...keyProofTypedData(terms, role), signature: signature as Hex });
    return signer.toLowerCase() === expected.toLowerCase();
  } catch {
    return false;
  }
}
