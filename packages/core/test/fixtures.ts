import { createEngine } from "../src/index.js";
import type { Decision, RuleResult } from "../src/index.js";

/** Base Sepolia chain id. */
export const CHAIN_ID = 84532;

/** Fixed clock for deterministic tests. */
export const T0 = 1_800_000_000_000;
export const MINUTE = 60_000;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

/** Deterministic fake address from a number. NOT real contracts or wallets. */
export function addr(n: number | bigint): `0x${string}` {
  return `0x${BigInt(n).toString(16).padStart(40, "0")}`;
}

/** Fake test token standing in for USDC. Real addresses come from Circle's docs in L1. */
export const TEST_USDC = addr(0xa11ce);
export const OTHER_TOKEN = addr(0xbeef);
export const SUPPLIER_A = addr(0xa);
export const SUPPLIER_B = addr(0xb);
export const UNKNOWN = addr(0xbad);

/** Whole USDC to base units, as the canonical decimal string the API sends. */
export function usdc(whole: number | bigint): string {
  return (BigInt(whole) * 1_000_000n).toString();
}

export const TENANT = "tenant-acme";
export const AGENT = "agent-treasury-1";
export const INTENT = "intent-0001";

export const testConfig = {
  version: "test-config-1",
  assets: [{ chainId: CHAIN_ID, token: TEST_USDC, symbol: "USDC", decimals: 6 }],
  screeningMaxAgeMs: 5 * MINUTE,
  maxIntentTtlMs: 15 * MINUTE,
};

export interface RawPolicy {
  tenantId: string;
  agentId: string;
  policyId: string;
  version: number;
  perTxCap: string;
  rolling24hCap: string;
  approvalThreshold: string;
  holdTtlMs: number;
  whitelist: string[];
}

export interface RawProposal {
  kind: string;
  chainId: number;
  token: string;
  to: string;
  amount: string;
}

export interface RawScreening {
  address: string;
  status: string;
  provider: string;
  checkedAt: number;
}

export interface RawApproval {
  intentId: string;
  approverId: string;
  approvedAt: number;
}

export interface RawInput {
  tenantId: string;
  agentId: string;
  intentId: string;
  initiatorId: string;
  now: number;
  submittedAt: number;
  intentExpiresAt: number;
  proposal: RawProposal;
  rolling24hCommitted: string;
  screening: RawScreening;
  approval: RawApproval | null;
}

/** Acme's policy: cap 50k per tx, 100k per 24h, approval above 10k, two suppliers. */
export function rawPolicy(overrides: Partial<RawPolicy> = {}): RawPolicy {
  return {
    tenantId: TENANT,
    agentId: AGENT,
    policyId: "policy-acme-treasury",
    version: 1,
    perTxCap: usdc(50_000),
    rolling24hCap: usdc(100_000),
    approvalThreshold: usdc(10_000),
    holdTtlMs: DAY,
    whitelist: [SUPPLIER_A, SUPPLIER_B],
    ...overrides,
  };
}

export interface InputOverrides extends Partial<Omit<RawInput, "proposal" | "screening">> {
  proposal?: Partial<RawProposal>;
  screening?: Partial<RawScreening>;
}

/**
 * A valid 1,000 USDC payment to supplier A, screened clear one second ago.
 * If you override `proposal.to` but not `screening.address`, the screening
 * follows the new destination (the API always screens the real destination).
 */
export function rawInput(overrides: InputOverrides = {}): RawInput {
  const { proposal, screening, ...rest } = overrides;
  const fullProposal: RawProposal = {
    kind: "erc20_transfer",
    chainId: CHAIN_ID,
    token: TEST_USDC,
    to: SUPPLIER_A,
    amount: usdc(1_000),
    ...proposal,
  };
  return {
    tenantId: TENANT,
    agentId: AGENT,
    intentId: INTENT,
    initiatorId: AGENT,
    now: T0,
    submittedAt: T0,
    intentExpiresAt: T0 + 5 * MINUTE,
    rolling24hCommitted: "0",
    approval: null,
    ...rest,
    proposal: fullProposal,
    screening: {
      address: fullProposal.to,
      status: "clear",
      provider: "trm-sanctions",
      checkedAt: T0 - 1000,
      ...screening,
    },
  };
}

/** A valid human approval for the default intent. */
export function approvalBy(approverId = "user-alice", approvedAt = T0): RawApproval {
  return { intentId: INTENT, approverId, approvedAt };
}

export const engine = createEngine({ config: testConfig });

export function resultOf(decision: Decision, ruleId: string): RuleResult {
  const found = decision.results.find((result) => result.ruleId === ruleId);
  if (found === undefined) throw new Error(`No result for rule ${ruleId}`);
  return found;
}

export function codes(decision: Decision): string[] {
  return decision.reasons.map((reason) => reason.code);
}
