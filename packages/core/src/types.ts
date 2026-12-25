/**
 * Domain types for the L0 decision engine.
 *
 * All amounts are bigint in the token's base units (USDC has 6 decimals,
 * so 1 USDC = 1_000_000n). All timestamps are Unix epoch milliseconds.
 * Addresses are normalized to lowercase hex at the input boundary.
 */

/** A lowercase, 20-byte EVM address: `0x` + 40 hex characters. */
export type Address = `0x${string}`;

/** What a single rule concludes. */
export type Verdict = "pass" | "hold" | "reject";

/** What the engine concludes for a transaction. */
export type Outcome = "approve" | "hold" | "reject";

/** A token we allow agents to move. Lives in the engine config, not in tenant policy (D5). */
export interface Asset {
  readonly chainId: number;
  readonly token: Address;
  readonly symbol: string;
  readonly decimals: number;
}

/**
 * The decoded transaction we evaluate (D3). v1 supports one action:
 * an ERC-20 `transfer` of an allowlisted asset (D5).
 */
export interface TransferProposal {
  readonly kind: "erc20_transfer";
  readonly chainId: number;
  readonly token: Address;
  readonly to: Address;
  readonly amount: bigint;
}

export type ScreeningStatus = "clear" | "sanctioned" | "unavailable";

/** A frozen screening result. The engine never calls a vendor itself (D7). */
export interface ScreeningSnapshot {
  readonly address: Address;
  readonly status: ScreeningStatus;
  readonly provider: string;
  readonly checkedAt: number;
}

/** A human approval for one held intent (D25, D34). */
export interface HumanApproval {
  readonly intentId: string;
  readonly approverId: string;
  readonly approvedAt: number;
}

/**
 * Everything the engine needs to decide, frozen at decision time (D7).
 * The caller gathers external data (screening, rolling totals) first and stores
 * this input, so the decision can be replayed later with the same result.
 */
export interface DecisionInput {
  readonly tenantId: string;
  readonly agentId: string;
  readonly intentId: string;
  /** Who initiated the transaction. In v1 this is the agent. */
  readonly initiatorId: string;
  /**
   * Decision time. Equals `submittedAt` on first evaluation; later when a held
   * transaction is re-evaluated at human approval (D25).
   */
  readonly now: number;
  /** When we received the agent's intent. */
  readonly submittedAt: number;
  /**
   * When the agent's signed intent stops being valid (D32). Checked against
   * `submittedAt`, not `now`: a held intent stays approvable after this time,
   * up to the policy's hold lifetime.
   */
  readonly intentExpiresAt: number;
  readonly proposal: TransferProposal;
  /**
   * Amount already committed by this agent in the rolling 24h window ending at `now`,
   * for the same asset, excluding this intent. Includes executed, approved and
   * pending-hold amounts (D18).
   */
  readonly rolling24hCommitted: bigint;
  readonly screening: ScreeningSnapshot;
  readonly approval: HumanApproval | null;
}

/** A versioned, tenant-controlled policy for one agent (D9, D18). */
export interface Policy {
  readonly tenantId: string;
  readonly agentId: string;
  readonly policyId: string;
  readonly version: number;
  /** Reject any single transfer above this amount. */
  readonly perTxCap: bigint;
  /** Reject when committed + this amount exceeds this, over a rolling 24h window. */
  readonly rolling24hCap: bigint;
  /** Hold any transfer above this amount for human approval. */
  readonly approvalThreshold: bigint;
  /** How long after submission an intent can still be decided, e.g. a held one approved (D22). */
  readonly holdTtlMs: number;
  /** Destinations the agent may pay. Sorted and deduplicated at parse time. */
  readonly whitelist: readonly Address[];
}

/** Operator-controlled engine settings. Versioned so decisions can be replayed. */
export interface EngineConfig {
  readonly version: string;
  readonly assets: readonly Asset[];
  /** Screening older than this at decision time is treated as unavailable (hold). */
  readonly screeningMaxAgeMs: number;
  /** Intents may not be valid for longer than this from decision time. */
  readonly maxIntentTtlMs: number;
}

/** Context handed to each rule: already parsed and validated. */
export interface EvaluationContext {
  readonly input: DecisionInput;
  readonly policy: Policy;
  readonly config: EngineConfig;
}

export interface RuleResult {
  readonly ruleId: string;
  readonly verdict: Verdict;
  /** Stable machine-readable code, e.g. `PER_TX_CAP_EXCEEDED`. */
  readonly code: string;
  /** Human-readable explanation for the dashboard and evidence pack. */
  readonly message: string;
}

/** One rule. Must be pure: same context, same result (D7, D35). */
export interface Rule {
  readonly id: string;
  evaluate(ctx: EvaluationContext): RuleResult;
}

export interface Decision {
  readonly outcome: Outcome;
  /**
   * Every rule's result, in evaluation order. When the input or policy could not
   * be parsed, this holds a single `reject` result from the validation step.
   */
  readonly results: readonly RuleResult[];
  /** The results that were not `pass`: why the outcome is not `approve`. */
  readonly reasons: readonly RuleResult[];
  readonly policyRef: { readonly policyId: string; readonly version: number } | null;
  readonly engineConfigVersion: string;
  /**
   * SHA-256 over the canonical form of (input, policy, config version).
   * Lets an auditor confirm that a stored input reproduces this decision.
   * Null when the input or policy could not be parsed.
   */
  readonly fingerprint: string | null;
  readonly evaluatedAt: number | null;
}
