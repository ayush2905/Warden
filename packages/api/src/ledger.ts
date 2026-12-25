import type { ApprovalKey, ApprovalLedger, ApprovalRecord } from "@agent-compliance/signer";
import type { Address, Hex } from "viem";
import type { Pool, PoolClient } from "pg";

export class LedgerConflictError extends Error {
  override readonly name = "LedgerConflictError";
}

const FINGERPRINT = /^[0-9a-f]{64}$/;

/**
 * The approval ledger the signer reads (D12), in Postgres. Same rules as the L1
 * in-memory ledger (D48, docs/adr/0005), enforced atomically by single statements:
 * - an approval is active while now <= signBy;
 * - it can be replaced only if it lapsed unused;
 * - it can be consumed once, and only while active.
 */
export class PostgresApprovalLedger implements ApprovalLedger {
  constructor(
    private readonly pool: Pool,
    private readonly now: () => number,
  ) {}

  /** Records an approval inside the caller's transaction. Throws LedgerConflictError if an active or used one exists. */
  async record(client: PoolClient, approval: ApprovalRecord & { tenantId: string; intentId: string }, now: number): Promise<void> {
    if (!FINGERPRINT.test(approval.decisionFingerprint)) {
      throw new LedgerConflictError("An approval must reference a decision fingerprint.");
    }
    const result = await client.query(
      `insert into approvals (chain_id, safe, safe_tx_hash, tenant_id, intent_id, token, to_address, amount,
                              agent_signer, decision_fingerprint, sign_by_ms, consumed_ms, created_ms)
       values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, null, $12)
       on conflict (chain_id, safe, safe_tx_hash) do update set
         tenant_id = excluded.tenant_id, intent_id = excluded.intent_id, token = excluded.token,
         to_address = excluded.to_address, amount = excluded.amount, agent_signer = excluded.agent_signer,
         decision_fingerprint = excluded.decision_fingerprint, sign_by_ms = excluded.sign_by_ms,
         created_ms = excluded.created_ms
       where approvals.consumed_ms is null and approvals.sign_by_ms < $12`,
      [
        approval.chainId,
        approval.safe.toLowerCase(),
        approval.safeTxHash.toLowerCase(),
        approval.tenantId,
        approval.intentId,
        approval.token.toLowerCase(),
        approval.to.toLowerCase(),
        approval.amount.toString(),
        approval.agentSigner.toLowerCase(),
        approval.decisionFingerprint,
        approval.signBy,
        now,
      ],
    );
    if (result.rowCount !== 1) {
      throw new LedgerConflictError("An active or used approval already exists for this Safe transaction.");
    }
  }

  async get(key: ApprovalKey): Promise<ApprovalRecord | null> {
    const result = await this.pool.query<{
      chain_id: number;
      safe: string;
      safe_tx_hash: string;
      token: string;
      to_address: string;
      amount: string;
      agent_signer: string;
      decision_fingerprint: string;
      sign_by_ms: string;
    }>("select * from approvals where chain_id = $1 and safe = $2 and safe_tx_hash = $3", keyParams(key));
    const row = result.rows[0];
    if (row === undefined) return null;
    return {
      chainId: row.chain_id,
      safe: row.safe as Address,
      safeTxHash: row.safe_tx_hash as Hex,
      token: row.token as Address,
      to: row.to_address as Address,
      amount: BigInt(row.amount),
      agentSigner: row.agent_signer as Address,
      decisionFingerprint: row.decision_fingerprint,
      signBy: Number(row.sign_by_ms),
    };
  }

  /** Atomic: unused and still active at this instant, or nothing. Closes the gap between the signer's checks and its signature. */
  async consume(key: ApprovalKey): Promise<boolean> {
    const now = this.now();
    const result = await this.pool.query(
      `update approvals set consumed_ms = $4
       where chain_id = $1 and safe = $2 and safe_tx_hash = $3 and consumed_ms is null and sign_by_ms >= $4`,
      [...keyParams(key), now],
    );
    return result.rowCount === 1;
  }

  /**
   * Ends an unused approval now (the agent cancelled). Returns false if the signer
   * already consumed it: then the payment may be on its way and can't be cancelled.
   */
  async revoke(client: PoolClient, key: ApprovalKey, now: number): Promise<boolean> {
    const result = await client.query(
      `update approvals set sign_by_ms = least(sign_by_ms, $4::bigint - 1)
       where chain_id = $1 and safe = $2 and safe_tx_hash = $3 and consumed_ms is null`,
      [...keyParams(key), now],
    );
    return result.rowCount === 1;
  }
}

function keyParams(key: ApprovalKey): [number, string, string] {
  return [key.chainId, key.safe.toLowerCase(), key.safeTxHash.toLowerCase()];
}
