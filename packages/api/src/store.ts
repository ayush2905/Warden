import type { AgentRegistration } from "@agent-compliance/evm";
import type { Address } from "viem";
import type { Queryable } from "./db.js";

export type IntentStatus =
  | "held"
  | "rejected"
  | "awaiting_signature"
  | "broadcasting"
  | "executed"
  | "superseded"
  | "cancelled";

export interface IntentRow {
  readonly tenant_id: string;
  readonly intent_id: string;
  readonly agent_id: string;
  readonly intent_hash: string;
  readonly decision_fields: string;
  readonly token: string;
  readonly to_address: string;
  readonly amount: string;
  readonly submitted_ms: string;
  readonly status: IntentStatus;
  readonly last_decision: string;
  readonly approver_id: string | null;
  readonly approved_ms: string | null;
  readonly safe_tx: string | null;
  readonly safe_tx_hash: string | null;
  readonly sign_by_ms: string | null;
  readonly signatures: string | null;
  readonly cosigned_ms: string | null;
  readonly cosigned_block: string | null;
  readonly searched_block: string | null;
  readonly eth_tx_hash: string | null;
  readonly last_error: string | null;
  readonly executed_tx_hash: string | null;
  readonly executed_block: string | null;
  readonly executed_ms: string | null;
}

export async function loadIntent(db: Queryable, tenantId: string, intentId: string, forUpdate = false): Promise<IntentRow | null> {
  const result = await db.query<IntentRow>(
    `select * from intents where tenant_id = $1 and intent_id = $2${forUpdate ? " for update" : ""}`,
    [tenantId, intentId],
  );
  return result.rows[0] ?? null;
}

export async function loadAgent(db: Queryable, tenantId: string, agentId: string): Promise<AgentRegistration | null> {
  const result = await db.query<{ tenant_id: string; agent_id: string; chain_id: number; safe: string; agent_address: string }>(
    "select * from agents where tenant_id = $1 and agent_id = $2",
    [tenantId, agentId],
  );
  const row = result.rows[0];
  if (row === undefined) return null;
  return {
    tenantId: row.tenant_id,
    agentId: row.agent_id,
    chainId: row.chain_id,
    safe: row.safe as Address,
    agentAddress: row.agent_address as Address,
  };
}

/** The agent's active policy (highest version) as stored JSON, or null: the engine then rejects (fail closed). */
export async function activePolicy(db: Queryable, tenantId: string, agentId: string): Promise<unknown> {
  const result = await db.query<{ body: string }>(
    "select body from policies where tenant_id = $1 and agent_id = $2 order by version desc limit 1",
    [tenantId, agentId],
  );
  const row = result.rows[0];
  return row === undefined ? null : (JSON.parse(row.body) as unknown);
}

const DAY_MS = 24 * 60 * 60_000;

/**
 * What this agent has committed in the 24h window ending now, for this token, excluding
 * one intent (D18): held, awaiting signature, broadcasting, executed and superseded
 * intents all count. Executed ones count from execution time, the rest from submission.
 */
export async function rollingCommitted(
  db: Queryable,
  params: { tenantId: string; agentId: string; token: string; excludeIntentId: string; now: number },
): Promise<string> {
  const result = await db.query<{ total: string }>(
    `select coalesce(sum(amount), 0)::text as total from intents
     where tenant_id = $1 and agent_id = $2 and token = $3 and intent_id <> $4
       and status in ('held', 'awaiting_signature', 'broadcasting', 'executed', 'superseded')
       and coalesce(executed_ms, submitted_ms) > $5`,
    [params.tenantId, params.agentId, params.token, params.excludeIntentId, params.now - DAY_MS],
  );
  // sum() over any set returns exactly one row.
  return (result.rows[0] as { total: string }).total;
}
