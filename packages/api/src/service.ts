import { parsePolicy, type Decision, type Engine, type HumanApproval, type ScreeningSnapshot } from "@agent-compliance/core";
import {
  GasPriceTooHighError,
  buildTransferTx,
  intentDecisionFields,
  safeTxHash as hashSafeTx,
  usdcAsset,
  verifyIntent,
  type AgentRegistration,
  type SafeExecution,
} from "@agent-compliance/evm";
import type { Signer } from "@agent-compliance/signer";
import type { Pool, PoolClient } from "pg";
import { formatUnits, type Address, type Hex } from "viem";
import { z } from "zod";
import { appendAudit } from "./audit.js";
import { inTransaction, lockTenant } from "./db.js";
import { ApiError } from "./errors.js";
import { LedgerConflictError, type PostgresApprovalLedger } from "./ledger.js";
import { notifyMembers } from "./notifications.js";
import type { ChainPort } from "./ports.js";
import type { ScreeningPort } from "./screening.js";
import { safeTxFromJson, safeTxToJson, type SafeTxJson } from "./serialize.js";
import { activePolicy, loadAgent, loadIntent, rollingCommitted, type IntentRow, type IntentStatus } from "./store.js";

/** D31: the agent has ~5 minutes to sign an approved Safe transaction. */
export const SIGN_WINDOW_MS = 5 * 60_000;
/** How long after co-signing we keep re-sending an unconfirmed transaction (docs/adr/0006). */
export const BROADCAST_RETRY_WINDOW_MS = 15 * 60_000;

/** The operator-controlled engine settings. Its version is stored with every decision, for replay. */
export function engineConfigFor(chainId: number) {
  return {
    version: "engine-config-1",
    assets: [usdcAsset(chainId)],
    screeningMaxAgeMs: 5 * 60_000,
    maxIntentTtlMs: 15 * 60_000,
  };
}

export interface ServiceDeps {
  readonly pool: Pool;
  readonly engine: Engine;
  readonly signer: Signer;
  readonly ledger: PostgresApprovalLedger;
  readonly chain: ChainPort;
  readonly screening: ScreeningPort;
  readonly now: () => number;
}

/** What the agent sees for one intent. */
export interface IntentView {
  readonly intentId: string;
  readonly agentId: string;
  /** The stored status, or `lapsed` when an approval's signing window has passed. */
  readonly status: IntentStatus | "lapsed";
  readonly token: string;
  readonly to: string;
  readonly amount: string;
  readonly submittedAt: number;
  readonly decision: DecisionSummary;
  readonly approval: { readonly approverId: string; readonly approvedAt: number } | null;
  /** Present while the agent must sign: check it matches your intent, then sign `safeTxHash`. */
  readonly signing: { readonly safeTxHash: string; readonly safeTx: SafeTxJson; readonly signBy: number } | null;
  readonly broadcast: { readonly ethTxHash: string | null; readonly lastError: string | null; readonly retryUntil: number } | null;
  readonly execution: { readonly transactionHash: string; readonly blockNumber: string } | null;
}

interface DecisionSummary {
  readonly outcome: string;
  readonly reasons: readonly { readonly code: string; readonly message: string }[];
  readonly fingerprint: string | null;
  readonly policyVersion: number | null;
}

const ID = /^[A-Za-z0-9._:-]{1,128}$/;
const signatureBody = z.strictObject({ agentSignature: z.string().regex(/^0x[0-9a-fA-F]{130}$/) });

export type PaymentService = ReturnType<typeof createPaymentService>;

/**
 * The payment flow (D31) on Postgres:
 * intent → verify → decide → (approve) build Safe tx + approval → agent signs →
 * signer re-checks and signs last → broadcast → confirm, with every step in the audit chain.
 */
export function createPaymentService(deps: ServiceDeps) {
  const { pool, engine, signer, ledger, chain, screening, now } = deps;

  async function requireAgent(tenantId: string, agentId: string): Promise<AgentRegistration> {
    const agent = await loadAgent(pool, tenantId, agentId);
    if (agent === null) throw new ApiError(404, "AGENT_NOT_FOUND", "No such agent for this tenant.");
    return agent;
  }

  async function requireIntent(tenantId: string, intentId: string): Promise<IntentRow> {
    if (!ID.test(intentId)) throw new ApiError(400, "INVALID_INTENT_ID", "Malformed intent id.");
    const row = await loadIntent(pool, tenantId, intentId);
    if (row === null) throw new ApiError(404, "INTENT_NOT_FOUND", "No such intent.");
    return row;
  }

  /** Re-reads and locks the intent inside a tenant-locked transaction, checking it is still in an allowed state. */
  async function lockIntent(client: PoolClient, row: IntentRow, allowed: (row: IntentRow, at: number) => boolean, code: string) {
    await lockTenant(client, row.tenant_id);
    const fresh = await loadIntent(client, row.tenant_id, row.intent_id, true);
    if (fresh === null || !allowed(fresh, now())) throw new ApiError(409, code, "The intent changed state; read it again.");
    return fresh;
  }

  /**
   * Runs the engine on fresh data and applies the outcome, inside the caller's
   * tenant-locked transaction. On approve: builds the Safe tx at `nonce` and records
   * the approval the signer will check.
   */
  async function decideAndApply(
    client: PoolClient,
    row: IntentRow,
    agent: AgentRegistration,
    context: { nonce: bigint; screening: ScreeningSnapshot; approval: HumanApproval | null; at: number },
  ): Promise<Decision> {
    const { at } = context;
    const fields = JSON.parse(row.decision_fields) as Record<string, unknown>;
    const committed = await rollingCommitted(client, {
      tenantId: row.tenant_id,
      agentId: row.agent_id,
      token: row.token,
      excludeIntentId: row.intent_id,
      now: at,
    });
    const policy = await activePolicy(client, row.tenant_id, row.agent_id);
    const input = {
      ...fields,
      now: at,
      submittedAt: Number(row.submitted_ms),
      rolling24hCommitted: committed,
      screening: context.screening,
      approval: context.approval,
    };
    const decision = engine.decide(input, policy);
    await appendAudit(client, { tenantId: row.tenant_id, kind: "decision", intentId: row.intent_id, body: { input, policy, decision }, now: at });

    const summary: DecisionSummary = {
      outcome: decision.outcome,
      reasons: decision.reasons.map((r) => ({ code: r.code, message: r.message })),
      fingerprint: decision.fingerprint,
      policyVersion: decision.policyRef?.version ?? null,
    };
    const base = [row.tenant_id, row.intent_id, JSON.stringify(summary), at];

    if (decision.outcome !== "approve") {
      await client.query(
        "update intents set status = $5, last_decision = $3, updated_ms = $4 where tenant_id = $1 and intent_id = $2",
        [...base, decision.outcome === "hold" ? "held" : "rejected"],
      );
      if (decision.outcome === "hold" && row.status !== "held") {
        const what = `${formatAmount(row.amount, row.token)} to ${row.to_address}`;
        await notifyMembers(
          client,
          row.tenant_id,
          ["approver"],
          {
            kind: "hold",
            subject: `Approval needed: ${what}`,
            summary: `${row.agent_id} wants to pay ${what} (intent ${row.intent_id}). Reasons: ${summary.reasons.map((r) => r.code).join(", ")}.`,
            body: `${row.agent_id} wants to pay ${what} (intent ${row.intent_id}).\nReasons: ${summary.reasons.map((r) => r.message).join(" ")}\n\nReview it in the dashboard: Approvals. Approving needs your passkey.`,
          },
          at,
        );
      }
      return decision;
    }

    const safeTx = buildTransferTx({ token: row.token as Address, to: row.to_address as Address, amount: BigInt(row.amount), nonce: context.nonce });
    const hash = hashSafeTx(safeTx, { chainId: agent.chainId, safe: agent.safe });
    const signBy = at + SIGN_WINDOW_MS;
    try {
      await ledger.record(
        client,
        {
          tenantId: row.tenant_id,
          intentId: row.intent_id,
          chainId: agent.chainId,
          safe: agent.safe,
          safeTxHash: hash,
          token: row.token as Address,
          to: row.to_address as Address,
          amount: BigInt(row.amount),
          agentSigner: agent.agentAddress,
          // Approvals always carry a fingerprint; a missing one becomes "null", which the ledger refuses.
          decisionFingerprint: String(decision.fingerprint),
          signBy,
        },
        at,
      );
    } catch (error) {
      if (error instanceof LedgerConflictError) {
        throw new ApiError(409, "SAFE_TX_IN_FLIGHT", "An identical payment is already approved or signed at this Safe nonce. Try again later.");
      }
      throw error;
    }
    await client.query(
      `update intents set status = 'awaiting_signature', last_decision = $3, updated_ms = $4,
         safe_tx = $5, safe_tx_hash = $6, sign_by_ms = $7,
         signatures = null, cosigned_ms = null, cosigned_block = null, searched_block = null, eth_tx_hash = null, last_error = null
       where tenant_id = $1 and intent_id = $2`,
      [...base, JSON.stringify(safeTxToJson(safeTx)), hash, signBy],
    );
    await appendAudit(client, {
      tenantId: row.tenant_id,
      kind: "prepared",
      intentId: row.intent_id,
      body: { safeTxHash: hash, nonce: context.nonce.toString(), signBy, decisionFingerprint: decision.fingerprint },
      now: at,
    });
    return decision;
  }

  /** Ends a hold as rejected, keeping the policy version of the decision that held it. */
  async function endHold(client: PoolClient, row: IntentRow, at: number, reason: { code: string; message: string }, rejectedBy: string | null) {
    const previous = JSON.parse(row.last_decision) as DecisionSummary;
    const summary: DecisionSummary = { outcome: "reject", reasons: [reason], fingerprint: null, policyVersion: previous.policyVersion };
    await client.query(
      "update intents set status = 'rejected', last_decision = $3, rejected_by = $4, updated_ms = $5 where tenant_id = $1 and intent_id = $2",
      [row.tenant_id, row.intent_id, JSON.stringify(summary), rejectedBy, at],
    );
  }

  /** Fresh chain and screening data, fetched before the transaction so no lock is held during I/O. */
  async function freshContext(agent: AgentRegistration, to: string) {
    const at = now();
    const [nonce, snapshot] = await Promise.all([chain.readSafeNonce(agent.safe), screening.screen(to as Address, at)]);
    return { nonce, screening: snapshot, at };
  }

  /** Called only for intents that exist. */
  async function view(tenantId: string, intentId: string): Promise<IntentView> {
    return toView((await loadIntent(pool, tenantId, intentId)) as IntentRow, now());
  }

  async function markExecuted(row: IntentRow, execution: SafeExecution): Promise<void> {
    await inTransaction(pool, async (client) => {
      await lockTenant(client, row.tenant_id);
      const at = now();
      const updated = await client.query(
        `update intents set status = 'executed', executed_tx_hash = $3, executed_block = $4, executed_ms = $5,
           last_error = null, updated_ms = $5
         where tenant_id = $1 and intent_id = $2 and status = 'broadcasting'`,
        [row.tenant_id, row.intent_id, execution.transactionHash, execution.blockNumber.toString(), at],
      );
      if (updated.rowCount !== 1) return;
      await appendAudit(client, {
        tenantId: row.tenant_id,
        kind: "executed",
        intentId: row.intent_id,
        body: { safeTxHash: row.safe_tx_hash, transactionHash: execution.transactionHash, blockNumber: execution.blockNumber.toString() },
        now: at,
      });
    });
  }

  async function recordBroadcastFailure(row: IntentRow, error: unknown, ethTxHash: string | null): Promise<void> {
    // Store the error class only: RPC error details can contain provider URLs and keys.
    const reason = error instanceof Error ? error.name : "UnknownError";
    await inTransaction(pool, async (client) => {
      await lockTenant(client, row.tenant_id);
      const at = now();
      await client.query(
        "update intents set last_error = $3, eth_tx_hash = coalesce($4, eth_tx_hash), updated_ms = $5 where tenant_id = $1 and intent_id = $2",
        [row.tenant_id, row.intent_id, reason, ethTxHash, at],
      );
      await appendAudit(client, { tenantId: row.tenant_id, kind: "broadcast_failed", intentId: row.intent_id, body: { reason, ethTxHash }, now: at });
    });
  }

  /** Sends the co-signed transaction and waits for it. Failures leave the intent `broadcasting` for reconcile (O24). */
  async function broadcast(row: IntentRow, agent: AgentRegistration): Promise<void> {
    const safeTx = safeTxFromJson(JSON.parse(row.safe_tx as string) as SafeTxJson);
    const safeTxHash = row.safe_tx_hash as Hex;
    let ethTxHash: Hex;
    try {
      ethTxHash = await chain.send(agent.safe, safeTx, row.signatures as Hex);
    } catch (error) {
      await recordBroadcastFailure(row, error, null);
      return;
    }
    await pool.query("update intents set eth_tx_hash = $3 where tenant_id = $1 and intent_id = $2", [row.tenant_id, row.intent_id, ethTxHash]);
    let execution: SafeExecution;
    try {
      execution = await chain.confirm(ethTxHash, agent.safe, safeTxHash);
    } catch (error) {
      await recordBroadcastFailure(row, error, ethTxHash);
      return;
    }
    await markExecuted(row, execution);
  }

  /**
   * Brings a `broadcasting` intent (callers check) in line with the chain (docs/adr/0006).
   * Our own transaction's receipt settles most cases. Otherwise the nonce and the logs are
   * read as of the same settled block: if the nonce has moved on by then and our execution
   * isn't in the logs up to it, our transaction can never execute. A search that didn't
   * reach that block proves nothing: we keep its progress and stay `broadcasting`.
   */
  async function reconcile(row: IntentRow, agent: AgentRegistration): Promise<void> {
    const safeTx = safeTxFromJson(JSON.parse(row.safe_tx as string) as SafeTxJson);
    const safeTxHash = row.safe_tx_hash as Hex;
    if (row.eth_tx_hash !== null) {
      const sent = await chain.readExecution(row.eth_tx_hash as Hex, agent.safe, safeTxHash);
      if (sent !== null) {
        await markExecuted(row, sent);
        return;
      }
    }
    const settled = await chain.settledBlock();
    const nonce = await chain.readSafeNonce(agent.safe, settled);
    if (nonce <= safeTx.nonce) return;
    const from = row.searched_block === null ? BigInt(row.cosigned_block as string) : BigInt(row.searched_block) + 1n;
    const search = await chain.findExecution(agent.safe, safeTxHash, from, settled);
    if (search.found !== null) {
      await markExecuted(row, search.found);
      return;
    }
    if (search.searchedTo < settled) {
      // Only for the same co-signed tx, and never backwards: concurrent reads may race.
      await pool.query(
        `update intents set searched_block = greatest(searched_block, $4::numeric)
         where tenant_id = $1 and intent_id = $2 and safe_tx_hash = $3 and status = 'broadcasting'`,
        [row.tenant_id, row.intent_id, safeTxHash, search.searchedTo.toString()],
      );
      return;
    }
    await inTransaction(pool, async (client) => {
      const fresh = await lockIntent(client, row, (r) => r.status === "broadcasting", "INTENT_STATE_CHANGED");
      const at = now();
      await client.query("update intents set status = 'superseded', updated_ms = $3 where tenant_id = $1 and intent_id = $2", [fresh.tenant_id, fresh.intent_id, at]);
      await appendAudit(client, {
        tenantId: fresh.tenant_id,
        kind: "superseded",
        intentId: fresh.intent_id,
        body: { safeTxHash: fresh.safe_tx_hash, safeNonce: nonce.toString() },
        now: at,
      });
    });
  }

  /** Decimal amount with the asset's symbol, for people. v1 supports USDC only (D5). */
  function formatAmount(amount: string, token: string): string {
    const asset = engine.config.assets.find((a) => a.token === token.toLowerCase());
    // Only supported assets can be held (an unsupported one is rejected first); the fallback is defensive.
    /* v8 ignore next */
    return asset === undefined ? `${amount} base units of ${token}` : `${formatUnits(BigInt(amount), asset.decimals)} ${asset.symbol}`;
  }

  async function assertFees(): Promise<void> {
    try {
      await chain.assertFeesAcceptable();
    } catch (error) {
      if (error instanceof GasPriceTooHighError) {
        throw new ApiError(503, "GAS_PRICE_TOO_HIGH", "Network fees are above our ceiling. Nothing was signed; try again later.");
      }
      throw error;
    }
  }

  return {
    /** POST /v1/intents: the agent asks to pay (D32). */
    async submitIntent(tenantId: string, raw: unknown): Promise<IntentView> {
      const agentId = agentIdOf(raw);
      if (agentId === null) throw new ApiError(400, "INTENT_MALFORMED", "Intent is malformed: intent.agentId is missing.");
      const agent = await requireAgent(tenantId, agentId);
      const verified = await verifyIntent(raw, agent);
      if (!verified.ok) throw new ApiError(verified.code === "INTENT_MALFORMED" ? 400 : 403, verified.code, verified.message);
      const fields = intentDecisionFields(verified.value);
      const { intent } = verified.value;
      const context = await freshContext(agent, intent.to);

      await inTransaction(pool, async (client) => {
        await lockTenant(client, tenantId);
        const inserted = await client.query(
          `insert into intents (tenant_id, intent_id, agent_id, intent_hash, signed_intent, decision_fields, token, to_address,
                                amount, submitted_ms, status, last_decision, updated_ms)
           values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'rejected', '{}', $10)
           on conflict (tenant_id, intent_id) do nothing`,
          [
            tenantId,
            intent.intentId,
            agent.agentId,
            verified.value.intentHash,
            JSON.stringify(raw),
            JSON.stringify(fields),
            intent.token.toLowerCase(),
            intent.to.toLowerCase(),
            intent.amount.toString(),
            context.at,
          ],
        );
        // Single use (D46): the same signed intent can never be decided twice.
        if (inserted.rowCount !== 1) throw new ApiError(409, "INTENT_REPLAYED", "This intent id was already submitted.");
        const row = await loadIntent(client, tenantId, intent.intentId, true);
        await decideAndApply(client, row as IntentRow, agent, { ...context, approval: null });
      });
      return view(tenantId, intent.intentId);
    },

    /** GET /v1/intents/:id. Also reconciles an in-flight broadcast with the chain. */
    async getIntent(tenantId: string, intentId: string): Promise<IntentView> {
      const row = await requireIntent(tenantId, intentId);
      if (row.status === "broadcasting") await reconcile(row, await requireAgent(tenantId, row.agent_id));
      return view(tenantId, intentId);
    },

    /**
     * A human approves a held intent (D25). The engine re-decides with fresh data; the
     * approval clears only the threshold rule. The dashboard calls this after a fresh
     * passkey check for this exact approval (D34); `stepUp` is that evidence.
     */
    async approveHold(tenantId: string, intentId: string, approverId: string, stepUp: unknown = null): Promise<IntentView> {
      if (!ID.test(approverId)) throw new ApiError(400, "INVALID_APPROVER", "Malformed approver id.");
      const row = await requireIntent(tenantId, intentId);
      if (row.status !== "held") throw new ApiError(409, "INTENT_NOT_HELD", "Only held intents can be approved.");
      const agent = await requireAgent(tenantId, row.agent_id);
      const context = await freshContext(agent, row.to_address);
      await inTransaction(pool, async (client) => {
        const fresh = await lockIntent(client, row, (r) => r.status === "held", "INTENT_NOT_HELD");
        const approval = { intentId, approverId, approvedAt: context.at };
        await client.query("update intents set approver_id = $3, approved_ms = $4 where tenant_id = $1 and intent_id = $2", [tenantId, intentId, approverId, context.at]);
        await appendAudit(client, { tenantId, kind: "human_approval", intentId, body: { ...approval, stepUp }, now: context.at });
        await decideAndApply(client, fresh, agent, { ...context, approval });
      });
      return view(tenantId, intentId);
    },

    /** An approver turns a hold down. Refusing is always safe, so no passkey step-up. */
    async rejectHold(tenantId: string, intentId: string, memberId: string): Promise<IntentView> {
      const row = await requireIntent(tenantId, intentId);
      await inTransaction(pool, async (client) => {
        const fresh = await lockIntent(client, row, (r) => r.status === "held", "INTENT_NOT_HELD");
        const at = now();
        await endHold(client, fresh, at, { code: "REJECTED_BY_APPROVER", message: "An approver rejected this payment." }, memberId);
        await appendAudit(client, { tenantId, kind: "human_rejection", intentId, body: { memberId }, now: at });
      });
      return view(tenantId, intentId);
    },

    /**
     * Rejects holds nobody answered within the policy's hold lifetime (D22). The engine
     * refuses them anyway at decision time (D45); this makes it visible without waiting
     * for someone to act. Run by the sweeper.
     */
    async expireHolds(): Promise<number> {
      const held = await pool.query<IntentRow>("select * from intents where status = 'held' order by submitted_ms");
      let expired = 0;
      for (const row of held.rows) {
        const policy = parsePolicy(await activePolicy(pool, row.tenant_id, row.agent_id));
        // Without a valid policy nothing can be approved: expire it (fail closed).
        const ttl = policy.ok ? policy.value.holdTtlMs : 0;
        if (now() - Number(row.submitted_ms) <= ttl) continue;
        await inTransaction(pool, async (client) => {
          await lockTenant(client, row.tenant_id);
          // Someone may have acted on it since we listed it: then leave it alone.
          const fresh = await loadIntent(client, row.tenant_id, row.intent_id, true);
          if (fresh?.status !== "held") return;
          const at = now();
          await endHold(client, fresh, at, { code: "HOLD_EXPIRED", message: "No one approved this payment within the hold lifetime." }, null);
          await appendAudit(client, {
            tenantId: fresh.tenant_id,
            kind: "hold_expired",
            intentId: fresh.intent_id,
            body: { submittedAt: Number(fresh.submitted_ms), holdTtlMs: ttl, policyVersion: policy.ok ? policy.value.version : null },
            now: at,
          });
          expired += 1;
        });
      }
      return expired;
    },

    /**
     * POST /v1/intents/:id/prepare: a new decision and Safe tx for an intent whose
     * approval lapsed unsigned, or whose signed tx was superseded. Never while a signed
     * tx might still execute: that could pay twice.
     */
    async prepareAgain(tenantId: string, intentId: string): Promise<IntentView> {
      const preparable = (r: IntentRow, at: number) =>
        r.status === "superseded" || (r.status === "awaiting_signature" && at > Number(r.sign_by_ms));
      const row = await requireIntent(tenantId, intentId);
      if (!preparable(row, now())) {
        throw new ApiError(409, "INTENT_NOT_PREPARABLE", "Only a lapsed or superseded intent can be prepared again.");
      }
      const agent = await requireAgent(tenantId, row.agent_id);
      const context = await freshContext(agent, row.to_address);
      await inTransaction(pool, async (client) => {
        const fresh = await lockIntent(client, row, preparable, "INTENT_NOT_PREPARABLE");
        const approval =
          fresh.approver_id === null ? null : { intentId, approverId: fresh.approver_id, approvedAt: Number(fresh.approved_ms) };
        await decideAndApply(client, fresh, agent, { ...context, approval });
      });
      return view(tenantId, intentId);
    },

    /** POST /v1/intents/:id/cancel: the agent withdraws (D47). Refused once our signature exists. */
    async cancel(tenantId: string, intentId: string): Promise<IntentView> {
      const row = await requireIntent(tenantId, intentId);
      const agent = await requireAgent(tenantId, row.agent_id);
      await inTransaction(pool, async (client) => {
        const cancellable = (r: IntentRow) => ["held", "superseded", "awaiting_signature"].includes(r.status);
        const fresh = await lockIntent(client, row, cancellable, "INTENT_NOT_CANCELLABLE");
        const at = now();
        if (fresh.status === "awaiting_signature") {
          const key = { chainId: agent.chainId, safe: agent.safe, safeTxHash: fresh.safe_tx_hash as Hex };
          if (!(await ledger.revoke(client, key, at))) {
            throw new ApiError(409, "ALREADY_SIGNED", "The co-signer has already signed this payment; it can't be cancelled.");
          }
        }
        await client.query("update intents set status = 'cancelled', updated_ms = $3 where tenant_id = $1 and intent_id = $2", [tenantId, intentId, at]);
        await appendAudit(client, { tenantId, kind: "cancelled", intentId, body: { previousStatus: fresh.status }, now: at });
      });
      return view(tenantId, intentId);
    },

    /**
     * POST /v1/intents/:id/signature: the agent's signature over the Safe tx hash (D31).
     * The request to the signer is built from our stored Safe tx: the agent supplies only
     * its signature. We co-sign last, record it, then broadcast at once (D29, docs/adr/0006).
     */
    async submitSignature(tenantId: string, intentId: string, body: unknown): Promise<IntentView> {
      const parsed = signatureBody.safeParse(body);
      if (!parsed.success) throw new ApiError(400, "INVALID_REQUEST", "Body must be { agentSignature: 65-byte hex }.");
      const row = await requireIntent(tenantId, intentId);
      if (row.status !== "awaiting_signature") {
        throw new ApiError(409, "INTENT_NOT_AWAITING_SIGNATURE", `Intent is ${row.status}, not awaiting a signature.`);
      }
      const agent = await requireAgent(tenantId, row.agent_id);
      // Before signing: a signature we can't broadcast would sit idle (D29).
      await assertFees();
      const fromBlock = await chain.blockNumber();

      const result = await signer.coSign({
        chainId: agent.chainId,
        safe: agent.safe,
        safeTx: JSON.parse(row.safe_tx as string) as unknown,
        agentSignature: parsed.data.agentSignature,
      });
      if (!result.ok) throw new ApiError(422, result.code, result.message);

      const signed = await inTransaction(pool, async (client) => {
        await lockTenant(client, tenantId);
        const at = now();
        await client.query(
          `update intents set status = 'broadcasting', agent_signature = $3, signatures = $4, cosigned_ms = $5,
             cosigned_block = $6, updated_ms = $5
           where tenant_id = $1 and intent_id = $2`,
          [tenantId, intentId, parsed.data.agentSignature.toLowerCase(), result.signatures, at, fromBlock.toString()],
        );
        await appendAudit(client, {
          tenantId,
          kind: "cosigned",
          intentId,
          body: { safeTxHash: result.safeTxHash, agentSignature: parsed.data.agentSignature.toLowerCase(), engineSigner: signer.address },
          now: at,
        });
        return loadIntent(client, tenantId, intentId);
      });
      await broadcast(signed as IntentRow, agent);
      return view(tenantId, intentId);
    },

    /** POST /v1/intents/:id/broadcast: re-sends an unconfirmed transaction within the retry window (O24). */
    async retryBroadcast(tenantId: string, intentId: string): Promise<IntentView> {
      const row = await requireIntent(tenantId, intentId);
      if (row.status !== "broadcasting") return view(tenantId, intentId);
      const agent = await requireAgent(tenantId, row.agent_id);
      await reconcile(row, agent);
      const current = await requireIntent(tenantId, intentId);
      if (current.status !== "broadcasting") return toView(current, now());
      if (now() > Number(current.cosigned_ms) + BROADCAST_RETRY_WINDOW_MS) {
        throw new ApiError(
          409,
          "BROADCAST_WINDOW_CLOSED",
          "We no longer re-send this transaction. The next transaction from this Safe at the same nonce replaces it.",
        );
      }
      await assertFees();
      await broadcast(current, agent);
      return view(tenantId, intentId);
    },
  };
}

function agentIdOf(raw: unknown): string | null {
  if (typeof raw !== "object" || raw === null) return null;
  const intent = (raw as { intent?: unknown }).intent;
  if (typeof intent !== "object" || intent === null) return null;
  const agentId = (intent as { agentId?: unknown }).agentId;
  return typeof agentId === "string" && ID.test(agentId) ? agentId : null;
}

export function toView(row: IntentRow, at: number): IntentView {
  const lapsed = row.status === "awaiting_signature" && at > Number(row.sign_by_ms);
  const awaiting = row.status === "awaiting_signature" && !lapsed;
  return {
    intentId: row.intent_id,
    agentId: row.agent_id,
    status: lapsed ? "lapsed" : row.status,
    token: row.token,
    to: row.to_address,
    amount: row.amount,
    submittedAt: Number(row.submitted_ms),
    decision: JSON.parse(row.last_decision) as DecisionSummary,
    approval: row.approver_id === null ? null : { approverId: row.approver_id, approvedAt: Number(row.approved_ms) },
    signing: awaiting
      ? { safeTxHash: row.safe_tx_hash as string, safeTx: JSON.parse(row.safe_tx as string) as SafeTxJson, signBy: Number(row.sign_by_ms) }
      : null,
    broadcast:
      row.status === "broadcasting"
        ? { ethTxHash: row.eth_tx_hash, lastError: row.last_error, retryUntil: Number(row.cosigned_ms) + BROADCAST_RETRY_WINDOW_MS }
        : null,
    execution:
      row.status === "executed"
        ? { transactionHash: row.executed_tx_hash as string, blockNumber: row.executed_block as string }
        : null,
  };
}
