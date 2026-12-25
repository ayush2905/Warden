import { randomBytes } from "node:crypto";
import { canonicalize, parsePolicy, type Policy } from "@agent-compliance/core";
import type { Pool, PoolClient } from "pg";
import { z } from "zod";
import { appendAudit } from "../audit.js";
import { inTransaction, lockTenant } from "../db.js";
import { ApiError } from "../errors.js";
import { notifyMembers } from "../notifications.js";
import { NEW_MEMBER_COOLDOWN_MS, ROLES, requireRole, type Session, type StepUpEvidence } from "./identity.js";

/**
 * Policy changes (D8, D21, D28).
 *
 * - Only admins propose, each time with a fresh passkey check.
 * - Tightening (every limit the same or lower, whitelist a subset) applies at once.
 * - Anything else is loosening. It waits 24h and then activates by itself. Everyone is
 *   told at once; any admin or approver can cancel it meanwhile. A second admin can
 *   activate it early: not the proposer, and a member for at least 24h, so a stolen admin
 *   account can't invite a fresh "second admin" to skip the wait.
 * - One pending change per policy. A tightening cancels a pending loosening.
 * - A single-member tenant must have a security contact, who is told too.
 */
export const POLICY_DELAY_MS = 24 * 60 * 60_000;
export const MAX_WHITELIST_IN_DASHBOARD = 500;

const amount = z.string().regex(/^(0|[1-9][0-9]{0,77})$/);
const fieldsSchema = z.strictObject({
  perTxCap: amount,
  rolling24hCap: amount,
  approvalThreshold: amount,
  holdTtlMs: z.int().positive(),
  whitelist: z.array(z.string()).max(MAX_WHITELIST_IN_DASHBOARD),
});
export type PolicyFields = z.infer<typeof fieldsSchema>;

export type Direction = "tighten" | "loosen";

/** Tightening means nothing the old policy refused becomes allowed. A first policy is loosening. */
export function classify(current: Policy | null, next: Policy): Direction | "same" {
  if (current === null) return "loosen";
  const sameList = current.whitelist.length === next.whitelist.length && next.whitelist.every((a, i) => a === current.whitelist[i]);
  if (
    next.perTxCap === current.perTxCap &&
    next.rolling24hCap === current.rolling24hCap &&
    next.approvalThreshold === current.approvalThreshold &&
    next.holdTtlMs === current.holdTtlMs &&
    sameList
  ) {
    return "same";
  }
  const allowed = new Set(current.whitelist);
  const tighter =
    next.perTxCap <= current.perTxCap &&
    next.rolling24hCap <= current.rolling24hCap &&
    // A lower threshold holds more payments for a human.
    next.approvalThreshold <= current.approvalThreshold &&
    next.holdTtlMs <= current.holdTtlMs &&
    next.whitelist.every((a) => allowed.has(a));
  return tighter ? "tighten" : "loosen";
}

export interface StoredPolicy {
  readonly version: number;
  readonly raw: Record<string, unknown>;
  readonly parsed: Policy;
}

/** The latest stored version, or null. Stored policies were validated when written. */
export async function latestPolicy(db: Pool | PoolClient, tenantId: string, agentId: string): Promise<StoredPolicy | null> {
  const result = await db.query<{ version: number; body: string }>(
    "select version, body from policies where tenant_id = $1 and agent_id = $2 order by version desc limit 1",
    [tenantId, agentId],
  );
  const row = result.rows[0];
  if (row === undefined) return null;
  const raw = JSON.parse(row.body) as Record<string, unknown>;
  return { version: row.version, raw, parsed: (parsePolicy(raw) as { ok: true; value: Policy }).value };
}

/**
 * Writes the next policy version (D9) and its audit entry. The caller holds the tenant lock.
 * The version is assigned here, never taken from input.
 */
export async function insertPolicyVersion(
  client: PoolClient,
  params: { tenantId: string; agentId: string; fields: Record<string, unknown>; actor: string; at: number; audit?: Record<string, unknown> },
): Promise<number> {
  const latest = await client.query<{ version: number | null }>(
    "select max(version) as version from policies where tenant_id = $1 and agent_id = $2",
    [params.tenantId, params.agentId],
  );
  const version = (latest.rows[0]?.version ?? 0) + 1;
  const policy = { ...params.fields, tenantId: params.tenantId, agentId: params.agentId, version };
  const parsed = parsePolicy(policy);
  if (!parsed.ok) throw new ApiError(400, "INVALID_POLICY", `Policy is invalid: ${parsed.error}`);
  const agent = await client.query("select 1 from agents where tenant_id = $1 and agent_id = $2", [params.tenantId, params.agentId]);
  if (agent.rowCount !== 1) throw new ApiError(404, "AGENT_NOT_FOUND", "No such agent for this tenant.");
  await client.query(
    "insert into policies (tenant_id, agent_id, version, body, created_by, created_ms) values ($1, $2, $3, $4, $5, $6)",
    [params.tenantId, params.agentId, version, canonicalize(policy), params.actor, params.at],
  );
  await appendAudit(client, {
    tenantId: params.tenantId,
    kind: "policy_changed",
    intentId: null,
    body: { agentId: params.agentId, version, policy, actor: params.actor, ...params.audit },
    now: params.at,
  });
  return version;
}

export interface PolicyChangeRow {
  readonly tenant_id: string;
  readonly change_id: string;
  readonly agent_id: string;
  readonly base_version: number | null;
  readonly proposed: string;
  readonly direction: Direction;
  readonly status: "pending" | "applied" | "cancelled";
  readonly proposed_by: string;
  readonly proposed_ms: string;
  readonly activates_ms: string | null;
  readonly resolved_by: string | null;
  readonly resolved_ms: string | null;
  readonly resolution: string | null;
  readonly applied_version: number | null;
}

export interface ProposalResult {
  readonly changeId: string;
  readonly direction: Direction;
  readonly status: "pending" | "applied";
  readonly activatesAt: number | null;
  readonly version: number | null;
}

export function createPolicyChanges(deps: { pool: Pool; now: () => number }) {
  const { pool, now } = deps;

  async function loadChange(client: PoolClient, tenantId: string, changeId: string): Promise<PolicyChangeRow> {
    const result = await client.query<PolicyChangeRow>("select * from policy_changes where tenant_id = $1 and change_id = $2 for update", [tenantId, changeId]);
    const row = result.rows[0];
    if (row === undefined) throw new ApiError(404, "CHANGE_NOT_FOUND", "No such policy change.");
    return row;
  }

  async function resolve(client: PoolClient, change: PolicyChangeRow, status: "applied" | "cancelled", by: string, resolution: string, at: number, version: number | null) {
    await client.query(
      `update policy_changes set status = $3, resolved_by = $4, resolved_ms = $5, resolution = $6, applied_version = $7
       where tenant_id = $1 and change_id = $2`,
      [change.tenant_id, change.change_id, status, by, at, resolution, version],
    );
  }

  async function announce(client: PoolClient, tenantId: string, subject: string, text: string, at: number) {
    await notifyMembers(client, tenantId, ROLES, { kind: "policy", subject, summary: text, body: `${text}\n\nReview it in the dashboard: Policies.` }, at, { securityContact: true });
  }

  /** Activates a pending change. Refuses if the policy moved since the proposal (it would silently undo that change). */
  async function apply(client: PoolClient, change: PolicyChangeRow, by: string, how: "second_admin" | "time_delay", at: number, stepUp: StepUpEvidence | null) {
    const current = await latestPolicy(client, change.tenant_id, change.agent_id);
    if ((current?.version ?? null) !== change.base_version) {
      await resolve(client, change, "cancelled", "system", "stale: the policy changed after this proposal", at, null);
      await appendAudit(client, {
        tenantId: change.tenant_id,
        kind: "policy_change_cancelled",
        intentId: null,
        body: { changeId: change.change_id, agentId: change.agent_id, reason: "stale" },
        now: at,
      });
      return null;
    }
    const version = await insertPolicyVersion(client, {
      tenantId: change.tenant_id,
      agentId: change.agent_id,
      fields: JSON.parse(change.proposed) as Record<string, unknown>,
      actor: change.proposed_by,
      at,
      audit: { changeId: change.change_id, direction: change.direction, activatedBy: by, activation: how, stepUp },
    });
    await resolve(client, change, "applied", by, how, at, version);
    await announce(client, change.tenant_id, `Policy for ${change.agent_id} changed (v${String(version)})`, `Policy version ${String(version)} for ${change.agent_id} is now active (${how === "time_delay" ? "after the 24h delay" : "activated early by a second admin"}).`, at);
    return version;
  }

  /** Every check a proposal must pass, without writing anything. Throws the first failure. */
  async function plan(client: PoolClient, session: Session, agentId: string, raw: unknown) {
    requireRole(session, "admin");
    const input = fieldsSchema.safeParse(raw);
    if (!input.success) throw new ApiError(400, "INVALID_POLICY", "Policy fields are malformed.");
    const agent = await client.query("select 1 from agents where tenant_id = $1 and agent_id = $2", [session.tenantId, agentId]);
    if (agent.rowCount !== 1) throw new ApiError(404, "AGENT_NOT_FOUND", "No such agent for this tenant.");
    const current = await latestPolicy(client, session.tenantId, agentId);
    const fields = { policyId: typeof current?.raw["policyId"] === "string" ? current.raw["policyId"] : `policy-${agentId}`, ...input.data };
    const candidate = parsePolicy({ ...fields, tenantId: session.tenantId, agentId, version: (current?.version ?? 0) + 1 });
    if (!candidate.ok) throw new ApiError(400, "INVALID_POLICY", `Policy is invalid: ${candidate.error}`);
    const direction = classify(current?.parsed ?? null, candidate.value);
    if (direction === "same") throw new ApiError(400, "NO_CHANGE", "This is the same as the active policy.");
    const pendingResult = await client.query<PolicyChangeRow>(
      "select * from policy_changes where tenant_id = $1 and agent_id = $2 and status = 'pending' for update",
      [session.tenantId, agentId],
    );
    const pending = pendingResult.rows[0];
    if (direction === "loosen") {
      if (pending !== undefined) throw new ApiError(409, "CHANGE_PENDING", "Another change to this policy is pending. Cancel it or wait for it first.");
      const members = await client.query("select 1 from members where tenant_id = $1 and status = 'active'", [session.tenantId]);
      if (members.rowCount === 1) {
        const tenant = await client.query<{ security_contact: string | null }>("select security_contact from tenants where id = $1", [session.tenantId]);
        if (tenant.rows[0]?.security_contact == null) {
          throw new ApiError(409, "SECURITY_CONTACT_REQUIRED", "A single-member tenant needs a security contact before loosening a policy.");
        }
      }
    }
    return { current, fields, direction, pending };
  }

  /** Whether this admin may activate the change early. Throws why not. */
  async function checkActivation(client: PoolClient, session: Session, change: PolicyChangeRow, at: number) {
    requireRole(session, "admin");
    if (change.status !== "pending") throw new ApiError(409, "CHANGE_NOT_PENDING", "This change is no longer pending.");
    if (change.proposed_by === session.memberId) throw new ApiError(403, "SELF_APPROVAL", "A second admin must activate your change early.");
    const me = await client.query<{ activated_ms: string }>("select activated_ms from members where tenant_id = $1 and member_id = $2", [
      session.tenantId,
      session.memberId,
    ]);
    if (Number(me.rows[0]?.activated_ms) + NEW_MEMBER_COOLDOWN_MS > at) {
      throw new ApiError(403, "NEW_MEMBER_COOLDOWN", "Members can activate policy changes early only after 24h of membership.");
    }
  }

  return {
    /** Runs a proposal's checks without writing, so the dashboard can refuse before asking for a passkey. */
    async checkProposal(session: Session, agentId: string, raw: unknown): Promise<"tighten" | "loosen"> {
      return inTransaction(pool, async (client) => (await plan(client, session, agentId, raw)).direction);
    },

    /** Same for early activation. */
    async checkEarlyActivation(session: Session, changeId: string): Promise<void> {
      await inTransaction(pool, async (client) => {
        await checkActivation(client, session, await loadChange(client, session.tenantId, changeId), now());
      });
    },

    async propose(session: Session, agentId: string, raw: unknown, evidence: StepUpEvidence): Promise<ProposalResult> {
      return inTransaction(pool, async (client) => {
        await lockTenant(client, session.tenantId);
        const at = now();
        const { current, fields, direction, pending } = await plan(client, session, agentId, raw);
        const changeId = `pc_${randomBytes(12).toString("base64url")}`;
        const base = [session.tenantId, changeId, agentId, current?.version ?? null, canonicalize(fields), direction] as const;
        const proposedAudit = { changeId, agentId, direction, baseVersion: current?.version ?? null, proposed: fields, proposedBy: session.memberId, stepUp: evidence };

        if (direction === "tighten") {
          if (pending !== undefined) {
            await resolve(client, pending, "cancelled", session.memberId, `replaced by tightening ${changeId}`, at, null);
            await appendAudit(client, {
              tenantId: session.tenantId,
              kind: "policy_change_cancelled",
              intentId: null,
              body: { changeId: pending.change_id, agentId, reason: "replaced by a tightening change", by: session.memberId },
              now: at,
            });
          }
          await appendAudit(client, { tenantId: session.tenantId, kind: "policy_change_proposed", intentId: null, body: proposedAudit, now: at });
          const version = await insertPolicyVersion(client, {
            tenantId: session.tenantId,
            agentId,
            fields,
            actor: session.memberId,
            at,
            audit: { changeId, direction, activatedBy: session.memberId, activation: "immediate", stepUp: evidence },
          });
          await client.query(
            `insert into policy_changes (tenant_id, change_id, agent_id, base_version, proposed, direction, status, proposed_by, proposed_ms,
                                         resolved_by, resolved_ms, resolution, applied_version)
             values ($1, $2, $3, $4, $5, $6, 'applied', $7, $8, $7, $8, 'immediate', $9)`,
            [...base, session.memberId, at, version],
          );
          await announce(client, session.tenantId, `Policy for ${agentId} tightened (v${String(version)})`, `${session.name} tightened the policy for ${agentId}. Version ${String(version)} is active now.`, at);
          return { changeId, direction, status: "applied", activatesAt: null, version };
        }

        const activatesAt = at + POLICY_DELAY_MS;
        await client.query(
          `insert into policy_changes (tenant_id, change_id, agent_id, base_version, proposed, direction, status, proposed_by, proposed_ms, activates_ms)
           values ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9)`,
          [...base, session.memberId, at, activatesAt],
        );
        await appendAudit(client, { tenantId: session.tenantId, kind: "policy_change_proposed", intentId: null, body: { ...proposedAudit, activatesAt }, now: at });
        await announce(
          client,
          session.tenantId,
          `Pending policy change for ${agentId}: activates in 24h`,
          `${session.name} proposed loosening the policy for ${agentId}. It activates automatically at ${new Date(activatesAt).toISOString()} unless an admin or approver cancels it. A second admin can activate it early.`,
          at,
        );
        return { changeId, direction, status: "pending", activatesAt, version: null };
      });
    },

    /** A second admin activates a pending change before its delay ends. */
    async activateEarly(session: Session, changeId: string, evidence: StepUpEvidence): Promise<number | null> {
      requireRole(session, "admin");
      return inTransaction(pool, async (client) => {
        await lockTenant(client, session.tenantId);
        const at = now();
        const change = await loadChange(client, session.tenantId, changeId);
        await checkActivation(client, session, change, at);
        return apply(client, change, session.memberId, "second_admin", at, evidence);
      });
    },

    /** Any admin or approver cancels a pending change (D28). Cancelling is always safe, so no step-up. */
    async cancel(session: Session, changeId: string): Promise<void> {
      requireRole(session, "admin", "approver");
      await inTransaction(pool, async (client) => {
        await lockTenant(client, session.tenantId);
        const at = now();
        const change = await loadChange(client, session.tenantId, changeId);
        if (change.status !== "pending") throw new ApiError(409, "CHANGE_NOT_PENDING", "This change is no longer pending.");
        await resolve(client, change, "cancelled", session.memberId, "cancelled", at, null);
        await appendAudit(client, {
          tenantId: session.tenantId,
          kind: "policy_change_cancelled",
          intentId: null,
          body: { changeId, agentId: change.agent_id, reason: "cancelled", by: session.memberId },
          now: at,
        });
        await announce(client, session.tenantId, `Policy change for ${change.agent_id} cancelled`, `${session.name} cancelled the pending policy change for ${change.agent_id}.`, at);
      });
    },

    /** Activates every pending change whose delay has passed. Run by the sweeper. */
    async activateDue(): Promise<number> {
      const due = await pool.query<{ tenant_id: string; change_id: string }>(
        "select tenant_id, change_id from policy_changes where status = 'pending' and activates_ms <= $1 order by activates_ms",
        [now()],
      );
      let activated = 0;
      for (const { tenant_id, change_id } of due.rows) {
        await inTransaction(pool, async (client) => {
          await lockTenant(client, tenant_id);
          const at = now();
          const change = await loadChange(client, tenant_id, change_id);
          if (change.status !== "pending" || Number(change.activates_ms) > at) return;
          if ((await apply(client, change, "system", "time_delay", at, null)) !== null) activated += 1;
        });
      }
      return activated;
    },

    async overview(tenantId: string) {
      const agents = await pool.query<{ agent_id: string; safe: string; agent_address: string; chain_id: number }>(
        "select agent_id, safe, agent_address, chain_id from agents where tenant_id = $1 order by agent_id",
        [tenantId],
      );
      const changes = await pool.query<PolicyChangeRow>(
        "select * from policy_changes where tenant_id = $1 order by proposed_ms desc, change_id limit 200",
        [tenantId],
      );
      return Promise.all(
        agents.rows.map(async (agent) => {
          const active = await latestPolicy(pool, tenantId, agent.agent_id);
          const mine = changes.rows.filter((c) => c.agent_id === agent.agent_id);
          return { agent, active, pending: mine.find((c) => c.status === "pending") ?? null, history: mine.filter((c) => c.status !== "pending").slice(0, 10) };
        }),
      );
    },
  };
}

export type PolicyChanges = ReturnType<typeof createPolicyChanges>;
