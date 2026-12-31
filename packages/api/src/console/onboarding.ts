import { randomBytes } from "node:crypto";
import { keyProofJson, verifyKeyProof, type KeyRole, type OnboardingTerms } from "@agent-compliance/evm";
import type { Pool, PoolClient } from "pg";
import type { Address, Hex } from "viem";
import { z } from "zod";
import { appendAudit } from "../audit.js";
import { inTransaction, lockTenant } from "../db.js";
import { ApiError } from "../errors.js";
import { notifyMembers } from "../notifications.js";
import type { ChainPort } from "../ports.js";
import { safeProblems } from "../safe-checks.js";
import type { ScreeningPort } from "../screening.js";
import { ROLES, requireRole, type Session, type StepUpEvidence } from "./identity.js";

/**
 * Agent onboarding (D2, D43, docs/adr/0009).
 *
 * 1. An admin proposes an agent: its key's address and the client's backup address, with a
 *    fresh passkey check. We fix the future Safe's address right away.
 * 2. Both keys sign a message naming exactly this onboarding (evm/onboarding.ts). So nobody
 *    ends up with a Safe whose backup key was mistyped, or belongs to someone else.
 * 3. Our gas wallet deploys the Safe. A retry can't make a second one: there is one address.
 * 4. We read the Safe back. Only if it is exactly what both keys agreed to is the agent
 *    active. It still can't pay until it has a policy (24h delay or a second admin).
 */
export const ONBOARDING_TTL_MS = 72 * 60 * 60_000;
/** We pay for each deployment, so a tenant can't start any number of them. */
export const MAX_ONBOARDINGS_PER_DAY = 20;
const DAY_MS = 24 * 60 * 60_000;
const LEASE_MS = 5 * 60_000;
const RETRY_BASE_MS = 30_000;
const RETRY_MAX_MS = 60 * 60_000;

const address = z
  .string()
  .trim()
  .regex(/^0x[0-9a-fA-F]{40}$/)
  .transform((a) => a.toLowerCase() as Address);
const proposalSchema = z.strictObject({ agentId: z.string().trim().regex(/^[A-Za-z0-9._:-]{1,128}$/), agentAddress: address, backupAddress: address });
export type AgentProposal = z.infer<typeof proposalSchema>;

/** Validates the form, so the dashboard can refuse before asking for a passkey. */
export function parseAgentProposal(raw: unknown): AgentProposal {
  const parsed = proposalSchema.safeParse(raw);
  if (!parsed.success) throw new ApiError(400, "INVALID_AGENT", "Enter an agent id (letters, digits, . _ : -) and two 0x addresses.");
  return parsed.data;
}

type Ending = "cancelled" | "expired" | "failed";

export interface OnboardingRow {
  readonly tenant_id: string;
  readonly onboarding_id: string;
  readonly agent_id: string;
  readonly chain_id: number;
  readonly agent_address: Address;
  readonly backup_address: Address;
  readonly engine_address: Address;
  readonly salt_nonce: string;
  readonly safe: Address;
  readonly status: "awaiting_proofs" | "deploying" | "active" | Ending;
  readonly proposed_by: string;
  readonly created_ms: string;
  readonly expires_ms: string;
  readonly agent_signature: string | null;
  readonly backup_signature: string | null;
  readonly deploy_tx_hash: string | null;
  readonly attempts: number;
  readonly next_attempt_ms: string | null;
  readonly last_error: string | null;
  readonly resolved_ms: string | null;
}

const termsOf = (row: OnboardingRow): OnboardingTerms => ({
  chainId: row.chain_id,
  safe: row.safe,
  onboardingId: row.onboarding_id,
  tenantId: row.tenant_id,
  agentId: row.agent_id,
  agentAddress: row.agent_address,
  backupAddress: row.backup_address,
  engineAddress: row.engine_address,
  expiresAtMs: BigInt(row.expires_ms),
});

/** The message this role's key must sign, as JSON for a wallet. */
export const proofMessage = (row: OnboardingRow, role: KeyRole): string => keyProofJson(termsOf(row), role);

/** What the agent sees over the API. */
export interface OnboardingView {
  readonly onboardingId: string;
  readonly agentId: string;
  readonly status: OnboardingRow["status"];
  readonly safe: Address;
  readonly expiresAt: number;
  readonly proven: { readonly agent: boolean; readonly backup: boolean };
  /** EIP-712 typed data for the agent key. Check every field before signing. */
  readonly agentProof: unknown;
}

const toView = (row: OnboardingRow): OnboardingView => ({
  onboardingId: row.onboarding_id,
  agentId: row.agent_id,
  status: row.status,
  safe: row.safe,
  expiresAt: Number(row.expires_ms),
  proven: { agent: row.agent_signature !== null, backup: row.backup_signature !== null },
  agentProof: JSON.parse(proofMessage(row, "agent")) as unknown,
});

export function createOnboarding(deps: {
  pool: Pool;
  chain: ChainPort;
  screening: ScreeningPort;
  /** Our co-signer key: the third owner. */
  engineAddress: Address;
  now: () => number;
  log: (line: string) => void;
}) {
  const { pool, chain, screening, now } = deps;
  const engine = deps.engineAddress.toLowerCase() as Address;

  async function load(client: Pool | PoolClient, tenantId: string, onboardingId: string, lock = ""): Promise<OnboardingRow> {
    const result = await client.query<OnboardingRow>(`select * from agent_onboardings where tenant_id = $1 and onboarding_id = $2 ${lock}`, [tenantId, onboardingId]);
    const row = result.rows[0];
    if (row === undefined) throw new ApiError(404, "ONBOARDING_NOT_FOUND", "No such agent onboarding.");
    return row;
  }

  async function announce(client: PoolClient, tenantId: string, subject: string, text: string, at: number) {
    await notifyMembers(client, tenantId, ROLES, { kind: "agent", subject, summary: text, body: `${text}\n\nReview it in the dashboard: Agents.` }, at, { securityContact: true });
  }

  /** Ends an onboarding without an agent. The caller holds the tenant lock. */
  async function end(client: PoolClient, row: OnboardingRow, status: Ending, reason: string, by: string, at: number) {
    await client.query("update agent_onboardings set status = $3, last_error = $4, resolved_ms = $5 where tenant_id = $1 and onboarding_id = $2", [
      row.tenant_id,
      row.onboarding_id,
      status,
      reason,
      at,
    ]);
    await appendAudit(client, {
      tenantId: row.tenant_id,
      kind: "agent_onboarding_ended",
      intentId: null,
      body: { onboardingId: row.onboarding_id, agentId: row.agent_id, status, reason, by },
      now: at,
    });
    await announce(client, row.tenant_id, `Setup of agent ${row.agent_id} ${status}`, `The setup of agent ${row.agent_id} ended: ${reason}. Don't send funds to ${row.safe}.`, at);
  }

  /** Screens both future owners. We don't co-sign for a sanctioned key. */
  async function ownersSanctioned(agent: Address, backup: Address): Promise<boolean> {
    const at = now();
    const results = await Promise.all([screening.screen(agent, at), screening.screen(backup, at)]);
    if (results.some((r) => r.status === "sanctioned")) return true;
    if (results.some((r) => r.status === "unavailable")) throw new ApiError(503, "SCREENING_UNAVAILABLE", "Sanctions screening is unavailable. Try again later.");
    return false;
  }

  /** The checks that need the network: done before any lock is taken. */
  async function checkAddresses(input: AgentProposal) {
    const { agentAddress, backupAddress } = input;
    if (new Set([agentAddress, backupAddress, engine]).size !== 3) {
      throw new ApiError(400, "KEYS_NOT_DISTINCT", "The agent key, the backup key and our co-signer key must be three different keys.");
    }
    const contracts = await Promise.all([chain.hasContract(agentAddress), chain.hasContract(backupAddress)]);
    if (contracts.includes(true)) throw new ApiError(400, "CONTRACT_WALLET", "Both addresses must be ordinary wallets, not contracts.");
    if (await ownersSanctioned(agentAddress, backupAddress)) throw new ApiError(403, "SANCTIONED_OWNER", "One of these addresses is on a sanctions list.");
  }

  async function checkTenant(client: PoolClient, session: Session, input: AgentProposal, at: number) {
    requireRole(session, "admin");
    const { tenantId } = session;
    const agent = await client.query("select 1 from agents where tenant_id = $1 and agent_id = $2", [tenantId, input.agentId]);
    if (agent.rowCount !== 0) throw new ApiError(409, "AGENT_EXISTS", "An agent with this id already exists.");
    const open = await client.query("select 1 from agent_onboardings where tenant_id = $1 and agent_id = $2 and status in ('awaiting_proofs', 'deploying')", [tenantId, input.agentId]);
    if (open.rowCount !== 0) throw new ApiError(409, "ONBOARDING_OPEN", "This agent is already being set up. Finish or cancel that first.");
    // An agent holding another agent's backup key would hold two of three keys if the first agent is breached too.
    const mixed = await client.query("select 1 from agents where tenant_id = $1 and (backup_address = $2 or agent_address = $3)", [tenantId, input.agentAddress, input.backupAddress]);
    if (mixed.rowCount !== 0) throw new ApiError(409, "KEY_ROLE_CONFLICT", "A key can't be the agent key of one agent and the backup key of another.");
    const recent = await client.query("select 1 from agent_onboardings where tenant_id = $1 and created_ms > $2", [tenantId, at - DAY_MS]);
    if (Number(recent.rowCount) >= MAX_ONBOARDINGS_PER_DAY) throw new ApiError(409, "ONBOARDING_LIMIT", `At most ${String(MAX_ONBOARDINGS_PER_DAY)} agent setups per day.`);
  }

  async function prove(tenantId: string, onboardingId: string, role: KeyRole, signature: string, by: string): Promise<OnboardingView> {
    return inTransaction(pool, async (client) => {
      await lockTenant(client, tenantId);
      const at = now();
      const row = await load(client, tenantId, onboardingId, "for update");
      if (row.status !== "awaiting_proofs" || Number(row.expires_ms) <= at) throw new ApiError(409, "ONBOARDING_CLOSED", "This setup is no longer waiting for signatures.");
      if (toView(row).proven[role]) throw new ApiError(409, "ALREADY_PROVEN", `The ${role} key has already signed.`);
      const proof = signature.trim();
      if (!(await verifyKeyProof(termsOf(row), role, proof))) {
        throw new ApiError(400, "INVALID_PROOF", `This is not the ${role} key's signature of this message.`);
      }
      const column = role === "agent" ? "agent_signature" : "backup_signature";
      const updated = await client.query<OnboardingRow>(
        `update agent_onboardings set ${column} = $3 where tenant_id = $1 and onboarding_id = $2 returning *`,
        [tenantId, onboardingId, proof],
      );
      await appendAudit(client, { tenantId, kind: "agent_key_proven", intentId: null, body: { onboardingId, agentId: row.agent_id, role, signature: proof, by }, now: at });
      const after = updated.rows[0] as OnboardingRow;
      if (after.agent_signature === null || after.backup_signature === null) return toView(after);
      const ready = await client.query<OnboardingRow>(
        "update agent_onboardings set status = 'deploying', next_attempt_ms = $3 where tenant_id = $1 and onboarding_id = $2 returning *",
        [tenantId, onboardingId, at],
      );
      return toView(ready.rows[0] as OnboardingRow);
    });
  }

  /** Runs `fn` under the tenant lock if the onboarding is still in `status`: someone may have cancelled it. */
  async function ifStill(row: OnboardingRow, status: OnboardingRow["status"], fn: (client: PoolClient, at: number) => Promise<unknown>): Promise<boolean> {
    return inTransaction(pool, async (client) => {
      await lockTenant(client, row.tenant_id);
      const fresh = await load(client, row.tenant_id, row.onboarding_id, "for update");
      if (fresh.status !== status) return false;
      await fn(client, now());
      return true;
    });
  }

  const fail = (row: OnboardingRow, reason: string) => ifStill(row, "deploying", (client, at) => end(client, row, "failed", reason, "system", at));

  /** One attempt, safe to repeat at any point. Throws when it should be tried again later. */
  async function deploy(row: OnboardingRow): Promise<void> {
    if (await ownersSanctioned(row.agent_address, row.backup_address)) {
      await fail(row, "an owner key is on a sanctions list");
      return;
    }
    if (!(await chain.hasContract(row.safe))) {
      const hash: Hex = await chain.deploySafe({ owners: [row.agent_address, row.engine_address, row.backup_address], threshold: 2, saltNonce: BigInt(row.salt_nonce) });
      await pool.query("update agent_onboardings set deploy_tx_hash = $3 where tenant_id = $1 and onboarding_id = $2", [row.tenant_id, row.onboarding_id, hash]);
      await chain.confirmDeployment(hash);
    }
    const setup = await chain.readSafeSetup(row.safe);
    const problems = safeProblems(setup, { agent: row.agent_address, engine, backup: row.backup_address });
    if (problems.length > 0) {
      await fail(row, `the deployed Safe is not as agreed: ${problems.join("; ")}`);
      return;
    }
    await ifStill(row, "deploying", async (client, at) => {
      const inserted = await client.query(
        `insert into agents (tenant_id, agent_id, chain_id, safe, agent_address, backup_address, created_ms)
         values ($1, $2, $3, $4, $5, $6, $7) on conflict do nothing`,
        [row.tenant_id, row.agent_id, row.chain_id, row.safe, row.agent_address, row.backup_address, at],
      );
      if (inserted.rowCount !== 1) {
        await end(client, row, "failed", "the agent id or Safe is already registered", "system", at);
        return;
      }
      await client.query("update agent_onboardings set status = 'active', last_error = null, resolved_ms = $3 where tenant_id = $1 and onboarding_id = $2", [row.tenant_id, row.onboarding_id, at]);
      await appendAudit(client, {
        tenantId: row.tenant_id,
        kind: "agent_registered",
        intentId: null,
        body: {
          agentId: row.agent_id,
          chainId: row.chain_id,
          safe: row.safe,
          agentAddress: row.agent_address,
          backupAddress: row.backup_address,
          owners: setup.owners.map((o) => o.toLowerCase()),
          threshold: setup.threshold.toString(),
          onboardingId: row.onboarding_id,
        },
        now: at,
      });
      await announce(client, row.tenant_id, `Agent ${row.agent_id} is set up`, `Agent ${row.agent_id} has its Safe at ${row.safe}. It can't pay until an admin sets a policy.`, at);
    });
  }

  return {
    /** Every check a proposal must pass, before asking for a passkey. */
    async checkProposal(session: Session, input: AgentProposal): Promise<void> {
      await inTransaction(pool, (client) => checkTenant(client, session, input, now()));
      await checkAddresses(input);
    },

    async propose(session: Session, input: AgentProposal, evidence: StepUpEvidence): Promise<string> {
      requireRole(session, "admin");
      await checkAddresses(input);
      const saltNonce = BigInt(`0x${randomBytes(32).toString("hex")}`);
      const owners = [input.agentAddress, engine, input.backupAddress] as const;
      const safe = (await chain.predictSafe({ owners, threshold: 2, saltNonce })).toLowerCase();
      const onboardingId = `ob_${randomBytes(12).toString("base64url")}`;
      await inTransaction(pool, async (client) => {
        await lockTenant(client, session.tenantId);
        const at = now();
        await checkTenant(client, session, input, at);
        const expiresAt = at + ONBOARDING_TTL_MS;
        await client.query(
          `insert into agent_onboardings (tenant_id, onboarding_id, agent_id, chain_id, agent_address, backup_address, engine_address,
                                          salt_nonce, safe, status, proposed_by, created_ms, expires_ms)
           values ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'awaiting_proofs', $10, $11, $12)`,
          [session.tenantId, onboardingId, input.agentId, chain.chainId, input.agentAddress, input.backupAddress, engine, saltNonce.toString(), safe, session.memberId, at, expiresAt],
        );
        await appendAudit(client, {
          tenantId: session.tenantId,
          kind: "agent_proposed",
          intentId: null,
          body: { onboardingId, ...input, engineAddress: engine, chainId: chain.chainId, safe, saltNonce: saltNonce.toString(), expiresAt, proposedBy: session.memberId, stepUp: evidence },
          now: at,
        });
        await announce(client, session.tenantId, `New agent proposed: ${input.agentId}`, `${session.name} started setting up agent ${input.agentId} (agent key ${input.agentAddress}, backup key ${input.backupAddress}). Both keys must sign before ${new Date(expiresAt).toISOString()}.`, at);
      });
      return onboardingId;
    },

    /** An admin pastes in a key's signature. The signature is the proof, so no passkey check. */
    async submitProof(session: Session, onboardingId: string, role: KeyRole, signature: string): Promise<OnboardingView> {
      requireRole(session, "admin");
      return prove(session.tenantId, onboardingId, role, signature, session.memberId);
    },

    /** The agent signs over its own API. It can only prove the agent key. */
    submitAgentProof: (tenantId: string, onboardingId: string, signature: string) => prove(tenantId, onboardingId, "agent", signature, "agent-api"),

    async get(tenantId: string, onboardingId: string): Promise<OnboardingView> {
      return toView(await load(pool, tenantId, onboardingId));
    },

    /** Any admin or approver can stop a setup that isn't active yet. Stopping is always safe. */
    async cancel(session: Session, onboardingId: string): Promise<void> {
      requireRole(session, "admin", "approver");
      await inTransaction(pool, async (client) => {
        await lockTenant(client, session.tenantId);
        const row = await load(client, session.tenantId, onboardingId, "for update");
        if (row.status !== "awaiting_proofs" && row.status !== "deploying") throw new ApiError(409, "ONBOARDING_CLOSED", "This setup has already ended.");
        await end(client, row, "cancelled", `cancelled by ${session.name}`, session.memberId, now());
      });
    },

    /** Open setups first, then the latest others. */
    async list(tenantId: string): Promise<OnboardingRow[]> {
      const result = await pool.query<OnboardingRow>(
        `select * from agent_onboardings where tenant_id = $1
         order by status in ('awaiting_proofs', 'deploying') desc, created_ms desc, onboarding_id limit 50`,
        [tenantId],
      );
      return result.rows;
    },

    async agents(tenantId: string) {
      const result = await pool.query<{ agent_id: string; safe: string; agent_address: string; backup_address: string | null; created_ms: string }>(
        "select agent_id, safe, agent_address, backup_address, created_ms from agents where tenant_id = $1 order by agent_id",
        [tenantId],
      );
      return result.rows;
    },

    /** Expires unsigned setups and deploys signed ones. Run by the sweeper; each row is leased first. */
    async runDue(): Promise<{ expired: number; attempted: number; retrying: number }> {
      const due = await pool.query<OnboardingRow>("select * from agent_onboardings where status = 'awaiting_proofs' and expires_ms <= $1", [now()]);
      let expired = 0;
      for (const row of due.rows) {
        if (await ifStill(row, "awaiting_proofs", (client, at) => end(client, row, "expired", "the keys didn't sign in time", "system", at))) expired += 1;
      }

      const at = now();
      const leased = await pool.query<OnboardingRow>(
        `update agent_onboardings set next_attempt_ms = $2, attempts = attempts + 1
         where status = 'deploying' and next_attempt_ms <= $1 returning *`,
        [at, at + LEASE_MS],
      );
      let retrying = 0;
      for (const row of leased.rows) {
        try {
          await deploy(row);
        } catch (error) {
          // Codes and classes only: provider messages can contain URLs with keys.
          const reason = error instanceof ApiError ? error.code : error instanceof Error ? error.name : "UnknownError";
          deps.log(`[onboarding] ${row.onboarding_id} attempt ${String(row.attempts)} failed: ${reason}`);
          await pool.query("update agent_onboardings set last_error = $3, next_attempt_ms = $4 where tenant_id = $1 and onboarding_id = $2 and status = 'deploying'", [
            row.tenant_id,
            row.onboarding_id,
            reason,
            now() + Math.min(RETRY_MAX_MS, RETRY_BASE_MS * 2 ** (row.attempts - 1)),
          ]);
          retrying += 1;
        }
      }
      return { expired, attempted: leased.rows.length, retrying };
    },
  };
}

export type Onboarding = ReturnType<typeof createOnboarding>;
