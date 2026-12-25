import type { Pool } from "pg";
import { isAddress, type Address } from "viem";
import { appendAudit } from "./audit.js";
import { insertPolicyVersion } from "./console/policy-changes.js";
import { generateApiKey, hashApiKey } from "./api-keys.js";
import { inTransaction, lockTenant } from "./db.js";
import { ApiError } from "./errors.js";
import type { ChainPort } from "./ports.js";

/**
 * Operator actions, run from the admin CLI. Not reachable over HTTP. Policy changes and
 * hold approvals belong to the client's humans in the dashboard (D8, D34).
 */
export interface AdminDeps {
  readonly pool: Pool;
  readonly chain: ChainPort;
  /** The engine (co-signer) key's address: it must be an owner of every registered Safe. */
  readonly engineAddress: Address;
  readonly now: () => number;
}

const ID = /^[A-Za-z0-9._:-]{1,128}$/;

function requireId(value: string, what: string): void {
  if (!ID.test(value)) throw new ApiError(400, "INVALID_ID", `Malformed ${what}.`);
}

function requireAddress(value: string, what: string): Address {
  if (!isAddress(value, { strict: false })) throw new ApiError(400, "INVALID_ADDRESS", `Malformed ${what}.`);
  return value.toLowerCase() as Address;
}

export function createAdmin(deps: AdminDeps) {
  const { pool, chain, now } = deps;

  async function locked<T>(tenantId: string, fn: (client: import("pg").PoolClient, at: number) => Promise<T>): Promise<T> {
    return inTransaction(pool, async (client) => {
      if (!(await lockTenant(client, tenantId))) throw new ApiError(404, "TENANT_NOT_FOUND", "No such tenant.");
      return fn(client, now());
    });
  }

  return {
    async createTenant(tenantId: string, name: string): Promise<void> {
      requireId(tenantId, "tenant id");
      await inTransaction(pool, async (client) => {
        const at = now();
        const inserted = await client.query("insert into tenants (id, name, created_ms) values ($1, $2, $3) on conflict do nothing", [tenantId, name, at]);
        if (inserted.rowCount !== 1) throw new ApiError(409, "TENANT_EXISTS", "Tenant already exists.");
        await appendAudit(client, { tenantId, kind: "tenant_created", intentId: null, body: { name }, now: at });
      });
    },

    /** Returns the key once. Only its hash is stored. */
    async createApiKey(tenantId: string, label: string): Promise<string> {
      const key = generateApiKey();
      const keyHash = hashApiKey(key);
      await locked(tenantId, async (client, at) => {
        await client.query("insert into api_keys (key_hash, tenant_id, label, created_ms) values ($1, $2, $3, $4)", [keyHash, tenantId, label, at]);
        await appendAudit(client, { tenantId, kind: "api_key_created", intentId: null, body: { label, keyHashPrefix: keyHash.slice(0, 12) }, now: at });
      });
      return key;
    },

    async revokeApiKey(key: string): Promise<boolean> {
      const result = await pool.query("update api_keys set revoked_ms = $2 where key_hash = $1 and revoked_ms is null", [hashApiKey(key), now()]);
      return result.rowCount === 1;
    },

    /**
     * Registers an agent and its Safe, after checking on-chain that we really guard it:
     * exactly 3 owners including the agent key and our engine key, threshold 2, and no
     * modules (a module can move funds without any owner signature).
     */
    async registerAgent(params: { tenantId: string; agentId: string; safe: string; agentAddress: string }): Promise<void> {
      requireId(params.agentId, "agent id");
      const safe = requireAddress(params.safe, "Safe address");
      const agentAddress = requireAddress(params.agentAddress, "agent address");
      const engine = deps.engineAddress.toLowerCase();
      if (agentAddress === engine) throw new ApiError(400, "UNSAFE_SAFE", "The agent key can't be the engine key.");

      const setup = await chain.readSafeSetup(safe);
      const owners = setup.owners.map((o) => o.toLowerCase());
      const problems = [
        owners.length !== 3 && "the Safe must have exactly 3 owners",
        setup.threshold !== 2n && "the threshold must be 2",
        !owners.includes(agentAddress) && "the agent key must be an owner",
        !owners.includes(engine) && "our engine key must be an owner",
        setup.modules.length > 0 && "the Safe must have no modules enabled",
      ].filter((p): p is string => typeof p === "string");
      if (problems.length > 0) throw new ApiError(400, "UNSAFE_SAFE", `Refusing this Safe: ${problems.join("; ")}.`);

      await locked(params.tenantId, async (client, at) => {
        const inserted = await client.query(
          `insert into agents (tenant_id, agent_id, chain_id, safe, agent_address, created_ms)
           values ($1, $2, $3, $4, $5, $6) on conflict do nothing`,
          [params.tenantId, params.agentId, chain.chainId, safe, agentAddress, at],
        );
        if (inserted.rowCount !== 1) throw new ApiError(409, "AGENT_EXISTS", "Agent id or Safe is already registered.");
        await appendAudit(client, {
          tenantId: params.tenantId,
          kind: "agent_registered",
          intentId: null,
          body: { agentId: params.agentId, chainId: chain.chainId, safe, agentAddress, owners, threshold: setup.threshold.toString() },
          now: at,
        });
      });
    },

    /**
     * Seeds a policy version directly, without the dashboard's review (D8, D21). For tests
     * and local demos only: it is not exposed by the CLI or over HTTP. Clients change
     * policies in the dashboard (console/policy-changes.ts).
     */
    async setPolicy(params: { tenantId: string; agentId: string; policy: Record<string, unknown>; actor: string }): Promise<number> {
      requireId(params.actor, "actor");
      return locked(params.tenantId, (client, at) =>
        insertPolicyVersion(client, { tenantId: params.tenantId, agentId: params.agentId, fields: params.policy, actor: params.actor, at }),
      );
    },

    /** Where pending policy changes are announced for single-member tenants (D28). Operator only. */
    async setSecurityContact(tenantId: string, email: string): Promise<void> {
      if (!/^[^\s@<>"',;]+@[^\s@<>"',;]+\.[^\s@<>"',;]+$/.test(email) || email.length > 254) {
        throw new ApiError(400, "INVALID_EMAIL", "Malformed email.");
      }
      await locked(tenantId, async (client, at) => {
        await client.query("update tenants set security_contact = $2 where id = $1", [tenantId, email.toLowerCase()]);
        await appendAudit(client, { tenantId, kind: "security_contact_set", intentId: null, body: { securityContact: email.toLowerCase() }, now: at });
      });
    },
  };
}

export type Admin = ReturnType<typeof createAdmin>;
