import { createHash } from "node:crypto";
import { canonicalize, type Engine } from "@agent-compliance/core";
import type { PoolClient } from "pg";
import type { Queryable } from "./db.js";

/** prev_hash of each tenant's first entry. */
export const GENESIS_HASH = "0".repeat(64);

export type AuditKind =
  | "tenant_created"
  | "api_key_created"
  | "agent_registered"
  | "policy_changed"
  | "decision"
  | "human_approval"
  | "prepared"
  | "cosigned"
  | "broadcast_failed"
  | "executed"
  | "superseded"
  | "cancelled"
  | "human_rejection"
  | "hold_expired"
  | "member_invited"
  | "member_activated"
  | "member_removed"
  | "member_login"
  | "policy_change_proposed"
  | "policy_change_cancelled"
  | "security_contact_set"
  | "agent_proposed"
  | "agent_key_proven"
  | "agent_onboarding_ended";

export interface AuditEntry {
  readonly tenantId: string;
  readonly seq: number;
  readonly kind: string;
  readonly intentId: string | null;
  readonly createdMs: number;
  /** Canonical JSON of the payload: exactly the bytes that were hashed. */
  readonly body: string;
  readonly prevHash: string;
  readonly hash: string;
}

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");

/** Each entry's hash covers its position, its metadata, its payload and the previous hash. */
export function entryHash(entry: Omit<AuditEntry, "hash">): string {
  return sha256(
    canonicalize({
      tenantId: entry.tenantId,
      seq: entry.seq,
      kind: entry.kind,
      intentId: entry.intentId,
      createdMs: entry.createdMs,
      prevHash: entry.prevHash,
      bodySha256: sha256(entry.body),
    }),
  );
}

/**
 * Appends one entry to the tenant's chain (D10). The caller must hold the tenant lock
 * (`lockTenant`), so entries are appended one at a time. The (tenant, seq) primary key
 * also refuses a fork if that is ever forgotten.
 */
export async function appendAudit(
  client: PoolClient,
  entry: { tenantId: string; kind: AuditKind; intentId: string | null; body: unknown; now: number },
): Promise<AuditEntry> {
  const last = await client.query<{ seq: string; hash: string }>(
    "select seq, hash from audit_log where tenant_id = $1 order by seq desc limit 1",
    [entry.tenantId],
  );
  const previous = last.rows[0];
  const unhashed = {
    tenantId: entry.tenantId,
    seq: previous === undefined ? 1 : Number(previous.seq) + 1,
    kind: entry.kind,
    intentId: entry.intentId,
    createdMs: entry.now,
    body: canonicalize(entry.body),
    prevHash: previous?.hash ?? GENESIS_HASH,
  };
  const full: AuditEntry = { ...unhashed, hash: entryHash(unhashed) };
  await client.query(
    `insert into audit_log (tenant_id, seq, kind, intent_id, created_ms, body, prev_hash, hash)
     values ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [full.tenantId, full.seq, full.kind, full.intentId, full.createdMs, full.body, full.prevHash, full.hash],
  );
  return full;
}

export async function readAudit(db: Queryable, tenantId: string, intentId?: string): Promise<AuditEntry[]> {
  const result = await db.query<{
    tenant_id: string;
    seq: string;
    kind: string;
    intent_id: string | null;
    created_ms: string;
    body: string;
    prev_hash: string;
    hash: string;
  }>(
    `select * from audit_log where tenant_id = $1 and ($2::text is null or intent_id = $2) order by seq`,
    [tenantId, intentId ?? null],
  );
  return result.rows.map((r) => ({
    tenantId: r.tenant_id,
    seq: Number(r.seq),
    kind: r.kind,
    intentId: r.intent_id,
    createdMs: Number(r.created_ms),
    body: r.body,
    prevHash: r.prev_hash,
    hash: r.hash,
  }));
}

export type ChainVerification =
  | {
      readonly ok: true;
      readonly entries: number;
      readonly head: string;
      /** Decisions re-run through the engine with the same result. */
      readonly decisionsReplayed: number;
      /** Decisions made under another engine config version: not replayable by this engine. */
      readonly decisionsSkipped: number;
    }
  | { readonly ok: false; readonly seq: number; readonly problem: string };

/**
 * Checks a tenant's whole chain: sequence, links and hashes. With an engine, it also
 * re-runs every decision from its stored input and policy and checks the outcome and
 * fingerprint are identical: the stored evidence reproduces the decision.
 */
export async function verifyAuditChain(db: Queryable, tenantId: string, engine?: Engine): Promise<ChainVerification> {
  const entries = await readAudit(db, tenantId);
  let prevHash = GENESIS_HASH;
  let replayed = 0;
  let skipped = 0;
  for (const [index, entry] of entries.entries()) {
    if (entry.seq !== index + 1) return { ok: false, seq: entry.seq, problem: `expected seq ${String(index + 1)}` };
    if (entry.prevHash !== prevHash) return { ok: false, seq: entry.seq, problem: "prev_hash does not link to the previous entry" };
    if (entryHash(entry) !== entry.hash) return { ok: false, seq: entry.seq, problem: "hash does not match the entry's contents" };
    if (engine !== undefined && entry.kind === "decision") {
      const body = JSON.parse(entry.body) as { input: unknown; policy: unknown; decision: { outcome: string; fingerprint: string | null; engineConfigVersion: string } };
      if (body.decision.engineConfigVersion === engine.config.version) {
        const again = engine.decide(body.input, body.policy);
        if (again.outcome !== body.decision.outcome || again.fingerprint !== body.decision.fingerprint) {
          return { ok: false, seq: entry.seq, problem: "decision does not replay to the same outcome and fingerprint" };
        }
        replayed += 1;
      } else {
        skipped += 1;
      }
    }
    prevHash = entry.hash;
  }
  return { ok: true, entries: entries.length, head: prevHash, decisionsReplayed: replayed, decisionsSkipped: skipped };
}
