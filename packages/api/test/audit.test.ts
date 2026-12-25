import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { GENESIS_HASH, appendAudit, entryHash, readAudit, verifyAuditChain } from "../src/audit.js";
import { inTransaction, lockTenant } from "../src/db.js";
import { migrate } from "../src/migrations.js";
import { actors, createStack, signIntent, signSafeTx, usdc, type Stack, type Tenant } from "./support/stack.js";

let stack: Stack;
let acme: Tenant;

beforeAll(async () => {
  stack = await createStack();
  acme = await stack.onboard();
  const intent = await signIntent(stack, acme, { intentId: "inv-1", to: actors.northwind, amount: usdc(100) });
  const submitted = await stack.call("POST", "/v1/intents", acme.apiKey, intent);
  await stack.call("POST", "/v1/intents/inv-1/signature", acme.apiKey, await signSafeTx(submitted.body));
});
afterAll(async () => {
  await stack.close();
});

/** Runs SQL as the superuser with the append-only triggers off: what an attacker with DB access could do. */
async function tamper(sql: string, params: unknown[]) {
  await inTransaction(stack.pool, async (client) => {
    await client.query("set local session_replication_role = replica");
    await client.query(sql, params);
  });
}

describe("migrations", () => {
  it("are idempotent", async () => {
    expect(await migrate(stack.pool)).toEqual([]);
  });

  it("roll back a failing migration and report the error", async () => {
    const { MIGRATIONS } = await import("../src/migrations.js");
    const list = MIGRATIONS as { id: string; sql: string }[];
    list.push({ id: "999_broken", sql: "select * from no_such_table" });
    try {
      await expect(migrate(stack.pool)).rejects.toThrow(/no_such_table/);
      const recorded = await stack.pool.query("select 1 from schema_migrations where id = '999_broken'");
      expect(recorded.rowCount).toBe(0);
    } finally {
      list.pop();
    }
  });
});

describe("hash chain (D10)", () => {
  it("links every entry to the previous one from genesis", async () => {
    const entries = await readAudit(stack.pool, acme.tenantId);
    expect(entries[0]?.prevHash).toBe(GENESIS_HASH);
    for (let i = 1; i < entries.length; i++) expect(entries[i]?.prevHash).toBe(entries[i - 1]?.hash);
    for (const entry of entries) expect(entryHash(entry)).toBe(entry.hash);
    expect(await readAudit(stack.pool, acme.tenantId, "inv-1")).toHaveLength(4);
  });

  it("verifies, replaying each decision through the engine", async () => {
    const result = await verifyAuditChain(stack.pool, acme.tenantId, stack.engine);
    expect(result).toMatchObject({ ok: true, entries: 8, decisionsReplayed: 1 });
    expect(await verifyAuditChain(stack.pool, acme.tenantId)).toMatchObject({ ok: true, decisionsReplayed: 0 });
  });

  it("is append-only: update, delete and truncate are refused by the database", async () => {
    await expect(stack.pool.query("update audit_log set body = '{}' where seq = 1")).rejects.toThrow(/append-only/);
    await expect(stack.pool.query("delete from audit_log where seq = 1")).rejects.toThrow(/append-only/);
    await expect(stack.pool.query("truncate audit_log")).rejects.toThrow(/append-only/);
  });

  it("keeps one chain per tenant", async () => {
    const other = await stack.onboard("tenant-other", "agent-1");
    const entries = await readAudit(stack.pool, other.tenantId);
    expect(entries[0]).toMatchObject({ seq: 1, prevHash: GENESIS_HASH });
    expect((await verifyAuditChain(stack.pool, other.tenantId)).ok).toBe(true);
  });

  it("refuses a fork: two entries can't take the same position", async () => {
    await expect(
      inTransaction(stack.pool, async (client) => {
        await client.query("insert into audit_log select tenant_id, seq, kind, intent_id, created_ms, body, prev_hash, hash from audit_log where tenant_id = $1 and seq = 1", [acme.tenantId]);
      }),
    ).rejects.toThrow(/duplicate key/);
  });

  it("serializes concurrent appends under the tenant lock", async () => {
    const t = await stack.onboard("tenant-busy", "agent-1");
    await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        inTransaction(stack.pool, async (client) => {
          await lockTenant(client, t.tenantId);
          await appendAudit(client, { tenantId: t.tenantId, kind: "decision", intentId: `x${String(i)}`, body: { i }, now: 1 });
        }),
      ),
    );
    // Not real decisions, so check links only (no engine replay).
    expect(await verifyAuditChain(stack.pool, t.tenantId)).toMatchObject({ ok: true, entries: 24 });
  });
});

describe("tamper detection", () => {
  it("detects an edited payload", async () => {
    const t = await stack.onboard("tenant-edit", "agent-1");
    await tamper("update audit_log set body = replace(body, 'tenant-edit Inc.', 'Evil Inc.') where tenant_id = $1 and seq = 1", [t.tenantId]);
    expect(await verifyAuditChain(stack.pool, t.tenantId)).toEqual({ ok: false, seq: 1, problem: "hash does not match the entry's contents" });
  });

  it("detects a deleted entry", async () => {
    const t = await stack.onboard("tenant-delete", "agent-1");
    await tamper("delete from audit_log where tenant_id = $1 and seq = 2", [t.tenantId]);
    expect(await verifyAuditChain(stack.pool, t.tenantId)).toMatchObject({ ok: false, seq: 3, problem: "expected seq 2" });
  });

  it("detects a re-hashed entry that no longer links", async () => {
    const t = await stack.onboard("tenant-rehash", "agent-1");
    const [first] = await readAudit(stack.pool, t.tenantId);
    if (first === undefined) throw new Error("no entries");
    const forged = { ...first, body: '{"name":"Evil Inc."}' };
    await tamper("update audit_log set body = $2, hash = $3 where tenant_id = $1 and seq = 1", [t.tenantId, forged.body, entryHash(forged)]);
    expect(await verifyAuditChain(stack.pool, t.tenantId)).toMatchObject({ ok: false, seq: 2, problem: "prev_hash does not link to the previous entry" });
  });

  it("detects a decision whose stored outcome no longer matches its input, even when re-hashed throughout", async () => {
    const t = await stack.onboard("tenant-decision", "agent-1");
    const intent = await signIntent(stack, t, { intentId: "inv-x", to: actors.unknown, amount: usdc(100) });
    await stack.call("POST", "/v1/intents", t.apiKey, intent);
    const entries = await readAudit(stack.pool, t.tenantId);
    // Rewrite the reject as an approve and rebuild every hash from there: links and hashes are valid again.
    let prev = GENESIS_HASH;
    for (const entry of entries) {
      const body = entry.kind === "decision" ? entry.body.replace('"outcome":"reject"', '"outcome":"approve"') : entry.body;
      const rebuilt = { ...entry, body, prevHash: prev };
      const hash = entryHash(rebuilt);
      await tamper("update audit_log set body = $3, prev_hash = $4, hash = $5 where tenant_id = $1 and seq = $2", [t.tenantId, entry.seq, body, prev, hash]);
      prev = hash;
    }
    expect((await verifyAuditChain(stack.pool, t.tenantId)).ok).toBe(true);
    expect(await verifyAuditChain(stack.pool, t.tenantId, stack.engine)).toMatchObject({
      ok: false,
      problem: "decision does not replay to the same outcome and fingerprint",
    });
  });

  it("skips replay for decisions made under another engine config version", async () => {
    const t = await stack.onboard("tenant-oldcfg", "agent-1");
    await inTransaction(stack.pool, async (client) => {
      await lockTenant(client, t.tenantId);
      await appendAudit(client, {
        tenantId: t.tenantId,
        kind: "decision",
        intentId: "old",
        body: { input: {}, policy: {}, decision: { outcome: "approve", fingerprint: "x", engineConfigVersion: "engine-config-0" } },
        now: 1,
      });
    });
    expect(await verifyAuditChain(stack.pool, t.tenantId, stack.engine)).toMatchObject({ ok: true, decisionsReplayed: 0, decisionsSkipped: 1 });
  });
});
