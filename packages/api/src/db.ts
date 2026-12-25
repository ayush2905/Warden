import pg from "pg";
import type { Pool, PoolClient } from "pg";

/** Anything that runs a query: the pool, or a client inside a transaction. */
export type Queryable = Pick<Pool, "query"> | PoolClient;

export function createPool(connectionString: string): Pool {
  return new pg.Pool({ connectionString, max: 10 });
}

/** Runs `fn` in one transaction: commits on success, rolls back on any error. */
export async function inTransaction<T>(pool: Pool, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query("begin");
    const result = await fn(client);
    await client.query("commit");
    return result;
  } catch (error) {
    // If the rollback itself fails the connection is broken; the original error is the one to report.
    /* v8 ignore next */
    await client.query("rollback").catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

/**
 * Serializes every write for one tenant: the audit chain append, the rolling-cap
 * check and intent state changes all happen under this row lock. Returns false if
 * the tenant doesn't exist.
 */
export async function lockTenant(client: PoolClient, tenantId: string): Promise<boolean> {
  const result = await client.query("select 1 from tenants where id = $1 for update", [tenantId]);
  return result.rowCount === 1;
}
