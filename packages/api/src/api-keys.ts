import { createHash, randomBytes } from "node:crypto";
import type { Queryable } from "./db.js";

const KEY_FORMAT = /^ak_[A-Za-z0-9_-]{43}$/;

/** A new API key: `ak_` + 32 random bytes. Shown once; we keep only its hash. */
export function generateApiKey(): string {
  return `ak_${randomBytes(32).toString("base64url")}`;
}

/** The key is 256 random bits, so a plain SHA-256 is enough: there is nothing to brute-force. */
export function hashApiKey(key: string): string {
  return createHash("sha256").update(key).digest("hex");
}

/** Returns the tenant for a valid, unrevoked key, or null. */
export async function tenantForApiKey(db: Queryable, key: string): Promise<string | null> {
  if (!KEY_FORMAT.test(key)) return null;
  const result = await db.query<{ tenant_id: string }>(
    "select tenant_id from api_keys where key_hash = $1 and revoked_ms is null",
    [hashApiKey(key)],
  );
  return result.rows[0]?.tenant_id ?? null;
}
