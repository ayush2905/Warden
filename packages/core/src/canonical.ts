import { createHash } from "node:crypto";

/**
 * Deterministic JSON: object keys sorted, bigints as decimal strings, array order kept.
 * Two equal values always produce the same string, whatever their key insertion order.
 */
export function canonicalize(value: unknown): string {
  return JSON.stringify(normalize(value));
}

function normalize(value: unknown): unknown {
  if (typeof value === "bigint") return value.toString();
  if (Array.isArray(value)) return value.map(normalize);
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    // Object.fromEntries defines own properties, so a "__proto__" key stays data
    // instead of replacing the prototype (plain assignment would).
    return Object.fromEntries(
      Object.keys(record)
        .sort()
        .map((key) => [key, normalize(record[key])]),
    );
  }
  return value;
}

/** SHA-256 hex digest of the canonical form. */
export function fingerprintOf(value: unknown): string {
  return createHash("sha256").update(canonicalize(value)).digest("hex");
}
