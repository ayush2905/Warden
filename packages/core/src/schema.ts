import { z } from "zod";
import type { Address, DecisionInput, EngineConfig, Policy } from "./types.js";

/** 2^256 - 1: the largest amount an EVM token transfer can carry. */
export const MAX_UINT256 = (1n << 256n) - 1n;

const MAX_WHITELIST_SIZE = 10_000;
const MAX_HOLD_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * Addresses are compared case-insensitively, so we normalize to lowercase here.
 * EIP-55 checksum validation needs keccak256 and belongs to the API boundary (L1).
 */
const address = z
  .string()
  .regex(/^0x[0-9a-fA-F]{40}$/, "must be 0x followed by 40 hex characters")
  .transform((value) => value.toLowerCase() as Address);

/**
 * Amounts travel as canonical decimal strings in base units: no sign, no decimals,
 * no leading zeros, no exponent. This avoids float precision loss and ambiguity.
 */
const amount = z
  .string()
  .max(78, "too many digits")
  .regex(/^(0|[1-9][0-9]*)$/, "must be a non-negative integer string in base units")
  .transform((value) => BigInt(value))
  .refine((value) => value <= MAX_UINT256, "exceeds uint256");

/** Identifiers end up in logs and evidence, so keep them to a safe character set. */
const id = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9._:-]+$/, "may only contain letters, digits, '.', '_', ':' and '-'");

const timestamp = z.int().nonnegative();

const transferProposal = z.strictObject({
  kind: z.literal("erc20_transfer"),
  chainId: z.int().positive(),
  token: address,
  to: address,
  amount,
});

const screeningSnapshot = z.strictObject({
  address,
  status: z.enum(["clear", "sanctioned", "unavailable"]),
  provider: id,
  checkedAt: timestamp,
});

const humanApproval = z.strictObject({
  intentId: id,
  approverId: id,
  approvedAt: timestamp,
});

const decisionInput = z.strictObject({
  tenantId: id,
  agentId: id,
  intentId: id,
  initiatorId: id,
  now: timestamp,
  submittedAt: timestamp,
  intentExpiresAt: timestamp,
  proposal: transferProposal,
  rolling24hCommitted: amount,
  screening: screeningSnapshot,
  approval: humanApproval.nullable(),
});

const policy = z.strictObject({
  tenantId: id,
  agentId: id,
  policyId: id,
  version: z.int().positive(),
  perTxCap: amount,
  rolling24hCap: amount,
  approvalThreshold: amount,
  holdTtlMs: z.int().positive().max(MAX_HOLD_TTL_MS),
  whitelist: z
    .array(address)
    .max(MAX_WHITELIST_SIZE)
    // Canonical form: sorted and deduplicated, so equal policies hash equally.
    .transform((list) => [...new Set(list)].sort()),
});

const engineConfig = z
  .strictObject({
    version: id,
    assets: z
      .array(
        z.strictObject({
          chainId: z.int().positive(),
          token: address,
          symbol: z.string().regex(/^[A-Za-z0-9]{1,16}$/),
          decimals: z.int().min(0).max(36),
        }),
      )
      .min(1),
    screeningMaxAgeMs: z.int().positive(),
    maxIntentTtlMs: z.int().positive(),
  })
  .refine(
    (config) => new Set(config.assets.map((a) => `${String(a.chainId)}:${a.token}`)).size === config.assets.length,
    { message: "duplicate asset (same chainId and token)", path: ["assets"] },
  );

export type ParseResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: string };

function summarize(error: z.ZodError): string {
  const MAX_ISSUES = 5;
  const parts = error.issues.slice(0, MAX_ISSUES).map((issue) => {
    const path = issue.path.map(String).join(".");
    return path === "" ? issue.message : `${path}: ${issue.message}`;
  });
  const more = error.issues.length > MAX_ISSUES ? ` (+${String(error.issues.length - MAX_ISSUES)} more)` : "";
  return parts.join("; ") + more;
}

function parseWith<T>(schema: z.ZodType<T>, raw: unknown): ParseResult<T> {
  const result = schema.safeParse(raw);
  return result.success ? { ok: true, value: result.data } : { ok: false, error: summarize(result.error) };
}

export function parseDecisionInput(raw: unknown): ParseResult<DecisionInput> {
  return parseWith<DecisionInput>(decisionInput, raw);
}

export function parsePolicy(raw: unknown): ParseResult<Policy> {
  return parseWith<Policy>(policy, raw);
}

export function parseEngineConfig(raw: unknown): ParseResult<EngineConfig> {
  return parseWith<EngineConfig>(engineConfig, raw);
}
