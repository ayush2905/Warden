import type { SafeSetup } from "@agent-compliance/evm";

/**
 * Why we must not guard this Safe, or nothing (D52): exactly 3 owners including the agent
 * key and our engine key, threshold 2, no modules (a module moves funds without signatures).
 * With `backup`, for a Safe we just deployed: that owner too, and no transaction yet, so
 * nothing about it can have changed since setup.
 */
export function safeProblems(setup: SafeSetup, expected: { agent: string; engine: string; backup?: string }): string[] {
  const owners = setup.owners.map((o) => o.toLowerCase());
  const { agent, engine, backup } = expected;
  return [
    owners.length !== 3 && "the Safe must have exactly 3 owners",
    setup.threshold !== 2n && "the threshold must be 2",
    !owners.includes(agent.toLowerCase()) && "the agent key must be an owner",
    !owners.includes(engine.toLowerCase()) && "our engine key must be an owner",
    setup.modules.length > 0 && "the Safe must have no modules enabled",
    backup !== undefined && !owners.includes(backup.toLowerCase()) && "the backup key must be an owner",
    backup !== undefined && setup.nonce !== 0n && "the Safe has already been used",
  ].filter((p): p is string => typeof p === "string");
}
