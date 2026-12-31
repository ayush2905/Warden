import type { Pool } from "pg";
import type { PolicyChanges } from "./console/policy-changes.js";
import { deliverDueNotifications, type EmailPort } from "./notifications.js";
import type { PaymentService } from "./service.js";

/** Used challenges, and sessions, are kept this long after they end, then deleted. */
const RETENTION_MS = 24 * 60 * 60_000;

/**
 * The sweeper: time-based work, run every few seconds by the server. Each step is an
 * idempotent state change under the tenant lock, so a late, repeated or concurrent run
 * is harmless. Being late is also safe: decisions check hold lifetime themselves (D45),
 * and a late policy activation only keeps the stricter policy a little longer.
 */
export function createSweeper(deps: {
  pool: Pool;
  service: PaymentService;
  policyChanges: PolicyChanges;
  email: EmailPort;
  now: () => number;
  /** More periodic work. Runs last: these steps talk to the network and may be slow. */
  extra?: readonly { readonly name: string; run(): Promise<unknown> }[];
  log?: (line: string) => void;
}) {
  const { pool, service, policyChanges, email, now } = deps;
  const log = deps.log ?? ((line: string) => {
    console.error(line);
  });

  /** Runs one step; a failure is logged (class and message only) and doesn't stop the others. */
  async function step<T>(name: string, fn: () => Promise<T>, fallback: T): Promise<T> {
    try {
      return await fn();
    } catch (error) {
      log(`[sweeper] ${name} failed: ${error instanceof Error ? `${error.name}: ${error.message}` : "unknown error"}`);
      return fallback;
    }
  }

  async function runOnce() {
    const holdsExpired = await step("expire holds", () => service.expireHolds(), 0);
    const policiesActivated = await step("activate policy changes", () => policyChanges.activateDue(), 0);
    const email_ = await step("deliver notifications", () => deliverDueNotifications(pool, email, now), { sent: 0, retrying: 0, failed: 0 });
    const purged = await step(
      "purge",
      async () => {
        const cutoff = now() - RETENTION_MS;
        const challenges = await pool.query("delete from webauthn_challenges where expires_ms < $1", [cutoff]);
        const sessions = await pool.query("delete from sessions where expires_ms < $1 or revoked_ms < $1 or last_seen_ms < $1", [cutoff]);
        return Number(challenges.rowCount) + Number(sessions.rowCount);
      },
      0,
    );
    for (const task of deps.extra ?? []) await step(task.name, () => task.run(), null);
    return { holdsExpired, policiesActivated, email: email_, purged };
  }

  return {
    runOnce,
    /** Starts the loop. Runs never overlap. Returns a stop function. */
    start(intervalMs: number): () => void {
      let running = false;
      const timer = setInterval(() => {
        if (running) return;
        running = true;
        void runOnce().finally(() => {
          running = false;
        });
      }, intervalMs);
      timer.unref();
      return () => {
        clearInterval(timer);
      };
    },
  };
}

export type Sweeper = ReturnType<typeof createSweeper>;
