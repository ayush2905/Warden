import type { Rule } from "../types.js";
import { resultFor } from "./result.js";

const r = resultFor("intent-validity");

/**
 * Time checks on the agent's intent (D22, D32):
 * - it was submitted before it expired, and its validity window is short;
 * - it is still within the policy's hold lifetime at decision time.
 */
export const intentValidityRule: Rule = {
  id: "intent-validity",
  evaluate({ input, policy, config }) {
    const { now, submittedAt, intentExpiresAt } = input;

    if (submittedAt > now) {
      return r.reject("SUBMITTED_IN_FUTURE", "Intent submission time is after decision time.");
    }
    if (submittedAt >= intentExpiresAt) {
      return r.reject("INTENT_EXPIRED", "Intent had already expired when it was submitted.");
    }
    if (intentExpiresAt - submittedAt > config.maxIntentTtlMs) {
      return r.reject(
        "INTENT_TTL_TOO_LONG",
        `Intent is valid for longer than the allowed ${String(config.maxIntentTtlMs)} ms.`,
      );
    }
    if (now - submittedAt > policy.holdTtlMs) {
      return r.reject(
        "HOLD_EXPIRED",
        `Intent is older than the policy's hold lifetime of ${String(policy.holdTtlMs)} ms.`,
      );
    }
    return r.pass("INTENT_VALID", "Intent is within its validity window.");
  },
};
