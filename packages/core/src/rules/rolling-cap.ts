import type { Rule } from "../types.js";
import { resultFor } from "./result.js";

const r = resultFor("rolling-24h-cap");

/**
 * Ceiling on total spend over a rolling 24h window (D18). Pending holds are
 * already included in `rolling24hCommitted`, so an agent cannot dodge the cap
 * by filling the approval queue or splitting one payment into many.
 */
export const rollingCapRule: Rule = {
  id: "rolling-24h-cap",
  evaluate({ input, policy }) {
    const total = input.rolling24hCommitted + input.proposal.amount;
    if (total > policy.rolling24hCap) {
      return r.reject(
        "ROLLING_24H_CAP_EXCEEDED",
        `24h total would be ${total.toString()}, above the cap of ${policy.rolling24hCap.toString()} (base units).`,
      );
    }
    return r.pass("WITHIN_ROLLING_24H_CAP", "24h total stays within the cap.");
  },
};
