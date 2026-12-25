import type { Rule } from "../types.js";
import { resultFor } from "./result.js";

const r = resultFor("per-tx-cap");

/** Hard ceiling on a single transfer (D18). Human approval cannot override it (D25). */
export const perTxCapRule: Rule = {
  id: "per-tx-cap",
  evaluate({ input, policy }) {
    const { amount } = input.proposal;
    if (amount > policy.perTxCap) {
      return r.reject(
        "PER_TX_CAP_EXCEEDED",
        `Amount ${amount.toString()} exceeds the per-transaction cap of ${policy.perTxCap.toString()} (base units).`,
      );
    }
    return r.pass("WITHIN_PER_TX_CAP", "Amount is within the per-transaction cap.");
  },
};
