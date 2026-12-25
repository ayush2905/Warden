import type { Rule } from "../types.js";
import { resultFor } from "./result.js";

const r = resultFor("positive-amount");

/** Zero-value transfers move nothing and are a common probing pattern. */
export const positiveAmountRule: Rule = {
  id: "positive-amount",
  evaluate({ input }) {
    if (input.proposal.amount === 0n) {
      return r.reject("ZERO_AMOUNT", "Transfer amount is zero.");
    }
    return r.pass("AMOUNT_POSITIVE", "Transfer amount is positive.");
  },
};
