import type { Rule } from "../types.js";
import { resultFor } from "./result.js";

const r = resultFor("destination-whitelist");

/** The agent may only pay listed destinations. Not listed means reject, not hold (D18). */
export const destinationWhitelistRule: Rule = {
  id: "destination-whitelist",
  evaluate({ input, policy }) {
    const { to } = input.proposal;
    if (!policy.whitelist.includes(to)) {
      return r.reject("DESTINATION_NOT_WHITELISTED", `Destination ${to} is not on the whitelist.`);
    }
    return r.pass("DESTINATION_WHITELISTED", "Destination is on the whitelist.");
  },
};
