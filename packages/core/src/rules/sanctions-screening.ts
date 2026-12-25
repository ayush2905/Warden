import type { Rule } from "../types.js";
import { resultFor } from "./result.js";

const r = resultFor("sanctions-screening");

/**
 * Applies the frozen screening snapshot (D19):
 * - sanctioned means reject, even for whitelisted addresses;
 * - provider unavailable or result too old means hold (nothing is signed,
 *   but the client isn't punished for a vendor outage);
 * - a snapshot for a different address, or from the future, means reject.
 */
export const sanctionsScreeningRule: Rule = {
  id: "sanctions-screening",
  evaluate({ input, config }) {
    const { screening, proposal, now } = input;

    if (screening.address !== proposal.to) {
      return r.reject("SCREENING_ADDRESS_MISMATCH", "Screening result is for a different address than the destination.");
    }
    if (screening.checkedAt > now) {
      return r.reject("SCREENING_FROM_FUTURE", "Screening result is dated after decision time.");
    }
    if (screening.status === "sanctioned") {
      return r.reject("SANCTIONED", `Destination is sanctioned according to ${screening.provider}.`);
    }
    if (screening.status === "unavailable") {
      return r.hold("SCREENING_UNAVAILABLE", `Screening provider ${screening.provider} was unavailable.`);
    }
    if (now - screening.checkedAt > config.screeningMaxAgeMs) {
      return r.hold(
        "SCREENING_STALE",
        `Screening result is older than ${String(config.screeningMaxAgeMs)} ms; re-screen before deciding.`,
      );
    }
    return r.pass("SCREENING_CLEAR", `Destination screened clear by ${screening.provider}.`);
  },
};
