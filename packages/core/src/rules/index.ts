import type { Rule } from "../types.js";
import { approvalThresholdRule } from "./approval-threshold.js";
import { destinationWhitelistRule } from "./destination-whitelist.js";
import { intentValidityRule } from "./intent-validity.js";
import { perTxCapRule } from "./per-tx-cap.js";
import { policyScopeRule } from "./policy-scope.js";
import { positiveAmountRule } from "./positive-amount.js";
import { rollingCapRule } from "./rolling-cap.js";
import { sanctionsScreeningRule } from "./sanctions-screening.js";
import { supportedAssetRule } from "./supported-asset.js";

/**
 * The v1 rule set. Every rule always runs, so the evidence shows every
 * failed check, not only the first. Order affects only how results are listed.
 */
export const defaultRules: readonly Rule[] = Object.freeze([
  policyScopeRule,
  intentValidityRule,
  supportedAssetRule,
  positiveAmountRule,
  perTxCapRule,
  rollingCapRule,
  destinationWhitelistRule,
  sanctionsScreeningRule,
  approvalThresholdRule,
]);

export {
  approvalThresholdRule,
  destinationWhitelistRule,
  intentValidityRule,
  perTxCapRule,
  policyScopeRule,
  positiveAmountRule,
  rollingCapRule,
  sanctionsScreeningRule,
  supportedAssetRule,
};
