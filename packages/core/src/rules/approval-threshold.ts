import type { Rule } from "../types.js";
import { resultFor } from "./result.js";

const r = resultFor("approval-threshold");

/**
 * Transfers above the threshold need a human (D18). A valid approval clears
 * this rule only: it never overrides a reject from any other rule (D25).
 * Nobody may approve a transaction they initiated (D20).
 */
export const approvalThresholdRule: Rule = {
  id: "approval-threshold",
  evaluate({ input, policy }) {
    const { amount } = input.proposal;
    if (amount <= policy.approvalThreshold) {
      return r.pass("BELOW_APPROVAL_THRESHOLD", "Amount does not need human approval.");
    }

    const { approval } = input;
    if (approval === null) {
      return r.hold(
        "APPROVAL_REQUIRED",
        `Amount ${amount.toString()} is above the approval threshold of ${policy.approvalThreshold.toString()} (base units).`,
      );
    }
    if (approval.intentId !== input.intentId) {
      return r.hold("APPROVAL_INTENT_MISMATCH", "Approval was given for a different intent.");
    }
    if (approval.approverId === input.initiatorId || approval.approverId === input.agentId) {
      return r.hold("APPROVAL_SELF_APPROVAL", "The initiator cannot approve their own transaction.");
    }
    if (approval.approvedAt > input.now || approval.approvedAt < input.submittedAt) {
      return r.hold("APPROVAL_TIME_INVALID", "Approval time is outside the intent's lifetime.");
    }
    return r.pass("APPROVED_BY_HUMAN", `Approved by ${approval.approverId}.`);
  },
};
