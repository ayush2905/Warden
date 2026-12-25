import type { Rule } from "../types.js";
import { resultFor } from "./result.js";

const r = resultFor("policy-scope");

/** The policy must belong to the same tenant and agent as the transaction (D11). */
export const policyScopeRule: Rule = {
  id: "policy-scope",
  evaluate({ input, policy }) {
    if (policy.tenantId !== input.tenantId) {
      return r.reject("POLICY_TENANT_MISMATCH", "Policy belongs to a different tenant.");
    }
    if (policy.agentId !== input.agentId) {
      return r.reject("POLICY_AGENT_MISMATCH", "Policy belongs to a different agent.");
    }
    return r.pass("POLICY_SCOPE_OK", `Policy ${policy.policyId} v${String(policy.version)} applies to this agent.`);
  },
};
