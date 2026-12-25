import { fingerprintOf } from "./canonical.js";
import { defaultRules } from "./rules/index.js";
import { parseDecisionInput, parseEngineConfig, parsePolicy } from "./schema.js";
import type { Decision, EngineConfig, EvaluationContext, Outcome, Rule, RuleResult } from "./types.js";

/** Thrown only by `createEngine`, at startup. `decide` never throws. */
export class EngineConfigError extends Error {
  override readonly name = "EngineConfigError";
}

export interface Engine {
  readonly config: EngineConfig;
  /**
   * Decides on one transaction. Accepts untrusted input: anything that is not a
   * valid input and policy is rejected, never thrown (D4).
   */
  decide(rawInput: unknown, rawPolicy: unknown): Decision;
}

export interface EngineOptions {
  readonly config: unknown;
  readonly rules?: readonly Rule[];
}

const VERDICTS = new Set(["pass", "hold", "reject"]);

/** reject beats hold beats approve. No results means reject: never approve unchecked (D4). */
export function combine(results: readonly RuleResult[]): Outcome {
  if (results.length === 0) return "reject";
  if (results.some((result) => result.verdict === "reject")) return "reject";
  if (results.some((result) => result.verdict === "hold")) return "hold";
  return "approve";
}

export function createEngine(options: EngineOptions): Engine {
  const parsed = parseEngineConfig(options.config);
  if (!parsed.ok) {
    throw new EngineConfigError(`Invalid engine config: ${parsed.error}`);
  }
  const config = deepFreeze(parsed.value);

  const rules = Object.freeze([...(options.rules ?? defaultRules)]);
  if (rules.length === 0) {
    throw new EngineConfigError("Engine needs at least one rule.");
  }
  const ids = rules.map((rule) => rule.id);
  if (new Set(ids).size !== ids.length) {
    throw new EngineConfigError("Rule ids must be unique.");
  }

  function decide(rawInput: unknown, rawPolicy: unknown): Decision {
    try {
      const input = parseDecisionInput(rawInput);
      if (!input.ok) return invalid(config, "INVALID_INPUT", `Decision input is invalid: ${input.error}`);

      const policy = parsePolicy(rawPolicy);
      if (!policy.ok) return invalid(config, "INVALID_POLICY", `Policy is invalid: ${policy.error}`);

      const ctx: EvaluationContext = { input: input.value, policy: policy.value, config };
      const results = rules.map((rule) => runRule(rule, ctx));

      return deepFreeze({
        outcome: combine(results),
        results,
        reasons: results.filter((result) => result.verdict !== "pass"),
        policyRef: { policyId: policy.value.policyId, version: policy.value.version },
        engineConfigVersion: config.version,
        fingerprint: fingerprintOf({ engineConfigVersion: config.version, input: input.value, policy: policy.value }),
        evaluatedAt: input.value.now,
      });
    } catch {
      // Defensive: e.g. a hostile object whose getters throw. Never sign on surprises.
      return invalid(config, "ENGINE_ERROR", "Unexpected error while deciding; failing closed.");
    }
  }

  return Object.freeze({ config, decide });
}

/** Runs one rule; any exception or malformed result becomes a reject (D4). */
function runRule(rule: Rule, ctx: EvaluationContext): RuleResult {
  try {
    const result = rule.evaluate(ctx);
    if (isWellFormed(result, rule.id)) {
      return { ruleId: result.ruleId, verdict: result.verdict, code: result.code, message: result.message };
    }
    return { ruleId: rule.id, verdict: "reject", code: "RULE_MALFORMED_RESULT", message: "Rule returned an invalid result; failing closed." };
  } catch {
    return { ruleId: rule.id, verdict: "reject", code: "RULE_ERROR", message: "Rule threw an error; failing closed." };
  }
}

function isWellFormed(result: unknown, ruleId: string): result is RuleResult {
  if (typeof result !== "object" || result === null) return false;
  const candidate = result as Record<string, unknown>;
  return (
    candidate["ruleId"] === ruleId &&
    typeof candidate["verdict"] === "string" &&
    VERDICTS.has(candidate["verdict"]) &&
    typeof candidate["code"] === "string" &&
    typeof candidate["message"] === "string"
  );
}

function invalid(config: EngineConfig, code: string, message: string): Decision {
  const result: RuleResult = { ruleId: "input-validation", verdict: "reject", code, message };
  return deepFreeze({
    outcome: "reject",
    results: [result],
    reasons: [result],
    policyRef: null,
    engineConfigVersion: config.version,
    fingerprint: null,
    evaluatedAt: null,
  });
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
}
