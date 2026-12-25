import type { RuleResult, Verdict } from "../types.js";

/** Builds a rule result for a fixed rule id. Keeps rule modules short and uniform. */
export function resultFor(ruleId: string) {
  const make =
    (verdict: Verdict) =>
    (code: string, message: string): RuleResult => ({ ruleId, verdict, code, message });
  return { pass: make("pass"), hold: make("hold"), reject: make("reject") };
}
