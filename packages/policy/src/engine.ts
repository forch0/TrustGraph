import type { Finding, PolicyResult } from "@trustgraph/core";
import type { Policy, PolicyContext } from "./types.js";

export const RULESET_VERSION = "2026-12";

export interface EvaluationResult {
  results: PolicyResult[];
  /** Findings emitted by policies themselves. */
  findings: Finding[];
}

/**
 * Evaluate a policy set. Deterministic: policies run in sorted-id
 * order; a throwing policy degrades to indeterminate with its error
 * message, never crashes the evaluation.
 */
export function evaluatePolicies(
  base: Omit<PolicyContext, "config">,
  policies: Policy[],
  policyConfig: Record<string, Record<string, unknown>> = {},
): EvaluationResult {
  const results: PolicyResult[] = [];
  const findings: Finding[] = [];

  for (const policy of [...policies].sort((a, b) => a.id.localeCompare(b.id))) {
    const enabled = policyConfig[policy.id]?.enabled !== false;
    if (!enabled) continue;
    const ctx: PolicyContext = { ...base, config: policyConfig[policy.id] ?? {} };
    try {
      const outcome = policy.evaluate(ctx);
      results.push({
        policyId: outcome.policyId,
        status: outcome.status,
        message: outcome.message,
        findingIds: outcome.findingIds,
      });
      if (outcome.findings) findings.push(...outcome.findings);
    } catch (err) {
      results.push({
        policyId: policy.id,
        status: "indeterminate",
        message: `policy evaluation error: ${(err as Error).message}`,
        findingIds: [],
      });
    }
  }

  return { results, findings };
}
