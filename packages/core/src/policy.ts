/**
 * Policy result contract lives in core (result contracts are a core
 * responsibility); the evaluator lives in @trustgraph/policy.
 */
export interface PolicyResult {
  policyId: string;
  status: "pass" | "fail" | "indeterminate";
  /** What was evaluated, which evidence was used, and why. */
  message: string;
  findingIds: string[];
}
