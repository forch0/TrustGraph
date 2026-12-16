export { diffReports, type CoverageChange, type ReportDiff } from "./diff.js";
export { evaluatePolicies, RULESET_VERSION, type EvaluationResult } from "./engine.js";
export {
  defaultPolicies,
  disallowedLicenses,
  missingMetadata,
  requiredProvenance,
  staleIntelligence,
  unresolvedReferences,
  vulnSeverityThreshold,
} from "./policies.js";
export { attachRemediation } from "./remediation.js";
export { buildReport, reportToJson, type ReportInput } from "./report.js";
export type { Policy, PolicyContext, PolicyOutcome, ProvenanceInput } from "./types.js";
