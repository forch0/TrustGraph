export type FindingSeverity = "info" | "low" | "medium" | "high" | "critical";

/**
 * Severity and status are separate: a severe potential issue is not a
 * confirmed issue.
 */
export type FindingStatus = "confirmed" | "potential" | "unknown" | "suppressed";

export interface RemediationAction {
  kind: "upgrade-direct-dependency" | "remove-dependency" | "accept-risk";
  /** The direct dependency the action applies to. */
  componentId: string;
  targetVersion?: string;
  rationale: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  status: FindingStatus;
  componentIds: string[];
  evidenceIds: string[];
  remediation?: string;
  actions?: RemediationAction[];
}
