import type { Component, DependencyEdge } from "./component.js";
import type { Diagnostic } from "./diagnostic.js";
import type { EvidenceReference } from "./evidence.js";
import type { Finding } from "./finding.js";
import type { PolicyResult } from "./policy.js";

/**
 * Per-source honesty accounting. A failed or stale source must show up
 * here — coverage degradation is visible, never silently green.
 */
export interface SourceCoverage {
  source: string;
  status: "ok" | "partial" | "failed" | "stale" | "disabled";
  /** Components a query was attempted for. */
  attempted: number;
  /** Components that produced a usable response. */
  checked: number;
  checkedAt?: string;
  error?: string;
}

export interface ReportMeta {
  toolVersion: string;
  rulesetVersion: string;
  configDigest?: string;
  /** ISO-8601 analysis timestamp. */
  analyzedAt: string;
  /** Relative input path → sha256 digest, sorted by path. */
  inputDigests: Record<string, string>;
  /** Source id → ISO-8601 retrieval time for external data. */
  sourceRetrievedAt?: Record<string, string>;
}

export interface AnalysisReport {
  schemaVersion: 1;
  meta: ReportMeta;
  components: Component[];
  edges: DependencyEdge[];
  findings: Finding[];
  coverage: SourceCoverage[];
  policyResults: PolicyResult[];
  evidence: EvidenceReference[];
  diagnostics: Diagnostic[];
}
