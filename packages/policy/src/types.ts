import type {
  Component,
  DependencyEdge,
  Diagnostic,
  EvidenceReference,
  Finding,
  PolicyResult,
  SourceCoverage,
} from "@trustgraph/core";
import type { DependencyGraph } from "@trustgraph/graph";

/** Minimal provenance input shape (full model lands in phase 5). */
export interface ProvenanceInput {
  subjectComponentId?: string;
  status: "verified" | "invalid" | "untrusted" | "missing" | "unverifiable";
  depth?: "structure" | "signature" | "trusted-identity";
}

export interface PolicyContext {
  graph: DependencyGraph;
  /** Findings already produced (e.g. advisory matches). */
  findings: Finding[];
  components: Component[];
  edges: DependencyEdge[];
  evidence: EvidenceReference[];
  coverage: SourceCoverage[];
  diagnostics: Diagnostic[];
  provenance?: ProvenanceInput[];
  /** Per-policy configuration record (from policyConfig[policy.id]). */
  config: Record<string, unknown>;
}

/** PolicyResult plus any new findings the policy itself emits. */
export interface PolicyOutcome extends PolicyResult {
  findings?: Finding[];
}

export interface Policy {
  id: string;
  title: string;
  description: string;
  evaluate(context: PolicyContext): PolicyOutcome;
}
