import {
  type AnalysisReport,
  type Component,
  type DependencyEdge,
  type Diagnostic,
  type EvidenceReference,
  type Finding,
  type PolicyResult,
  type ReportMeta,
  type SourceCoverage,
  stableStringify,
} from "@trustgraph/core";

export interface ReportInput {
  meta: ReportMeta;
  components: Component[];
  edges: DependencyEdge[];
  findings: Finding[];
  coverage: SourceCoverage[];
  policyResults: PolicyResult[];
  evidence: EvidenceReference[];
  diagnostics: Diagnostic[];
}

/**
 * Assemble an AnalysisReport with canonical ordering — the only place
 * ordering decisions live, so serialisation is deterministic.
 */
export function buildReport(input: ReportInput): AnalysisReport {
  return {
    schemaVersion: 1,
    meta: { ...input.meta, inputDigests: sortRecord(input.meta.inputDigests) },
    components: [...input.components].sort((a, b) => a.id.localeCompare(b.id)),
    edges: [...input.edges].sort(compareEdges),
    findings: [...input.findings].sort((a, b) => a.id.localeCompare(b.id)),
    coverage: [...input.coverage].sort((a, b) => a.source.localeCompare(b.source)),
    policyResults: [...input.policyResults].sort((a, b) => a.policyId.localeCompare(b.policyId)),
    evidence: [...input.evidence].sort((a, b) => a.id.localeCompare(b.id)),
    diagnostics: [...input.diagnostics].sort(
      (a, b) => a.code.localeCompare(b.code) || a.message.localeCompare(b.message),
    ),
  };
}

/** Canonical JSON report bytes. */
export function reportToJson(report: AnalysisReport): string {
  return stableStringify(report);
}

function compareEdges(a: DependencyEdge, b: DependencyEdge): number {
  return (
    a.from.localeCompare(b.from) ||
    a.to.localeCompare(b.to) ||
    a.relationship.localeCompare(b.relationship)
  );
}

function sortRecord(r: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(r).sort(([a], [b]) => a.localeCompare(b)));
}
