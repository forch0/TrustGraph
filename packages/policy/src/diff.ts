import type { AnalysisReport } from "@trustgraph/core";

export interface CoverageChange {
  source: string;
  before: string;
  after: string;
}

export interface ReportDiff {
  /** Component ids present in current but not baseline. */
  addedComponents: string[];
  /** Component ids present in baseline but not current. */
  removedComponents: string[];
  /** Finding ids present in current but not baseline. */
  newFindings: string[];
  /** Finding ids present in baseline but not current. */
  resolvedFindings: string[];
  /** Sources whose coverage status changed. */
  coverageChanges: CoverageChange[];
  /** True when anything above is non-empty. */
  changed: boolean;
}

/**
 * Diff two reports — the baseline-diffable CI feature. Matching is by
 * stable ids; output arrays are sorted for determinism.
 */
export function diffReports(baseline: AnalysisReport, current: AnalysisReport): ReportDiff {
  const addedComponents = setDiff(ids(current.components), ids(baseline.components));
  const removedComponents = setDiff(ids(baseline.components), ids(current.components));
  const newFindings = setDiff(ids(current.findings), ids(baseline.findings));
  const resolvedFindings = setDiff(ids(baseline.findings), ids(current.findings));

  const baseCoverage = new Map(baseline.coverage.map((c) => [c.source, c.status]));
  const coverageChanges: CoverageChange[] = [];
  for (const c of current.coverage) {
    const before = baseCoverage.get(c.source);
    if (before !== undefined && before !== c.status) {
      coverageChanges.push({ source: c.source, before, after: c.status });
    }
  }
  coverageChanges.sort((a, b) => a.source.localeCompare(b.source));

  return {
    addedComponents,
    removedComponents,
    newFindings,
    resolvedFindings,
    coverageChanges,
    changed:
      addedComponents.length > 0 ||
      removedComponents.length > 0 ||
      newFindings.length > 0 ||
      resolvedFindings.length > 0 ||
      coverageChanges.length > 0,
  };
}

function ids(list: Array<{ id: string }>): Set<string> {
  return new Set(list.map((x) => x.id));
}

function setDiff(a: Set<string>, b: Set<string>): string[] {
  return [...a].filter((x) => !b.has(x)).sort((x, y) => x.localeCompare(y));
}
