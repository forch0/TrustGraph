import type { AnalysisReport } from "@trustgraph/core";
import { describe, expect, it } from "vitest";
import { diffReports } from "../src/diff.js";
import { buildReport, reportToJson } from "../src/report.js";

const baseReport = (overrides: Partial<AnalysisReport> = {}): AnalysisReport =>
  buildReport({
    meta: {
      toolVersion: "0.1.0",
      rulesetVersion: "2026-12",
      analyzedAt: "2026-12-16T00:00:00Z",
      inputDigests: { "b.json": "2", "a.json": "1" },
    },
    components: [
      { id: "b", name: "b", direct: false, sourceFiles: [], evidence: [] },
      { id: "a", name: "a", direct: true, sourceFiles: [], evidence: [] },
    ],
    edges: [],
    findings: [
      {
        id: "f-1",
        ruleId: "r",
        title: "t",
        description: "d",
        severity: "high",
        status: "confirmed",
        componentIds: ["a"],
        evidenceIds: [],
      },
    ],
    coverage: [{ source: "osv", status: "ok", attempted: 1, checked: 1 }],
    policyResults: [
      { policyId: "p2", status: "pass", message: "m", findingIds: [] },
      { policyId: "p1", status: "pass", message: "m", findingIds: [] },
    ],
    evidence: [],
    diagnostics: [],
    ...overrides,
  });

describe("buildReport", () => {
  it("orders all collections deterministically", () => {
    const r = baseReport();
    expect(r.components.map((c) => c.id)).toEqual(["a", "b"]);
    expect(r.policyResults.map((p) => p.policyId)).toEqual(["p1", "p2"]);
    expect(Object.keys(r.meta.inputDigests)).toEqual(["a.json", "b.json"]);
  });

  it("serialises byte-identically (golden determinism)", () => {
    const r1 = reportToJson(baseReport());
    const r2 = reportToJson(baseReport());
    expect(r1).toBe(r2);
    expect(r1).toMatch(/"schemaVersion": 1/);
  });
});

describe("diffReports", () => {
  it("detects added/removed components and findings", () => {
    const baseline = baseReport();
    const current = baseReport({
      components: [
        { id: "a", name: "a", direct: true, sourceFiles: [], evidence: [] },
        { id: "c", name: "c", direct: false, sourceFiles: [], evidence: [] },
      ],
      findings: [
        {
          id: "f-2",
          ruleId: "r",
          title: "t",
          description: "d",
          severity: "medium",
          status: "confirmed",
          componentIds: ["c"],
          evidenceIds: [],
        },
      ],
      coverage: [{ source: "osv", status: "stale", attempted: 1, checked: 1 }],
    });
    const diff = diffReports(baseline, current);
    expect(diff.addedComponents).toEqual(["c"]);
    expect(diff.removedComponents).toEqual(["b"]);
    expect(diff.newFindings).toEqual(["f-2"]);
    expect(diff.resolvedFindings).toEqual(["f-1"]);
    expect(diff.coverageChanges).toEqual([{ source: "osv", before: "ok", after: "stale" }]);
    expect(diff.changed).toBe(true);
  });

  it("reports no change on identical inputs", () => {
    const diff = diffReports(baseReport(), baseReport());
    expect(diff.changed).toBe(false);
    expect(diff.addedComponents).toEqual([]);
  });
});
