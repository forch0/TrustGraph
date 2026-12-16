import type { AdvisoryMatch } from "@trustgraph/advisories";
import type { Component, DependencyEdge, Finding } from "@trustgraph/core";
import { buildGraph } from "@trustgraph/graph";
import { describe, expect, it } from "vitest";
import { attachRemediation } from "../src/remediation.js";

const ROOT = "trustgraph:root";

function comp(id: string, name: string, direct: boolean, version?: string): Component {
  return {
    id,
    name,
    ...(version !== undefined ? { version } : {}),
    direct,
    sourceFiles: [],
    evidence: [],
  };
}

describe("attachRemediation", () => {
  const components = [
    comp(ROOT, ROOT, true),
    comp("pkg:npm/express@4.18.2", "express", true, "4.18.2"),
    comp("pkg:npm/lodash@4.17.20", "lodash", false, "4.17.20"),
  ];
  const edges: DependencyEdge[] = [
    { from: ROOT, to: "pkg:npm/express@4.18.2", relationship: "depends-on", sourceFile: "t" },
    {
      from: "pkg:npm/express@4.18.2",
      to: "pkg:npm/lodash@4.17.20",
      relationship: "depends-on",
      sourceFile: "t",
    },
  ];
  const graph = buildGraph({ components, edges });

  const match: AdvisoryMatch = {
    componentId: "pkg:npm/lodash@4.17.20",
    state: "affected",
    advisory: {
      sourceId: "GHSA-1",
      aliases: [],
      summary: "vuln",
      source: "osv",
      retrievedAt: "t",
      affected: [
        {
          packageName: "lodash",
          ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
          versions: [],
        },
      ],
    },
  };

  it("names the responsible direct dependency and the fixed version", () => {
    const finding: Finding = {
      id: "finding-osv-GHSA-1-pkg:npm/lodash@4.17.20",
      ruleId: "advisory-match",
      title: "t",
      description: "d",
      severity: "high",
      status: "confirmed",
      componentIds: ["pkg:npm/lodash@4.17.20"],
      evidenceIds: ["e"],
    };
    attachRemediation([finding], [match], graph);
    expect(finding.actions).toHaveLength(1);
    expect(finding.actions?.[0]).toMatchObject({
      kind: "upgrade-direct-dependency",
      componentId: "pkg:npm/express@4.18.2",
      targetVersion: "4.17.21",
    });
    expect(finding.actions?.[0]?.rationale).toContain("express");
  });

  it("produces an honest action when no fixed version exists", () => {
    const noFix: AdvisoryMatch = {
      ...match,
      advisory: {
        ...match.advisory,
        affected: [{ packageName: "lodash", ranges: [], versions: [] }],
      },
    };
    const finding: Finding = {
      id: "finding-osv-GHSA-1-pkg:npm/lodash@4.17.20",
      ruleId: "advisory-match",
      title: "t",
      description: "d",
      severity: "high",
      status: "confirmed",
      componentIds: ["pkg:npm/lodash@4.17.20"],
      evidenceIds: ["e"],
    };
    attachRemediation([finding], [noFix], graph);
    expect(finding.actions?.[0]?.targetVersion).toBeUndefined();
    expect(finding.actions?.[0]?.rationale).toContain("no fixed version");
  });

  it("names all responsible direct deps in a diamond", () => {
    const diamond = buildGraph({
      components: [
        comp(ROOT, ROOT, true),
        comp("pkg:npm/a@1.0.0", "a", true, "1.0.0"),
        comp("pkg:npm/b@1.0.0", "b", true, "1.0.0"),
        comp("pkg:npm/vuln@1.0.0", "vuln", false, "1.0.0"),
      ],
      edges: [
        { from: ROOT, to: "pkg:npm/a@1.0.0", relationship: "depends-on", sourceFile: "t" },
        { from: ROOT, to: "pkg:npm/b@1.0.0", relationship: "depends-on", sourceFile: "t" },
        {
          from: "pkg:npm/a@1.0.0",
          to: "pkg:npm/vuln@1.0.0",
          relationship: "depends-on",
          sourceFile: "t",
        },
        {
          from: "pkg:npm/b@1.0.0",
          to: "pkg:npm/vuln@1.0.0",
          relationship: "depends-on",
          sourceFile: "t",
        },
      ],
    });
    const finding: Finding = {
      id: "finding-osv-GHSA-9-pkg:npm/vuln@1.0.0",
      ruleId: "advisory-match",
      title: "t",
      description: "d",
      severity: "medium",
      status: "confirmed",
      componentIds: ["pkg:npm/vuln@1.0.0"],
      evidenceIds: ["e"],
    };
    attachRemediation([finding], [], diamond);
    expect(finding.actions?.map((a) => a.componentId)).toEqual([
      "pkg:npm/a@1.0.0",
      "pkg:npm/b@1.0.0",
    ]);
  });
});
