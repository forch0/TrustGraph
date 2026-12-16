import type {
  Component,
  DependencyEdge,
  EvidenceReference,
  Finding,
  SourceCoverage,
} from "@trustgraph/core";
import { buildGraph } from "@trustgraph/graph";
import { describe, expect, it } from "vitest";
import { evaluatePolicies } from "../src/engine.js";
import {
  disallowedLicenses,
  missingMetadata,
  requiredProvenance,
  staleIntelligence,
  unresolvedReferences,
  vulnSeverityThreshold,
} from "../src/policies.js";
import type { PolicyContext } from "../src/types.js";

const ROOT = "trustgraph:root";

function comp(id: string, extra: Partial<Component> = {}): Component {
  return { id, name: id, direct: false, sourceFiles: [], evidence: [], ...extra };
}

function ctx(overrides: Partial<Omit<PolicyContext, "config" | "graph">> = {}): PolicyContext {
  const components = overrides.components ?? [comp(ROOT, { direct: true, packageType: "project" })];
  const edges: DependencyEdge[] = overrides.edges ?? [];
  return {
    graph: buildGraph({ components, edges }),
    findings: overrides.findings ?? [],
    components,
    edges,
    evidence: overrides.evidence ?? [],
    coverage: overrides.coverage ?? [],
    diagnostics: overrides.diagnostics ?? [],
    ...(overrides.provenance !== undefined ? { provenance: overrides.provenance } : {}),
    config: {},
  };
}

const advisoryFinding = (severity: Finding["severity"], status: Finding["status"]): Finding => ({
  id: "finding-osv-GHSA-x-pkg:npm/a@1.0.0",
  ruleId: "advisory-match",
  title: "vuln",
  description: "d",
  severity,
  status,
  componentIds: ["pkg:npm/a@1.0.0"],
  evidenceIds: ["ev-1"],
});

const okCoverage: SourceCoverage = {
  source: "osv",
  status: "ok",
  attempted: 2,
  checked: 2,
  checkedAt: "2026-12-16T00:00:00Z",
};

describe("vuln-severity-threshold", () => {
  it("fails on confirmed findings at/above threshold", () => {
    const c = ctx({
      findings: [advisoryFinding("high", "confirmed")],
      coverage: [okCoverage],
    });
    const r = vulnSeverityThreshold.evaluate({ ...c, config: { severity: "high" } });
    expect(r.status).toBe("fail");
    expect(r.findingIds).toHaveLength(1);
  });

  it("is indeterminate without advisory coverage — not a pass", () => {
    const r = vulnSeverityThreshold.evaluate(ctx({ findings: [] }));
    expect(r.status).toBe("indeterminate");
    expect(r.message).toContain("no advisory source");
  });

  it("is indeterminate on failed coverage even with no findings", () => {
    const r = vulnSeverityThreshold.evaluate(
      ctx({ coverage: [{ ...okCoverage, status: "failed", checked: 0, error: "down" }] }),
    );
    expect(r.status).toBe("indeterminate");
  });

  it("is indeterminate on partial coverage but lists offenders", () => {
    const r = vulnSeverityThreshold.evaluate({
      ...ctx({
        findings: [advisoryFinding("critical", "confirmed")],
        coverage: [{ ...okCoverage, status: "partial", checked: 1 }],
      }),
      config: {},
    });
    expect(r.status).toBe("indeterminate");
    expect(r.findingIds).toHaveLength(1);
  });

  it("passes when confirmed findings stay below threshold", () => {
    const r = vulnSeverityThreshold.evaluate({
      ...ctx({ findings: [advisoryFinding("low", "confirmed")], coverage: [okCoverage] }),
      config: { severity: "high" },
    });
    expect(r.status).toBe("pass");
  });
});

describe("disallowed-licenses", () => {
  const licensedComp = comp("pkg:npm/gplpkg@1.0.0", {
    name: "gplpkg",
    evidence: [
      {
        id: "e1",
        kind: "sbom",
        source: "sbom.json",
        observedAt: "t",
        confidence: "reported",
        details: { licenses: [{ license: { id: "GPL-3.0-only" } }] },
      },
    ],
  });

  it("fails and emits a finding on disallowed licence", () => {
    const r = disallowedLicenses.evaluate({
      ...ctx({ components: [licensedComp] }),
      config: { licenses: ["GPL-3.0-only"] },
    });
    expect(r.status).toBe("fail");
    expect(r.findings?.[0]?.ruleId).toBe("disallowed-licenses");
  });

  it("is indeterminate with zero licence evidence", () => {
    const r = disallowedLicenses.evaluate({
      ...ctx({ components: [comp("pkg:npm/x@1.0.0")] }),
      config: { licenses: ["GPL-3.0-only"] },
    });
    expect(r.status).toBe("indeterminate");
  });

  it("passes when licences exist and none are disallowed", () => {
    const r = disallowedLicenses.evaluate({
      ...ctx({ components: [licensedComp] }),
      config: { licenses: ["AGPL-3.0-only"] },
    });
    expect(r.status).toBe("pass");
  });
});

describe("missing-metadata", () => {
  it("fails on components missing version; skips project root", () => {
    const r = missingMetadata.evaluate(
      ctx({
        components: [
          comp(ROOT, { direct: true, packageType: "project" }),
          comp("pkg:npm/novers", { name: "novers" }),
        ],
      }),
    );
    expect(r.status).toBe("fail");
    expect(r.findings?.[0]?.componentIds).toEqual(["pkg:npm/novers"]);
  });
});

describe("required-provenance", () => {
  const provCtx = (provenance: PolicyContext["provenance"], cfg: Record<string, unknown>) => ({
    ...ctx({
      components: [comp("pkg:npm/release@1.0.0", { name: "release" })],
      ...(provenance !== undefined ? { provenance } : {}),
    }),
    config: cfg,
  });

  it("fails when a matching artifact lacks verification", () => {
    const r = requiredProvenance.evaluate(
      provCtx([{ subjectComponentId: "pkg:npm/release@1.0.0", status: "missing" }], {
        artifacts: ["release"],
      }),
    );
    expect(r.status).toBe("fail");
    expect(r.findings?.[0]?.status).toBe("unknown");
  });

  it("fails harder (confirmed) on invalid provenance", () => {
    const r = requiredProvenance.evaluate(
      provCtx([{ subjectComponentId: "pkg:npm/release@1.0.0", status: "invalid" }], {
        artifacts: ["release"],
      }),
    );
    expect(r.findings?.[0]?.status).toBe("confirmed");
  });

  it("passes with verified provenance at required depth", () => {
    const r = requiredProvenance.evaluate(
      provCtx(
        [
          {
            subjectComponentId: "pkg:npm/release@1.0.0",
            status: "verified",
            depth: "trusted-identity",
          },
        ],
        { artifacts: ["release"] },
      ),
    );
    expect(r.status).toBe("pass");
  });

  it("rejects shallow depth when deeper verification required", () => {
    const r = requiredProvenance.evaluate(
      provCtx(
        [{ subjectComponentId: "pkg:npm/release@1.0.0", status: "verified", depth: "structure" }],
        { artifacts: ["release"], depth: "signature" },
      ),
    );
    expect(r.status).toBe("fail");
  });

  it("is indeterminate with no configured artifacts", () => {
    expect(requiredProvenance.evaluate(provCtx([], {})).status).toBe("indeterminate");
  });
});

describe("stale-intelligence / unresolved-references", () => {
  it("is indeterminate on degraded coverage, passes when fresh", () => {
    expect(
      staleIntelligence.evaluate(
        ctx({ coverage: [{ ...okCoverage, status: "stale", checked: 1 }] }),
      ).status,
    ).toBe("indeterminate");
    expect(staleIntelligence.evaluate(ctx({ coverage: [okCoverage] })).status).toBe("pass");
  });

  it("escalates unresolved reference diagnostics", () => {
    const r = unresolvedReferences.evaluate(
      ctx({ diagnostics: [{ code: "TG-SBOM-006", severity: "warning", message: "unresolved x" }] }),
    );
    expect(r.status).toBe("indeterminate");
  });
});

describe("evaluatePolicies", () => {
  it("runs policies in sorted id order and isolates throwers", () => {
    const boom = {
      id: "zz-broken",
      title: "x",
      description: "x",
      evaluate: () => {
        throw new Error("boom");
      },
    };
    const { results } = evaluatePolicies(ctx(), [boom, staleIntelligence], {});
    expect(results.map((r) => r.policyId)).toEqual(["stale-intelligence", "zz-broken"]);
    expect(results[1]?.status).toBe("indeterminate");
    expect(results[1]?.message).toContain("boom");
  });

  it("skips disabled policies", () => {
    const { results } = evaluatePolicies(ctx(), [staleIntelligence], {
      "stale-intelligence": { enabled: false },
    });
    expect(results).toEqual([]);
  });
});
