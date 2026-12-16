import { describe, expect, it } from "vitest";
import { matchesToFindings } from "../src/findings.js";
import type { Advisory, AdvisoryMatch } from "../src/types.js";

const advisory = (id: string, severityLabel?: string): Advisory => ({
  sourceId: id,
  aliases: ["CVE-0000-1"],
  summary: "Test vuln",
  source: "osv",
  retrievedAt: "2026-12-16T12:00:00.000Z",
  ...(severityLabel !== undefined ? { severityLabel } : {}),
  affected: [],
});

describe("matchesToFindings", () => {
  it("maps affected matches to confirmed findings with evidence", () => {
    const m: AdvisoryMatch = {
      componentId: "pkg:npm/lodash@4.17.20",
      advisory: advisory("GHSA-1", "HIGH"),
      state: "affected",
    };
    const { findings, evidence } = matchesToFindings([m]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      ruleId: "advisory-match",
      severity: "high",
      status: "confirmed",
      componentIds: ["pkg:npm/lodash@4.17.20"],
    });
    expect(findings[0]?.evidenceIds).toEqual([evidence[0]?.id]);
    expect(evidence[0]?.kind).toBe("advisory");
  });

  it("maps unknown matches to unknown status, severity defaults to info", () => {
    const m: AdvisoryMatch = {
      componentId: "pkg:npm/x@1.0.0",
      advisory: advisory("GHSA-2"),
      state: "unknown",
    };
    const { findings } = matchesToFindings([m]);
    expect(findings[0]?.status).toBe("unknown");
    expect(findings[0]?.severity).toBe("info");
  });

  it("dedupes evidence references across findings from one advisory", () => {
    const a = advisory("GHSA-3");
    const { findings, evidence } = matchesToFindings([
      { componentId: "pkg:npm/a@1.0.0", advisory: a, state: "affected" },
      { componentId: "pkg:npm/b@2.0.0", advisory: a, state: "affected" },
    ]);
    expect(findings).toHaveLength(2);
    expect(evidence).toHaveLength(1);
  });
});
