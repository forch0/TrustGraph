import { describe, expect, it } from "vitest";
import type { AnalysisReport } from "../src/report.js";
import { stableStringify } from "../src/serialize.js";

describe("stableStringify", () => {
  it("sorts object keys recursively", () => {
    const a = stableStringify({ b: { d: 1, a: 2 }, a: [{ z: 1, y: 2 }] });
    const b = stableStringify({ a: [{ y: 2, z: 1 }], b: { a: 2, d: 1 } });
    expect(a).toBe(b);
  });

  it("drops undefined fields", () => {
    expect(stableStringify({ a: 1, b: undefined })).toBe('{\n  "a": 1\n}\n');
  });

  it("is byte-identical across serialisations (golden determinism)", () => {
    const report: AnalysisReport = {
      schemaVersion: 1,
      meta: {
        toolVersion: "0.1.0",
        rulesetVersion: "2026-01",
        analyzedAt: "2026-12-16T00:00:00.000Z",
        inputDigests: { "package-lock.json": "deadbeef", "package.json": "cafe" },
      },
      components: [],
      edges: [],
      findings: [],
      coverage: [{ source: "osv", status: "disabled", attempted: 0, checked: 0 }],
      policyResults: [],
      evidence: [],
      diagnostics: [],
    };
    const first = stableStringify(report);
    for (let i = 0; i < 5; i++) {
      expect(stableStringify(JSON.parse(first))).toBe(first);
    }
  });
});
