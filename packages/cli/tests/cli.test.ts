import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { main } from "../src/cli.js";

const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "demo-app");

const OSV_VULN_FOR_ALPHA = JSON.stringify({
  vulns: [
    {
      id: "GHSA-test-alpha",
      aliases: ["CVE-2099-0001"],
      summary: "Test vulnerability in alpha",
      database_specific: { severity: "HIGH" },
      affected: [
        {
          package: { name: "alpha", ecosystem: "npm" },
          ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }],
        },
      ],
    },
  ],
});

/** Returns vulns only for alpha; clean for everything else. */
const fetchFn: typeof fetch = async (_input, init) => {
  const body = typeof init?.body === "string" ? init.body : "";
  const isAlpha = body.includes('"alpha"');
  return new Response(isAlpha ? OSV_VULN_FOR_ALPHA : JSON.stringify({ vulns: [] }), {
    status: 200,
  });
};

describe("trustgraph cli", () => {
  it("prints usage on --help and no-args", async () => {
    expect((await main(["--help"])).code).toBe(0);
    const r = await main([]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("Usage: trustgraph");
  });

  it("prints version", async () => {
    const r = await main(["--version"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("0.1.0");
  });

  it("rejects unknown commands with exit 2", async () => {
    expect((await main(["bogus"])).code).toBe(2);
  });

  it("provenance verify reports structure depth for a bare statement", async () => {
    const r = await main(["provenance", "verify", "attestation.slsa.json"], { cwd: FIXTURE });
    expect(r.code).toBe(0);
    expect(r.out).toContain("Status: verified");
    expect(r.out).toContain("depth reached: structure");
  });

  it("provenance verify exits 2 for a missing file", async () => {
    expect((await main(["provenance", "verify", "nope.json"], { cwd: FIXTURE })).code).toBe(2);
  });

  it("analyze --format json emits a parseable report", async () => {
    const r = await main(["analyze", "--format", "json"], { cwd: FIXTURE });
    expect(r.code).toBe(0);
    const report = JSON.parse(r.out) as { components: { id: string }[]; schemaVersion: number };
    expect(report.schemaVersion).toBe(1);
    const ids = report.components.map((c) => c.id);
    expect(ids).toContain("pkg:npm/alpha@1.0.0");
    expect(ids).toContain("pkg:npm/gamma@3.2.1");
  });

  it("analyze --format terminal renders summary", async () => {
    const r = await main(["analyze"], { cwd: FIXTURE });
    expect(r.code).toBe(0);
    expect(r.out).toContain("Components:");
    expect(r.out).toContain("Policies:");
  });

  it("analyze --format md renders a markdown table report", async () => {
    const r = await main(["analyze", "--source", "osv", "--format", "md"], {
      cwd: FIXTURE,
      fetchFn,
    });
    expect(r.code).toBe(1);
    expect(r.out).toContain("## TrustGraph");
    expect(r.out).toContain("| Source | Status | Checked |");
    expect(r.out).toContain("| Severity | Status | Finding | Remediation |");
    expect(r.out).toContain("GHSA-test-alpha");
  });

  it("analyze --source osv surfaces advisory findings and exits 1 on blocking fail", async () => {
    const r = await main(["analyze", "--source", "osv"], { cwd: FIXTURE, fetchFn });
    expect(r.code).toBe(1);
    const report = JSON.parse(
      (await main(["analyze", "--source", "osv", "--format", "json"], { cwd: FIXTURE, fetchFn }))
        .out,
    ) as { findings: { id: string }[]; coverage: { status: string }[] };
    expect(report.findings.some((f) => f.id.includes("GHSA-test-alpha"))).toBe(true);
    expect(report.coverage[0]?.status).toBe("ok");
  });

  it("analyze --offline marks configured sources disabled", async () => {
    const r = await main(["analyze", "--source", "osv", "--offline", "--format", "json"], {
      cwd: FIXTURE,
      fetchFn,
    });
    const report = JSON.parse(r.out) as { coverage: { status: string }[]; findings: unknown[] };
    expect(report.coverage[0]?.status).toBe("disabled");
    expect(report.findings.length).toBe(0);
  });

  it("explain shows evidence and incoming edges", async () => {
    const r = await main(["explain", "gamma"], { cwd: FIXTURE });
    expect(r.code).toBe(0);
    expect(r.out).toContain("gamma@3.2.1");
    expect(r.out).toContain("required by:");
    expect(r.out).toContain("evidence:");
  });

  it("explain fails with suggestions for unknown components", async () => {
    const r = await main(["explain", "zzz-missing"], { cwd: FIXTURE });
    expect(r.code).toBe(2);
  });

  it("graph paths traces transitive routes", async () => {
    const r = await main(["graph", "paths", "gamma"], { cwd: FIXTURE });
    expect(r.code).toBe(0);
    expect(r.out).toContain("alpha");
    expect(r.out).toContain("gamma");
  });

  it("sbom inspect detects CycloneDX and reports counts", async () => {
    const r = await main(["sbom", "inspect", "sbom.cdx.json"], { cwd: FIXTURE });
    expect(r.code).toBe(0);
    expect(r.out).toContain("cyclonedx-json");
    expect(r.out).toContain("Components:");
  });

  it("sbom inspect rejects non-SBOM files", async () => {
    const r = await main(["sbom", "inspect", "package.json"], { cwd: FIXTURE });
    expect(r.code).toBe(2);
  });

  it("diff reports added components and resolved findings vs baseline", async () => {
    const r = await main(["diff", "--baseline", "baseline.json"], { cwd: FIXTURE });
    // Baseline has alpha@0.9.0; current has alpha@1.0.0 + gamma/beta/delta.
    expect(r.out).toContain("added components:");
    expect(r.out).toContain("resolved findings:");
    expect(r.out).not.toContain("added components: 0");
  });

  it("diff exits 2 when baseline is unreadable", async () => {
    const r = await main(["diff", "--baseline", "nope.json"], { cwd: FIXTURE });
    expect(r.code).toBe(2);
  });
});
