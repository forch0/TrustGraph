import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { NodeFileReader } from "../src/file-reader.js";
import { collectInventory } from "../src/inventory.js";

const fixtures = fileURLToPath(new URL("./fixtures", import.meta.url));

describe("collectInventory", () => {
  it("merges manifest + lockfile evidence on the resolved component", async () => {
    const root = `${fixtures}/npm-basic`;
    const inv = await collectInventory(root, new NodeFileReader({ projectRoot: root }));

    const alpha = inv.components.find((c) => c.id === "pkg:npm/alpha@1.0.0");
    expect(alpha).toBeDefined();
    expect(alpha?.direct).toBe(true);
    const kinds = alpha?.evidence.map((e) => e.kind).sort();
    expect(kinds).toEqual(["lockfile", "manifest"]);

    const gamma = inv.components.find((c) => c.id === "pkg:npm/gamma@3.2.1");
    expect(gamma?.direct).toBe(false);
    expect(gamma?.evidence.map((e) => e.kind)).toEqual(["lockfile"]);

    // No duplicate versionless manifest components remain.
    expect(inv.components.filter((c) => c.name === "alpha")).toHaveLength(1);
  });

  it("rewrites edges whose endpoint merged into a versioned component", async () => {
    const root = `${fixtures}/npm-basic`;
    const inv = await collectInventory(root, new NodeFileReader({ projectRoot: root }));
    const ids = new Set(inv.components.map((c) => c.id));

    // Manifest edges target versionless ids (pkg:npm/alpha); after the
    // merge every edge endpoint must resolve to a real component.
    for (const e of inv.edges) {
      expect(ids.has(e.from), `edge from ${e.from}`).toBe(true);
      expect(ids.has(e.to), `edge to ${e.to}`).toBe(true);
    }
    // The root's direct-dependency edges survive the merge.
    const rootEdges = inv.edges.filter(
      (e) => e.from === "trustgraph:root" && e.relationship === "depends-on",
    );
    expect(rootEdges.map((e) => e.to).sort()).toEqual([
      "pkg:npm/alpha@1.0.0",
      "pkg:npm/beta@2.1.4",
      "pkg:npm/delta@4.0.3",
    ]);
  });

  it("records sha256 input digests for reproducibility", async () => {
    const root = `${fixtures}/npm-basic`;
    const inv = await collectInventory(root, new NodeFileReader({ projectRoot: root }));
    expect(Object.keys(inv.inputDigests).sort()).toEqual(["package-lock.json", "package.json"]);
    expect(inv.inputDigests["package.json"]).toMatch(/^[0-9a-f]{64}$/);
  });

  it("is deterministic across runs with an injected clock", async () => {
    const root = `${fixtures}/npm-nested`;
    const clock = { now: () => new Date("2026-12-16T00:00:00Z") };
    const a = await collectInventory(
      root,
      new NodeFileReader({ projectRoot: root }),
      undefined,
      undefined,
      clock,
    );
    const b = await collectInventory(
      root,
      new NodeFileReader({ projectRoot: root }),
      undefined,
      undefined,
      clock,
    );
    expect(JSON.stringify(a.components)).toBe(JSON.stringify(b.components));
    expect(JSON.stringify(a.edges)).toBe(JSON.stringify(b.edges));
  });

  it("flags detected-but-unsupported files instead of ignoring them", async () => {
    const root = `${fixtures}/npm-with-pnpm`;
    const inv = await collectInventory(root, new NodeFileReader({ projectRoot: root }));
    expect(inv.diagnostics.some((d) => d.code === "TG-INVENTORY-001")).toBe(true);
    expect("pnpm-lock.yaml" in inv.inputDigests).toBe(false);
  });

  it("surfaces malformed input as an error diagnostic", async () => {
    const root = `${fixtures}/npm-malformed`;
    const inv = await collectInventory(root, new NodeFileReader({ projectRoot: root }));
    expect(inv.diagnostics.some((d) => d.code === "TG-PARSE-001")).toBe(true);
  });

  it("ingests an SBOM passed as an explicit candidate file", async () => {
    const root = `${fixtures}/sbom`;
    const inv = await collectInventory(
      root,
      new NodeFileReader({ projectRoot: root }),
      undefined,
      ["sbom.cdx.json", "sbom.spdx.json"],
      { now: () => new Date("2026-12-16T00:00:00Z") },
    );
    // CycloneDX + SPDX agree on the same logical components → merged by purl.
    const alpha = inv.components.find((c) => c.id === "pkg:npm/alpha@1.0.0");
    expect(alpha).toBeDefined();
    expect(alpha?.evidence.filter((e) => e.kind === "sbom")).toHaveLength(2);
    // Edges from both documents are present.
    expect(inv.edges.some((e) => e.sourceFile === "sbom.cdx.json")).toBe(true);
    expect(inv.edges.some((e) => e.sourceFile === "sbom.spdx.json")).toBe(true);
    // Clock injection stamps evidence deterministically.
    expect(alpha?.evidence[0]?.observedAt).toBe("2026-12-16T00:00:00.000Z");
  });
});
