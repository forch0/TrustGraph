import { describe, expect, it } from "vitest";
import { cycloneDxJsonAdapter } from "../src/adapters/cyclonedx-json.js";

const SHA = "a".repeat(64);
const HEAD = '{ "bomFormat": "CycloneDX", "specVersion": "1.6"';

function parse(doc: unknown) {
  return cycloneDxJsonAdapter.parse({
    filePath: "sbom.cdx.json",
    content: typeof doc === "string" ? doc : JSON.stringify(doc),
    sha256: SHA,
  });
}

describe("cycloneDxJsonAdapter", () => {
  it("detects CycloneDX documents by content, not filename", () => {
    expect(cycloneDxJsonAdapter.detects("sbom.cdx.json", HEAD)).toBe(true);
    expect(cycloneDxJsonAdapter.detects("anything.json", HEAD)).toBe(true);
    expect(cycloneDxJsonAdapter.detects("package-lock.json", '{"lockfileVersion":3}')).toBe(false);
    expect(cycloneDxJsonAdapter.detects("sbom.yaml", HEAD)).toBe(false);
  });

  it("maps components by purl and resolves dependency edges", () => {
    const { components, edges, diagnostics } = parse({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      metadata: { component: { "bom-ref": "root", name: "app", version: "1.0.0" } },
      components: [
        { "bom-ref": "a", name: "alpha", version: "1.0.0", purl: "pkg:npm/alpha@1.0.0" },
        { "bom-ref": "g", name: "gamma", version: "3.2.1", purl: "pkg:npm/gamma@3.2.1" },
      ],
      dependencies: [
        { ref: "root", dependsOn: ["a"] },
        { ref: "a", dependsOn: ["g"] },
      ],
    });

    expect(diagnostics).toEqual([]);
    expect(components.find((c) => c.id === "cyclonedx:root")).toMatchObject({
      name: "app",
      packageType: "project",
      direct: true,
    });
    const alpha = components.find((c) => c.id === "pkg:npm/alpha@1.0.0");
    expect(alpha?.direct).toBe(true); // depended on by root
    expect(components.find((c) => c.id === "pkg:npm/gamma@3.2.1")?.direct).toBe(false);
    expect(edges).toContainEqual(
      expect.objectContaining({ from: "cyclonedx:root", to: "pkg:npm/alpha@1.0.0" }),
    );
    expect(edges).toContainEqual(
      expect.objectContaining({ from: "pkg:npm/alpha@1.0.0", to: "pkg:npm/gamma@3.2.1" }),
    );
  });

  it("rejects unsupported spec versions explicitly", () => {
    const { diagnostics, components } = parse({ bomFormat: "CycloneDX", specVersion: "1.3" });
    expect(components).toEqual([]);
    expect(diagnostics[0]).toMatchObject({ code: "TG-SBOM-002", severity: "error" });
  });

  it("keeps missing versions unset with a diagnostic", () => {
    const { components, diagnostics } = parse({
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      components: [{ "bom-ref": "x", name: "noversion" }],
      dependencies: [],
    });
    expect(components[0]?.version).toBeUndefined();
    expect(diagnostics.some((d) => d.code === "TG-SBOM-005")).toBe(true);
  });

  it("diagnoses missing bom-refs and unresolved dependsOn", () => {
    const { diagnostics } = parse({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [{ name: "noref" }],
      dependencies: [{ ref: "root-app", dependsOn: ["ghost"] }],
    });
    expect(diagnostics.some((d) => d.code === "TG-SBOM-004")).toBe(true);
    expect(diagnostics.some((d) => d.code === "TG-SBOM-006")).toBe(true);
  });

  it("reports a missing dependencies section as info", () => {
    const { diagnostics } = parse({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [{ name: "lone" }],
    });
    expect(diagnostics.some((d) => d.code === "TG-SBOM-007")).toBe(true);
  });

  it("rejects malformed JSON and non-CycloneDX documents", () => {
    expect(parse("{bad").diagnostics[0]?.code).toBe("TG-PARSE-001");
    expect(parse({ spdxVersion: "SPDX-2.3" }).diagnostics[0]?.code).toBe("TG-SBOM-001");
  });
});
