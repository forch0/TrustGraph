import { describe, expect, it } from "vitest";
import { spdxJsonAdapter } from "../src/adapters/spdx-json.js";

const SHA = "b".repeat(64);
const HEAD = '{ "spdxVersion": "SPDX-2.3"';

function parse(doc: unknown) {
  return spdxJsonAdapter.parse({
    filePath: "sbom.spdx.json",
    content: typeof doc === "string" ? doc : JSON.stringify(doc),
    sha256: SHA,
  });
}

const basicDoc = {
  spdxVersion: "SPDX-2.3",
  SPDXID: "SPDXRef-DOCUMENT",
  documentDescribes: ["SPDXRef-root"],
  packages: [
    { SPDXID: "SPDXRef-root", name: "app", versionInfo: "1.0.0" },
    {
      SPDXID: "SPDXRef-a",
      name: "alpha",
      versionInfo: "1.0.0",
      externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/alpha@1.0.0" }],
    },
    {
      SPDXID: "SPDXRef-g",
      name: "gamma",
      versionInfo: "3.2.1",
      externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/gamma@3.2.1" }],
    },
  ],
  relationships: [
    {
      spdxElementId: "SPDXRef-root",
      relationshipType: "DEPENDS_ON",
      relatedSpdxElement: "SPDXRef-a",
    },
    {
      spdxElementId: "SPDXRef-a",
      relationshipType: "DEPENDS_ON",
      relatedSpdxElement: "SPDXRef-g",
    },
  ],
};

describe("spdxJsonAdapter", () => {
  it("detects SPDX documents by content", () => {
    expect(spdxJsonAdapter.detects("sbom.spdx.json", HEAD)).toBe(true);
    expect(spdxJsonAdapter.detects("x.json", '{"bomFormat":"CycloneDX"}')).toBe(false);
  });

  it("maps packages to components and DEPENDS_ON to edges", () => {
    const { components, edges, diagnostics } = parse(basicDoc);
    expect(diagnostics).toEqual([]);

    const root = components.find((c) => c.id === "spdx:SPDXRef-root");
    expect(root).toMatchObject({ packageType: "project", direct: true });
    expect(components.find((c) => c.id === "pkg:npm/alpha@1.0.0")).toMatchObject({
      direct: true,
      ecosystem: "npm",
    });
    expect(components.find((c) => c.id === "pkg:npm/gamma@3.2.1")?.direct).toBe(false);
    expect(edges).toHaveLength(2);
    expect(edges[0]).toMatchObject({ relationship: "depends-on" });
  });

  it("records CONTAINS edges with their own relationship type", () => {
    const { edges } = parse({
      ...basicDoc,
      relationships: [
        {
          spdxElementId: "SPDXRef-root",
          relationshipType: "CONTAINS",
          relatedSpdxElement: "SPDXRef-a",
        },
      ],
    });
    expect(edges[0]?.relationship).toBe("contains");
  });

  it("rejects other SPDX versions explicitly", () => {
    const { diagnostics } = parse({ ...basicDoc, spdxVersion: "SPDX-3.0" });
    expect(diagnostics[0]).toMatchObject({ code: "TG-SBOM-002", severity: "error" });
  });

  it("skips packages missing SPDXID/name and diagnoses them", () => {
    const { components, diagnostics } = parse({
      ...basicDoc,
      packages: [{ name: "no-id" }, { SPDXID: "SPDXRef-x" }],
      relationships: [],
    });
    expect(components).toEqual([]);
    expect(diagnostics.filter((d) => d.code === "TG-SBOM-003")).toHaveLength(2);
  });

  it("keeps missing versionInfo unset with a diagnostic", () => {
    const { components, diagnostics } = parse({
      ...basicDoc,
      packages: [{ SPDXID: "SPDXRef-v", name: "noversion" }],
      relationships: [],
    });
    expect(components[0]?.version).toBeUndefined();
    expect(diagnostics.some((d) => d.code === "TG-SBOM-005")).toBe(true);
  });

  it("diagnoses relationships to unknown SPDXIDs", () => {
    const { diagnostics } = parse({
      ...basicDoc,
      relationships: [
        {
          spdxElementId: "SPDXRef-root",
          relationshipType: "DEPENDS_ON",
          relatedSpdxElement: "SPDXRef-ghost",
        },
      ],
    });
    expect(diagnostics.some((d) => d.code === "TG-SBOM-006")).toBe(true);
  });
});
