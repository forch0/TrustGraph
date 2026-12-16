import { describe, expect, it } from "vitest";
import { ROOT_COMPONENT_ID, packageJsonAdapter } from "../src/adapters/package-json.js";

const SHA = "0".repeat(64);

function parse(content: string) {
  return packageJsonAdapter.parse({ filePath: "package.json", content, sha256: SHA });
}

describe("packageJsonAdapter", () => {
  it("emits a root component and direct dependencies with scopes", () => {
    const { components, edges, diagnostics } = parse(
      JSON.stringify({
        name: "app",
        version: "2.0.0",
        dependencies: { alpha: "^1.0.0" },
        devDependencies: { beta: "^2.0.0" },
        optionalDependencies: { delta: "~4.0.0" },
      }),
    );

    expect(diagnostics).toEqual([]);
    const root = components.find((c) => c.id === ROOT_COMPONENT_ID);
    expect(root).toMatchObject({ name: "app", version: "2.0.0", direct: true });

    const ids = components.map((c) => c.id);
    expect(ids).toContain("pkg:npm/alpha");
    expect(ids).toContain("pkg:npm/beta");
    expect(ids).toContain("pkg:npm/delta");

    const alphaEdge = edges.find((e) => e.to === "pkg:npm/alpha");
    const betaEdge = edges.find((e) => e.to === "pkg:npm/beta");
    const deltaEdge = edges.find((e) => e.to === "pkg:npm/delta");
    expect(alphaEdge?.scope).toBe("runtime");
    expect(betaEdge?.scope).toBe("development");
    expect(deltaEdge?.scope).toBe("optional");
    expect(edges.every((e) => e.from === ROOT_COMPONENT_ID)).toBe(true);
  });

  it("records declared ranges as evidence, not versions", () => {
    const { components } = parse(JSON.stringify({ dependencies: { alpha: "^1.0.0" } }));
    const alpha = components.find((c) => c.name === "alpha");
    expect(alpha?.version).toBeUndefined();
    expect(alpha?.evidence[0]?.details?.declaredRange).toBe("^1.0.0");
    expect(alpha?.evidence[0]?.confidence).toBe("reported");
  });

  it("reports malformed JSON as a diagnostic", () => {
    const { diagnostics, components } = parse("{not json");
    expect(components).toEqual([]);
    expect(diagnostics[0]).toMatchObject({ code: "TG-PARSE-001", severity: "error" });
  });

  it("warns on a non-object dependency section instead of crashing", () => {
    const { diagnostics } = parse(JSON.stringify({ dependencies: ["alpha"] }));
    expect(diagnostics[0]).toMatchObject({ code: "TG-PARSE-006", severity: "warning" });
  });
});
