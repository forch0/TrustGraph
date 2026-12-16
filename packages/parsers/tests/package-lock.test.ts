import { describe, expect, it } from "vitest";
import { ROOT_COMPONENT_ID } from "../src/adapters/package-json.js";
import { packageLockAdapter } from "../src/adapters/package-lock.js";

const SHA = "f".repeat(64);

function parse(doc: unknown) {
  return packageLockAdapter.parse({
    filePath: "package-lock.json",
    content: typeof doc === "string" ? doc : JSON.stringify(doc),
    sha256: SHA,
  });
}

describe("packageLockAdapter", () => {
  it("parses lockfileVersion 3 packages into components and edges", () => {
    const { components, edges, diagnostics } = parse({
      lockfileVersion: 3,
      packages: {
        "": { dependencies: { a: "^1.0.0" }, devDependencies: { d: "^1.0.0" } },
        "node_modules/a": { version: "1.0.0", dependencies: { b: "^2.0.0" } },
        "node_modules/b": { version: "2.0.0" },
        "node_modules/d": { version: "1.0.0", dev: true },
      },
    });

    expect(diagnostics).toEqual([]);
    expect(components.find((c) => c.id === "pkg:npm/a@1.0.0")?.direct).toBe(true);
    expect(components.find((c) => c.id === "pkg:npm/b@2.0.0")?.direct).toBe(false);
    expect(components.find((c) => c.id === "pkg:npm/d@1.0.0")?.direct).toBe(true);

    expect(edges).toContainEqual({
      from: ROOT_COMPONENT_ID,
      to: "pkg:npm/a@1.0.0",
      relationship: "depends-on",
      scope: "runtime",
      sourceFile: "package-lock.json",
    });
    expect(edges.find((e) => e.to === "pkg:npm/d@1.0.0")?.scope).toBe("development");
    expect(edges.find((e) => e.to === "pkg:npm/b@2.0.0")).toMatchObject({
      from: "pkg:npm/a@1.0.0",
      scope: "runtime",
    });
  });

  it("resolves nested copies before the hoisted entry (npm order)", () => {
    const { edges } = parse({
      lockfileVersion: 3,
      packages: {
        "": { dependencies: { a: "^1.0.0", b: "^1.0.0" } },
        "node_modules/a": { version: "1.0.0", dependencies: { c: "^1.5.0" } },
        "node_modules/b": { version: "1.0.0", dependencies: { c: "^2.0.0" } },
        "node_modules/c": { version: "1.5.0" },
        "node_modules/b/node_modules/c": { version: "2.0.0" },
      },
    });

    const aToC = edges.find((e) => e.from === "pkg:npm/a@1.0.0");
    const bToC = edges.find((e) => e.from === "pkg:npm/b@1.0.0");
    expect(aToC?.to).toBe("pkg:npm/c@1.5.0");
    expect(bToC?.to).toBe("pkg:npm/c@2.0.0");
  });

  it("rejects unsupported lockfileVersion with an explicit diagnostic", () => {
    const { diagnostics, components } = parse({ lockfileVersion: 1, dependencies: {} });
    expect(components).toEqual([]);
    expect(diagnostics[0]).toMatchObject({ code: "TG-PARSE-002", severity: "error" });
  });

  it("keeps versionless entries and diagnoses them (never infers)", () => {
    const { components, diagnostics } = parse({
      lockfileVersion: 3,
      packages: { "": {}, "node_modules/link-pkg": {} },
    });
    expect(components[0]?.id).toBe("pkg:npm/link-pkg");
    expect(components[0]?.version).toBeUndefined();
    expect(diagnostics.some((d) => d.code === "TG-PARSE-005")).toBe(true);
  });

  it("diagnoses unresolved dependency references", () => {
    const { diagnostics } = parse({
      lockfileVersion: 3,
      packages: {
        "": { dependencies: { ghost: "^9.9.9" } },
      },
    });
    expect(diagnostics.some((d) => d.code === "TG-PARSE-004" && d.message.includes("ghost"))).toBe(
      true,
    );
  });

  it("reports malformed JSON", () => {
    const { diagnostics } = parse('{"lockfileVersion": 3, "packages": ');
    expect(diagnostics[0]?.code).toBe("TG-PARSE-001");
  });
});
