import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { pnpmLockAdapter } from "../src/adapters/pnpm-lock.js";
import { NodeFileReader } from "../src/file-reader.js";
import { collectInventory } from "../src/inventory.js";

const fixtures = fileURLToPath(new URL("./fixtures", import.meta.url));

function input(rel: string) {
  const content = readFileSync(`${fixtures}/${rel}`, "utf8");
  return {
    filePath: rel,
    content,
    sha256: createHash("sha256").update(content).digest("hex"),
  };
}

describe("pnpmLockAdapter", () => {
  it("detects pnpm-lock.yaml", () => {
    expect(pnpmLockAdapter.detects("pnpm-lock.yaml")).toBe(true);
    expect(pnpmLockAdapter.detects("package-lock.json")).toBe(false);
  });

  it("parses a single-package v9 lockfile", () => {
    const r = pnpmLockAdapter.parse(input("pnpm-basic/pnpm-lock.yaml"));
    expect(r.diagnostics.filter((d) => d.severity === "error")).toHaveLength(0);

    const ids = r.components.map((c) => c.id).sort();
    expect(ids).toEqual([
      "pkg:npm/alpha@1.0.0",
      "pkg:npm/beta@2.1.4",
      "pkg:npm/delta@4.0.3",
      "pkg:npm/gamma@3.2.1",
    ]);

    const alpha = r.components.find((c) => c.id === "pkg:npm/alpha@1.0.0");
    expect(alpha?.direct).toBe(true);
    expect(alpha?.evidence[0]?.kind).toBe("lockfile");
    expect(alpha?.evidence[0]?.details?.integrity).toBe("sha512-aaaa");

    // Root edges carry declared scopes; snapshot edges link the graph.
    const rootEdges = r.edges.filter((e) => e.from === "trustgraph:root");
    expect(rootEdges.map((e) => `${e.to}:${e.scope}`).sort()).toEqual([
      "pkg:npm/alpha@1.0.0:runtime",
      "pkg:npm/beta@2.1.4:development",
      "pkg:npm/delta@4.0.3:optional",
    ]);
    expect(
      r.edges.some((e) => e.from === "pkg:npm/alpha@1.0.0" && e.to === "pkg:npm/gamma@3.2.1"),
    ).toBe(true);
  });

  it("handles workspaces, peer suffixes, and link: versions", () => {
    const r = pnpmLockAdapter.parse(input("pnpm-workspace/pnpm-lock.yaml"));
    expect(r.diagnostics.filter((d) => d.severity === "error")).toHaveLength(0);

    // Peer suffix collapses to the same component id.
    expect(r.components.some((c) => c.id === "pkg:npm/vitest@3.0.5")).toBe(true);
    expect(
      r.edges.some(
        (e) => e.from === "pkg:npm/vitest@3.0.5" && e.to === "pkg:npm/types/node@22.10.2",
      ),
    ).toBe(true);

    // Non-root importers become project components contained by root.
    const ws = r.components.find((c) => c.id === "trustgraph:workspace:packages/app");
    expect(ws?.packageType).toBe("project");
    expect(
      r.edges.some(
        (e) => e.from === "trustgraph:root" && e.to === ws?.id && e.relationship === "contains",
      ),
    ).toBe(true);
    expect(r.edges.some((e) => e.from === ws?.id && e.to === "pkg:npm/alpha@1.0.0")).toBe(true);

    // link: deps resolve to nothing external — no dangling edge.
    expect(r.edges.some((e) => e.to.includes("internal-lib"))).toBe(false);
    // Root's own devDep is direct; workspace deps are not.
    expect(r.components.find((c) => c.id === "pkg:npm/typescript@5.6.3")?.direct).toBe(true);
    expect(r.components.find((c) => c.id === "pkg:npm/alpha@1.0.0")?.direct).toBe(false);
  });

  it("rejects unsupported lockfileVersion rather than misparsing", () => {
    const r = pnpmLockAdapter.parse(input("pnpm-unsupported/pnpm-lock.yaml"));
    expect(r.diagnostics.some((d) => d.code === "TG-PNPM-002" && d.severity === "error")).toBe(
      true,
    );
    expect(r.components).toHaveLength(0);
  });

  it("reports malformed YAML", () => {
    const r = pnpmLockAdapter.parse({
      filePath: "pnpm-lock.yaml",
      content: "lockfileVersion: '9.0'\n  bad: [unclosed",
      sha256: "x",
    });
    expect(r.diagnostics.some((d) => d.code === "TG-PNPM-001")).toBe(true);
  });

  it("integrates with collectInventory via candidate files", async () => {
    const root = `${fixtures}/pnpm-basic`;
    const inv = await collectInventory(root, new NodeFileReader({ projectRoot: root }));
    expect(inv.inputDigests["pnpm-lock.yaml"]).toMatch(/^[0-9a-f]{64}$/);
    expect(inv.components.some((c) => c.id === "pkg:npm/alpha@1.0.0")).toBe(true);
    expect(inv.edges.length).toBeGreaterThan(0);
  });
});
