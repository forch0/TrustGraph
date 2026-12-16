import type { Component, DependencyEdge } from "@trustgraph/core";
import { describe, expect, it } from "vitest";
import { buildGraph } from "../src/graph.js";

const ROOT = "trustgraph:root";

function comp(id: string, direct = false): Component {
  return { id, name: id, direct, sourceFiles: [], evidence: [] };
}

function dep(from: string, to: string): DependencyEdge {
  return { from, to, relationship: "depends-on", sourceFile: "test" };
}

describe("buildGraph", () => {
  it("answers dependency and dependent queries", () => {
    const g = buildGraph({
      components: [comp(ROOT, true), comp("a", true), comp("b")],
      edges: [dep(ROOT, "a"), dep("a", "b")],
    });
    expect(g.getDependencies(ROOT).map((c) => c.id)).toEqual(["a"]);
    expect(g.getDependencies("a").map((c) => c.id)).toEqual(["b"]);
    expect(g.getDependents("b").map((c) => c.id)).toEqual(["a"]);
    expect(g.getDependencies("b")).toEqual([]);
    expect(g.getComponent("missing")).toBeUndefined();
  });

  it("returns transitive dependencies without the start node", () => {
    const g = buildGraph({
      components: [comp(ROOT, true), comp("a", true), comp("b"), comp("c")],
      edges: [dep(ROOT, "a"), dep("a", "b"), dep("b", "c")],
    });
    expect(g.getTransitiveDependencies(ROOT).map((c) => c.id)).toEqual(["a", "b", "c"]);
    expect(g.getTransitiveDependencies("a").map((c) => c.id)).toEqual(["b", "c"]);
    expect(g.getTransitiveDependencies("c")).toEqual([]);
  });

  it("enumerates all diamond paths deterministically", () => {
    const g = buildGraph({
      components: [comp(ROOT, true), comp("a", true), comp("b", true), comp("c")],
      edges: [dep(ROOT, "b"), dep(ROOT, "a"), dep("a", "c"), dep("b", "c")],
    });
    const { paths, truncated } = g.getPathsTo("c");
    expect(truncated).toBe(false);
    expect(paths).toEqual([
      [ROOT, "a", "c"],
      [ROOT, "b", "c"],
    ]);
  });

  it("names the responsible direct dependencies (remediation roots)", () => {
    const g = buildGraph({
      components: [comp(ROOT, true), comp("a", true), comp("b", true), comp("c")],
      edges: [dep(ROOT, "a"), dep(ROOT, "b"), dep("a", "c"), dep("b", "c")],
    });
    expect(g.getDirectDependenciesFor("c").map((c) => c.id)).toEqual(["a", "b"]);
  });

  it("returns the component itself when it is direct", () => {
    const g = buildGraph({
      components: [comp(ROOT, true), comp("a", true)],
      edges: [dep(ROOT, "a")],
    });
    expect(g.getDirectDependenciesFor("a").map((c) => c.id)).toEqual(["a"]);
  });

  it("handles cycles without hanging and reports them", () => {
    const g = buildGraph({
      components: [comp("x", true), comp("y")],
      edges: [dep("x", "y"), dep("y", "x")],
    });
    expect(g.stats.cycles).toBeGreaterThanOrEqual(1);
    expect(g.diagnostics.some((d) => d.code === "TG-GRAPH-003")).toBe(true);
    // Traversal still terminates and x is reachable via the cycle.
    expect(g.getTransitiveDependencies("x").map((c) => c.id)).toEqual(["y"]);
    const { paths } = g.getPathsTo("y");
    expect(paths).toEqual([["x", "y"]]);
  });

  it("drops edges to unknown endpoints with a diagnostic", () => {
    const g = buildGraph({
      components: [comp("a", true)],
      edges: [dep("a", "ghost"), dep("ghost", "a")],
    });
    expect(g.stats.edges).toBe(0);
    expect(g.diagnostics.filter((d) => d.code === "TG-GRAPH-002")).toHaveLength(2);
    expect(g.getDependencies("a")).toEqual([]);
  });

  it("enforces the component limit with an explicit diagnostic", () => {
    const g = buildGraph(
      { components: [comp("a"), comp("b"), comp("c")], edges: [] },
      { maxComponents: 2 },
    );
    expect(g.stats.components).toBe(2);
    expect(g.diagnostics.some((d) => d.code === "TG-GRAPH-001")).toBe(true);
  });

  it("marks truncated path results instead of overclaiming", () => {
    const g = buildGraph({
      components: [comp(ROOT, true), comp("a", true), comp("b", true), comp("c")],
      edges: [dep(ROOT, "a"), dep(ROOT, "b"), dep("a", "c"), dep("b", "c")],
    });
    const { paths, truncated } = g.getPathsTo("c", { maxPaths: 1 });
    expect(paths).toHaveLength(1);
    expect(truncated).toBe(true);
  });

  it("respects maxDepth and flags truncation", () => {
    const g = buildGraph({
      components: [comp(ROOT, true), comp("a", true), comp("b")],
      edges: [dep(ROOT, "a"), dep("a", "b")],
    });
    const { paths, truncated } = g.getPathsTo("b", { maxDepth: 1 });
    expect(paths).toEqual([]);
    expect(truncated).toBe(true);
  });

  it("ignores non-depends-on relationships in traversal", () => {
    const contains: DependencyEdge = {
      from: "a",
      to: "b",
      relationship: "contains",
      sourceFile: "test",
    };
    const g = buildGraph({ components: [comp("a", true), comp("b")], edges: [contains] });
    expect(g.stats.edges).toBe(0);
    expect(g.getDependencies("a")).toEqual([]);
  });

  it("produces identical results for identical inputs", () => {
    const mk = () =>
      buildGraph({
        components: [comp(ROOT, true), comp("a", true), comp("b", true), comp("c")],
        edges: [dep(ROOT, "b"), dep(ROOT, "a"), dep("a", "c"), dep("b", "c")],
      });
    const g1 = mk();
    const g2 = mk();
    expect(g1.getPathsTo("c")).toEqual(g2.getPathsTo("c"));
    expect(g1.getTransitiveDependencies(ROOT)).toEqual(g2.getTransitiveDependencies(ROOT));
    expect(g1.diagnostics).toEqual(g2.diagnostics);
  });

  it("reports graph stats", () => {
    const g = buildGraph({
      components: [comp(ROOT, true), comp("a", true), comp("b")],
      edges: [dep(ROOT, "a"), dep("a", "b")],
    });
    expect(g.stats).toEqual({ components: 3, edges: 2, cycles: 0 });
  });
});
