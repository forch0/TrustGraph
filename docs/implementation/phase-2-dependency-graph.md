# Phase 2 — Dependency graph engine

**Status:** Not started · **Depends on:** Phase 1

## Problem and context

The graph turns a flat inventory into the product's core value: *how
did this package get here, and which direct dependency is responsible
for it?* This phase also builds the remediation-root query that
differentiates TrustGraph — naming the direct dependency to change.

## Scope

### In scope

- New package `packages/graph` (`@trustgraph/graph`).
- `DependencyGraph` implementation per spec §9.3 interface:
  `getComponent`, `getDependencies`, `getDependents`, `getPathsTo`,
  `getTransitiveDependencies`.
- Construction from `Component[]` + `DependencyEdge[]` with edge
  provenance preserved.
- Cycle detection (report as diagnostic; traversal must terminate).
- **Remediation roots:** `getDirectDependenciesFor(componentId)` —
  the set of direct components through which the target is reachable.
  This is the primitive remediation actions build on.
- Bounded path enumeration: `getPathsTo(id, { maxPaths, maxDepth })`
  with deterministic ordering (lexicographic by component id sequence)
  and truncation metadata.
- Graph diagnostics: unresolved edge endpoints, orphan components,
  duplicate identities, cycle report.
- Size limits: max components, max edges, max paths (defaults
  documented; limits hit → diagnostic + partial result flagged).

### Out of scope

- Graph visualisation.
- Version-conflict "why two copies" analysis beyond diagnostics.
- External graph libraries — spec calls for a purpose-built typed
  model.

## Contracts

```ts
interface DependencyGraph {
  getComponent(id: string): Component | undefined;
  getDependencies(id: string): Component[];
  getDependents(id: string): Component[];
  getPathsTo(componentId: string, opts?: PathOptions): PathResult;
  getTransitiveDependencies(id: string): Component[];
  getDirectDependenciesFor(componentId: string): Component[];
  diagnostics: Diagnostic[];
  stats: { components: number; edges: number; cycles: number };
}

interface PathOptions { maxPaths?: number; maxDepth?: number; }
interface PathResult { paths: string[][]; truncated: boolean; }
```

## Evidence semantics

- Edge provenance (`sourceFile`, `scope`) is preserved on traversal
  results — a path is an evidence-bearing object, not just id lists.
- Graph structure is `confidence: "derived"` evidence when surfaced as
  analysis (built from reported lockfile claims).

## Failure cases

- Cyclic fixtures (A→B→A) → detected, reported, traversal terminates.
- Edge pointing at unknown component id → diagnostic; edge excluded
  from traversal, kept in diagnostics.
- Path explosion (diamond-heavy graphs) → bounded by `maxPaths` /
  `maxDepth`, `truncated: true` surfaces the limit honestly.
- Empty input → empty graph, valid stats, no crash.
- Over-limit input → diagnostic + marked partial; never silently
  truncated.

## Acceptance criteria

- Deterministic output: same input → identical query results and
  ordering across runs/platforms.
- All spec §9.3 operations implemented and unit-tested.
- `getDirectDependenciesFor` verified on multi-root fixtures.
- Cycle fixtures terminate within a time budget.
- 10k-component fixture completes queries within documented budget
  (path queries bounded).

## Tests and fixtures

- Fixtures: linear chain, diamond, multi-root converging on one
  transitive, cycle, self-loop, unresolved edge, 10k-node synthetic
  (generated deterministically, not committed raw).
- Property-style test: `getDirectDependenciesFor` ⊆ direct components,
  and every path to target starts with one of them.
- Golden ordering tests.

## Documentation updates

- `docs/graph.md`: model, algorithms, complexity (build O(V+E),
  transitive BFS O(V+E), path enumeration bounded exponential with
  explicit caps).
- ADR for purpose-built graph vs library.

## Security considerations

- Graph built only from validated parser output; limits enforced at
  construction (spec: "graph-size limits for untrusted input").
- Bounded enumeration prevents DoS on hostile/crafted lockfiles.

## Exit criteria (spec §17)

Graph results are deterministic and tested against complex fixtures.
