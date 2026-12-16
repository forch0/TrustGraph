# Dependency graph engine

`@trustgraph/graph` builds a directed graph from normalised
`Component`/`DependencyEdge` input. Only `depends-on` relationships
participate in traversal today; `provides` and `contains` edges are
accepted and stored for future queries.

## Model

- Adjacency: two maps, `outgoing` (dependency edges) and `incoming`
  (dependents), both sorted by component id — iteration order is
  therefore deterministic regardless of input order.
- Path sources: nodes with no incoming depends-on edges. In a fully
  closed graph (pure cycles), sources fall back to `direct` components,
  then all components — always sorted.
- Cycle safety: DFS path enumeration tracks an on-path set; a node on
  the current stack is never re-entered, so traversal always
  terminates. Back edges are counted during a separate iterative
  color-marking pass (`stats.cycles`, diagnostics `TG-GRAPH-003`).

## Complexity

| Operation | Cost |
| --------- | ---- |
| Construction | O(V + E) plus sorting of adjacency lists |
| `getDependencies` / `getDependents` | O(deg(id)) |
| `getTransitiveDependencies` | O(V + E) BFS |
| `getPathsTo` | Bounded exponential — capped by `maxPaths` (default 100) and `maxDepth` (default 50); `truncated: true` when a bound is hit |
| `getDirectDependenciesFor` | Shares `getPathsTo` bounds; may under-report on graphs where a cap is hit (documented limitation) |
| `countCycles` | O(V + E) single pass |

## Limits (untrusted input)

- `maxComponents` default 100,000; `maxEdges` default 500,000 —
  exceeding a limit produces `TG-GRAPH-001` and the graph is marked
  partial rather than silently truncated.
- Edges to unknown components are dropped with `TG-GRAPH-002`.
- Cycle diagnostics are capped at 100 reports.

## Honesty contract

- `PathResult.truncated` is the difference between "these are all the
  paths" and "these are the paths we had budget for" — callers and the
  report layer must surface it.
- Graph structure is `derived` evidence when surfaced in findings:
  derived from `reported` lockfile/SBOM claims.
