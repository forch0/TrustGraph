import type { Component, DependencyEdge, Diagnostic } from "@trustgraph/core";

export interface GraphInput {
  components: Component[];
  edges: DependencyEdge[];
}

export interface GraphOptions {
  /** Hard cap on components admitted to the graph. Default 100_000. */
  maxComponents?: number;
  /** Hard cap on edges admitted to the graph. Default 500_000. */
  maxEdges?: number;
}

export interface PathOptions {
  /** Maximum paths returned. Default 100. */
  maxPaths?: number;
  /** Maximum path depth (edge count). Default 50. */
  maxDepth?: number;
}

export interface PathResult {
  /** Paths of component ids, source → target, deterministically ordered. */
  paths: string[][];
  /** True when the search stopped at a bound; more paths may exist. */
  truncated: boolean;
}

export interface GraphStats {
  components: number;
  edges: number;
  cycles: number;
}

export interface DependencyGraph {
  getComponent(id: string): Component | undefined;
  getDependencies(id: string): Component[];
  getDependents(id: string): Component[];
  getPathsTo(componentId: string, opts?: PathOptions): PathResult;
  getTransitiveDependencies(id: string): Component[];
  /**
   * Direct dependencies responsible for introducing the component:
   * the first hop after the project root on every path to it.
   */
  getDirectDependenciesFor(componentId: string): Component[];
  readonly diagnostics: Diagnostic[];
  readonly stats: GraphStats;
}

const ROOT_ID = "trustgraph:root";
const DEFAULT_MAX_COMPONENTS = 100_000;
const DEFAULT_MAX_EDGES = 500_000;
const DEFAULT_MAX_PATHS = 100;
const DEFAULT_MAX_DEPTH = 50;
const MAX_REPORTED_CYCLES = 100;

class Graph implements DependencyGraph {
  private readonly components = new Map<string, Component>();
  private readonly outgoing = new Map<string, string[]>();
  private readonly incoming = new Map<string, string[]>();
  readonly diagnostics: Diagnostic[] = [];
  readonly stats: GraphStats = { components: 0, edges: 0, cycles: 0 };

  constructor(input: GraphInput, options: GraphOptions = {}) {
    const maxComponents = options.maxComponents ?? DEFAULT_MAX_COMPONENTS;
    const maxEdges = options.maxEdges ?? DEFAULT_MAX_EDGES;

    const sorted = [...input.components].sort((a, b) => a.id.localeCompare(b.id));
    if (sorted.length > maxComponents) {
      this.diagnostics.push({
        code: "TG-GRAPH-001",
        severity: "error",
        message: `Component count ${sorted.length} exceeds limit ${maxComponents}; graph truncated`,
        details: { limit: maxComponents, total: sorted.length },
      });
    }
    for (const c of sorted.slice(0, maxComponents)) this.components.set(c.id, c);

    const depEdges = input.edges.filter((e) => e.relationship === "depends-on");
    let admitted = 0;
    for (const edge of depEdges) {
      if (admitted >= maxEdges) {
        this.diagnostics.push({
          code: "TG-GRAPH-001",
          severity: "error",
          message: `Edge count exceeds limit ${maxEdges}; remaining edges dropped`,
          details: { limit: maxEdges },
        });
        break;
      }
      if (!this.components.has(edge.from) || !this.components.has(edge.to)) {
        this.diagnostics.push({
          code: "TG-GRAPH-002",
          severity: "warning",
          message: `Edge ${edge.from} -> ${edge.to} references an unknown component; edge dropped`,
          sourceFile: edge.sourceFile,
        });
        continue;
      }
      pushSorted(this.outgoing, edge.from, edge.to);
      pushSorted(this.incoming, edge.to, edge.from);
      admitted++;
    }

    this.stats.components = this.components.size;
    this.stats.edges = admitted;
    this.stats.cycles = this.countCycles();
  }

  getComponent(id: string): Component | undefined {
    return this.components.get(id);
  }

  getDependencies(id: string): Component[] {
    return this.resolve(this.outgoing.get(id) ?? []);
  }

  getDependents(id: string): Component[] {
    return this.resolve(this.incoming.get(id) ?? []);
  }

  getTransitiveDependencies(id: string): Component[] {
    const seen = new Set<string>();
    const queue = [...(this.outgoing.get(id) ?? [])];
    for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
      if (seen.has(next) || next === id) continue;
      seen.add(next);
      queue.push(...(this.outgoing.get(next) ?? []));
    }
    return this.resolve([...seen]);
  }

  getPathsTo(componentId: string, opts: PathOptions = {}): PathResult {
    const maxPaths = opts.maxPaths ?? DEFAULT_MAX_PATHS;
    const maxDepth = opts.maxDepth ?? DEFAULT_MAX_DEPTH;
    const result: string[][] = [];
    let truncated = false;

    if (!this.components.has(componentId)) return { paths: [], truncated: false };

    for (const source of this.sources()) {
      if (result.length >= maxPaths) {
        truncated = true;
        break;
      }
      const stop = this.dfsPaths(source, componentId, result, maxPaths, maxDepth);
      if (stop) truncated = true;
    }

    result.sort((a, b) => comparePaths(a, b));
    return { paths: result, truncated };
  }

  getDirectDependenciesFor(componentId: string): Component[] {
    const responsible = new Set<string>();
    // Bounded: uses the same path enumeration limits as getPathsTo.
    for (const path of this.getPathsTo(componentId).paths) {
      const first = path[0];
      const candidate =
        first !== undefined && this.isRootNode(first) && path.length > 1 ? path[1] : first;
      if (candidate === undefined) continue;
      const comp = this.components.get(candidate);
      if (comp?.direct) responsible.add(candidate);
    }
    return this.resolve([...responsible]);
  }

  /** Project-root marker: explicit id or packageType "project" (SBOM roots). */
  private isRootNode(id: string): boolean {
    return id === ROOT_ID || this.components.get(id)?.packageType === "project";
  }

  /**
   * Path origins: nodes with no incoming depends-on edges. In a closed
   * graph (pure cycles) fall back to direct components, then every
   * component — always deterministic.
   */
  private sources(): string[] {
    const roots: string[] = [];
    for (const id of this.components.keys()) {
      if ((this.incoming.get(id) ?? []).length === 0) roots.push(id);
    }
    if (roots.length === 0) {
      for (const [id, c] of this.components) if (c.direct) roots.push(id);
      if (roots.length === 0) roots.push(...this.components.keys());
    }
    return roots.sort((a, b) => a.localeCompare(b));
  }

  /**
   * Depth-first path collection. Returns true when a bound was hit.
   * `onPath` guards cycles: a node already on the stack is never
   * re-entered, so traversal always terminates.
   */
  private dfsPaths(
    source: string,
    target: string,
    out: string[][],
    maxPaths: number,
    maxDepth: number,
  ): boolean {
    let truncated = false;
    const stack: Array<{ node: string; children: string[]; index: number }> = [
      { node: source, children: this.outgoing.get(source) ?? [], index: 0 },
    ];
    const onPath = new Set([source]);
    const path = [source];

    while (stack.length > 0) {
      if (out.length >= maxPaths) return true;
      const top = stack[stack.length - 1];
      if (!top) break;

      if (top.node === target) {
        out.push([...path]);
        onPath.delete(top.node);
        path.pop();
        stack.pop();
        continue;
      }

      if (top.index >= top.children.length || path.length - 1 >= maxDepth) {
        if (top.index < top.children.length) truncated = true;
        onPath.delete(top.node);
        path.pop();
        stack.pop();
        continue;
      }

      const next = top.children[top.index++];
      if (next === undefined || onPath.has(next)) continue;
      path.push(next);
      onPath.add(next);
      stack.push({ node: next, children: this.outgoing.get(next) ?? [], index: 0 });
    }
    return truncated;
  }

  /**
   * Iterative DFS counting back edges — an upper bound on the number
   * of simple cycles, capped at MAX_REPORTED_CYCLES. Cycles are also
   * reported once per back edge as diagnostics.
   */
  private countCycles(): number {
    const WHITE = 0;
    const GRAY = 1;
    const BLACK = 2;
    const color = new Map<string, number>();
    let cycles = 0;

    for (const start of this.components.keys()) {
      if (color.get(start) === BLACK) continue;
      const stack: Array<{ node: string; nextChild: number }> = [{ node: start, nextChild: 0 }];
      color.set(start, GRAY);

      while (stack.length > 0) {
        const top = stack[stack.length - 1];
        if (!top) break;
        const children = this.outgoing.get(top.node) ?? [];
        if (top.nextChild >= children.length) {
          color.set(top.node, BLACK);
          stack.pop();
          continue;
        }
        const child = children[top.nextChild++];
        if (child === undefined) continue;
        const c = color.get(child) ?? WHITE;
        if (c === WHITE) {
          color.set(child, GRAY);
          stack.push({ node: child, nextChild: 0 });
        } else if (c === GRAY) {
          cycles++;
          if (cycles <= MAX_REPORTED_CYCLES) {
            this.diagnostics.push({
              code: "TG-GRAPH-003",
              severity: "warning",
              message: `Dependency cycle detected via ${top.node} -> ${child}`,
            });
          }
        }
      }
    }
    return cycles;
  }

  private resolve(ids: string[]): Component[] {
    const out: Component[] = [];
    for (const id of ids) {
      const c = this.components.get(id);
      if (c) out.push(c);
    }
    return out;
  }
}

function pushSorted(map: Map<string, string[]>, key: string, value: string): void {
  const list = map.get(key);
  if (!list) {
    map.set(key, [value]);
    return;
  }
  if (list.includes(value)) return;
  list.push(value);
  list.sort((a, b) => a.localeCompare(b));
}

function comparePaths(a: string[], b: string[]): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const cmp = (a[i] ?? "").localeCompare(b[i] ?? "");
    if (cmp !== 0) return cmp;
  }
  return a.length - b.length;
}

/**
 * Build a dependency graph from normalised components and edges.
 * Only "depends-on" relationships participate in traversal; "provides"
 * and "contains" edges are accepted but reserved for later queries.
 */
export function buildGraph(input: GraphInput, options: GraphOptions = {}): DependencyGraph {
  return new Graph(input, options);
}
