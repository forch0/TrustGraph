import { createHash } from "node:crypto";
import { basename } from "node:path";
import {
  type Clock,
  type Component,
  type DependencyEdge,
  type Diagnostic,
  type FileReader,
  parsePurl,
} from "@trustgraph/core";
import { cycloneDxJsonAdapter } from "./adapters/cyclonedx-json.js";
import { ROOT_COMPONENT_ID, packageJsonAdapter } from "./adapters/package-json.js";
import { packageLockAdapter } from "./adapters/package-lock.js";
import { pnpmLockAdapter } from "./adapters/pnpm-lock.js";
import { spdxJsonAdapter } from "./adapters/spdx-json.js";
import type { InputAdapter, ParseResult } from "./types.js";

export const defaultAdapters: InputAdapter[] = [
  packageJsonAdapter,
  packageLockAdapter,
  pnpmLockAdapter,
  cycloneDxJsonAdapter,
  spdxJsonAdapter,
];

export interface Inventory {
  components: Component[];
  edges: DependencyEdge[];
  diagnostics: Diagnostic[];
  /** Input path → sha256, for report meta.inputDigests. */
  inputDigests: Record<string, string>;
}

/**
 * Detect supported files, run adapters, reconcile manifest-declared
 * components with lockfile-resolved ones (same package identity, more
 * evidence), and produce a merged inventory.
 */
export async function collectInventory(
  projectRoot: string,
  reader: FileReader,
  adapters: InputAdapter[] = defaultAdapters,
  candidateFiles: string[] = ["package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"],
  clock?: Clock,
): Promise<Inventory> {
  const diagnostics: Diagnostic[] = [];
  const results: ParseResult[] = [];
  const inputDigests: Record<string, string> = {};
  const observedAt = (clock?.now() ?? new Date()).toISOString();

  for (const rel of candidateFiles) {
    if (!(await reader.exists(rel))) continue;
    let content: string;
    try {
      content = await reader.readFile(rel);
    } catch (err) {
      diagnostics.push({
        code: (err as { code?: string }).code ?? "TG-READ-001",
        severity: "error",
        message: (err as Error).message,
        sourceFile: rel,
      });
      continue;
    }
    const adapter = adapters.find((a) => a.detects(basename(rel), content.slice(0, 4096)));
    if (!adapter) {
      diagnostics.push({
        code: "TG-INVENTORY-001",
        severity: "info",
        message: `${rel} detected but no adapter supports it yet`,
        sourceFile: rel,
      });
      continue;
    }
    const sha256 = createHash("sha256").update(content).digest("hex");
    inputDigests[rel] = sha256;
    results.push(adapter.parse({ filePath: rel, content, sha256 }));
  }

  // Stamp the real observation time on all evidence (adapters leave an
  // epoch placeholder so parse() stays pure).
  const stamp = new Date(observedAt).toISOString();
  for (const c of results.flatMap((r) => r.components)) {
    for (const e of c.evidence) e.observedAt = stamp;
  }

  const { components, idRemap } = reconcile(
    results.flatMap((r) => r.components),
    diagnostics,
  );

  // Edges emitted against versionless ids (e.g. manifest declarations)
  // must follow their endpoint through the merge, or they dangle.
  const edges = dedupeEdges(
    results
      .flatMap((r) => r.edges)
      .map((e) => ({
        ...e,
        from: idRemap.get(e.from) ?? e.from,
        to: idRemap.get(e.to) ?? e.to,
      })),
  );

  return {
    components,
    edges,
    diagnostics: [...diagnostics, ...results.flatMap((r) => r.diagnostics)],
    inputDigests,
  };
}

function dedupeEdges(edges: DependencyEdge[]): DependencyEdge[] {
  const seen = new Set<string>();
  const out: DependencyEdge[] = [];
  for (const e of edges) {
    const key = `${e.from}${e.to}${e.relationship}${e.scope ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(e);
  }
  return out;
}

function identityKey(c: Component): string | undefined {
  if (!c.purl) return undefined;
  const p = parsePurl(c.purl);
  return p ? `${p.type}/${p.namespace ?? ""}/${p.name}` : undefined;
}

/**
 * Merge manifest-declared components (id without version) into
 * lockfile-resolved components of the same package identity: evidence
 * and source files accumulate; `direct` ORs. A declared dependency
 * absent from the lockfile stays versionless with a diagnostic — it is
 * declared but not resolved, which is itself meaningful.
 */
function reconcile(
  components: Component[],
  diagnostics: Diagnostic[],
): { components: Component[]; idRemap: Map<string, string> } {
  const byVersionedIdentity = new Map<string, Component>();
  for (const c of components) {
    if (c.version !== undefined) {
      const key = identityKey(c);
      if (key && !byVersionedIdentity.has(key)) byVersionedIdentity.set(key, c);
    }
  }

  const merged = new Map<string, Component>();
  const idRemap = new Map<string, string>();
  for (const c of components) {
    const key = identityKey(c);
    // A versionless component merges into a versioned one of the same
    // package identity (e.g. manifest declaration → lockfile resolution).
    const target = c.version === undefined && key ? byVersionedIdentity.get(key) : undefined;
    const existing = target ?? merged.get(c.id);
    if (existing && existing !== c) {
      existing.direct = existing.direct || c.direct;
      existing.sourceFiles = [...new Set([...existing.sourceFiles, ...c.sourceFiles])];
      existing.evidence = [...existing.evidence, ...c.evidence];
      if (existing.id !== c.id) idRemap.set(c.id, existing.id);
      continue;
    }
    if (c.version === undefined && c.id !== ROOT_COMPONENT_ID && key && !target) {
      diagnostics.push({
        code: "TG-INVENTORY-002",
        severity: "info",
        message: `"${c.name}" is declared but has no resolved version in the inputs`,
        ...(c.sourceFiles[0] !== undefined ? { sourceFile: c.sourceFiles[0] } : {}),
      });
    }
    merged.set(c.id, c);
  }
  return {
    components: [...merged.values()].sort((a, b) => a.id.localeCompare(b.id)),
    idRemap,
  };
}
