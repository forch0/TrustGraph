import { createHash } from "node:crypto";
import { basename } from "node:path";
import {
  type Component,
  type DependencyEdge,
  type Diagnostic,
  type FileReader,
  parsePurl,
} from "@trustgraph/core";
import { ROOT_COMPONENT_ID, packageJsonAdapter } from "./adapters/package-json.js";
import { packageLockAdapter } from "./adapters/package-lock.js";
import type { InputAdapter, ParseResult } from "./types.js";

export const defaultAdapters: InputAdapter[] = [packageJsonAdapter, packageLockAdapter];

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
): Promise<Inventory> {
  const diagnostics: Diagnostic[] = [];
  const results: ParseResult[] = [];
  const inputDigests: Record<string, string> = {};

  for (const rel of candidateFiles) {
    if (!(await reader.exists(rel))) continue;
    const adapter = adapters.find((a) => a.detects(basename(rel)));
    if (!adapter) {
      diagnostics.push({
        code: "TG-INVENTORY-001",
        severity: "info",
        message: `${rel} detected but no adapter supports it yet`,
        sourceFile: rel,
      });
      continue;
    }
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
    const sha256 = createHash("sha256").update(content).digest("hex");
    inputDigests[rel] = sha256;
    results.push(adapter.parse({ filePath: rel, content, sha256 }));
  }

  const components = reconcile(
    results.flatMap((r) => r.components),
    diagnostics,
  );
  return {
    components,
    edges: results.flatMap((r) => r.edges),
    diagnostics: [...diagnostics, ...results.flatMap((r) => r.diagnostics)],
    inputDigests,
  };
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
function reconcile(components: Component[], diagnostics: Diagnostic[]): Component[] {
  const byVersionedIdentity = new Map<string, Component>();
  for (const c of components) {
    if (c.version !== undefined) {
      const key = identityKey(c);
      if (key) byVersionedIdentity.set(key, c);
    }
  }

  const merged = new Map<string, Component>();
  for (const c of components) {
    const key = identityKey(c);
    const target = c.version === undefined && key ? byVersionedIdentity.get(key) : undefined;
    if (target) {
      target.direct = target.direct || c.direct;
      target.sourceFiles = [...new Set([...target.sourceFiles, ...c.sourceFiles])];
      target.evidence = [...target.evidence, ...c.evidence];
      continue;
    }
    if (c.version === undefined && c.id !== ROOT_COMPONENT_ID && key) {
      diagnostics.push({
        code: "TG-INVENTORY-002",
        severity: "info",
        message: `"${c.name}" is declared but has no resolved version in the inputs`,
        ...(c.sourceFiles[0] !== undefined ? { sourceFile: c.sourceFiles[0] } : {}),
      });
    }
    merged.set(c.id, c);
  }
  return [...merged.values()].sort((a, b) => a.id.localeCompare(b.id));
}
