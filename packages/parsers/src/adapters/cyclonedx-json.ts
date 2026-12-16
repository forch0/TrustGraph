import {
  type Component,
  type DependencyEdge,
  type Diagnostic,
  type EvidenceReference,
  parsePurl,
} from "@trustgraph/core";
import type { InputAdapter, ParseResult, ParserInput } from "../types.js";

const SUPPORTED_VERSIONS = new Set(["1.5", "1.6"]);

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

/**
 * CycloneDX JSON ingestion (spec versions 1.5/1.6). Components map by
 * purl where present; the document's `bom-ref` is preserved in evidence
 * details and used to resolve `dependencies` edges. Missing fields
 * produce diagnostics — never invented values.
 */
export const cycloneDxJsonAdapter: InputAdapter = {
  id: "sbom-cyclonedx-json",
  detects: (fileName, head) =>
    fileName.endsWith(".json") && /"bomFormat"\s*:\s*"CycloneDX"/.test(head ?? ""),

  parse(input: ParserInput): ParseResult {
    const diagnostics: Diagnostic[] = [];
    const components: Component[] = [];
    const edges: DependencyEdge[] = [];
    const diag = (d: Diagnostic) => diagnostics.push(d);

    let doc: Record<string, unknown>;
    try {
      doc = JSON.parse(input.content) as Record<string, unknown>;
    } catch (err) {
      diag({
        code: "TG-PARSE-001",
        severity: "error",
        message: `Malformed JSON in ${input.filePath}: ${(err as Error).message}`,
        sourceFile: input.filePath,
      });
      return { components, edges, diagnostics };
    }

    if (doc.bomFormat !== "CycloneDX") {
      diag({
        code: "TG-SBOM-001",
        severity: "error",
        message: `${input.filePath} is not a CycloneDX document (bomFormat: ${String(doc.bomFormat)})`,
        sourceFile: input.filePath,
      });
      return { components, edges, diagnostics };
    }

    const specVersion = String(doc.specVersion ?? "");
    if (!SUPPORTED_VERSIONS.has(specVersion)) {
      diag({
        code: "TG-SBOM-002",
        severity: "error",
        message: `Unsupported CycloneDX specVersion "${specVersion}" in ${input.filePath} (supported: ${[...SUPPORTED_VERSIONS].join(", ")})`,
        sourceFile: input.filePath,
        details: { specVersion },
      });
      return { components, edges, diagnostics };
    }

    const evidence = (details: Record<string, unknown>): EvidenceReference => ({
      id: `ev-sbom-${input.sha256.slice(0, 16)}`,
      kind: "sbom",
      source: input.filePath,
      observedAt: new Date(0).toISOString(),
      digest: `sha256:${input.sha256}`,
      confidence: "reported",
      details: { format: "cyclonedx", specVersion, ...details },
    });

    const idFor = (bomRef: string | undefined, purl: string | undefined, name: string): string =>
      purl ?? (bomRef !== undefined ? `cyclonedx:${bomRef}` : `cyclonedx:${name}`);
    const refToId = new Map<string, string>();

    // Root component from metadata.component (the described artifact).
    const metadata = asRecord(doc.metadata);
    const metaComponent = asRecord(metadata?.component);
    const rootRef =
      typeof metaComponent?.["bom-ref"] === "string" ? metaComponent["bom-ref"] : undefined;
    if (metaComponent) {
      const name = typeof metaComponent.name === "string" ? metaComponent.name : "sbom-root";
      const purl = typeof metaComponent.purl === "string" ? metaComponent.purl : undefined;
      const version = typeof metaComponent.version === "string" ? metaComponent.version : undefined;
      const id = idFor(rootRef, purl, name);
      components.push({
        id,
        ...(purl !== undefined ? { purl } : {}),
        name,
        ...(version !== undefined ? { version } : {}),
        packageType: "project",
        direct: true,
        sourceFiles: [input.filePath],
        evidence: [evidence({ bomRef: rootRef, role: "metadata.component" })],
      });
      if (rootRef !== undefined) refToId.set(rootRef, id);
    }

    for (const raw of asArray(doc.components)) {
      const c = asRecord(raw);
      if (!c) continue;
      const name = typeof c.name === "string" ? c.name : undefined;
      if (name === undefined) {
        diag({
          code: "TG-SBOM-003",
          severity: "warning",
          message: `CycloneDX component without a name in ${input.filePath}; entry skipped`,
          sourceFile: input.filePath,
        });
        continue;
      }
      const bomRef = typeof c["bom-ref"] === "string" ? c["bom-ref"] : undefined;
      if (bomRef === undefined) {
        diag({
          code: "TG-SBOM-004",
          severity: "warning",
          message: `Component "${name}" has no bom-ref; dependency edges cannot resolve to it`,
          sourceFile: input.filePath,
        });
      }
      const purl = typeof c.purl === "string" ? c.purl : undefined;
      const parsed = purl !== undefined ? parsePurl(purl) : undefined;
      const version = typeof c.version === "string" ? c.version : undefined;
      if (version === undefined) {
        diag({
          code: "TG-SBOM-005",
          severity: "info",
          message: `Component "${name}" has no version; left unset rather than inferred`,
          sourceFile: input.filePath,
        });
      }
      const id = idFor(bomRef, purl, name);
      if (bomRef !== undefined) refToId.set(bomRef, id);
      components.push({
        id,
        ...(purl !== undefined ? { purl } : {}),
        name,
        ...(version !== undefined ? { version } : {}),
        ...(parsed !== undefined ? { ecosystem: parsed.type } : {}),
        ...(typeof c.type === "string" ? { packageType: c.type } : {}),
        direct: false,
        sourceFiles: [input.filePath],
        evidence: [evidence({ bomRef, licenses: c.licenses ?? null })],
      });
    }

    const depTable = asArray(doc.dependencies);
    if (depTable.length === 0) {
      diag({
        code: "TG-SBOM-007",
        severity: "info",
        message: `No "dependencies" section in ${input.filePath}; components ingest without edges`,
        sourceFile: input.filePath,
      });
    }

    for (const raw of depTable) {
      const entry = asRecord(raw);
      if (!entry) continue;
      const ref = typeof entry.ref === "string" ? entry.ref : undefined;
      const fromId = ref !== undefined ? refToId.get(ref) : undefined;
      if (fromId === undefined) {
        diag({
          code: "TG-SBOM-006",
          severity: "warning",
          message: `Dependency entry references unknown ref "${String(ref)}" in ${input.filePath}`,
          sourceFile: input.filePath,
        });
        continue;
      }
      const isRoot = ref === rootRef || fromId === refToId.get(rootRef ?? "");
      for (const depRef of asArray(entry.dependsOn)) {
        if (typeof depRef !== "string") continue;
        const toId = refToId.get(depRef);
        if (toId === undefined) {
          diag({
            code: "TG-SBOM-006",
            severity: "warning",
            message: `dependsOn references unknown ref "${depRef}" in ${input.filePath}`,
            sourceFile: input.filePath,
          });
          continue;
        }
        if (isRoot) {
          const target = components.find((c) => c.id === toId);
          if (target) target.direct = true;
        }
        edges.push({
          from: fromId,
          to: toId,
          relationship: "depends-on",
          scope: "unknown",
          sourceFile: input.filePath,
        });
      }
    }

    return { components, edges, diagnostics };
  },
};
