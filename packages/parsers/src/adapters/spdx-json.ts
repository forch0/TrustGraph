import {
  type Component,
  type DependencyEdge,
  type Diagnostic,
  type EvidenceReference,
  parsePurl,
} from "@trustgraph/core";
import type { InputAdapter, ParseResult, ParserInput } from "../types.js";

const SUPPORTED_VERSION = "SPDX-2.3";
const DOC_ID = "SPDXRef-DOCUMENT";

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

/**
 * SPDX JSON 2.3 ingestion. Packages map by externalRef purl where
 * present; SPDXIDs are preserved in evidence details and resolve
 * DEPENDS_ON / CONTAINS relationships. The document's described
 * element is treated as the project root.
 */
export const spdxJsonAdapter: InputAdapter = {
  id: "sbom-spdx-json",
  detects: (fileName, head) =>
    fileName.endsWith(".json") && /"spdxVersion"\s*:\s*"SPDX-/.test(head ?? ""),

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

    const spdxVersion = typeof doc.spdxVersion === "string" ? doc.spdxVersion : "";
    if (spdxVersion !== SUPPORTED_VERSION) {
      diag({
        code: "TG-SBOM-002",
        severity: "error",
        message: `Unsupported SPDX version "${spdxVersion}" in ${input.filePath} (supported: ${SUPPORTED_VERSION})`,
        sourceFile: input.filePath,
        details: { spdxVersion },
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
      details: { format: "spdx", spdxVersion, ...details },
    });

    const spdxIdToComponentId = new Map<string, string>();

    for (const raw of asArray(doc.packages)) {
      const p = asRecord(raw);
      if (!p) continue;
      const spdxId = typeof p.SPDXID === "string" ? p.SPDXID : undefined;
      const name = typeof p.name === "string" ? p.name : undefined;
      if (spdxId === undefined || name === undefined) {
        diag({
          code: "TG-SBOM-003",
          severity: "warning",
          message: `SPDX package missing SPDXID or name in ${input.filePath}; entry skipped`,
          sourceFile: input.filePath,
        });
        continue;
      }
      const versionInfo = typeof p.versionInfo === "string" ? p.versionInfo : undefined;
      if (versionInfo === undefined) {
        diag({
          code: "TG-SBOM-005",
          severity: "info",
          message: `Package "${name}" (${spdxId}) has no versionInfo; left unset`,
          sourceFile: input.filePath,
        });
      }
      const purlRef = asArray(p.externalRefs)
        .map(asRecord)
        .find((r) => r?.referenceType === "purl" && typeof r.referenceLocator === "string");
      const purl = purlRef?.referenceLocator as string | undefined;
      const parsed = purl !== undefined ? parsePurl(purl) : undefined;

      const id = purl ?? `spdx:${spdxId}`;
      spdxIdToComponentId.set(spdxId, id);
      components.push({
        id,
        ...(purl !== undefined ? { purl } : {}),
        name,
        ...(versionInfo !== undefined ? { version: versionInfo } : {}),
        ...(parsed !== undefined ? { ecosystem: parsed.type } : {}),
        packageType: "library",
        direct: false,
        sourceFiles: [input.filePath],
        evidence: [evidence({ spdxId, licenseDeclared: p.licenseDeclared ?? null })],
      });
    }

    // Root detection: documentDescribes[] or DESCRIBES relationships.
    const described = new Set<string>();
    for (const d of asArray(doc.documentDescribes)) {
      if (typeof d === "string") described.add(d);
    }
    for (const raw of asArray(doc.relationships)) {
      const rel = asRecord(raw);
      if (!rel) continue;
      const from = rel.spdxElementId;
      const type = rel.relationshipType;
      const to = rel.relatedSpdxElement;
      if (from === DOC_ID && type === "DESCRIBES" && typeof to === "string") {
        described.add(to);
      }
    }
    for (const spdxId of described) {
      const id = spdxIdToComponentId.get(spdxId);
      const c = id !== undefined ? components.find((x) => x.id === id) : undefined;
      if (c) {
        c.packageType = "project";
        c.direct = true;
      }
    }
    const isRootId = (spdxId: string): boolean => described.has(spdxId);

    for (const raw of asArray(doc.relationships)) {
      const rel = asRecord(raw);
      if (!rel) continue;
      const from = rel.spdxElementId;
      const to = rel.relatedSpdxElement;
      const type = rel.relationshipType;
      if (typeof from !== "string" || typeof to !== "string") continue;

      const relationship =
        type === "DEPENDS_ON" ? "depends-on" : type === "CONTAINS" ? "contains" : undefined;
      if (relationship === undefined) continue; // other types recorded in evidence only

      const fromId = spdxIdToComponentId.get(from);
      const toId = spdxIdToComponentId.get(to);
      if (fromId === undefined || toId === undefined) {
        diag({
          code: "TG-SBOM-006",
          severity: "warning",
          message: `Relationship ${type} references unknown SPDXID "${fromId === undefined ? from : to}" in ${input.filePath}`,
          sourceFile: input.filePath,
        });
        continue;
      }
      if (isRootId(from) && relationship === "depends-on") {
        const target = components.find((x) => x.id === toId);
        if (target) target.direct = true;
      }
      edges.push({
        from: fromId,
        to: toId,
        relationship,
        scope: "unknown",
        sourceFile: input.filePath,
      });
    }

    if (asArray(doc.relationships).length === 0) {
      diag({
        code: "TG-SBOM-007",
        severity: "info",
        message: `No "relationships" section in ${input.filePath}; packages ingest without edges`,
        sourceFile: input.filePath,
      });
    }

    return { components, edges, diagnostics };
  },
};
