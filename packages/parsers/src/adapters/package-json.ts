import {
  type Component,
  type DependencyEdge,
  type Diagnostic,
  type EvidenceReference,
  componentId,
} from "@trustgraph/core";
import type { InputAdapter, ParseResult, ParserInput } from "../types.js";

export const ROOT_COMPONENT_ID = "trustgraph:root";

interface PackageJsonShape {
  name?: unknown;
  version?: unknown;
  dependencies?: unknown;
  devDependencies?: unknown;
  optionalDependencies?: unknown;
  peerDependencies?: unknown;
}

const SECTIONS = [
  ["dependencies", "runtime"],
  ["devDependencies", "development"],
  ["optionalDependencies", "optional"],
] as const;

function isStringRecord(v: unknown): v is Record<string, string> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/**
 * Parses package.json into direct-dependency components and
 * root→dependency edges. Declared ranges are recorded as evidence
 * details — never treated as resolved versions.
 */
export const packageJsonAdapter: InputAdapter = {
  id: "npm-package-json",
  detects: (fileName) => fileName === "package.json",

  parse(input: ParserInput): ParseResult {
    const diagnostics: Diagnostic[] = [];
    const components: Component[] = [];
    const edges: DependencyEdge[] = [];

    let doc: PackageJsonShape;
    try {
      doc = JSON.parse(input.content) as PackageJsonShape;
    } catch (err) {
      diagnostics.push({
        code: "TG-PARSE-001",
        severity: "error",
        message: `Malformed JSON in ${input.filePath}: ${(err as Error).message}`,
        sourceFile: input.filePath,
      });
      return { components, edges, diagnostics };
    }

    const evidence: EvidenceReference = {
      id: `ev-manifest-${input.sha256.slice(0, 16)}`,
      kind: "manifest",
      source: input.filePath,
      observedAt: new Date(0).toISOString(), // caller stamps real time
      digest: `sha256:${input.sha256}`,
      confidence: "reported",
    };

    const projectName = typeof doc.name === "string" ? doc.name : "project-root";
    components.push({
      id: ROOT_COMPONENT_ID,
      name: projectName,
      ...(typeof doc.version === "string" ? { version: doc.version } : {}),
      ecosystem: "npm",
      packageType: "project",
      direct: true,
      sourceFiles: [input.filePath],
      evidence: [evidence],
    });

    for (const [section, scope] of SECTIONS) {
      const deps = doc[section];
      if (deps === undefined) continue;
      if (!isStringRecord(deps)) {
        diagnostics.push({
          code: "TG-PARSE-006",
          severity: "warning",
          message: `${section} in ${input.filePath} is not an object; section skipped`,
          sourceFile: input.filePath,
        });
        continue;
      }
      for (const [name, range] of Object.entries(deps)) {
        const id = componentId(name, undefined, "npm");
        components.push({
          id,
          purl: id,
          name,
          ecosystem: "npm",
          packageType: "library",
          direct: true,
          sourceFiles: [input.filePath],
          evidence: [{ ...evidence, details: { declaredRange: range, section } }],
        });
        edges.push({
          from: ROOT_COMPONENT_ID,
          to: id,
          relationship: "depends-on",
          scope,
          sourceFile: input.filePath,
        });
      }
    }

    return { components, edges, diagnostics };
  },
};
