import {
  type Component,
  type DependencyEdge,
  type Diagnostic,
  type EvidenceReference,
  componentId,
} from "@trustgraph/core";
import type { InputAdapter, ParseResult, ParserInput } from "../types.js";
import { ROOT_COMPONENT_ID } from "./package-json.js";

interface LockEntry {
  version?: unknown;
  dev?: unknown;
  optional?: unknown;
  dependencies?: unknown;
  optionalDependencies?: unknown;
}

interface PackageLockShape {
  lockfileVersion?: unknown;
  packages?: unknown;
}

const NM_PREFIX = "node_modules/";
const NM_SEGMENT = "/node_modules/";

/** Package name from a lockfile key ("node_modules/a/node_modules/b" → "b"). */
function packageNameFromKey(key: string): string {
  return key.split(`${NM_PREFIX}`).pop() ?? key;
}

/** Ordered candidate keys, most-specific first (npm lookup order). */
function depKeyCandidates(fromKey: string, depName: string): string[] {
  const candidates: string[] = [];
  if (fromKey !== "") {
    const segments = fromKey.split(NM_SEGMENT);
    for (let i = segments.length; i > 0; i--) {
      candidates.push(`${segments.slice(0, i).join(NM_SEGMENT)}${NM_SEGMENT}${depName}`);
    }
  }
  candidates.push(`${NM_PREFIX}${depName}`);
  return candidates;
}

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

/**
 * Parses package-lock.json (lockfileVersion 2/3, the flat `packages`
 * map). v1 (nested `dependencies` tree) is reported as unsupported
 * rather than misparsed.
 */
export const packageLockAdapter: InputAdapter = {
  id: "npm-package-lock",
  detects: (fileName) => fileName === "package-lock.json",

  parse(input: ParserInput): ParseResult {
    const diagnostics: Diagnostic[] = [];
    const components: Component[] = [];
    const edges: DependencyEdge[] = [];

    let doc: PackageLockShape;
    try {
      doc = JSON.parse(input.content) as PackageLockShape;
    } catch (err) {
      diagnostics.push({
        code: "TG-PARSE-001",
        severity: "error",
        message: `Malformed JSON in ${input.filePath}: ${(err as Error).message}`,
        sourceFile: input.filePath,
      });
      return { components, edges, diagnostics };
    }

    const version = doc.lockfileVersion;
    if (version !== 2 && version !== 3) {
      diagnostics.push({
        code: "TG-PARSE-002",
        severity: "error",
        message: `Unsupported lockfileVersion ${String(version)} in ${input.filePath} (supported: 2, 3)`,
        sourceFile: input.filePath,
        details: { lockfileVersion: version },
      });
      return { components, edges, diagnostics };
    }

    const packages = asRecord(doc.packages);
    if (!packages) {
      diagnostics.push({
        code: "TG-PARSE-007",
        severity: "error",
        message: `${input.filePath} has no "packages" map`,
        sourceFile: input.filePath,
      });
      return { components, edges, diagnostics };
    }

    const evidenceBase: EvidenceReference = {
      id: `ev-lockfile-${input.sha256.slice(0, 16)}`,
      kind: "lockfile",
      source: input.filePath,
      observedAt: new Date(0).toISOString(),
      digest: `sha256:${input.sha256}`,
      confidence: "reported",
      details: { lockfileVersion: version },
    };

    const rootEntry = asRecord(packages[""]);
    const directNames = new Set<string>();
    for (const section of ["dependencies", "devDependencies", "optionalDependencies"] as const) {
      for (const name of Object.keys(asRecord(rootEntry?.[section]) ?? {})) {
        directNames.add(name);
      }
    }

    const idByKey = new Map<string, string>();

    for (const [key, raw] of Object.entries(packages)) {
      if (key === "") continue; // root project itself
      if (!key.startsWith(NM_PREFIX)) {
        diagnostics.push({
          code: "TG-PARSE-008",
          severity: "warning",
          message: `Unrecognised packages key "${key}" in ${input.filePath}`,
          sourceFile: input.filePath,
        });
        continue;
      }
      const entry = asRecord(raw);
      const name = packageNameFromKey(key);
      const resolvedVersion = typeof entry?.version === "string" ? entry.version : undefined;
      if (resolvedVersion === undefined) {
        diagnostics.push({
          code: "TG-PARSE-005",
          severity: "warning",
          message: `Package "${name}" in ${input.filePath} has no resolved version`,
          sourceFile: input.filePath,
        });
      }
      const id = componentId(name, resolvedVersion, "npm");
      components.push({
        id,
        purl: id,
        name,
        ...(resolvedVersion !== undefined ? { version: resolvedVersion } : {}),
        ecosystem: "npm",
        packageType: "library",
        direct: directNames.has(name),
        sourceFiles: [input.filePath],
        evidence: [{ ...evidenceBase, details: { lockfileKey: key } }],
      });
      idByKey.set(key, id);
    }

    // Edges follow npm's node_modules lookup order (nested entries win
    // over ancestors and the hoisted root); unresolved refs diagnosed.
    for (const [key, raw] of Object.entries(packages)) {
      const entry = asRecord(raw);
      if (!entry) continue;
      const fromId = key === "" ? ROOT_COMPONENT_ID : idByKey.get(key);
      if (!fromId) continue;

      type Scope = NonNullable<DependencyEdge["scope"]>;
      const scopeOf = (depScope: Scope): Scope =>
        key === ""
          ? depScope
          : entry.dev === true
            ? "development"
            : entry.optional === true
              ? "optional"
              : depScope;

      const sections: Array<[Record<string, unknown>, Scope]> =
        key === ""
          ? [
              [asRecord(entry.dependencies) ?? {}, "runtime"],
              [asRecord(entry.devDependencies) ?? {}, "development"],
              [asRecord(entry.optionalDependencies) ?? {}, "optional"],
            ]
          : [
              [asRecord(entry.dependencies) ?? {}, "runtime"],
              [asRecord(entry.optionalDependencies) ?? {}, "optional"],
            ];

      for (const [declared, declaredScope] of sections) {
        for (const depName of Object.keys(declared)) {
          let toId: string | undefined;
          for (const candidate of depKeyCandidates(key, depName)) {
            toId = idByKey.get(candidate);
            if (toId) break;
          }
          if (!toId) {
            diagnostics.push({
              code: "TG-PARSE-004",
              severity: "warning",
              message: `Unresolved dependency "${depName}" declared by "${key || "root"}" in ${input.filePath}`,
              sourceFile: input.filePath,
            });
            continue;
          }
          edges.push({
            from: fromId,
            to: toId,
            relationship: "depends-on",
            scope: scopeOf(declaredScope),
            sourceFile: input.filePath,
          });
        }
      }
    }

    return { components, edges, diagnostics };
  },
};
