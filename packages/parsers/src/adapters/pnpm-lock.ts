import {
  type Component,
  type DependencyEdge,
  type Diagnostic,
  type EvidenceReference,
  componentId,
} from "@trustgraph/core";
import { parseDocument } from "yaml";
import type { InputAdapter, ParseResult, ParserInput } from "../types.js";
import { ROOT_COMPONENT_ID } from "./package-json.js";

/**
 * pnpm-lock.yaml adapter, lockfileVersion 9.0 only (pnpm 8/9 layout:
 * `importers` per workspace package, `packages` metadata, `snapshots`
 * graph). Older layouts (5.x/6.x `packages:` with "/" keys and nested
 * dep paths) are reported unsupported rather than misparsed.
 */

interface ImporterDep {
  specifier?: unknown;
  version?: unknown;
}

const DEP_SECTIONS = [
  ["dependencies", "runtime"],
  ["devDependencies", "development"],
  ["optionalDependencies", "optional"],
] as const;

/** "vitest@3.0.5(@types/node@22.10.2)" → "vitest@3.0.5". */
function stripPeerSuffix(key: string): string {
  const paren = key.indexOf("(");
  return paren === -1 ? key : key.slice(0, paren);
}

/** "@scope/name@1.2.3" → ["@scope/name", "1.2.3"]. */
function splitSnapshotKey(key: string): { name: string; version: string } | undefined {
  const at = key.lastIndexOf("@");
  if (at <= 0 || at === key.length - 1) return undefined;
  return { name: key.slice(0, at), version: key.slice(at + 1) };
}

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

export const pnpmLockAdapter: InputAdapter = {
  id: "pnpm-lock",
  detects: (fileName) => fileName === "pnpm-lock.yaml",

  parse(input: ParserInput): ParseResult {
    const diagnostics: Diagnostic[] = [];
    const components: Component[] = [];
    const edges: DependencyEdge[] = [];
    const push = (code: string, severity: Diagnostic["severity"], message: string) =>
      diagnostics.push({ code, severity, message, sourceFile: input.filePath });

    const parsed = parseDocument(input.content, { uniqueKeys: false });
    if (parsed.errors.length > 0) {
      push(
        "TG-PNPM-001",
        "error",
        `Malformed YAML in ${input.filePath}: ${parsed.errors[0]?.message}`,
      );
      return { components, edges, diagnostics };
    }
    const doc = parsed.toJS() as Record<string, unknown>;

    const version = doc.lockfileVersion;
    if (version !== "9.0" && version !== 9) {
      push(
        "TG-PNPM-002",
        "error",
        `Unsupported lockfileVersion ${String(version)} in ${input.filePath} (supported: '9.0')`,
      );
      return { components, edges, diagnostics };
    }

    const evidenceBase: EvidenceReference = {
      id: `ev-pnpm-lock-${input.sha256.slice(0, 16)}`,
      kind: "lockfile",
      source: input.filePath,
      observedAt: new Date(0).toISOString(),
      digest: `sha256:${input.sha256}`,
      confidence: "reported",
      details: { lockfileVersion: "9.0" },
    };

    // Components come from `packages` (carries resolution.integrity);
    // `snapshots` keys may add peer-variant entries of the same package.
    const byId = new Map<string, Component>();
    const integrityById = new Map<string, string>();
    const packageKeys = new Set<string>();
    for (const key of Object.keys(asRecord(doc.packages) ?? {})) {
      packageKeys.add(stripPeerSuffix(key));
    }
    for (const key of Object.keys(asRecord(doc.snapshots) ?? {})) {
      packageKeys.add(stripPeerSuffix(key));
    }
    for (const [key, raw] of Object.entries(asRecord(doc.packages) ?? {})) {
      const integrity = asRecord(asRecord(raw)?.resolution)?.integrity;
      if (typeof integrity === "string") integrityById.set(stripPeerSuffix(key), integrity);
    }

    const directVersions = new Map<string, string>(); // name -> resolved version (root importer)
    const importers = asRecord(doc.importers) ?? {};

    for (const key of [...packageKeys].sort()) {
      const split = splitSnapshotKey(key);
      if (!split) {
        push("TG-PNPM-005", "warning", `Unrecognised package key "${key}" in ${input.filePath}`);
        continue;
      }
      const id = componentId(split.name, split.version, "npm");
      const integrity = integrityById.get(key);
      if (!byId.has(id)) {
        byId.set(id, {
          id,
          purl: id,
          name: split.name,
          version: split.version,
          ecosystem: "npm",
          packageType: "library",
          direct: false,
          sourceFiles: [input.filePath],
          evidence: [
            {
              ...evidenceBase,
              details: {
                lockfileKey: key,
                ...(integrity !== undefined ? { integrity } : {}),
              },
            },
          ],
        });
      }
    }

    // Workspace importer components: "." is the root project itself;
    // other paths become project components the root contains.
    const importerId = (path: string): string =>
      path === "." ? ROOT_COMPONENT_ID : `trustgraph:workspace:${path}`;
    if (Object.keys(importers).some((p) => p !== ".")) {
      for (const path of Object.keys(importers).sort()) {
        if (path === ".") continue;
        const id = importerId(path);
        if (!byId.has(id)) {
          byId.set(id, {
            id,
            name: path,
            packageType: "project",
            direct: false,
            sourceFiles: [input.filePath],
            evidence: [{ ...evidenceBase, details: { importer: path } }],
          });
        }
        edges.push({
          from: ROOT_COMPONENT_ID,
          to: id,
          relationship: "contains",
          sourceFile: input.filePath,
        });
      }
    }

    // Importer edges: declared deps → resolved versions.
    for (const [path, rawImporter] of Object.entries(importers)) {
      const importer = asRecord(rawImporter);
      if (!importer) continue;
      const fromId = importerId(path);
      for (const [section, scope] of DEP_SECTIONS) {
        for (const [depName, rawDep] of Object.entries(asRecord(importer[section]) ?? {})) {
          const dep = asRecord(rawDep) as ImporterDep | undefined;
          const version = typeof dep?.version === "string" ? dep.version : undefined;
          if (version === undefined) {
            push(
              "TG-PNPM-003",
              "warning",
              `Dependency "${depName}" in importer "${path}" has no resolved version`,
            );
            continue;
          }
          if (version.startsWith("link:") || version.startsWith("workspace:")) {
            // Internal workspace link — resolved to a sibling importer if present.
            continue;
          }
          const resolved = stripPeerSuffix(version);
          const toId = componentId(depName, resolved, "npm");
          if (!byId.has(toId)) {
            push(
              "TG-PNPM-003",
              "warning",
              `Resolved "${depName}@${resolved}" for importer "${path}" has no packages entry`,
            );
            continue;
          }
          edges.push({
            from: fromId,
            to: toId,
            relationship: "depends-on",
            scope,
            sourceFile: input.filePath,
          });
          if (path === ".") {
            directVersions.set(depName, resolved);
          }
        }
      }
    }
    for (const [name, ver] of directVersions) {
      const c = byId.get(componentId(name, ver, "npm"));
      if (c) c.direct = true;
    }

    // Snapshot edges: resolved dependency graph between packages.
    for (const [key, rawSnapshot] of Object.entries(asRecord(doc.snapshots) ?? {})) {
      const from = splitSnapshotKey(stripPeerSuffix(key));
      if (!from) continue;
      const fromId = componentId(from.name, from.version, "npm");
      const snapshot = asRecord(rawSnapshot);
      if (!snapshot) continue;
      const depSections: Array<[string, NonNullable<DependencyEdge["scope"]>]> = [
        ["dependencies", "runtime"],
        ["optionalDependencies", "optional"],
      ];
      for (const [section, scope] of depSections) {
        for (const [depName, rawVersion] of Object.entries(asRecord(snapshot[section]) ?? {})) {
          if (typeof rawVersion !== "string") continue;
          if (rawVersion.startsWith("link:")) continue;
          const resolved = stripPeerSuffix(rawVersion);
          const toId = componentId(depName, resolved, "npm");
          if (!byId.has(toId)) {
            push(
              "TG-PNPM-004",
              "warning",
              `Snapshot "${key}" depends on unresolved "${depName}@${resolved}"`,
            );
            continue;
          }
          edges.push({
            from: fromId,
            to: toId,
            relationship: "depends-on",
            scope,
            sourceFile: input.filePath,
          });
        }
      }
    }

    return { components: [...byId.values()], edges, diagnostics };
  },
};
