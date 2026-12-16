# Phase 1 — npm dependency inventory

**Status:** Done (2026-12-16; pnpm-lock.yaml and yarn.lock deferred with
diagnostics) · **Depends on:** Phase 0

## Problem and context

The first evidence-producing capability: read npm project files and
produce a normalised component inventory. This validates the evidence
model end-to-end on real input before graph, SBOM, or enrichment work.

## Scope

### In scope

- New package `packages/parsers` (`@trustgraph/parsers`).
- `package.json` parser: name, version, `dependencies`,
  `devDependencies`, `optionalDependencies`, `peerDependencies` →
  components marked `direct: true` with declared ranges preserved.
- `package-lock.json` parser (lockfileVersion 2/3 first; v1 produces a
  diagnostic, not silent misparse): resolved versions, dependency edges,
  `dev`/`optional` flags → `scope` on edges.
- `pnpm-lock.yaml` parser if lockfile v9 structure is tractable with a
  maintained YAML parser; otherwise defer with a documented diagnostic.
- Component identity normalisation: purl construction
  (`pkg:npm/[@scope/]name@version`), dedup by identity, source-file and
  digest evidence (SHA-256 of each input file).
- `FileReader` abstraction in core (injected; default impl bounded:
  size limit, symlink policy, path confinement to project root).
- Inventory JSON output shape (pre-report form): components + edges +
  diagnostics + input digests.

### Out of scope

- `yarn.lock` (spec: only when reliably testable — likely defer).
- Version-range resolution beyond what lockfiles record.
- Registry lookups, any network.
- Graph queries beyond storing edges (phase 2 builds the engine).

## Contracts

```ts
export interface ParserInput {
  filePath: string;        // relative to project root
  content: string;         // already read + size-checked by FileReader
  sha256: string;
}

export interface ParseResult {
  components: Component[];
  edges: DependencyEdge[];
  diagnostics: Diagnostic[];
}

export interface InputAdapter {
  id: string;                          // "npm-package-json"
  detects(fileName: string): boolean;
  parse(input: ParserInput): ParseResult;
}
```

## Evidence semantics

- Lockfile-sourced version → `confidence: "reported"` (the lockfile is
  the project's claim, not independently verified).
- Manifest-sourced ranges → `confidence: "reported"`, kind `"manifest"`.
- `direct` is true only where the format supports it; lockfile-only
  packages infer `direct: false` unless flagged `dev`/`peer` context is
  ambiguous — ambiguity produces a diagnostic, not a guess.

## Failure cases

- Malformed JSON/YAML → `Diagnostic` error `TG-PARSE-xxx`, no partial
  silent recovery.
- `lockfileVersion` unsupported → explicit diagnostic with the version
  found.
- File over size limit (default 10 MiB) → error before parsing.
- Package entries missing `version`/`resolved` → component kept,
  diagnostic raised, `version` left `undefined` (spec: never infer).
- Duplicate identity with conflicting versions → both components kept,
  conflict diagnostic.

## Acceptance criteria

- A fixture npm project produces a deterministic inventory JSON:
  identical bytes on repeat runs.
- No package code is executed; no `node_modules` is read; no network.
- Every component has ≥1 `EvidenceReference` with source file + digest.
- Unsupported/malformed inputs produce clear diagnostics, not crashes.

## Tests and fixtures

- Fixtures: minimal valid `package.json`+`package-lock.json`, scoped
  packages, dev/optional/peer deps, lockfile v3, lockfile v1
  (diagnostic path), truncated/corrupt JSON, oversized file, lockfile
  with missing version field, conflicting duplicates.
- Golden output test per fixture (byte-stable JSON).
- Test that `FileReader` rejects paths escaping project root.

## Documentation updates

- `docs/supported-inputs.md`: format matrix with versions + limits.
- Package README for `@trustgraph/parsers` with adapter contract.
- ADR for lockfile-version policy (v2/3 first).

## Security considerations

- All input is untrusted: schema-validate before normalising; bounded
  file reads; no symlink following; path confinement.
- No `eval`-adjacent patterns (e.g. `JSON.parse` on lockfiles is fine;
  never `require` a config).

## Exit criteria (spec §17)

A real sample project produces a deterministic dependency inventory
without running package code.
