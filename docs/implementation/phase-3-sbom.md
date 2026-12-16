# Phase 3 — SBOM ingestion

**Status:** Not started · **Depends on:** Phases 1, 2

## Problem and context

Teams increasingly receive or generate SBOMs (CycloneDX, SPDX).
TrustGraph must ingest them as evidence-bearing input — mapping foreign
component records into the common model *without* losing where each
claim came from or pretending fields exist when they don't.

## Scope

### In scope

- `sbom` adapter(s) in `@trustgraph/parsers` (or a dedicated
  `sbom` module there; keep package count minimal per spec).
- **CycloneDX JSON 1.5/1.6** first (1.4 accepted if fixtures validate):
  `components` (purl, bom-ref, version, licenses as raw),
  `dependencies` (dependsOn edges), `metadata` (tools, timestamp).
- **SPDX JSON 2.3** (3.0 deferred, documented): `packages` (SPDXID,
  name, versionInfo, externalRefs purl), `relationships`
  (DEPENDS_ON → depends-on; CONTAINS → contains).
- Schema validation via a maintained validator (e.g. Zod or Ajv —
  justify in ADR) against the published schemas where practical.
- Document digest (SHA-256) recorded as evidence on every derived
  component + top-level report input digests.
- Diagnostics: unsupported spec version, missing `bom-ref`/`SPDXID`,
  unresolved dependency references, missing version (kept `undefined`),
  unknown-but-consequential fields flagged.

### Out of scope

- CycloneDX XML / SPDX tag-value / YAML.
- SBOM *generation* (TrustGraph consumes SBOMs; emitting one is a
  possible later feature — record as non-goal).
- Signature validation of SBOM documents themselves (phase 5
  territory, separate concern).

## Contracts

```ts
const sbomAdapter: InputAdapter = {
  id: "sbom-cyclonedx-json" | "sbom-spdx-json",
  // detects() uses filename + document structure sniffing
};
```

Output is the same `ParseResult` as phase 1 — SBOMs and lockfiles
converge on the common model. A `sourceDocument` field on the evidence
`details` records format + spec version.

## Evidence semantics

- All SBOM-derived claims → `confidence: "reported"` with
  `kind: "sbom"` and the document digest.
- Missing `version` stays missing (`undefined`) — spec explicitly
  forbids inferring.
- `bom-ref`/`SPDXID` preserved as the component's source identifier;
  purl used for identity when present.

## Failure cases

- Valid JSON, invalid SBOM schema → `TG-SBOM-xxx` error listing
  violations (bounded count).
- Unsupported CycloneDX `specVersion` / SPDX version → explicit
  diagnostic naming the version.
- `dependsOn` referencing nonexistent ref → unresolved-reference
  diagnostic; edge dropped, component kept.
- Mixed metadata quality (some components with purl, some without) →
  per-component diagnostics; document still ingests.
- CycloneDX `dependencies` absent → components ingest, graph edges
  empty, info diagnostic.

## Acceptance criteria

- Official/sample fixtures for CycloneDX 1.5+ and SPDX 2.3 ingest to
  the common model correctly (component counts, edges, purls verified).
- Unsupported versions produce the specified diagnostics.
- Every component carries the document digest evidence.
- Deterministic output on repeated ingest.

## Tests and fixtures

- Fixtures: minimal valid CycloneDX + SPDX, real-world-ish SBOM
  (synthetic, ~200 components), unsupported versions, missing refs,
  missing versions, no-dependency-section document, corrupt schema.
- Cross-check test: same logical project as lockfile-derived SBOM →
  overlapping identity merge sanity (documented behaviour).
- Golden serialisation tests.

## Documentation updates

- `docs/supported-inputs.md`: SBOM matrix (format, versions, field
  coverage, known limitations).
- ADR on schema-validator choice.

## Security considerations

- SBOM is untrusted input: size cap, schema validation before
  normalisation, no URI fetching from document contents.
- Bounded diagnostics (cap violation lists) — a hostile doc can't
  generate unbounded output.

## Exit criteria (spec §17)

Supported fixture suites pass and unsupported versions are reported
clearly.
