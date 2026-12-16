# ADR-0003: Structural validation for SBOMs (no schema library yet)

**Status:** Accepted · **Date:** 2026-12-16

## Context

Spec §9.2 requires validating supported SBOM spec versions before
normalisation. Options: (a) pull a JSON-schema validator (Ajv/Zod) plus
the official CycloneDX/SPDX schemas — heavy schemas, nontrivial
dependency surface; (b) structural validation of exactly the fields we
consume, with version gating and per-field diagnostics.

## Decision

(b) for now. Adapters gate on `specVersion`/`spdxVersion` first
(unsupported → `TG-SBOM-002`), then validate each consumed field with
explicit diagnostics (`TG-SBOM-003`…`007`). Unknown fields we don't
consume are not silently dropped — they simply aren't claims we make
(trust is bounded to what we read). Zero new runtime dependencies.

## Consequences

- TrustGraph never claims a document is "valid CycloneDX" — it claims
  the fields it extracted. Reports should reflect that honest scope.
- If a future phase needs full spec-schema conformance (e.g. SBOM
  quality scoring), add a schema validator behind the adapter seam and
  revisit this ADR.
