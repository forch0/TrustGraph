# ADR-0001: Evidence-centred domain model

**Status:** Accepted · **Date:** 2026-12-16

## Context

Supply-chain findings are only as credible as their evidence. Tools
that collapse "no data" into "safe" produce confident wrong answers —
the failure mode TrustGraph exists to avoid.

## Decision

Every claim carries an `EvidenceReference` with kind, source,
`observedAt`, digest, and a confidence ladder
(`verified`/`reported`/`derived`/`unknown`). Reports carry
`SourceCoverage` so un-checked components are visible. Findings carry
`RemediationAction`s naming the *direct* dependency responsible for a
transitive issue, because that is where fixes land. Reports are
canonicalised (`stableStringify`) for byte-deterministic, baseline-
diffable output.

## Consequences

- Producers must always state provenance — slightly more ceremony in
  adapters, vastly more honest output.
- Missing evidence states propagate explicitly into policy
  (`indeterminate` ≠ `fail` ≠ `pass`).
- Determinism is enforced by golden tests from phase 0 onward.
