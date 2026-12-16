# Changelog

All notable changes to this project are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added

- `@trustgraph/core` — domain model: components, edges, evidence
  (verified/reported/derived/unknown), findings with remediation
  actions, coverage accounting, canonical `stableStringify`.
- `@trustgraph/parsers` — bounded `NodeFileReader` (10 MiB cap, path
  confinement, symlink rejection); adapters for `package.json`,
  `package-lock.json` v2/v3, `pnpm-lock.yaml` v9 (workspace-aware),
  CycloneDX JSON 1.5/1.6, SPDX JSON 2.3; evidence reconciliation.
- `@trustgraph/graph` — deterministic dependency graph: bounded
  `getPathsTo`, `getDirectDependenciesFor` (remediation roots), cycle
  detection, unresolved-edge diagnostics.
- `@trustgraph/advisories` — OSV.dev provider with allowlisted bounded
  HTTP, retry/backoff, TTL cache with stale flagging, in-tree semver
  range evaluation, per-source coverage accounting.
- `@trustgraph/policy` — six policies (vuln-severity-threshold,
  disallowed-licenses, missing-metadata, required-provenance,
  stale-intelligence, unresolved-references) with pass/fail/
  indeterminate semantics; remediation actions naming the direct
  dependency to change; `buildReport` + `diffReports`.
- `@trustgraph/cli` — `trustgraph` commands: `analyze` (`--format
  json|terminal|md`, `--source`, `--offline`), `explain`,
  `graph paths`, `sbom inspect`, `policy check`, `diff --baseline`,
  `provenance verify`. Exit codes 0/1/2/3.
- `@trustgraph/provenance` — in-toto Statement (SLSA v1/v0.2) + DSSE
  envelope parsing, three explicitly labeled verification depths
  (structure/signature/trusted-identity), DSSE signature checks via
  `node:crypto` against configured keys, `VerifierPlugin` seam for
  keyless sigstore, `trust.attestations` wiring into
  `required-provenance` policy.
- CI: lint, typecheck, tests, build, self-scan dogfooding, and a
  byte-level determinism check on consecutive reports.

### Known limitations

- `yarn.lock` detected but not parsed (`TG-INVENTORY-001`).
- pnpm-lock v5/v6 layouts unsupported (`TG-PNPM-002`).
- Provenance: Rekor transparency-log verification is not performed;
  Fulcio keyless identity requires a `VerifierPlugin` (see
  docs/provenance.md and ADR-0006).
