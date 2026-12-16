# Phase 8 — Open-source release

**Status:** Not started · **Depends on:** Phase 7

## Problem and context

Packaging the work so an external developer can understand the
evidence model, integrate the SDK, and reproduce an analysis — and so
the portfolio artifacts (comparison table, threat model, benchmarks)
are public and honest.

## Scope

### In scope

- Package metadata for publish (`@trustgraph/*`): exports maps,
  `types`, `files`, license, repository fields; `pnpm publish` /
  changesets-based versioning.
- README: opening per spec §19, quickstart, honest feature matrix.
- **Capability comparison table** — narrow and honest vs OSV-Scanner /
  Syft+Grype / deps.dev: path explanation ✓, remediation roots ✓,
  explicit unknown/coverage ✓, offline determinism ✓, SBOM coverage
  (stated honestly), vuln data = same OSV upstream.
- Published artifacts (spec §19): architecture diagram, data
  dictionary, input-format matrix, threat model, graph complexity
  notes, fixture coverage, provenance design, CI example,
  reproducible benchmarks, AI-harness example.
- Demo repository: synthetic labelled sample project + committed
  baseline report + CI run + permalink to JSON report.
- LICENSE (choose OSI-approved; MIT likely — ADR), CONTRIBUTING.md,
  CODE_OF_CONDUCT.md, CHANGELOG, SECURITY.md (vuln reporting).
- GitHub release workflow: tag → build → attest packages if feasible
  (npm provenance flag — eating our own cooking), notes from
  CHANGELOG.

### Out of scope

- Website/docs hosting beyond markdown.
- Multi-ecosystem expansion.

## Contracts

Public API surface frozen for v1: `TrustGraph.analyze`, report schema
version `1`, CLI commands per phase 7, exit code contract. Breaking
changes → major version + CHANGELOG.

## Failure cases

- Publishing unbuilt artifacts → `prepublishOnly` build + pack
  smoke test in CI.
- Claim inflation in docs → every README claim must map to a tested
  capability (spec: only claim implemented features); CI checks the
  comparison table stays accurate via a docs test where feasible.

## Acceptance criteria

- `npm view` shows published packages; `npx @trustgraph/cli analyze`
  works in a clean project.
- An external dev can follow README → analysis on the demo repo →
  matching JSON report (reproducibility verified by fresh-clone CI
  job).
- Comparison table reviewed for accuracy; no unimplemented claims.

## Tests and fixtures

- `pnpm pack` + install-in-clean-dir smoke test.
- Fresh-clone reproduce-analysis CI job.

## Documentation updates

Everything in scope IS documentation + packaging. Final pass: every
doc link resolves, every claimed capability has a test.

## Security considerations

- SECURITY.md with reporting channel; no secrets in repo history
  (audit before publish).
- Release workflow uses least-privilege tokens (OIDC/npm provenance
  preferred over long-lived tokens).

## Exit criteria (spec §17)

An external developer can understand the evidence model, integrate the
SDK, and reproduce an analysis.
