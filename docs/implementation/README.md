# TrustGraph implementation plan

Phased implementation plan for the product specification in
[`../trustgraph_product.md`](../trustgraph_product.md). Each phase is a
self-contained work package structured per the agent task template
(spec §15): context, scope and non-goals, contracts, evidence
semantics, failure cases, acceptance criteria, tests, documentation,
and security considerations.

## Phase map

| Phase | Document | Deliverable | Depends on |
| ----- | -------- | ----------- | ---------- |
| 0 | [Foundations](phase-0-foundations.md) | Monorepo scaffold, strict TS, core domain types, threat model, CI | — |
| 1 | [npm inventory](phase-1-npm-inventory.md) | `package.json` + `package-lock.json` parsing → component inventory | 0 |
| 2 | [Dependency graph](phase-2-dependency-graph.md) | Graph construction, queries, bounded paths, cycles, remediation roots | 1 |
| 3 | [SBOM ingestion](phase-3-sbom.md) | CycloneDX + SPDX JSON → common model with digests | 1, 2 |
| 4 | [Vulnerability enrichment](phase-4-vulnerability-enrichment.md) | OSV adapter, freshness, coverage accounting | 2 |
| 5 | [Provenance](phase-5-provenance.md) | Attestation parsing + verification with labelled depth | 2 |
| 6 | [Policy and reports](phase-6-policy-reports.md) | Policy engine, explainable findings, remediation actions, diffable reports | 2, 4 (5 optional) |
| 7 | [CLI and CI](phase-7-cli-ci.md) | `trustgraph` CLI, explain/diff commands, exit codes, self-scan | 6 |
| 8 | [Release](phase-8-release.md) | Docs, comparison table, examples, versioned release | 7 |

Phases 3, 4, and 5 are independent once phase 2 lands and may proceed in
any order. Phase 6 must not block on phase 5 — policies treat missing
provenance evidence as a distinct outcome, not a failure.

## Cross-cutting rules

These apply to every phase and are not repeated in each document:

- **No execution.** Never run package scripts, install dependencies, or
  evaluate code found inside untrusted input.
- **Unknown stays unknown.** Missing, failed, stale, and conflicting
  evidence are explicit states. Never coerce them to reassuring
  defaults.
- **Determinism.** Identical inputs and configuration produce identical
  output — including ordering. Golden-output tests enforce this.
- **Bounded input.** File size, component count, graph size, path count,
  and response size limits everywhere; limits are configurable and
  reported when hit.
- **Evidence discipline.** Every claim carries source, timestamp,
  digest where available, and confidence. Store references and bounded
  metadata, never unbounded source documents.
- **Local-first.** No network access unless a source is explicitly
  configured or a flag is passed.
- **Coverage honesty.** Reports state what was checked and what was
  not. A failed source degrades coverage; it never looks like a pass.

## Status

| Phase | Status |
| ----- | ------ |
| 0 Foundations | Done — workspace, strict TS, `@trustgraph/core` types, Biome, Vitest (13 tests), AGENTS.md, threat model, ADRs, CI workflow |
| 1 npm inventory | Done — `@trustgraph/parsers`: bounded `NodeFileReader`, `package.json` + `package-lock.json` v2/v3 adapters, evidence reconciliation, `collectInventory` (33 tests). pnpm/yarn deferred with diagnostics |
| 2 Dependency graph | Not started |
| 3 SBOM | Not started |
| 4 Vulnerability enrichment | Not started |
| 5 Provenance | Not started |
| 6 Policy and reports | Not started |
| 7 CLI and CI | Not started |
| 8 Release | Not started |
