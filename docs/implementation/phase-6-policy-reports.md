# Phase 6 — Policy engine and reports

**Status:** Not started · **Depends on:** Phases 2, 4 (5 optional)

## Problem and context

Policies turn evidence into decisions; reports turn decisions into
artifacts. The differentiator engineered here: findings carry
**remediation actions rooted in the graph** (the direct dependency to
change), coverage accounting is mandatory, and reports are
**baseline-diffable** so CI reports what *changed*, not just a
snapshot.

## Scope

### In scope

- New package `packages/policy` (`@trustgraph/policy`).
- `Policy` / `PolicyResult` interfaces (spec §9.6) + versioned ruleset
  (`rulesetVersion` in every report).
- Initial policies:
  - `vuln-severity-threshold` — fail on ≥ configured severity of
    confirmed advisories.
  - `disallowed-licenses` — SPDX id list check (evidence-dependent).
  - `missing-required-provenance` — selected artifact patterns must
    have `verified` provenance at required depth.
  - `missing-metadata` — e.g. components without version/purl where
    required.
  - `stale-intelligence` — advisory sources older than threshold →
    indeterminate or fail per config.
  - `unresolved-references` — graph diagnostics escalate per config.
- Policy outcomes `pass | fail | indeterminate` — missing evidence →
  indeterminate, never pass.
- **Remediation analysis:** findings for advisory-affected components
  get `RemediationAction[]` computed via
  `graph.getDirectDependenciesFor()` + advisory fixed-versions:
  `upgrade-direct-dependency` with `targetVersion` where determinable;
  otherwise `rationale` explains the gap honestly.
- `AnalysisReport` (core): meta (tool version, ruleset version,
  config hash, timestamps, input digests), components, findings,
  coverage[], policy results, diagnostics — deterministic ordering.
- Reporters: JSON (stable schema), terminal (human), Markdown
  (optional).
- **Baseline diff** (pure function, `diffReports(baseline, current)`):
  added/removed components, new/resolved findings, coverage changes —
  consumed by CLI `diff` command in phase 7.

### Out of scope

- Policy DSL/config language (code-defined policies + JSON config for
  thresholds/lists is enough for v1).
- Baseline diff *storage* / history (reports are files; diff is pure).
- Remediation auto-apply / fix PRs.

## Contracts

```ts
interface PolicyContext {
  graph: DependencyGraph;
  findings: Finding[];           // e.g. advisory findings from enrich
  coverage: SourceCoverage[];
  evidence: EvidenceReference[];
  config: Record<string, unknown>;
  provenance?: ProvenanceVerification[];
}

interface PolicyResult {
  policyId: string;
  status: "pass" | "fail" | "indeterminate";
  message: string;               // what was evaluated + why
  findingIds: string[];
}
```

## Evidence semantics

- A policy `pass` requires *sufficient evidence*, not merely absence
  of violations (e.g. license policy with no license evidence →
  indeterminate).
- Remediation actions are `derived` analysis — graph paths are
  derived evidence over reported edges.
- Findings link `componentIds` + `evidenceIds`; reports never emit a
  finding with neither.

## Failure cases

- No advisory source configured but vuln policy enabled →
  `indeterminate` with clear message (not pass, not crash).
- Provenance absent but `missing-required-provenance` scoped to
  artifact patterns that match nothing → pass with
  "no matching artifacts" message.
- Conflicting evidence (two SBOMs disagree) → policy notes conflict;
  status per policy design, conflict diagnostic always emitted.
- Empty graph → policies evaluate to indeterminate/pass with explicit
  "nothing to evaluate" messages — distinguishable from real pass.
- Threshold misconfiguration (unknown severity string) → config error,
  exit code 2 territory.

## Acceptance criteria

- Deterministic outcomes: same inputs + config → identical policy
  results and byte-identical JSON report.
- Every finding with a transitive target has ≥1 remediation action
  naming a direct dependency (or honest rationale when none exists).
- `diffReports` correctly identifies add/remove/change on synthetic
  report pairs.
- Coverage section present and truthful in all reports.
- Unknown states never rendered as success.

## Tests and fixtures

- Per-policy unit tests incl. indeterminate paths.
- Remediation tests: vuln on transitive → action names the correct
  direct root; diamond paths → minimal responsible set.
- Golden report fixtures; diff fixture pairs.
- Ruleset-version bump changes config hash test.

## Documentation updates

- `docs/policies.md`: policy catalogue, semantics, configuration.
- `docs/report-format.md`: JSON schema documentation + versioning
  policy.
- ADR: code-defined policies vs DSL.

## Security considerations

- Policy config is untrusted input — validated schema, no code paths
  from config.
- Reports exclude env vars, absolute paths beyond project root, and
  raw document bodies (digests + bounded metadata only).

## Exit criteria (spec §17)

Identical inputs and configuration produce deterministic policy
outcomes; findings name the responsible direct dependencies; reports
diff cleanly against baselines.
