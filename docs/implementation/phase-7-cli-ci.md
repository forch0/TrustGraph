# Phase 7 — CLI and CI adoption

**Status:** Not started · **Depends on:** Phase 6

## Problem and context

The CLI is the adoption surface. It must be boring in the best way:
predictable flags, stable exit codes, clean stdout/stderr separation,
and zero hidden network. Then **TrustGraph scans itself in its own CI**
— the dogfooding proof that the CI story actually works.

## Scope

### In scope

- New package `packages/cli` (`@trustgraph/cli`), `trustgraph` bin.
- Commands (spec §11 + refinements):
  - `trustgraph analyze [--format json|terminal|md] [--config file]
    [--source osv] [--offline]`
  - `trustgraph explain <purl-or-name>` — entry paths, evidence,
    advisories, freshness, confidence, responsible direct deps +
    suggested bump (the flagship demo).
  - `trustgraph sbom inspect <file>`
  - `trustgraph graph paths <component>`
  - `trustgraph policy check`
  - `trustgraph provenance verify <attestation>`
  - `trustgraph diff --baseline <report.json>` — uses
    `diffReports`; exit 1 if configured policy-relevant changes
    appear (new confirmed findings ≥ threshold).
- Config file `trustgraph.config.json` (schema-validated): sources,
  policies, thresholds, staleness TTL, limits.
- Exit codes exactly per spec: 0 pass, 1 blocking policy failed,
  2 invalid input/config, 3 required operation failed.
- `--offline` forces zero network regardless of config.
- stdout = report/data only; progress + diagnostics to stderr; JSON
  mode emits nothing else to stdout.
- **Self-scan CI job**: run `trustgraph analyze --format json` on this
  repo, commit `trustgraph-baseline.json`, diff on PRs.
- CI integration examples: GitHub Actions workflow for consumer repos
  (analyze + upload report artifact + baseline diff gate).

### Out of scope

- Interactive/TUI mode, watch mode.
- Hosted service or upload-anything mode.
- Shell completions (nice-to-have later).

## Contracts

Arg parsing: Node `util.parseArgs` (zero-dep) or a small pinned CLI
lib — ADR records choice. Every command documented via `--help`.

## Evidence semantics

N/A presentation-layer — but `explain` must render confidence and
freshness labels verbatim from evidence; no rewording into stronger
claims (never render `reported` as "verified").

## Failure cases

- Unknown flag / missing arg → usage + exit 2.
- Config file malformed → error naming the field + exit 2.
- Analyze with source enabled but unreachable → coverage `failed` +
  exit 3 when no report can be produced; exit per policy if report
  still generated (coverage degradation is visible inside it).
- `explain` on unknown component → "not found" + similar-name
  suggestions + exit 2.
- Pipe/redirect environments (no TTY) → plain output, no ANSI unless
  `--color`.
- Baseline missing for `diff` → exit 2 with hint.

## Acceptance criteria

- All commands implemented, `--help` complete, exit codes asserted in
  tests for each mapped case.
- `analyze --format json` stdout parses as the report schema;
  diagnostics never leak to stdout.
- Offline flag provably makes zero sockets (test with guarded env).
- Self-scan job green on TrustGraph's own CI; baseline diff
  demonstrated on a PR.
- No secrets/env printed — tested with sentinel env vars.

## Tests and fixtures

- CLI tests via spawned process (execa in dev-deps) on fixture dirs:
  exit codes, stdout purity, flag handling.
- Golden `explain` output on fixture project.
- CI example workflow validated (actionlint or equivalent).

## Documentation updates

- `docs/cli.md`: command reference, exit code table, config schema.
- `docs/ci-integration.md`: copy-pasteable workflow, baseline-diff
  gate explained.
- README quickstart.

## Security considerations

- Path handling confined; no writing outside explicit output flags.
- Network only when a source is configured *and* not `--offline`.
- Never print env/config secrets; redact any token fields if a future
  config gains them.

## Exit criteria (spec §17)

A developer can run TrustGraph against a project locally and in CI
using the documentation — including TrustGraph on itself.
