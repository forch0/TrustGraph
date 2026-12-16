# AGENTS.md — TrustGraph engineering contract

> Guidance for humans and AI agents working in this repository. Read
> `docs/trustgraph_product.md` (product spec) and
> `docs/implementation/README.md` (phase plan) before non-trivial work.
> (Both are intentionally not committed — present only in the author's checkout.)

## Product goals (short)

TypeScript SDK for explainable software supply-chain intelligence:
parse manifests/lockfiles/SBOMs → normalised evidence → dependency
graph → advisory/provenance enrichment → policy evaluation →
deterministic reports for local use and CI.

**The SDK is the product.** CLI is a supporting surface.

## Non-goals (never do)

- Execute package scripts, install hooks, or any code from input.
- Download and run arbitrary code to inspect a dependency.
- Treat missing vulnerability/provenance data as "safe".
- Infer component versions that input doesn't supply.
- Upload project data anywhere without explicit configuration.
- Implement custom cryptography — maintained libraries only.
- Match packages by display name alone — identity is purl-based.

## Package boundaries

```
packages/core        domain models, result contracts, injected ports
packages/parsers     manifest/lockfile/SBOM input adapters   (phase 1)
packages/graph       dependency graph engine                 (phase 2)
packages/advisories  vulnerability source adapters           (phase 4)
packages/provenance  attestation parsing/verification        (phase 5)
packages/policy      policy definitions + evaluation         (phase 6)
packages/cli         command-line interface                  (phase 7)
```

Dependency direction: feature packages → `core`. Feature packages
never depend on each other except through core contracts. Create a
package only when a phase fills it — no empty packages.

## Evidence semantics (load-bearing)

- Confidence ladder: `verified` > `reported` > `derived` > `unknown`.
- Lockfile/manifest/SBOM/advisory claims are `reported` — the source's
  claim, not proof.
- Graph structure and remediation analysis are `derived`.
- `verified` requires cryptographic or equivalent verification.
- Missing/failed/stale/conflicting are **distinct explicit states**.
- Findings carry `componentIds` + `evidenceIds`; remediation actions
  name the responsible *direct* dependency.
- Reports carry `coverage`: what was checked vs. unknown, per source.

## Safe-input rules

- All input (manifests, lockfiles, SBOMs, attestations, registry
  responses, config, CLI args) is untrusted.
- Enforce limits: file size, component count, graph size, path count,
  response size, diagnostics count.
- Confine reads to the project root; no symlink following by default.
- Validate schemas before normalising.

## TypeScript conventions

- Strict mode + `noUncheckedIndexedAccess` + `exactOptionalPropertyTypes`.
- NodeNext ESM: relative imports carry `.js` extensions.
- `import type` for type-only imports (`verbatimModuleSyntax` on).
- No `any`; prefer `unknown` + narrowing. No non-null `!` without
  justification.
- Zero runtime dependencies until justified in an ADR; devDeps pinned.

## Testing requirements

- Vitest; tests in `packages/*/tests/`.
- New capability = fixture-driven tests: success + malformed + edge.
- Golden-output tests for anything serialised (determinism contract).
- Failure paths tested, not just happy paths.

## Definition of done

Per spec §18: purpose/non-goals documented, inputs bounded, evidence
origin + freshness preserved, unknown states explicit, no untrusted
execution, unit + integration coverage, security reviewed,
deterministic output, public APIs documented, CI green.

## Commit convention

No tool attribution in commit messages: no "Generated with ..." lines,
no `Co-Authored-By` trailers. Concise message focused on the why.

## Commands

```bash
pnpm install        # after cloning / dependency changes
pnpm run check      # lint + typecheck + tests (pre-commit gate)
pnpm run build      # build all packages
```

## Self-scan config

`trustgraph.config.json` gates CI self-scan on `vuln-severity-threshold`
only (`blocking`). `missing-metadata` still reports but cannot fail the
build: declared-but-unresolved versions are expected while the
pnpm-lock.yaml adapter is unimplemented.
