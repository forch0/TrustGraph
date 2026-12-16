# TrustGraph — Software Supply Chain Intelligence

[![CI](https://github.com/forch0/TrustGraph/actions/workflows/ci.yml/badge.svg)](https://github.com/forch0/TrustGraph/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> Scanners tell you a package is vulnerable. TrustGraph tells you **how
> it got into your dependency tree, what evidence backs the claim, how
> fresh that evidence is, and which direct dependency to change to fix
> it.**

TrustGraph is a TypeScript SDK + CLI for supply-chain analysis:
dependency inventory, SBOM ingestion, dependency-graph queries,
vulnerability enrichment, policy evaluation, and deterministic,
evidence-linked reports — local-first and CI-native.

## The differentiator: the evidence chain

```console
$ trustgraph explain gamma
gamma@3.2.1 (pkg:npm/gamma@3.2.1)
  direct: false
  evidence: lockfile (reported) from package-lock.json observed 2026-12-16T…
  required by: pkg:npm/alpha@1.0.0
  finding: [high/confirmed] GHSA-…: Command Injection (CVE-…)
    fix: upgrade-direct-dependency pkg:npm/alpha@1.0.0 (needs >= 3.2.2)
```

Every claim carries evidence (`verified` / `reported` / `derived` /
`unknown`), every intelligence source reports what it actually checked,
and **unknown never renders as safe** — a failed OSV query degrades the
coverage section, it does not produce a green report.

## Quickstart

```bash
# analyze the current directory (offline: inventory + graph + policies only)
trustgraph analyze

# with vulnerability data from OSV.dev
trustgraph analyze --source osv

# machine-readable report for CI
trustgraph analyze --source osv --format json > report.json

# gate a CI job on a baseline
trustgraph diff --baseline trustgraph-baseline.json
```

Exit codes: `0` pass · `1` blocking policy failed · `2` invalid
input/config · `3` required operation failed.

## Commands

| Command | Purpose |
| --- | --- |
| `analyze` | Full pipeline: inventory → graph → advisories → policies → report (`--format json\|terminal\|md`, `--source`, `--offline`, `--config`) |
| `explain <component>` | Entry paths, evidence, findings, and the direct dependency to change |
| `graph paths <component>` | All dependency paths to a component (bounded) |
| `sbom inspect <file>` | Validate + summarise a CycloneDX/SPDX SBOM |
| `provenance verify <file>` | Verify a SLSA/in-toto attestation (DSSE or bare statement) |
| `policy check` | Policy outcomes without the full report |
| `diff --baseline <file>` | Compare against a committed baseline report |

## Supported inputs

| Input | Status |
| --- | --- |
| `package.json` | ✅ declared ranges as manifest evidence |
| `package-lock.json` v2/v3 | ✅ real npm `node_modules` lookup order |
| `pnpm-lock.yaml` v9 | ✅ workspace-aware (`importers` + `snapshots`) |
| `yarn.lock` | ⏳ detected, not yet parsed (`TG-INVENTORY-001`) |
| CycloneDX JSON 1.5/1.6 | ✅ version-gated structural validation |
| SPDX JSON 2.3 | ✅ `packages` + `relationships` |
| OSV.dev | ✅ batch queries, freshness tracking, stale-cache flagging |
| SLSA/in-toto + DSSE | ✅ structure → signature → trusted-identity, depth always labeled |

Full matrix: [`docs/supported-inputs.md`](docs/supported-inputs.md).

## Honest comparison

TrustGraph is an **evidence engine**, not a scanner replacement.

| Capability | TrustGraph | OSV-Scanner | Grype+Syft | deps.dev |
| --- | --- | --- | --- | --- |
| Transitive path explanation ("how did it get in") | ✅ | partial | ❌ | partial |
| Remediation names the *direct* dep to bump | ✅ | ❌ | ❌ | ❌ |
| Per-source coverage accounting (fail ≠ green) | ✅ | ❌ | ❌ | n/a |
| Byte-deterministic reports (CI-verified) | ✅ | ❌ | ❌ | n/a |
| Baseline diffing (`diff --baseline`) | ✅ | ❌ | ❌ | ❌ |
| Vulnerability data | OSV | OSV | many feeds | OSV |
| Ecosystem coverage | npm only | many | many | many |
| Provenance attestation verification | ✅ (labeled depth) | ❌ | ❌ | ❌ |

## Architecture

```
manifest/lockfile/SBOM ──► @trustgraph/parsers ──► @trustgraph/graph
        (evidence-stamped components + edges)        (bounded paths,
                                                      cycles, roots)
                                                            │
OSV.dev ──► @trustgraph/advisories ──► @trustgraph/policy ──► report.json
        (bounded HTTP, freshness)   (pass/fail/indeterminate)
```

- `packages/core` — domain model, evidence/confidence ladder, canonical JSON
- `packages/parsers` — bounded file reading + input adapters
- `packages/graph` — deterministic graph queries, remediation roots
- `packages/advisories` — OSV provider, semver range matching, coverage
- `packages/policy` — policy engine, remediation actions, report assembly, diff
- `packages/cli` — the `trustgraph` command surface

## Docs

- [`docs/threat-model.md`](docs/threat-model.md) — trust boundaries, adversarial inputs, security invariants
- [`docs/supported-inputs.md`](docs/supported-inputs.md) — input format matrix
- [`docs/graph.md`](docs/graph.md) — graph query semantics and bounds
- [`docs/provenance.md`](docs/provenance.md) — verification depth model, trust policy config, honest gaps (no Rekor)
- [`docs/decisions/`](docs/decisions/) — ADRs
- [`examples/demo-app`](examples/demo-app/) — runnable demo with a committed baseline

## Development

```bash
pnpm install     # Node >= 20, pnpm 9
pnpm run check   # lint + typecheck + tests (pre-commit gate)
pnpm run build
pnpm --filter @trustgraph/cli exec trustgraph analyze   # self-scan
```

TrustGraph scans itself in CI (`Self-scan` job) and byte-compares two
consecutive reports — determinism is verified, not claimed.

## License

MIT — see [LICENSE](LICENSE).
