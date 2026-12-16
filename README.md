# TrustGraph — Software Supply Chain Intelligence SDK

A TypeScript SDK for analysing dependency graphs, ingesting SBOMs,
verifying supported provenance evidence, and producing explainable
software supply-chain risk assessments.

Designed for local-first analysis, CI integration, deterministic
reporting, and evidence-driven security decisions.

> **Status:** early development. Phases 0–1 done: monorepo foundations,
> core domain model, and npm manifest/`package-lock.json` v2–v3 parsing
> into an evidence-backed inventory. See
> [`docs/trustgraph_product.md`](docs/trustgraph_product.md) for the
> product spec and [`docs/implementation/`](docs/implementation/README.md)
> for the phased implementation plan.

## What makes it different

Scanners tell you a package is vulnerable. TrustGraph tells you **how
it got into your dependency tree, what evidence backs the claim, how
fresh that evidence is, and which direct dependency to change to fix
it.** Unknown, stale, and failed evidence states are first-class —
never silently rendered as "safe".

## Development

```bash
pnpm install     # Node >= 20, pnpm 9
pnpm run check   # format+lint, typecheck, tests
pnpm run build
```

## Layout

- `packages/core` — domain models, evidence model, report contracts
- `docs/implementation/` — phase-by-phase implementation plan
- `docs/decisions/` — architecture decision records
- `docs/threat-model.md` — trust boundaries and security invariants
