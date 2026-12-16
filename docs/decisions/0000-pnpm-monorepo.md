# ADR-0000: pnpm workspace monorepo

**Status:** Accepted · **Date:** 2026-12-16

## Context

The spec defines package boundaries (`@trustgraph/core`, `parsers`,
`graph`, `advisories`, `provenance`, `policy`, `cli`) but warns against
premature splitting and empty packages.

## Decision

Use a pnpm workspace (`packages/*`). Create packages **only when a
phase delivers them**: `core` exists at phase 0; `parsers` arrives with
phase 1, and so on. No scaffolding of empty shells.

## Consequences

- Enforces dependency direction (features → core) mechanically.
- `pnpm install --frozen-lockfile` gives reproducible CI.
- Cross-package imports use NodeNext + `.js` extension specifiers; a
  shared `tsconfig.base.json` keeps compiler behaviour identical
  everywhere.
