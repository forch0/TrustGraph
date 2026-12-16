# ADR-0004: Minimal in-tree semver comparison (for now)

**Status:** Accepted · **Date:** 2026-12-16

## Context

Advisory range evaluation (OSV `introduced`/`fixed`/`last_affected`
events) needs semver comparison. Options: the `semver` package
(full-featured, ~1 dep) vs. a small in-tree comparator.

## Decision

Ship a minimal in-tree comparator (`semver-match.ts`): strict
`x.y.z(-prerelease)` parsing and comparison, no range algebra
(`^`, `~`, `||` etc. — OSV gives us explicit events, not npm ranges).

## Why acceptable

- The spec's "maintained libraries" mandate targets cryptographic and
  attestation formats — version ordering is a correctness concern, not
  a cryptographic one.
- Zero runtime dependencies preserved across all packages.
- Unparseable versions and non-`SEMVER` ranges return `unknown`,
  never a guess — the failure mode is honesty, not wrongness.

## Consequences / limits

- Versions must match `x.y.z` exactly; `1.2` or `v1` won't parse
  (`unknown`). npm versions in lockfiles are full semver, so impact is
  small.
- If matching bugs surface or range complexity grows (e.g. supporting
  Debian/Maven orderings), switch to `semver` + ecosystem comparators
  and revisit this ADR.
