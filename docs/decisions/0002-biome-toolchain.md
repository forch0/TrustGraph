# ADR-0002: Biome for lint and format

**Status:** Accepted · **Date:** 2026-12-16

## Context

CI requires a formatting check and a lint pass (spec §14). Options:
ESLint + Prettier (the classic stack, ~5 dev dependencies) or Biome
(single dependency covering both).

## Decision

Use Biome (pinned). One dependency implements both the format check
and recommended lint rules, matching the project's minimal-dependency
posture.

## Consequences

- `pnpm run lint` runs `biome check .` (format + lint + import
  organisation in one pass).
- If a rule ESLint-only ecosystem plugin becomes necessary, revisit
  this ADR; nothing in the domain requires ESLint today.
