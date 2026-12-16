# ADR 0005: MIT license

**Status:** accepted · **Date:** 2026-12-16

## Context

Open-source release needs an OSI-approved license. The SDK is intended
for integration into other tools and CI pipelines, where copyleft terms
would discourage adoption. The codebase has no dependencies with
restrictive licenses.

## Decision

MIT License for all packages and docs.

## Consequences

- Maximum permissiveness: commercial embedding, sublicensing, and
  private modification are all allowed.
- No patent grant (unlike Apache-2.0) — acceptable risk for a project
  of this size; noted here so it can be revisited before a v1 release
  if the project accumulates novel protocol work.
