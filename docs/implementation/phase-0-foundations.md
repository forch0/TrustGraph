# Phase 0 — Foundations

**Status:** Done (2026-12-16) · **Depends on:** —

## Problem and context

Every later phase builds on the repository skeleton, strict TypeScript
tooling, the domain model, and the CI pipeline. Getting these right
first prevents retrofit pain — especially the evidence model, which is
hard to change once findings and policies exist.

## Scope

### In scope

- pnpm workspace monorepo (`packages/*`).
- Strict `tsconfig` (shared base + per-package extends): `strict`,
  `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`,
  `verbatimModuleSyntax`, `noEmit` for typecheck, NodeNext resolution.
- One real package only: `packages/core` (`@trustgraph/core`). Other
  packages are created when a phase fills them — no empty packages.
- Core domain types: `Component`, `DependencyEdge`, `EvidenceReference`,
  `EvidenceKind`, `Finding`, `FindingSeverity`, `FindingStatus`,
  `RemediationAction`, `Diagnostic`, `AnalysisReport` skeleton, plus
  identity helpers (purl construction/parsing boundary).
- Tooling: Vitest, ESLint (flat config, typescript-eslint strict
  presets) or Biome — pick one, pin it; formatting check in CI.
- `AGENTS.md` (spec §15), `docs/threat-model.md`, ADR directory with
  ADR-0000 (pnpm monorepo) and ADR-0001 (evidence-centred model).
- GitHub Actions workflow: install (frozen lockfile), format check,
  lint, typecheck, test, build.
- `.gitignore`, `.editorconfig`, root `package.json` scripts
  (`check`, `test`, `build`, `lint`, `typecheck`, `format`).

### Out of scope

- Any parsing, graph, advisory, provenance, policy, or CLI logic.
- Publishing configuration (npm metadata, provenance signing) — phase 8.
- Multiple ecosystems.

## Contracts

Domain types match spec §8 exactly, extended with:

```ts
export interface RemediationAction {
  kind: "upgrade-direct-dependency" | "remove-dependency" | "accept-risk";
  componentId: string;
  targetVersion?: string;
  rationale: string;
}

export interface Diagnostic {
  code: string;            // stable machine code, e.g. "TG-PARSE-001"
  severity: "error" | "warning" | "info";
  message: string;
  sourceFile?: string;
  details?: Record<string, unknown>;
}
```

`Finding.actions?: RemediationAction[]` per updated spec §8.

## Evidence semantics

The type definitions themselves encode the semantics:
`EvidenceReference.confidence` is `"verified" | "reported" | "derived"
| "unknown"`; there is no "assumed" state and no default that upgrades
confidence.

## Failure cases

- Tooling version drift → pin all devDependencies, use
  `pnpm-lock.yaml` with `--frozen-lockfile` in CI.
- Cross-package TS project references complicating CI → use a single
  root `tsconfig` with path mapping until a second package exists.

## Acceptance criteria

- `pnpm install && pnpm check && pnpm test && pnpm build` pass clean on
  a fresh clone.
- CI workflow runs the same commands and is green.
- `AGENTS.md`, threat model, and two ADRs exist and are accurate.

## Tests and fixtures

- Unit tests for identity helpers and report serialisation ordering.
- Golden test: serialised report output is byte-stable for fixed input
  (fixes the determinism contract early).

## Documentation updates

- `README.md` (root): what TrustGraph is, current maturity, dev setup.
- `AGENTS.md`: goals/non-goals, package boundaries, evidence semantics,
  no-execution rule, conventions, definition of done.
- `docs/threat-model.md`: trust boundaries, assets, mitigations.
- `docs/decisions/`: ADR-0000, ADR-0001.

## Security considerations

- Threat model document is a deliverable, not an afterthought.
- Pin and justify every devDependency; document the policy in
  `AGENTS.md`.
- No runtime dependencies in phase 0 — the domain model is pure types
  and pure functions.

## Exit criteria (spec §17)

Clean install, lint, typecheck, tests, and build pass.
